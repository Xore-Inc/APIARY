"""Reads a URL run's mitmproxy flow dump for the web-page analysis (#4338 addendum 2).

Runs inside the detonation gateway image (its mitmproxy venv), never on the
host's Python and never with a network:

    docker run --rm --network none --read-only \
        -v <run>/netgw/mitm:/in:ro -v <this file>:/x.py:ro -v <out>:/out \
        --entrypoint /opt/mitm/bin/python3 honeypot-sandbox-netgw:local /x.py

It writes two files into /out:

  mitm-extract.json  every HTTP exchange with all headers (HTTP/2 pseudo-headers
                     included), timings, the upstream address, TLS facts, and the
                     upstream certificate chain each exchange was served with,
                     verified here against the Mozilla roots (certifi) for the
                     name the guest asked for. The gateway itself does not verify
                     (it must reach broken sites too), so this is the only verdict;
  bodies.bin         the decoded request and response bodies back to back; each
                     exchange names its slices (offset, length).

Bounded: flows, body bytes per body and in total. Stdlib plus what the
gateway image already carries (mitmproxy, cryptography, certifi).
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from datetime import UTC, datetime

MAX_FLOWS = 3000
MAX_BODY = 4 * 1024 * 1024
MAX_BODIES = 64 * 1024 * 1024
MAX_HEADERS = 200
MAX_CERTS = 400


def text(value, limit=8192):
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return str(value or "")[:limit]


def headers(message):
    out = []
    for k, v in list(message.headers.fields)[:MAX_HEADERS]:
        out.append([text(k, 256), text(v, 16384)])
    return out


def pseudo(request):
    """HTTP/2 and HTTP/3 pseudo-headers as the client sent them."""
    if not request.http_version.startswith("HTTP/2") and not request.http_version.startswith(
        "HTTP/3"
    ):
        return []
    return [
        [":method", request.method],
        [":authority", request.authority or request.pretty_host],
        [":scheme", request.scheme],
        [":path", request.path],
    ]


def iso(dt) -> str:
    if dt is None:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def cert_facts(cert) -> dict:
    """A mitmproxy Cert (wrapping cryptography's x509) as plain facts."""
    x = cert.to_cryptography()
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    def name(n):
        return ", ".join(f"{a.oid._name}={a.value}" for a in n)[:1024]

    sans = []
    try:
        ext = x.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        sans = [str(v) for v in ext.get_values_for_type(x509.DNSName)][:500]
        sans += [str(v) for v in ext.get_values_for_type(x509.IPAddress)][:50]
    except x509.ExtensionNotFound:
        pass
    key = x.public_key()
    return {
        "sha256": x.fingerprint(hashes.SHA256()).hex(),
        "subject": name(x.subject),
        "issuer": name(x.issuer),
        "cn": text(cert.cn, 512),
        "issuer_cn": next(
            (text(a.value, 512) for a in x.issuer if a.oid._name == "commonName"), ""
        ),
        "organization": next(
            (text(a.value, 512) for a in x.subject if a.oid._name == "organizationName"), ""
        ),
        "issuer_organization": next(
            (text(a.value, 512) for a in x.issuer if a.oid._name == "organizationName"), ""
        ),
        "sans": sans,
        "not_before": iso(x.not_valid_before_utc),
        "not_after": iso(x.not_valid_after_utc),
        "serial": format(x.serial_number, "x"),
        "signature_algorithm": text(getattr(x.signature_hash_algorithm, "name", ""), 64),
        "key": f"{type(key).__name__.replace('_', '').replace('PublicKey', '')} {getattr(key, 'key_size', '')}".strip(),
        "self_signed": x.issuer == x.subject,
    }


def verify_chain(chain, server_name: str, at: float) -> dict:
    """The chain checked against the Mozilla roots for `server_name` at the
    time of the exchange: {valid, error}. Never raises."""
    try:
        import ipaddress

        import certifi
        from cryptography import x509
        from cryptography.x509.verification import PolicyBuilder, Store

        with open(certifi.where(), "rb") as handle:
            roots = x509.load_pem_x509_certificates(handle.read())
        certs = [c.to_cryptography() for c in chain]
        when = datetime.fromtimestamp(at or 0, UTC) if at else datetime.now(UTC)
        builder = PolicyBuilder().store(Store(roots)).time(when)
        try:
            subject = x509.IPAddress(ipaddress.ip_address(server_name))
        except ValueError:
            subject = x509.DNSName(server_name)
        builder.build_server_verifier(subject).verify(certs[0], certs[1:])
        return {"valid": True, "error": ""}
    except Exception as exc:  # noqa: BLE001 - every failure is the verdict "invalid", with its reason
        return {"valid": False, "error": text(exc, 512) or type(exc).__name__}


def main() -> int:
    from mitmproxy import http, io
    from mitmproxy.exceptions import FlowReadException

    src = os.environ.get("WEBPAGE_IN", "/in/flows.mitm")
    out_dir = os.environ.get("WEBPAGE_OUT", "/out")
    flows, certs, chains = [], {}, {}
    total = 0
    blob = open(os.path.join(out_dir, "bodies.bin"), "wb")

    def keep(raw: bytes) -> dict:
        nonlocal total
        if not raw:
            return {"offset": None, "len": 0, "size": 0, "truncated": False}
        part = raw[:MAX_BODY]
        if total + len(part) > MAX_BODIES:
            return {
                "offset": None,
                "len": 0,
                "size": len(raw),
                "truncated": True,
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        offset = total
        blob.write(part)
        total += len(part)
        return {
            "offset": offset,
            "len": len(part),
            "size": len(raw),
            "truncated": len(part) < len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }

    errors = 0
    try:
        with open(src, "rb") as handle:
            for flow in io.FlowReader(handle).stream():
                if not isinstance(flow, http.HTTPFlow):
                    continue
                if len(flows) >= MAX_FLOWS:
                    break
                req, resp, server = flow.request, flow.response, flow.server_conn
                chain_ids = []
                server_name = server.sni or req.pretty_host
                cert_list = list(getattr(server, "certificate_list", None) or [])
                if cert_list:
                    for cert in cert_list[:8]:
                        try:
                            facts = cert_facts(cert)
                        except Exception:  # noqa: BLE001 - a certificate that cannot be read is skipped
                            continue
                        if facts["sha256"] not in certs and len(certs) < MAX_CERTS:
                            certs[facts["sha256"]] = facts
                        chain_ids.append(facts["sha256"])
                    key = f"{server_name}|{chain_ids[0] if chain_ids else ''}"
                    if key not in chains and chain_ids:
                        chains[key] = {
                            "server_name": server_name,
                            "chain": chain_ids,
                            **verify_chain(cert_list, server_name, req.timestamp_start),
                        }
                try:
                    req_raw = req.get_content(strict=False) or b""
                except Exception:  # noqa: BLE001
                    req_raw = req.raw_content or b""
                resp_raw = b""
                if resp is not None:
                    try:
                        resp_raw = resp.get_content(strict=False) or b""
                    except Exception:  # noqa: BLE001
                        resp_raw = resp.raw_content or b""
                peer = server.peername or server.address or ("", 0)
                flows.append(
                    {
                        "i": len(flows),
                        "ts_start": req.timestamp_start,
                        "ts_end": (resp.timestamp_end if resp else None) or req.timestamp_end,
                        "method": text(req.method, 16),
                        "url": text(req.pretty_url, 16384),
                        "scheme": text(req.scheme, 8),
                        "host": text(req.pretty_host, 253),
                        "port": req.port,
                        "path": text(req.path, 16384),
                        "http_version": text(req.http_version, 16),
                        "pseudo_headers": pseudo(req),
                        "request_headers": headers(req),
                        "status": resp.status_code if resp else 0,
                        "reason": text(resp.reason, 256) if resp else "",
                        "response_headers": headers(resp) if resp else [],
                        "content_type": text(resp.headers.get("content-type", ""), 256)
                        if resp
                        else "",
                        "server_ip": text(peer[0], 64) if peer else "",
                        "server_port": peer[1] if peer and len(peer) > 1 else 0,
                        "sni": text(server.sni, 253),
                        "tls_version": text(server.tls_version, 32),
                        "alpn": text(server.alpn, 32),
                        "chain": f"{server_name}|{chain_ids[0]}" if chain_ids else "",
                        "request_body": keep(req_raw),
                        "response_body": keep(resp_raw),
                        "response_raw_size": len(resp.raw_content or b"") if resp else 0,
                        "error": text(flow.error.msg, 512) if flow.error else "",
                    }
                )
    except FlowReadException as exc:
        errors += 1
        print(f"flow dump cut short: {exc}", file=sys.stderr)
    finally:
        blob.close()
    with open(os.path.join(out_dir, "mitm-extract.json"), "w", encoding="utf-8") as handle:
        json.dump(
            {
                "version": 1,
                "flows": flows,
                "certs": certs,
                "chains": chains,
                "body_bytes": total,
                "cut_short": bool(errors),
            },
            handle,
            ensure_ascii=False,
        )
    print(
        json.dumps(
            {"flows": len(flows), "certs": len(certs), "chains": len(chains), "body_bytes": total}
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
