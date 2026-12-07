#!/usr/bin/env python3
"""
extract_iocs.py — Parse all sandbox artifacts and extract IOCs

Processes:
  - sysmon.evtx (Event 22 = DNS, Event 3 = network, Event 1 = process)
  - powershell_scriptblock.evtx (Event 4104 = PS download URLs)
  - fakenet_log.txt (HTTP requests, downloaded files)
  - procmon.csv (file drops, registry changes)

Outputs:
  - ioc_extracted.json per run
  - Updates Xore/Honeypot/iocs/ips.txt and urls.txt

Requires: pip install python-evtx lxml
"""

import json
import logging
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

log = logging.getLogger(__name__)

# Regex patterns
RE_IP = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
RE_URL = re.compile(r'https?://[^\s\'"<>)\]]+', re.IGNORECASE)
RE_DOMAIN = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")
# #482: UNC/SMB share paths -- lateral-movement-capable samples routinely
# hardcode a staging/exfil share (\\192.168.1.1\share, \\host\admin$) that
# none of the patterns above match at all.
RE_UNC = re.compile(r'\\\\[a-zA-Z0-9_.-]+\\[^\s\\"\'<>|*?]+(?:\\[^\s\\"\'<>|*?]+)*')
# Private/non-routable IP ranges (exclude these from C2 IOCs). Covers RFC1918,
# loopback, link-local/APIPA (169.254.0.0/16), multicast (224.0.0.0/4) and
# reserved (240.0.0.0/4, 0.0.0.0/8) -- all of which an isolated sandbox run
# produces as host-stack chatter (DHCP-absent fallback, SSDP/mDNS discovery)
# rather than as evidence the sample reached a remote host.
PRIVATE = re.compile(
    r"^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.|169\.254\.|0\.|"
    r"2(?:2[4-9]|3[0-9]|4[0-9]|5[0-5])\.)"
)
# #482: printable-run string extraction over the sample binary itself, same
# shape as the classic Unix `strings` tool -- ASCII and UTF-16LE (Windows'
# native wide-string encoding), minimum 4 printable characters. Deliberately
# not shelling out to floss here: floss's emulation-based decoding runs as
# part of the *Ghidra* pipeline (analysis/ghidra/statictools/server.py),
# which is a separate host/network the Windows sandbox orchestrator has no
# standing dependency on and shouldn't grow one just for a plain strings
# scan -- correlating against floss's *decoded/obfuscated* strings (when a
# sample also went through Ghidra) is a cross-pipeline join left for the
# dashboard/ES layer, not this script.
_PRINTABLE_ASCII = re.compile(rb"[\x20-\x7e]{4,}")
_PRINTABLE_UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def _strings_from_bytes(data: bytes) -> list:
    out = [m.decode("ascii") for m in _PRINTABLE_ASCII.findall(data)]
    out += [m.decode("utf-16-le") for m in _PRINTABLE_UTF16.findall(data)]
    return out


def parse_sysmon_evtx(evtx_path: Path) -> dict:
    """Parse Sysmon EVTX and extract DNS queries, network conns, process trees."""
    iocs = {
        "dns_queries": [],
        "network_connections": [],
        "processes": [],
        "dns_domains": set(),
        "remote_ips": set(),
    }
    try:
        import xml.etree.ElementTree as ET

        from Evtx.Evtx import Evtx
        from Evtx.Views import evtx_file_xml_view

        with Evtx(str(evtx_path)) as log_file:
            for xml_str, _ in evtx_file_xml_view(log_file):
                root = ET.fromstring(xml_str)  # noqa: S314 - ElementTree resolves no external entities; expat caps entity expansion
                ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
                eid = root.find(".//e:EventID", ns)
                if eid is None:
                    continue
                eid_val = int(eid.text)
                data = {d.get("Name"): d.text for d in root.findall(".//e:Data", ns)}

                if eid_val == 22:  # DNS Query
                    domain = data.get("QueryName", "")
                    iocs["dns_queries"].append(
                        {
                            "domain": domain,
                            "process": data.get("Image", ""),
                            "pid": data.get("ProcessId", ""),
                        }
                    )
                    iocs["dns_domains"].add(domain)

                elif eid_val == 3:  # Network Connection
                    dst_ip = data.get("DestinationIp", "")
                    if dst_ip and not PRIVATE.match(dst_ip):
                        iocs["network_connections"].append(
                            {
                                "dst_ip": dst_ip,
                                "dst_port": data.get("DestinationPort", ""),
                                "process": data.get("Image", ""),
                                "protocol": data.get("Protocol", ""),
                            }
                        )
                        iocs["remote_ips"].add(dst_ip)

                elif eid_val == 1:  # Process Create
                    iocs["processes"].append(
                        {
                            "utc_time": data.get("UtcTime", ""),
                            "image": data.get("Image", ""),
                            "cmdline": data.get("CommandLine", ""),
                            "parent": data.get("ParentImage", ""),
                            "hashes": data.get("Hashes", ""),
                        }
                    )
    except ImportError:
        log.warning("python-evtx not installed, skipping EVTX parse")
    except Exception as e:
        log.warning(f"EVTX parse error: {e}")

    iocs["dns_domains"] = list(iocs["dns_domains"])
    iocs["remote_ips"] = list(iocs["remote_ips"])
    return iocs


# #4400: the sandbox's own PowerShell (the orchestrator and its automation in
# C:\\Analysis, and a URL run's launcher, which holds the target URL and talks to
# the browser's DevTools port) is not the sample: its script blocks are skipped
# and counted, never read as download URLs or cradles.
OWN_SCRIPT = re.compile(r"^[a-z]:\\analysis\\", re.IGNORECASE)
LAUNCHER_SCRIPT = re.compile(r"\\downloads\\open-link\.ps1$", re.IGNORECASE)


def own_script(path: str, url_run: bool) -> bool:
    path = (path or "").strip()
    return bool(OWN_SCRIPT.search(path)) or (url_run and bool(LAUNCHER_SCRIPT.search(path)))


def parse_ps_scriptblock(evtx_path: Path, url_run: bool = False) -> dict:
    """Extract URLs and suspicious patterns from PowerShell ScriptBlock logs."""
    iocs = {"ps_urls": [], "ps_scripts": [], "download_cradles": [], "own_script_blocks": 0}
    try:
        import xml.etree.ElementTree as ET

        from Evtx.Evtx import Evtx
        from Evtx.Views import evtx_file_xml_view

        CRADLE_PATTERNS = [
            r"DownloadString",
            r"DownloadFile",
            r"Invoke-WebRequest",
            r"IWR ",
            r"iex\s",
            r"Invoke-Expression",
            r"New-Object\s+Net\.WebClient",
            r"curl\s+http",
            r"wget\s+http",
            r"Start-BitsTransfer",
        ]
        cradle_re = re.compile("|".join(CRADLE_PATTERNS), re.IGNORECASE)

        with Evtx(str(evtx_path)) as lf:
            for xml_str, _ in evtx_file_xml_view(lf):
                root = ET.fromstring(xml_str)  # noqa: S314 - ElementTree resolves no external entities; expat caps entity expansion
                ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
                eid = root.find(".//e:EventID", ns)
                if eid is None or int(eid.text) != 4104:
                    continue
                script, path = "", ""
                for d in root.findall(".//e:Data", ns):
                    if d.get("Name") == "ScriptBlockText":
                        script = d.text or ""
                    elif d.get("Name") == "Path":
                        path = d.text or ""

                if not script:
                    continue
                if own_script(path, url_run):
                    iocs["own_script_blocks"] += 1
                    continue

                urls = RE_URL.findall(script)
                iocs["ps_urls"].extend(urls)

                if cradle_re.search(script):
                    iocs["download_cradles"].append(
                        {
                            "script_preview": script[:500],
                            "urls": urls,
                        }
                    )
    except ImportError:
        log.warning("python-evtx not installed, skipping PS log parse")
    except Exception as e:
        log.warning(f"PS EVTX parse error: {e}")

    iocs["ps_urls"] = list(set(iocs["ps_urls"]))
    return iocs


def parse_sysmon_jsonl(path: Path, limit: int = 2_000_000) -> dict:
    """#4370: the same as parse_sysmon_evtx, from the end-of-run JSON export
    (sysmon-events.jsonl): no EVTX parser, and fast on a full-capture run's log."""
    iocs = {
        "dns_queries": [],
        "network_connections": [],
        "processes": [],
        "dns_domains": set(),
        "remote_ips": set(),
    }
    try:
        handle = path.open("r", encoding="utf-8-sig", errors="replace")
    except OSError:
        return {**iocs, "dns_domains": [], "remote_ips": []}
    with handle:
        for n, line in enumerate(handle):
            if n >= limit:
                break
            if len(line) > 65536:
                continue
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if not isinstance(event, dict) or not isinstance(event.get("data"), dict):
                continue
            eid, data = event.get("id"), event["data"]
            if eid == 22 and len(iocs["dns_queries"]) < 5000:
                domain = str(data.get("QueryName", ""))
                iocs["dns_queries"].append(
                    {
                        "domain": domain,
                        "process": data.get("Image", ""),
                        "pid": data.get("ProcessId", ""),
                    }
                )
                if domain:
                    iocs["dns_domains"].add(domain)
            elif eid == 3:
                dst_ip = str(data.get("DestinationIp", ""))
                if dst_ip and not PRIVATE.match(dst_ip) and len(iocs["network_connections"]) < 5000:
                    iocs["network_connections"].append(
                        {
                            "dst_ip": dst_ip,
                            "dst_port": data.get("DestinationPort", ""),
                            "process": data.get("Image", ""),
                            "protocol": data.get("Protocol", ""),
                        }
                    )
                    iocs["remote_ips"].add(dst_ip)
            elif eid == 1 and len(iocs["processes"]) < 5000:
                iocs["processes"].append(
                    {
                        "utc_time": data.get("UtcTime", ""),
                        "image": data.get("Image", ""),
                        "cmdline": data.get("CommandLine", ""),
                        "parent": data.get("ParentImage", ""),
                        "hashes": data.get("Hashes", ""),
                    }
                )
    iocs["dns_domains"] = list(iocs["dns_domains"])
    iocs["remote_ips"] = list(iocs["remote_ips"])
    return iocs


def parse_fakenet_log(log_path: Path) -> dict:
    """Parse FakeNet-NG log for HTTP requests and downloaded content."""
    iocs = {"http_requests": [], "downloaded_urls": []}
    if not log_path.exists():
        return iocs
    content = log_path.read_text(errors="replace")
    for url in RE_URL.findall(content):
        if url not in iocs["downloaded_urls"]:
            iocs["downloaded_urls"].append(url)
    for line in content.splitlines():
        if "GET " in line or "POST " in line:
            iocs["http_requests"].append(line.strip())
    return iocs


def parse_sample_binary(sample_path: Path) -> dict:
    """#482: static IOCs found in the sample binary itself, invisible to the
    dynamic parsers above whenever this run's observation window never
    happened to trigger the code path that uses them (unmet trigger
    condition, short window, an environment check that silently no-ops in
    this sandbox). Runs the same IP/URL/domain patterns the dynamic parsers
    use, plus RE_UNC (SMB/lateral-movement staging paths), against every
    printable ASCII/UTF-16LE run found in the raw bytes.
    """
    iocs = {"remote_ips": set(), "dns_domains": set(), "download_urls": set(), "unc_paths": set()}
    try:
        data = sample_path.read_bytes()
    except OSError as e:
        log.warning(f"sample binary read error: {e}")
        return {k: [] for k in iocs}

    for s in _strings_from_bytes(data):
        for ip in RE_IP.findall(s):
            if not PRIVATE.match(ip):
                iocs["remote_ips"].add(ip)
        for url in RE_URL.findall(s):
            iocs["download_urls"].add(url)
        for domain in RE_DOMAIN.findall(s):
            iocs["dns_domains"].add(domain)
        for unc in RE_UNC.findall(s):
            iocs["unc_paths"].add(unc)

    return {k: sorted(v) for k, v in iocs.items()}


def extract_all(run_dir: Path, sample_path: Path = None) -> dict:
    """Extract all IOCs from a run directory.

    sample_path (#482), when given, also extracts static IOCs from the
    sample binary itself -- a run_dir alone never has the original sample
    on disk (see run_sample.py's post_process(), which is the only real
    caller and always passes it).
    """
    iocs = {
        "sha256": run_dir.name,
        "extracted_at": datetime.now(UTC).isoformat(),
        "sysmon": {},
        "powershell": {},
        "fakenet": {},
        "static": {},
    }

    sysmon_evtx = run_dir / "sysmon.evtx"
    ps_evtx = run_dir / "powershell_scriptblock.evtx"
    fakenet_log = run_dir / "fakenet_log.txt"

    sysmon_jsonl = run_dir / "sysmon-events.jsonl"
    # A URL run (the launcher's browser logs are there) has the sandbox's launcher script.
    url_run = (run_dir / "browser").is_dir()
    if sysmon_jsonl.exists():
        iocs["sysmon"] = parse_sysmon_jsonl(sysmon_jsonl)
    elif sysmon_evtx.exists():
        iocs["sysmon"] = parse_sysmon_evtx(sysmon_evtx)
    if ps_evtx.exists():
        iocs["powershell"] = parse_ps_scriptblock(ps_evtx, url_run)
    if fakenet_log.exists():
        iocs["fakenet"] = parse_fakenet_log(fakenet_log)
    if sample_path and sample_path.exists():
        iocs["static"] = parse_sample_binary(sample_path)

    # Combined unique dynamic IOCs
    all_ips = set(iocs["sysmon"].get("remote_ips", []))
    all_domains = set(iocs["sysmon"].get("dns_domains", []))
    all_urls = set(
        iocs["powershell"].get("ps_urls", []) + iocs["fakenet"].get("downloaded_urls", [])
    )

    # #482: correlate static (binary-embedded) against dynamic (actually
    # observed) IOCs. "static_only" is the more interesting case -- a
    # capability the sample carries but this run's observation window never
    # triggered (dormant/untriggered), not just a re-statement of what
    # already showed up at runtime.
    static_ips = set(iocs["static"].get("remote_ips", []))
    static_domains = set(iocs["static"].get("dns_domains", []))
    static_urls = set(iocs["static"].get("download_urls", []))

    iocs["summary"] = {
        "unique_remote_ips": sorted(all_ips),
        "unique_dns_domains": sorted(all_domains),
        "unique_download_urls": sorted(all_urls),
        "ps_download_cradles": iocs["powershell"].get("download_cradles", []),
        "static_remote_ips": sorted(static_ips),
        "static_dns_domains": sorted(static_domains),
        "static_download_urls": sorted(static_urls),
        "static_unc_paths": iocs["static"].get("unc_paths", []),
        "static_only_remote_ips": sorted(static_ips - all_ips),
        "static_only_dns_domains": sorted(static_domains - all_domains),
        "static_only_download_urls": sorted(static_urls - all_urls),
    }

    (run_dir / "ioc_extracted.json").write_text(json.dumps(iocs, indent=2))
    log.info(
        f"IOCs extracted: {len(all_ips)} IPs, {len(all_domains)} domains, {len(all_urls)} URLs "
        f"(dynamic); {len(static_ips - all_ips)} IPs, {len(static_domains - all_domains)} domains "
        f"static-only)"
    )
    return iocs


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: extract_iocs.py <run_dir> [sample_path]")
        sys.exit(1)
    logging.basicConfig(level=logging.INFO)
    sample_arg = Path(sys.argv[2]) if len(sys.argv) > 2 else None
    result = extract_all(Path(sys.argv[1]), sample_arg)
    print(json.dumps(result["summary"], indent=2))
