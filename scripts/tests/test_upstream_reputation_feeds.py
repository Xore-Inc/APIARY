"""scripts/upstream-reputation-feeds.py (#4339 feeds-2): feed parsers, the lookup
rules (hashes, IPs and domains only; never the fleet, private ranges or our own
domains; cache, budget, backoff, rejected keys) and key handling."""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "urf2", ROOT / "scripts" / "upstream-reputation-feeds.py"
)
urf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(urf)
K = urf.K
# Never the host's own-address files (#4172).
urf.KEY_DIR = tempfile.mkdtemp(prefix="feeds-keys-")

OWN = {"203.0.113.9", "9.9.9.9"}
SHA = "ca076102fad87da50fd422d479fd2c8f0ed5ec8466b6d4282a36c99b236b7354"


def test_only_public_addresses_are_lookupable():
    assert urf.lookupable_ip("8.8.8.8", OWN)
    assert urf.lookupable_ip("2606:4700:4700::1111", OWN)
    for bad in (
        "10.1.2.3",
        "192.168.0.7",
        "172.16.5.5",
        "127.0.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "fc00::5",
        "9.9.9.9",
        "203.0.113.5",
        "not-an-ip",
        "",
        "8.8.8.8/32",
    ):
        assert not urf.lookupable_ip(bad, OWN), bad


def test_hashes_and_domains_are_validated_and_own_domains_excluded():
    owns = {"fleet.example"}
    assert urf.lookupable("sha256", SHA, set(), owns)
    assert not urf.lookupable("sha256", SHA[:-1], set(), owns)
    assert not urf.lookupable(
        "sha256", SHA.upper(), set(), owns
    )  # callers lowercase; an unnormalised value is refused
    assert urf.lookupable("domain", "evil.example.net", set(), owns)
    assert not urf.lookupable("domain", "honeypot.fleet.example", set(), owns)
    assert not urf.lookupable("domain", "fleet.example", set(), owns)
    assert not urf.lookupable("domain", "printer.local", set(), owns)
    assert not urf.lookupable("domain", "1.2.3.4", set(), owns)
    assert not urf.lookupable(
        "url", "http://evil.example.net/x", set(), owns
    )  # URLs are never looked up
    assert not urf.lookupable("md5", "d41d8cd98f00b204e9800998ecf8427e", set(), owns)


def test_no_provider_has_a_write_or_submit_endpoint():
    """Every request the providers can build is a GET of a read endpoint."""
    banned = (
        "/scan",
        "/submit",
        "/upload",
        "analyze.php",
        "action=getfile",
        "/files?",
        "/urls",
        "/quick-scan",
        "/submit/",
    )
    for name, spec in urf.PROVIDERS.items():
        for itype in spec["types"]:
            value = {"ip": "8.8.8.8", "sha256": SHA, "domain": "evil.example.net"}[itype]
            url, headers = urf.prepared(name, itype, value, "k" * 16)
            assert url.startswith("https://"), (name, url)
            path = url.split("://", 1)[1].split("/", 1)[1]
            assert not any(b.lstrip("/") in path for b in banned), (name, url)
            assert "api.virustotal" not in url or "/api/v3/" in url
    url, _ = urf.prepared("virustotal", "sha256", SHA, "k" * 16)
    assert url.endswith("/files/" + SHA)
    url, _ = urf.prepared("urlscan", "ip", "8.8.8.8", "k" * 16)
    assert "/api/v1/search/" in url and "/scan" not in url
    try:
        urf.prepared("abuseipdb", "sha256", SHA, "k" * 16)
    except ValueError:
        pass
    else:
        raise AssertionError("abuseipdb must not accept a hash")


def test_parsers():
    assert urf.parse_iplist("# c\n1.2.3.4\n5.6.7.0/24 ; x\nbad\n2001:db8::1\n") == [
        {"type": "ip", "value": "1.2.3.4"},
        {"type": "cidr", "value": "5.6.7.0/24"},
        {"type": "ip", "value": "2001:db8::1"},
    ]
    rows = urf.parse_dshield("# x\n156.225.1.0\t156.225.1.255\t24\t309\tOCTL\tHK\ta@b\n")
    assert rows[0]["value"] == "156.225.1.0/24" and "attacks:309" in rows[0]["tags"]
    rows = urf.parse_spamhaus(
        '{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}\n{"type":"metadata","copyright":"x"}\n; c\n2.26.75.0/24 ; SBL698389\n'
    )
    assert [r["value"] for r in rows] == ["1.10.16.0/20", "2.26.75.0/24"]
    rows = urf.parse_feodo(
        json.dumps(
            [
                {
                    "ip_address": "162.243.103.246",
                    "port": 8080,
                    "status": "offline",
                    "malware": "Emotet",
                    "first_seen": "2022-06-04 21:24:53",
                    "last_online": "2026-03-07",
                }
            ]
        )
    )
    assert rows[0]["malware"] == "Emotet" and rows[0]["type"] == "ip"
    ja3 = "# c\nb386946a5a44d1ddcc843bc75336dfce,2017-07-14 18:08:15,2019-07-27 20:42:54,Dridex\n"
    certs = "# c\n2026-12-02 10:33:06,50651a66977ae38a8f2c99440d2d80d11f691eb4,PureRAT C&C\n"
    ips = "# c\n2025-01-03 11:30:00,5.6.7.8,443\n"
    rows = urf.parse_sslbl(ja3, certs, ips)
    assert {r["type"] for r in rows} == {"ja3", "cert_sha1", "ip"}
    rows = urf.parse_openphish(
        "https://a.evil.example/p/1\nhttps://a.evil.example/p/2\nhttp://1.2.3.4/x\nnot a url\n"
    )
    assert [r["type"] for r in rows] == ["url", "url", "domain", "url"] or sorted(
        r["type"] for r in rows
    ).count("domain") == 1


def test_misp_event_rows_link_the_event_as_a_pulse():
    event = {
        "Event": {
            "uuid": "u-1",
            "info": "Campaign X",
            "date": "2026-11-01",
            "Orgc": {"name": "ORG"},
            "Tag": [{"name": "tlp:white"}, {"name": "type:OSINT"}],
            "Attribute": [
                {
                    "type": "ip-dst",
                    "value": "5.6.7.8",
                    "to_ids": True,
                    "category": "Network activity",
                },
                {"type": "ip-dst", "value": "5.6.7.9", "to_ids": False},
                {"type": "sha256", "value": SHA.upper(), "to_ids": True},
                {"type": "filename", "value": "a.dll", "to_ids": True},
            ],
            "Object": [
                {"Attribute": [{"type": "domain", "value": "Evil.Example.NET", "to_ids": True}]}
            ],
        }
    }
    rows = urf.misp_rows(event, "https://feed.example/")
    kinds = {(r["type"], r["value"]) for r in rows}
    assert kinds == {("ip", "5.6.7.8"), ("sha256", SHA), ("domain", "evil.example.net")}
    assert all(
        r["pulse_id"] == "u-1"
        and r["pulse_name"] == "Campaign X"
        and r["pulse_url"] == "https://feed.example/u-1.json"
        for r in rows
    )
    assert "tlp:white" not in rows[0]["tags"]


def test_feed_rows_covering_private_space_or_the_fleet_are_dropped():
    assert urf.private_overlap({"type": "cidr", "value": "10.0.0.0/8"}, set())
    assert urf.private_overlap({"type": "cidr", "value": "0.0.0.0/8"}, set())
    assert urf.private_overlap({"type": "ip", "value": "192.168.1.1"}, set())
    assert urf.private_overlap({"type": "cidr", "value": "203.0.113.0/24"}, set())
    assert urf.private_overlap({"type": "cidr", "value": "9.9.8.0/22"}, OWN)
    assert urf.private_overlap({"type": "ip", "value": "9.9.9.9"}, OWN)
    assert not urf.private_overlap({"type": "cidr", "value": "1.10.16.0/20"}, OWN)
    assert not urf.private_overlap({"type": "sha256", "value": SHA}, OWN)


def test_index_fields_type_every_matchable_indicator():
    f = K.ioc_index_fields
    assert f({"type": "ip", "value": "1.2.3.4"}) == {"network": "1.2.3.4/32"}
    assert f({"type": "ip:port", "value": "1.2.3.4:443"}) == {"network": "1.2.3.4/32"}
    assert f({"type": "cidr", "value": "5.6.7.0/24"}) == {"network": "5.6.7.0/24"}
    assert f({"type": "sha256", "value": SHA.upper()}) == {"sha256": SHA}
    assert f({"type": "url", "value": "https://A.Evil.example/x"}) == {"domain": "a.evil.example"}
    assert f({"type": "url", "value": "http://1.2.3.4/x"}) == {}
    assert f({"type": "url", "value": "http://[bad/x"}) == {}, (
        "a malformed captured URL must not fail the load"
    )
    assert f({"type": "md5", "value": "d41d8cd98f00b204e9800998ecf8427e"}) == {}
    docs = dict(
        K.ioc_docs([{"type": "ip", "value": "1.2.3.4", "verdict": "suspicious"}], "cins-army", "v1")
    )
    (doc,) = docs.values()
    assert (
        doc["verdict"] == "suspicious"
        and doc["source"] == "cins-army"
        and doc["ioc_version"] == "v1"
        and doc["network"] == "1.2.3.4/32"
    )


def test_keys_are_read_as_one_token_and_never_echoed():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "x-api-key"
        p.write_text("abcDEF123456\n")
        p.chmod(stat.S_IRUSR | stat.S_IWUSR)
        assert urf.read_key("x-api-key", d) == "abcDEF123456"
        p.write_text("two words here\n")
        assert urf.read_key("x-api-key", d) is None
        p.write_text("abcdefgh\r\nX-Evil: 1\n")
        assert urf.read_key("x-api-key", d) is None
        assert urf.read_key("absent", d) is None
        p.write_text("abcDEF123456\n")
        assert urf.key_fingerprint("x-api-key", d) and "abcDEF" not in urf.key_fingerprint(
            "x-api-key", d
        )


class Fake:
    """Replaces urf.http: records every request, answers from `script`."""

    def __init__(self, script):
        self.script, self.calls = script, []

    def __call__(self, url, headers=None, timeout=60, keyed=False, data=None, limit=0):
        self.calls.append((url, dict(headers or {}), data))
        status, body, hdr = self.script(url, len(self.calls))
        return urf.Resp(
            status, hdr, json.dumps(body).encode() if not isinstance(body, bytes) else body
        )


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


def run_pass(root, key_dir, cands, fake, clock, only=None, max_seconds=3600):
    old = urf.http
    urf.http = fake
    try:
        cpath = os.path.join(root, "cands.json")
        Path(cpath).write_text(json.dumps({"candidates": cands}))
        return urf.lookup_pass(
            root, cpath, max_seconds, only, key_dir, sleep=clock.sleep, clock=clock
        )
    finally:
        urf.http = old


def keydir(d, **names):
    kd = Path(d) / "keys"
    kd.mkdir(exist_ok=True)
    for n, v in names.items():
        (kd / n).write_text(v + "\n")
    return str(kd)


def test_a_pass_looks_up_only_allowed_indicators_caches_and_never_sends_a_secret_in_the_url():
    clock = Clock()
    cands = [
        {"type": "ip", "value": "8.8.4.4", "priority": 5},
        {"type": "ip", "value": "10.0.0.5", "priority": 99},
        {"type": "ip", "value": "203.0.113.9", "priority": 99},
        {"type": "sha256", "value": SHA, "priority": 1},
        {"type": "domain", "value": "evil.example.net", "priority": 1},
        {"type": "url", "value": "http://evil.example.net/a", "priority": 100},
    ]
    with tempfile.TemporaryDirectory() as d:
        kd = keydir(
            d,
            **{
                "abuseipdb-api-key": "ABUSE-KEY-0001",
                "virustotal-api-key": "VT-KEY-000002",
                "malshare-api-key": "MALSHARE-KEY-3",
            },
        )

        def script(url, n):
            host = urlsplit(url).hostname
            if host == "api.abuseipdb.com":
                return (
                    200,
                    {
                        "data": {
                            "abuseConfidenceScore": 90,
                            "totalReports": 12,
                            "numDistinctUsers": 4,
                            "isWhitelisted": False,
                        }
                    },
                    {"x-ratelimit-remaining": "499"},
                )
            if host == "www.virustotal.com" and "/files/" in url:
                return (
                    200,
                    {
                        "data": {
                            "attributes": {
                                "last_analysis_stats": {
                                    "malicious": 40,
                                    "suspicious": 0,
                                    "harmless": 0,
                                    "undetected": 20,
                                },
                                "tags": ["peexe"],
                            }
                        }
                    },
                    {},
                )
            if host == "www.virustotal.com":
                return 404, {"error": {"code": "NotFoundError"}}, {}
            if host == "malshare.com":
                return 200, {"SHA256": SHA, "F_TYPE": "PE32", "SOURCES": ["a"]}, {}
            if host == "internetdb.shodan.io":
                return (
                    200,
                    {
                        "ports": [22, 80],
                        "tags": ["scanner"],
                        "vulns": ["CVE-2021-44228"],
                        "hostnames": [],
                        "cpes": [],
                    },
                    {},
                )
            raise AssertionError("unexpected provider call " + url.split("?")[0])

        fake = Fake(script)
        root = os.path.join(d, "k")
        os.makedirs(root)
        rep = run_pass(
            root, kd, cands, fake, clock, only={"abuseipdb", "virustotal", "malshare", "internetdb"}
        )
        urls = [c[0] for c in fake.calls]
        joined = " ".join(urls)
        assert "10.0.0.5" not in joined and "203.0.113.9" not in joined, (
            "fleet / private addresses are never sent"
        )
        assert "evil.example.net/a" not in joined and "http%3A" not in joined, "URLs are never sent"
        assert not any("scan" in u for u in urls)
        paths = [urlsplit(u).path for u in urls]
        assert (
            "/api/v3/ip_addresses/8.8.4.4" in paths
            and "/api/v3/files/" + SHA in paths
            and "/api/v3/domains/evil.example.net" in paths
        )
        assert any(
            urlsplit(u).hostname == "malshare.com" and "action=details" in u and SHA in u
            for u in urls
        ) and not any("getfile" in u for u in urls)
        assert all(c[2] is None for c in fake.calls), "every call is a GET, no body"
        for secret in ("ABUSE-KEY-0001", "VT-KEY-000002"):
            assert not any(secret in u for u in urls), "keys travel in headers, not URLs"
        assert any("ABUSE-KEY-0001" in v for c in fake.calls for v in c[1].values())
        dump = (
            json.dumps(rep)
            + "".join(Path(root, "status", f).read_text() for f in os.listdir(Path(root, "status")))
            + "".join(
                Path(root, "reputation", "export", f).read_text()
                for f in os.listdir(Path(root, "reputation", "export"))
            )
        )
        for secret in ("ABUSE-KEY-0001", "VT-KEY-000002", "MALSHARE-KEY-3"):
            assert secret not in dump, "no key in a report, status file or export"
        # results are normalised and exported with their source and version
        rows = [
            json.loads(ln)
            for ln in Path(root, "reputation", "export", "abuseipdb.jsonl").read_text().splitlines()
        ]
        assert (
            rows[0]["indicator"] == "8.8.4.4"
            and rows[0]["verdict"] == "malicious"
            and rows[0]["source"] == "abuseipdb"
            and rows[0]["source_version"] == "v2"
        )
        # cache: a second pass looks nothing up again
        n_before = len(fake.calls)
        run_pass(
            root, kd, cands, fake, clock, only={"abuseipdb", "virustotal", "malshare", "internetdb"}
        )
        assert len(fake.calls) == n_before
        # quota and counts reach the status file the freshness panel reads
        st = json.loads(Path(root, "status", "abuseipdb.json").read_text())
        assert (
            st["kind"] == "lookup"
            and st["status"] == "ok"
            and st["quota"]["used"] == 1
            and st["quota"]["limit"] == 500
            and st["counts"]["cached"] == 1
        )
        assert (
            st["stale_after_hours"] == urf.LOOKUP_STALE_HOURS
            and st["licence"]["name"]
            and st["version"] == "v2"
            and st["synced_at"]
        )


def test_budget_backoff_and_rejected_keys():
    clock = Clock()
    cands = [{"type": "ip", "value": f"8.8.{i}.{i}", "priority": 100 - i} for i in range(1, 30)]
    with tempfile.TemporaryDirectory() as d:
        kd = keydir(
            d,
            **{
                "abuseipdb-api-key": "ABUSE-KEY-0001",
                "crowdsec-api-key": "CROWD-KEY-0002",
                "greynoise-api-key": "GREY-KEY-00003",
            },
        )
        root = os.path.join(d, "k")
        os.makedirs(root)
        saved = dict(urf.PROVIDERS["abuseipdb"])
        urf.PROVIDERS["abuseipdb"]["limit"] = 3
        try:
            fake = Fake(
                lambda url, n: (
                    200,
                    {"data": {"abuseConfidenceScore": 1, "totalReports": 0, "numDistinctUsers": 0}},
                    {},
                )
            )
            run_pass(root, kd, cands, fake, clock, only={"abuseipdb"})
            assert len(fake.calls) == 3, "the daily budget is a hard stop"
            # next pass the same UTC day: nothing more
            run_pass(root, kd, cands, fake, clock, only={"abuseipdb"})
            assert len(fake.calls) == 3
            clock.t += 86400
            run_pass(root, kd, cands, fake, clock, only={"abuseipdb"})
            assert len(fake.calls) == 6
        finally:
            urf.PROVIDERS["abuseipdb"].update(saved)
        # 429 -> exponential backoff, honouring Retry-After, no hammering
        fake = Fake(lambda url, n: (429, {"message": "slow"}, {"retry-after": "7200"}))
        run_pass(root, kd, cands, fake, clock, only={"crowdsec"})
        assert len(fake.calls) == 1, (
            "a rate-limited provider is left alone for the rest of the pass"
        )
        st = json.loads(Path(root, "status", "crowdsec.json").read_text())
        assert st["quota"]["backoff_until"]
        # 401 -> the key is rejected, and not retried until the key file changes
        fake = Fake(lambda url, n: (401, {"message": "bad key"}, {}))
        run_pass(root, kd, cands, fake, clock, only={"greynoise"})
        assert len(fake.calls) == 1
        st = json.loads(Path(root, "status", "greynoise.json").read_text())
        assert (
            st["status"] == "failed"
            and "rejected" in st["last_error"]
            and "GREY-KEY" not in json.dumps(st)
        )
        run_pass(root, kd, cands, fake, clock, only={"greynoise"})
        assert len(fake.calls) == 1
        (Path(kd) / "greynoise-api-key").write_text("GREY-KEY-NEWONE\n")
        os.utime(Path(kd) / "greynoise-api-key", (clock.t + 5, clock.t + 5))
        fake2 = Fake(lambda url, n: (404, {"message": "IP not observed"}, {}))
        run_pass(root, kd, cands, fake2, clock, only={"greynoise"})
        assert fake2.calls, "a new key file is tried again"


def test_a_monthly_budget_is_spread_over_days_and_a_spent_one_is_not_a_failure():
    # #4468: crowdsec's free key is 120 lookups a month. 25/day spent it in five
    # days, then every attempt drew a 429 and the freshness alarm called it failed.
    assert urf.PROVIDERS["crowdsec"]["window"] == "month"
    assert urf.PROVIDERS["crowdsec"]["limit"] < 120
    clock = Clock()
    cands = [{"type": "ip", "value": f"8.8.{i}.{i}", "priority": 100 - i} for i in range(1, 40)]
    with tempfile.TemporaryDirectory() as d:
        kd = keydir(d, **{"crowdsec-api-key": "CROWD-KEY-0002"})
        root = os.path.join(d, "k")
        os.makedirs(root)
        saved = dict(urf.PROVIDERS["crowdsec"])
        urf.PROVIDERS["crowdsec"].update(limit=6, day_cap=2, interval=0.0)
        try:
            ok = Fake(lambda url, n: (404, {"message": "IP not observed"}, {}))
            run_pass(root, kd, cands, ok, clock, only={"crowdsec"})
            assert len(ok.calls) == 2, "the day cap spreads the month"
            run_pass(root, kd, cands, ok, clock, only={"crowdsec"})
            assert len(ok.calls) == 2
            st = json.loads(Path(root, "status", "crowdsec.json").read_text())
            assert st["status"] == "ok" and st["quota"]["day_cap"] == 2
            for _ in range(2):  # days 2 and 3 of the month
                clock.t += 86400
                run_pass(root, kd, cands, ok, clock, only={"crowdsec"})
            assert len(ok.calls) == 6, "the month's budget is a hard stop"
            clock.t += 86400
            run_pass(root, kd, cands, ok, clock, only={"crowdsec"})
            assert len(ok.calls) == 6
            st = json.loads(Path(root, "status", "crowdsec.json").read_text())
            assert st["quota"]["used"] == 6 and st["quota"]["remaining"] == 0
            assert st["status"] in ("ok", "unchanged") and st["status"] != "failed"
        finally:
            urf.PROVIDERS["crowdsec"].update(saved)


def test_repeated_429_on_a_spent_budget_is_unchanged_not_failed_but_other_429s_still_are():
    clock = Clock()
    cands = [{"type": "ip", "value": f"8.8.{i}.{i}", "priority": 100 - i} for i in range(1, 10)]
    with tempfile.TemporaryDirectory() as d:
        kd = keydir(d, **{"crowdsec-api-key": "CROWD-KEY-0002"})
        root = os.path.join(d, "k")
        os.makedirs(root)
        saved = dict(urf.PROVIDERS["crowdsec"])
        urf.PROVIDERS["crowdsec"].update(limit=1000, day_cap=None, interval=0.0)
        try:
            rate = Fake(lambda url, n: (429, {"message": "slow"}, {"retry-after": "30"}))
            for _ in range(4):
                run_pass(root, kd, cands, rate, clock, only={"crowdsec"}, max_seconds=5)
                clock.t += 60
            st = json.loads(Path(root, "status", "crowdsec.json").read_text())
            assert st["status"] == "failed", "429s with budget left are a real failure"
            # the same 429s once the provider's month is used up: not a failure
            db = urf.open_db(root)
            db.execute(
                "INSERT OR REPLACE INTO usage(source, day, n) VALUES('crowdsec', ?, 5000)",
                (urf.day_of(clock.t),),
            )
            db.commit()
            run_pass(root, kd, cands, rate, clock, only={"crowdsec"}, max_seconds=5)
            st = json.loads(Path(root, "status", "crowdsec.json").read_text())
            assert st["status"] == "unchanged" and "quota used up" in st["last_error"]
            assert "lookups resume" in st["last_error"] and st["synced_at"]
        finally:
            urf.PROVIDERS["crowdsec"].update(saved)


def test_missing_key_is_disabled_not_failed():
    clock = Clock()
    with tempfile.TemporaryDirectory() as d:
        kd = keydir(d)
        root = os.path.join(d, "k")
        os.makedirs(root)
        fake = Fake(lambda url, n: (200, {}, {}))
        run_pass(
            root, kd, [{"type": "ip", "value": "8.8.4.4", "priority": 1}], fake, clock, only={"otx"}
        )
        assert not fake.calls
        assert json.loads(Path(root, "status", "otx.json").read_text())["status"] == "disabled"


def test_validate_reports_each_key_without_printing_it():
    with tempfile.TemporaryDirectory() as d:
        kd = keydir(d, **{"abuseipdb-api-key": "ABUSE-KEY-0001", "otx-missing": "x"})
        seen = []

        def script(url, n):
            seen.append(url)
            return 401, {}, {}

        old = urf.http
        urf.http = Fake(script)
        try:
            row = urf.validate_one("abuseipdb", kd)
            assert row["result"] == "invalid" and "ABUSE" not in json.dumps(row)
            assert urf.validate_one("otx", kd)["result"] == "missing"
            assert urf.validate_one("internetdb", kd)["result"] == "no-key-needed"
            urf.http = Fake(lambda url, n: (429, {}, {"retry-after": "60"}))
            assert urf.validate_one("abuseipdb", kd)["result"] == "rate-limited"
            urf.http = Fake(lambda url, n: (200, {"data": {}}, {}))
            assert urf.validate_one("abuseipdb", kd)["result"] == "valid"
        finally:
            urf.http = old
        assert all(urlsplit(u).hostname == "api.abuseipdb.com" and "ABUSE" not in u for u in seen)


def test_provider_parsers_map_to_the_four_verdicts():
    R = urf.Resp

    def j(o, s=200):
        return R(s, {}, json.dumps(o).encode())

    assert (
        urf.p_greynoise(
            "ip", "1.2.3.4", j({"noise": True, "riot": False, "classification": "malicious"})
        )["verdict"]
        == "malicious"
    )
    assert (
        urf.p_greynoise(
            "ip",
            "1.2.3.4",
            j({"noise": False, "riot": True, "classification": "benign", "name": "Google"}),
        )["verdict"]
        == "benign"
    )
    assert urf.p_greynoise("ip", "1.2.3.4", j({}, 404))["found"] is False
    assert (
        urf.p_virustotal(
            "sha256",
            SHA,
            j(
                {
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {"malicious": 2, "suspicious": 0, "harmless": 0}
                        }
                    }
                }
            ),
        )["verdict"]
        == "suspicious"
    )
    assert (
        urf.p_virustotal(
            "ip",
            "1.2.3.4",
            j(
                {
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 70}
                        }
                    }
                }
            ),
        )["verdict"]
        == "benign"
    )
    otx = urf.p_otx(
        "ip",
        "1.2.3.4",
        j(
            {
                "pulse_info": {
                    "count": 2,
                    "pulses": [
                        {
                            "id": "p1",
                            "name": "Campaign",
                            "tags": ["rat"],
                            "malware_families": ["Emotet"],
                        }
                    ],
                }
            }
        ),
    )
    assert (
        otx["verdict"] == "suspicious"
        and otx["pulses"][0]["id"] == "p1"
        and "Emotet" in otx["malware"]
    )
    assert (
        urf.p_crowdsec(
            "ip",
            "1.2.3.4",
            j(
                {
                    "reputation": "malicious",
                    "scores": {"overall": {"total": 4}},
                    "behaviors": [{"label": "SSH Bruteforce"}],
                }
            ),
        )["verdict"]
        == "malicious"
    )
    assert (
        urf.p_pulsedive("ip", "1.2.3.4", j({"risk": "high", "threats": [{"name": "Mirai"}]}))[
            "verdict"
        ]
        == "malicious"
    )
    assert (
        urf.p_internetdb("ip", "1.2.3.4", j({"ports": [22], "tags": ["malware"], "vulns": []}))[
            "verdict"
        ]
        == "malicious"
    )
    assert (
        urf.p_hybrid(
            "sha256", SHA, j({"verdict": "malicious", "threat_score": 100, "vx_family": "Wanna"})
        )["verdict"]
        == "malicious"
    )
    assert urf.p_hybrid("sha256", SHA, j({}, 404))["found"] is False
    assert (
        urf.p_malshare("sha256", SHA, j({"SHA256": SHA, "F_TYPE": "PE32"}))["verdict"]
        == "malicious"
    )
    assert (
        urf.p_urlscan(
            "ip",
            "1.2.3.4",
            j({"total": 2, "results": [{"verdicts": {"overall": {"malicious": True}}}]}),
        )["verdict"]
        == "malicious"
    )
    assert (
        urf.p_abuseipdb("ip", "1.2.3.4", j({"data": {"abuseConfidenceScore": 30}}))["verdict"]
        == "suspicious"
    )


def test_malshare_unknown_user_is_a_rejected_key():
    r = urf.Resp(400, {}, b"User specified in `api_key` GET variable does not exist")
    assert urf.rejected_key("malshare", r)
    assert not urf.rejected_key("otx", r)
    with tempfile.TemporaryDirectory() as d:
        kd = keydir(d, **{"malshare-api-key": "MALSHARE-KEY-3"})
        old = urf.http
        urf.http = Fake(
            lambda url, n: (400, b"User specified in `api_key` GET variable does not exist", {})
        )
        try:
            assert urf.validate_one("malshare", kd)["result"] == "invalid"
        finally:
            urf.http = old


def test_a_feed_download_retries_a_stall_or_a_5xx_but_not_a_4xx():
    """#4632: one 300 s read timeout on drop_v4.json cost spamhaus-drop the day and
    tripped the freshness alarm. A feed download is retried within the run."""
    pauses: list[float] = []
    old_http, old_sleep = urf.http, urf._sleep
    urf._sleep = pauses.append
    try:
        answers = iter([OSError("TimeoutError"), urf.Resp(502, {}, b""), urf.Resp(200, {}, b"ok")])

        def flaky(url, headers=None, timeout=60, keyed=False, data=None, limit=0):
            a = next(answers)
            if isinstance(a, Exception):
                raise a
            return a

        urf.http = flaky
        r = urf.http_feed("https://www.spamhaus.org/drop/drop_v4.json")
        assert r.status == 200 and r.body == b"ok"
        assert pauses == [urf.FEED_RETRY_PAUSE_S, 2 * urf.FEED_RETRY_PAUSE_S]

        # A 404 is not transient: returned at once, no pause.
        pauses.clear()
        urf.http = lambda *a, **k: urf.Resp(404, {}, b"")
        assert urf.http_feed("https://www.spamhaus.org/drop/drop_v4.json").status == 404
        assert pauses == []

        # Every attempt stalls: the last transport error is raised after
        # FEED_ATTEMPTS tries, and its text still carries no URL.
        calls = []

        def stall(url, **k):
            calls.append(url)
            raise OSError("TimeoutError")

        urf.http = stall
        try:
            urf.http_feed("https://www.spamhaus.org/drop/drop_v4.json")
            raise AssertionError("expected OSError")
        except OSError as e:
            assert "spamhaus" not in str(e)
        assert len(calls) == urf.FEED_ATTEMPTS
    finally:
        urf.http, urf._sleep = old_http, old_sleep
