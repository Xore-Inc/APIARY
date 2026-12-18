#!/usr/bin/env python3
"""generate_persona.py: a reproducible, invented "lived-in" persona for the
Windows sandbox golden images (#4182). Stdlib only; run with `python3 -I`.

    generate_persona.py --seed 4182 --os win11 --out DIR
    generate_persona.py --seed 4190 --os ubuntu --out DIR   (Linux desktop, #4182)

Same seed and OS => byte-identical output. Nothing in it is real: names are
drawn from common given/family name lists, organisations and domains are
invented (.example / .test), there are no credentials, and every cookie or
form value is random filler.

Output:
  DIR/persona.json          user, organisation, hostname, install age, apps,
                            printers, drives, Wi-Fi SSIDs, MRU lists, and the
                            `hardware` block the host uses for the libvirt
                            domain (SMBIOS, disk, NIC, RAM/CPU, resolution)
  DIR/payload/              files copied into the user profile
                            (Documents, Desktop, Downloads, Pictures)
  DIR/payload-manifest.json relative path -> created/modified/accessed (UTC ISO)
  DIR/browser/chrome/       Chromium History, Bookmarks, Preferences
  DIR/browser/edge/         the same layout for Edge
  DIR/browser/firefox/      places.sqlite, cookies.sqlite, formhistory.sqlite,
                            prefs.js
Applied in the guest by sandbox/windows/packer/scripts/20-decoy-realism.ps1.

--os ubuntu writes the Linux desktop persona instead (build_ubuntu below):
  DIR/persona.json          user, hostname (Ubuntu installer style), IANA time
                            zone, the `hardware` block for render-linux-domain.py
  DIR/payload/              the home directory's files (Documents, Desktop,
                            Downloads, Pictures, Templates) incl. .odt/.ods
  DIR/payload-manifest.json relative path -> created/modified/accessed (UTC ISO)
  DIR/home/                 dotfiles: .bash_history, recently-used.xbel,
                            .config/gtk-3.0/bookmarks, .ssh/known_hosts
  DIR/browser/chrome/       History, Bookmarks, Preferences (Linux paths)
  DIR/browser/firefox/      places.sqlite, cookies.sqlite, formhistory.sqlite,
                            prefs.js
  DIR/mail/Inbox            an mbox of invented mail for Thunderbird
Applied in the guest by sandbox/linux-desktop/guest/realism-boot.sh.
"""

from __future__ import annotations

import argparse
import io
import json
import random
import sqlite3
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

# A fixed reference date keeps the output reproducible; the guest script
# shifts every timestamp so the newest one lands at the build time.
REFERENCE = datetime(2026, 12, 1, 17, 0, tzinfo=UTC)

GIVEN = [
    "Daniel",
    "Laura",
    "Michael",
    "Sarah",
    "Thomas",
    "Julia",
    "Kevin",
    "Emily",
    "Brian",
    "Rachel",
    "Steven",
    "Megan",
    "Gregory",
    "Natalie",
    "Patrick",
    "Hannah",
    "Jason",
    "Olivia",
    "Martin",
    "Claire",
]
FAMILY = [
    "Whitfield",
    "Harper",
    "Lindqvist",
    "Moreno",
    "Okafor",
    "Brennan",
    "Kowalski",
    "Fischer",
    "Delgado",
    "Thornton",
    "Novak",
    "Sullivan",
    "Hartmann",
    "Reyes",
    "Caldwell",
    "Bergman",
    "Walsh",
    "Iverson",
    "Langley",
    "Marsh",
]
ORGS = [
    ("Northgate Logistics", "northgate-logistics.example", "NGL"),
    ("Brightwater Dental Group", "brightwater-dental.example", "BWD"),
    ("Halvorsen & Pike LLP", "halvorsen-pike.example", "HPL"),
    ("Cedar Ridge Property Management", "cedarridge-pm.example", "CRP"),
    ("Aldermoor Engineering", "aldermoor-eng.example", "AME"),
    ("Lakeshore Supply Co.", "lakeshore-supply.example", "LSC"),
]
TITLES = [
    "Accounts Payable Specialist",
    "Office Manager",
    "Project Coordinator",
    "Senior Analyst",
    "Operations Lead",
    "Paralegal",
    "Procurement Officer",
    "Payroll Administrator",
]
SERVER_ROLES = [
    "File and print server",
    "Line-of-business application server",
    "Backup and reporting server",
]
TIMEZONES = [
    "Eastern Standard Time",
    "Central Standard Time",
    "Pacific Standard Time",
    "Mountain Standard Time",
]
SSIDS = [
    "{org}-Corp",
    "{org}-Guest",
    "NETGEAR{n}",
    "TP-Link_{hex}",
    "HOME-{hex}",
    "Starbucks WiFi",
    "Hilton Honors",
    "xfinitywifi",
]
SITES = [  # url, title, weight, typed
    ("https://outlook.office.com/mail/", "Mail - Outlook", 40, 6),
    ("https://www.google.com/", "Google", 35, 10),
    ("https://teams.microsoft.com/", "Microsoft Teams", 25, 2),
    ("https://www.linkedin.com/feed/", "Feed | LinkedIn", 12, 2),
    ("https://www.weather.com/", "National and Local Weather Radar", 8, 1),
    ("https://www.amazon.com/", "Amazon.com", 10, 3),
    ("https://www.wikipedia.org/", "Wikipedia", 5, 0),
    ("https://www.youtube.com/", "YouTube", 9, 2),
    ("https://www.cnn.com/", "CNN - Breaking News", 7, 1),
    ("https://www.bbc.com/news", "BBC News", 6, 0),
    (
        "https://stackoverflow.com/questions/tagged/excel-formula",
        "Newest 'excel-formula' Questions",
        4,
        0,
    ),
    ("https://support.microsoft.com/en-us/office", "Microsoft Office help and learning", 5, 0),
    ("https://www.usps.com/", "Welcome | USPS", 3, 1),
    ("https://www.ups.com/track", "Tracking | UPS", 4, 0),
    ("https://www.bankofamerica.com/", "Bank of America", 3, 1),
    ("https://www.zillow.com/", "Zillow: Real Estate", 2, 0),
    ("https://www.indeed.com/", "Job Search | Indeed", 2, 0),
    ("https://www.espn.com/", "ESPN", 4, 1),
]
INTRANET = [
    ("https://intranet.{dom}/", "{short} Intranet - Home"),
    ("https://intranet.{dom}/hr/benefits", "Benefits Enrollment"),
    ("https://helpdesk.{dom}/tickets", "IT Helpdesk - My Tickets"),
    ("https://erp.{dom}/login", "ERP Portal - Sign in"),
    ("https://intranet.{dom}/policies/expenses", "Travel and Expense Policy"),
]
SEARCHES = [
    "vlookup vs xlookup",
    "how to merge pdf files",
    "fedex office hours near me",
    "excel pivot table refresh all",
    "outlook rules move to folder",
    "w-9 form 2026",
    "quarterly estimated tax deadline",
    "teams background blur not working",
    "best lunch spots downtown",
    "convert docx to pdf",
    "printer offline windows 11 fix",
    "pto request email template",
]
APPS_DESKTOP = [
    ("Microsoft Office Home and Business 2019", "16.0.10417.20030", "Microsoft Corporation"),
    ("Google Chrome", "143.0.7499.110", "Google LLC"),
    ("Mozilla Firefox ESR", "140.6.0", "Mozilla"),
    ("7-Zip 24.09 (x64)", "24.09", "Igor Pavlov"),
    ("Adobe Acrobat Reader (64-bit)", "25.001.20937", "Adobe"),
    ("LibreOffice 25.8.4.2", "25.8.4.2", "The Document Foundation"),
    ("Zoom Workplace", "6.6.11", "Zoom Communications"),
    ("Notepad++ (64-bit x64)", "8.8.8", "Notepad++ Team"),
    ("VLC media player", "3.0.21", "VideoLAN"),
]
DELL_CLIENT = [
    ("OptiPlex 7010", "OptiPlex", "0KRC95", "2.14.1"),
    ("Latitude 5440", "Latitude", "0WCDGJ", "1.19.0"),
    ("OptiPlex 7020", "OptiPlex", "0D9P7X", "1.8.2"),
    ("Latitude 7450", "Latitude", "0N6JVT", "1.12.1"),
]
DELL_SERVER = [
    ("PowerEdge R660xs", "PowerEdge", "0XJ1C4", "2.3.5"),
    ("PowerEdge R760", "PowerEdge", "0PRCCJ", "2.4.4"),
]
DISKS = [
    ("Samsung SSD 870 EVO 1TB", "S6PTNM0W{d6}{a1}"),
    ("WDC WDS100T2B0A-00SM50", "2{d5}{a1}{d6}"),
    ("KINGSTON SA400S37960G", "50026B77{h8}"),
    ("Crucial CT1000MX500SSD1", "2{d3}E{d8}"),
]
SERVER_DISKS = [("DELL PERC H755 SAS", "{h8}{h8}"), ("SAMSUNG MZ7L3960HCJR-00AD3", "S6HKNE0W{d6}")]
FIXED_MAC = "00:1a:a0:3c:4d:5e"  # the virbr-sandbox DHCP reservation (OUI 00:1A:A0, Dell Inc.)

FORBIDDEN = (
    "analyst",
    "sandbox",
    "malware",
    "virus",
    "sample",
    "qemu",
    "vbox",
    "virtualbox",
    "vmware",
    "bochs",
    "52:54:00",
)


def chrome_time(dt: datetime) -> int:
    """Microseconds since 1601-01-01 (WebKit/Chromium epoch)."""
    return int((dt - datetime(1601, 1, 1, tzinfo=UTC)).total_seconds() * 1_000_000)


def pr_time(dt: datetime) -> int:
    """Microseconds since the Unix epoch (Firefox PRTime)."""
    return int(dt.timestamp() * 1_000_000)


def iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class Gen:
    def __init__(self, seed: int, os_name: str):
        self.r = random.Random(f"{seed}:{os_name}")
        self.os = os_name

    def pick(self, items):
        return items[self.r.randrange(len(items))]

    def digits(self, n):
        return "".join(str(self.r.randrange(10)) for _ in range(n))

    def hexs(self, n):
        return "".join(self.r.choice("0123456789ABCDEF") for _ in range(n))

    def alnum(self, n):
        return "".join(self.r.choice("ABCDEFGHJKLMNPQRSTUVWXYZ0123456789") for _ in range(n))

    def fill(self, template):
        return (
            template.replace("{d3}", self.digits(3))
            .replace("{d5}", self.digits(5))
            .replace("{d6}", self.digits(6))
            .replace("{d8}", self.digits(8))
            .replace("{a1}", self.r.choice("ABCDEFGHJKLMNPRSTVWXYZ"))
            .replace("{h8}", self.hexs(8))
        )

    def work_time(self, start: datetime, end: datetime) -> datetime:
        """A plausible office-hours moment between start and end."""
        for _ in range(50):
            day = start + timedelta(days=self.r.randrange(max(1, (end - start).days)))
            if day.weekday() < 5 or self.r.random() < 0.1:
                break
        t = day.replace(
            hour=self.r.choice([8, 9, 9, 10, 11, 13, 14, 15, 16, 17]),
            minute=self.r.randrange(60),
            second=self.r.randrange(60),
        )
        return min(t, end)


# --- documents (real OOXML / PDF, generated) -----------------------------------------------------


def docx_bytes(title: str, paragraphs: list[str]) -> bytes:
    body = "".join(
        f'<w:p><w:r><w:t xml:space="preserve">{_x(p)}</w:t></w:r></w:p>'
        for p in [title] + paragraphs
    )
    files = {
        "[Content_Types].xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
        "_rels/.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
        "word/document.xml": f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>{body}</w:body></w:document>',
    }
    return _zip(files)


def xlsx_bytes(rows: list[list]) -> bytes:
    def cell(ref, v):
        return (
            f'<c r="{ref}"><v>{v}</v></c>'
            if isinstance(v, (int, float))
            else f'<c r="{ref}" t="inlineStr"><is><t>{_x(str(v))}</t></is></c>'
        )

    sheet = "".join(
        f'<row r="{i + 1}">'
        + "".join(cell(f"{chr(65 + j)}{i + 1}", v) for j, v in enumerate(row))
        + "</row>"
        for i, row in enumerate(rows)
    )
    files = {
        "[Content_Types].xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>',
        "_rels/.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        "xl/workbook.xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>',
        "xl/_rels/workbook.xml.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>',
        "xl/worksheets/sheet1.xml": f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{sheet}</sheetData></worksheet>',
    }
    return _zip(files)


def pdf_bytes(lines: list[str]) -> bytes:
    text = "BT /F1 11 Tf 72 740 Td 14 TL " + " ".join(f"({_pdf(ln)}) '" for ln in lines) + " ET"
    objs = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        f"<< /Length {len(text)} >>\nstream\n{text}\nendstream",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out, offsets = io.BytesIO(), []
    out.write(b"%PDF-1.4\n")
    for i, obj in enumerate(objs, 1):
        offsets.append(out.tell())
        out.write(f"{i} 0 obj\n{obj}\nendobj\n".encode("latin-1"))
    xref = out.tell()
    out.write(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode())
    for off in offsets:
        out.write(f"{off:010d} 00000 n \n".encode())
    out.write(
        f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    )
    return out.getvalue()


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)
    return buf.getvalue()


def _x(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _pdf(s: str) -> str:
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


# --- browser databases ---------------------------------------------------------------------------------

CHROMIUM_SCHEMA = """
CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER DEFAULT 0 NOT NULL,
  typed_count INTEGER DEFAULT 0 NOT NULL, last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0 NOT NULL);
CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT, url INTEGER NOT NULL, visit_time INTEGER NOT NULL, from_visit INTEGER,
  external_referrer_url TEXT, transition INTEGER DEFAULT 0 NOT NULL, segment_id INTEGER, visit_duration INTEGER DEFAULT 0 NOT NULL,
  incremented_omnibox_typed_score BOOLEAN DEFAULT FALSE NOT NULL, opener_visit INTEGER, originator_cache_guid TEXT,
  originator_visit_id INTEGER, originator_from_visit INTEGER, originator_opener_visit INTEGER, is_known_to_sync BOOLEAN DEFAULT FALSE NOT NULL,
  consider_for_ntp_most_visited BOOLEAN DEFAULT FALSE NOT NULL, visited_link_id INTEGER DEFAULT 0 NOT NULL, app_id TEXT);
CREATE TABLE keyword_search_terms(keyword_id INTEGER NOT NULL, url_id INTEGER NOT NULL, term LONGVARCHAR NOT NULL, normalized_term LONGVARCHAR NOT NULL);
CREATE TABLE downloads(id INTEGER PRIMARY KEY, guid VARCHAR NOT NULL, current_path LONGVARCHAR NOT NULL, target_path LONGVARCHAR NOT NULL,
  start_time INTEGER NOT NULL, received_bytes INTEGER NOT NULL, total_bytes INTEGER NOT NULL, state INTEGER NOT NULL, danger_type INTEGER NOT NULL,
  interrupt_reason INTEGER NOT NULL, hash BLOB NOT NULL, end_time INTEGER NOT NULL, opened INTEGER NOT NULL, last_access_time INTEGER NOT NULL,
  transient INTEGER NOT NULL, referrer VARCHAR NOT NULL, site_url VARCHAR NOT NULL, embedder_download_data VARCHAR NOT NULL,
  tab_url VARCHAR NOT NULL, tab_referrer_url VARCHAR NOT NULL, http_method VARCHAR NOT NULL, by_ext_id VARCHAR NOT NULL,
  by_ext_name VARCHAR NOT NULL, by_web_app_id VARCHAR NOT NULL, etag VARCHAR NOT NULL, last_modified VARCHAR NOT NULL,
  mime_type VARCHAR(255) NOT NULL, original_mime_type VARCHAR(255) NOT NULL);
CREATE TABLE downloads_url_chains(id INTEGER NOT NULL, chain_index INTEGER NOT NULL, url LONGVARCHAR NOT NULL, PRIMARY KEY (id, chain_index));
CREATE INDEX visits_url_index ON visits (url);
CREATE INDEX visits_time_index ON visits (visit_time);
CREATE INDEX urls_url_index ON urls (url);
"""
# meta version 70 / compatible 16: a schema current Chromium (and Edge) opens
# and migrates forward rather than razing (razing happens only below the
# deprecated version or above the compatible one).
CHROMIUM_META = {"version": "70", "last_compatible_version": "16", "mmap_status": "-1"}

FIREFOX_SCHEMA = """
CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, rev_host LONGVARCHAR, visit_count INTEGER DEFAULT 0,
  hidden INTEGER DEFAULT 0 NOT NULL, typed INTEGER DEFAULT 0 NOT NULL, frecency INTEGER DEFAULT -1 NOT NULL, last_visit_date INTEGER,
  guid TEXT, foreign_count INTEGER DEFAULT 0 NOT NULL, url_hash INTEGER DEFAULT 0 NOT NULL, description TEXT, preview_image_url TEXT,
  site_name TEXT, origin_id INTEGER, recalc_frecency INTEGER NOT NULL DEFAULT 0, alt_frecency INTEGER, recalc_alt_frecency INTEGER NOT NULL DEFAULT 0);
CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, visit_date INTEGER, visit_type INTEGER,
  session INTEGER, source INTEGER DEFAULT 0 NOT NULL, triggeringPlaceId INTEGER);
CREATE TABLE moz_origins (id INTEGER PRIMARY KEY, prefix TEXT NOT NULL, host TEXT NOT NULL, frecency INTEGER NOT NULL,
  recalc_frecency INTEGER NOT NULL DEFAULT 0, alt_frecency INTEGER, recalc_alt_frecency INTEGER NOT NULL DEFAULT 0, UNIQUE (prefix, host));
"""
FIREFOX_SCHEMA_VERSION = 78


def chromium_history(path: Path, visits: list, downloads: list, searches: list) -> None:
    db = sqlite3.connect(path)
    db.executescript(CHROMIUM_SCHEMA)
    db.executemany("INSERT INTO meta VALUES (?, ?)", sorted(CHROMIUM_META.items()))
    ids = {}
    for url, title, when, typed in visits:
        if url not in ids:
            cur = db.execute(
                "INSERT INTO urls(url, title, visit_count, typed_count, last_visit_time) VALUES (?, ?, 0, 0, 0)",
                (url, title),
            )
            ids[url] = cur.lastrowid
        uid = ids[url]
        transition = 0x30000001 if typed else 0x30000000  # TYPED or LINK, chain start+end
        db.execute(
            "INSERT INTO visits(url, visit_time, from_visit, transition, visit_duration) VALUES (?, ?, 0, ?, ?)",
            (uid, chrome_time(when), transition, (30 + (uid * 7919) % 600) * 1_000_000),
        )
        db.execute(
            "UPDATE urls SET visit_count = visit_count + 1, typed_count = typed_count + ?, last_visit_time = MAX(last_visit_time, ?) WHERE id = ?",
            (1 if typed else 0, chrome_time(when), uid),
        )
    for term, url in searches:
        uid = ids.get(url)
        if uid:
            db.execute(
                "INSERT INTO keyword_search_terms VALUES (2, ?, ?, ?)", (uid, term, term.lower())
            )
    for i, (target, url, when, size, mime) in enumerate(downloads, 1):
        db.execute(
            "INSERT INTO downloads VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, 0, X'', ?, 1, ?, 0, '', ?, '', '', '', 'GET', '', '', '', '', '', ?, ?)",
            (
                i,
                f"{i:08x}-0000-4000-8000-{i:012x}",
                target,
                target,
                chrome_time(when),
                size,
                size,
                chrome_time(when + timedelta(seconds=4)),
                chrome_time(when + timedelta(minutes=2)),
                url,
                mime,
                mime,
            ),
        )
        db.execute("INSERT INTO downloads_url_chains VALUES (?, 0, ?)", (i, url))
    db.commit()
    db.execute("VACUUM")
    db.close()


def firefox_places(path: Path, visits: list) -> None:
    db = sqlite3.connect(path)
    db.executescript(FIREFOX_SCHEMA)
    db.execute(f"PRAGMA user_version = {FIREFOX_SCHEMA_VERSION}")
    ids = {}
    for i, (url, title, when, typed) in enumerate(visits):
        host = url.split("/")[2]
        if url not in ids:
            cur = db.execute(
                "INSERT INTO moz_places(url, title, rev_host, guid, frecency) VALUES (?, ?, ?, ?, 100)",
                (url, title, host[::-1] + ".", f"{i:012x}"[-12:]),
            )
            ids[url] = cur.lastrowid
        pid = ids[url]
        db.execute(
            "INSERT INTO moz_historyvisits(from_visit, place_id, visit_date, visit_type, session) VALUES (0, ?, ?, ?, 0)",
            (pid, pr_time(when), 2 if typed else 1),
        )
        db.execute(
            "UPDATE moz_places SET visit_count = visit_count + 1, typed = MAX(typed, ?), last_visit_date = MAX(IFNULL(last_visit_date, 0), ?) WHERE id = ?",
            (1 if typed else 0, pr_time(when), pid),
        )
    db.commit()
    db.execute("VACUUM")
    db.close()


def firefox_cookies(path: Path, g: Gen, hosts: list[str]) -> None:
    db = sqlite3.connect(path)
    db.execute(
        "CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, originAttributes TEXT NOT NULL DEFAULT '', name TEXT, value TEXT, host TEXT, path TEXT, "
        "expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER, inBrowserElement INTEGER DEFAULT 0, "
        "sameSite INTEGER DEFAULT 0, rawSameSite INTEGER DEFAULT 0, schemeMap INTEGER DEFAULT 0, isPartitionedAttributeSet INTEGER DEFAULT 0, "
        "CONSTRAINT moz_uniqueid UNIQUE (name, host, path, originAttributes))"
    )
    db.execute("PRAGMA user_version = 16")
    for host in hosts:
        for name in ("_ga", "session_pref", "consent"):
            created = REFERENCE - timedelta(days=g.r.randrange(2, 60))
            db.execute(
                "INSERT INTO moz_cookies(name, value, host, path, expiry, lastAccessed, creationTime, isSecure, isHttpOnly) VALUES (?, ?, ?, '/', ?, ?, ?, 1, 0)",
                (
                    name,
                    g.hexs(24).lower(),
                    "." + host,
                    int((REFERENCE + timedelta(days=365)).timestamp()),
                    pr_time(REFERENCE - timedelta(hours=g.r.randrange(1, 200))),
                    pr_time(created),
                ),
            )
    db.commit()
    db.close()


def firefox_formhistory(path: Path, g: Gen, persona: dict) -> None:
    db = sqlite3.connect(path)
    db.execute(
        "CREATE TABLE moz_formhistory (id INTEGER PRIMARY KEY, fieldname TEXT NOT NULL, value TEXT NOT NULL, timesUsed INTEGER, firstUsed INTEGER, lastUsed INTEGER, guid TEXT)"
    )
    db.execute("PRAGMA user_version = 5")
    for i, (field, value) in enumerate(
        [("q", s) for s in SEARCHES[:6]]
        + [("email", persona["user"]["email"]), ("name", persona["user"]["display_name"])]
    ):
        db.execute(
            "INSERT INTO moz_formhistory(fieldname, value, timesUsed, firstUsed, lastUsed, guid) VALUES (?, ?, ?, ?, ?, ?)",
            (
                field,
                value,
                g.r.randrange(1, 9),
                pr_time(REFERENCE - timedelta(days=40)),
                pr_time(REFERENCE - timedelta(days=g.r.randrange(1, 20))),
                f"fh{i:010d}",
            ),
        )
    db.commit()
    db.close()


def bookmarks_json(entries: list) -> str:
    children = [
        {
            "date_added": str(chrome_time(when)),
            "id": str(i + 5),
            "name": title,
            "type": "url",
            "url": url,
        }
        for i, (url, title, when) in enumerate(entries)
    ]
    return json.dumps(
        {
            "checksum": "",
            "roots": {
                "bookmark_bar": {
                    "children": children,
                    "date_added": str(chrome_time(entries[0][2])) if entries else "0",
                    "id": "1",
                    "name": "Bookmarks bar",
                    "type": "folder",
                },
                "other": {"children": [], "id": "2", "name": "Other bookmarks", "type": "folder"},
                "synced": {"children": [], "id": "3", "name": "Mobile bookmarks", "type": "folder"},
            },
            "version": 1,
        },
        indent=3,
    )


# --- the persona ---------------------------------------------------------------------------------------


def build(seed: int, os_name: str, out: Path) -> dict:
    g = Gen(seed, os_name)
    server = os_name == "server2025"
    first, last = g.pick(GIVEN), g.pick(FAMILY)
    org, dom, short = g.pick(ORGS)
    install_age = g.r.randrange(35, 120)
    installed = REFERENCE - timedelta(days=install_age)
    username = f"svc.{last.lower()}" if server else f"{first[0].lower()}.{last.lower()}"
    hostname = (
        f"{short}-SRV{g.digits(2)}"
        if server
        else g.pick(
            [f"{short}-LT-{g.digits(4)}", f"{short}-WS-{g.digits(4)}", f"DESKTOP-{g.alnum(7)}"]
        )
    )
    model = g.pick(DELL_SERVER if server else DELL_CLIENT)
    disk = g.pick(SERVER_DISKS if server else DISKS)
    bios_date = REFERENCE - timedelta(days=g.r.randrange(200, 700))
    persona = {
        "seed": seed,
        "os": os_name,
        "reference_time": iso(REFERENCE),
        "user": {
            "first_name": first,
            "last_name": last,
            "display_name": f"{first} {last}",
            "username": username,
            "email": f"{first.lower()}.{last.lower()}@{dom}",
            "title": (g.pick(SERVER_ROLES) if server else g.pick(TITLES)),
            "avatar": f"avatar-{g.r.randrange(1, 9)}.png",
        },
        "organisation": {"name": org, "domain": dom, "short": short},
        "hostname": hostname[:15],
        "locale": "en-US",
        "timezone": g.pick(TIMEZONES),
        "install_age_days": install_age,
        "installed_at": iso(installed),
        "wallpaper": g.pick(["img0.jpg", "img19.jpg", "img100.jpg", "img103.jpg"]),
        "printers": [
            {
                "name": f"{short}-{g.pick(['2F', '3F', 'Reception', 'Finance'])}-MFP",
                "port": f"IP_10.{g.r.randrange(10, 60)}.{g.r.randrange(1, 9)}.{g.r.randrange(20, 90)}",
                "driver": "Microsoft IPP Class Driver",
            }
        ],
        "mapped_drives": [
            {"letter": "H", "path": f"\\\\fs01.{dom}\\home$\\{username}"},
            {"letter": "S", "path": f"\\\\fs01.{dom}\\shared"},
        ],
        "wifi_ssids": [
            s.replace("{org}", short).replace("{n}", g.digits(2)).replace("{hex}", g.hexs(4))
            for s in g.r.sample(SSIDS, 4)
        ]
        if not server
        else [],
        "installed_apps": [
            {
                "name": n,
                "version": v,
                "publisher": p,
                "installed": iso(installed + timedelta(days=g.r.randrange(0, 5))),
                "last_used": iso(REFERENCE - timedelta(days=g.r.randrange(0, 14))),
            }
            for n, v, p in APPS_DESKTOP
        ],
        "hardware": {
            "system": {
                "manufacturer": "Dell Inc.",
                "product": model[0],
                "family": model[1],
                "version": "Not Specified",
                "serial": g.alnum(7),
                "sku": f"0{g.hexs(3)}",
                "uuid": f"4c4c4544-00{g.hexs(2).lower()}-{g.hexs(4).lower()}-80{g.hexs(2).lower()}-{g.hexs(12).lower()}",
            },
            "bios": {
                "vendor": "Dell Inc.",
                "version": model[3],
                "date": bios_date.strftime("%m/%d/%Y"),
            },
            "baseboard": {
                "manufacturer": "Dell Inc.",
                "product": model[2],
                "version": "A0" + str(g.r.randrange(0, 4)),
                "serial": f"/{g.alnum(7)}/CNWS{g.digits(4)}{g.alnum(4)}/",
            },
            "chassis": {
                "manufacturer": "Dell Inc.",
                "type": "rack" if server else ("notebook" if model[1] == "Latitude" else "desktop"),
            },
            "disk": {
                "model": disk[0],
                "serial": g.fill(disk[1]),
                "size_gb": 960 if server else g.pick([256, 512, 1000]),
                "bus": "sata",
            },
            "nic_mac": FIXED_MAC,
            "nic_model": "e1000e",
            "memory_gib": 16 if server else g.pick([8, 16, 16]),
            "vcpus": 8 if server else g.pick([4, 4, 8]),
            "screen": "1920x1080" if not server else "1280x1024",
        },
    }
    payload = out / "payload"
    manifest = []

    def add(rel: str, data: bytes, created: datetime, modified: datetime | None = None):
        path = payload / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        modified = modified or created + timedelta(minutes=g.r.randrange(5, 600))
        manifest.append(
            {
                "path": rel,
                "created": iso(created),
                "modified": iso(min(modified, REFERENCE)),
                "accessed": iso(min(modified + timedelta(days=g.r.randrange(0, 10)), REFERENCE)),
            }
        )

    months = ["August", "September", "October", "November"]
    for m in months:
        rows = [["Vendor", "Invoice", "Amount", "Due"]] + [
            [
                f"{g.pick(['Acme Office', 'Pioneer Freight', 'Summit Print', 'Delta Facilities', 'Orchard IT'])} Inc.",
                f"INV-{g.digits(5)}",
                round(g.r.uniform(80, 9800), 2),
                f"{m[:3]} {g.r.randrange(1, 28)}",
            ]
            for _ in range(g.r.randrange(8, 30))
        ]
        add(
            f"Documents/Finance/{m} 2026 AP Summary.xlsx",
            xlsx_bytes(rows),
            g.work_time(installed, REFERENCE),
        )
    for name, paras in [
        (
            "Meeting Notes - Ops Sync",
            [
                "Attendees: team leads",
                "Action: confirm vendor renewals before month end.",
                "Next sync Thursday 10:00.",
            ],
        ),
        (
            "Q4 Planning Draft",
            [
                "Goals for Q4 and budget assumptions.",
                "Headcount unchanged.",
                "Review travel policy update.",
            ],
        ),
        (
            f"Letter to {g.pick(FAMILY)} re lease renewal",
            [
                "Dear tenant,",
                "Please find the renewal terms attached.",
                "Kind regards,",
                f"{first} {last}",
            ],
        ),
        (
            "Onboarding Checklist",
            [
                "Laptop and badge",
                "Benefits enrollment within 30 days",
                "Complete security awareness training",
            ],
        ),
    ]:
        add(f"Documents/{name}.docx", docx_bytes(name, paras), g.work_time(installed, REFERENCE))
    for name in ("Benefits Guide 2026", "Expense Policy", f"Statement {g.digits(6)}", "W-9 Form"):
        add(
            f"Downloads/{name}.pdf",
            pdf_bytes(
                [name, org, "Generated document for internal use.", f"Reference {g.digits(8)}"]
            ),
            g.work_time(installed, REFERENCE),
        )
    add(
        "Desktop/todo.txt",
        "\r\n".join(
            [
                "- call facilities about badge reader",
                "- submit expenses",
                "- renew parking permit",
                "- send Q4 numbers to finance",
            ]
        ).encode(),
        g.work_time(REFERENCE - timedelta(days=10), REFERENCE),
    )
    add(
        f"Desktop/{g.pick(['Contacts', 'Phone list', 'Vendors'])}.csv",
        (
            "Name,Company,Phone\r\n"
            + "\r\n".join(
                f"{g.pick(GIVEN)} {g.pick(FAMILY)},{g.pick(['Pioneer Freight', 'Summit Print', 'Orchard IT'])},555-01{g.digits(2)}"
                for _ in range(12)
            )
        ).encode(),
        g.work_time(installed, REFERENCE),
    )

    # Browsing: weeks of visits, office-hours weighted.
    intranet = [(u.format(dom=dom), t.format(short=short)) for u, t in INTRANET]
    pool = [(u, t, w, ty) for u, t, w, ty in SITES] + [(u, t, 20, 3) for u, t in intranet]
    weights = [p[2] for p in pool]
    visits = []
    for _ in range(g.r.randrange(500, 900)):
        url, title, _, typed = g.r.choices(pool, weights)[0]
        visits.append(
            (
                url,
                title,
                g.work_time(installed + timedelta(days=1), REFERENCE),
                g.r.random() < typed / 12,
            )
        )
    searches = []
    for term in g.r.sample(SEARCHES, 8):
        url = "https://www.google.com/search?q=" + term.replace(" ", "+")
        visits.append((url, f"{term} - Google Search", g.work_time(installed, REFERENCE), False))
        searches.append((term, url))
    visits.sort(key=lambda v: v[2])
    downloads = [
        (
            f"C:\\Users\\{username}\\Downloads\\{Path(m['path']).name}",
            f"https://intranet.{dom}/files/{Path(m['path']).name.replace(' ', '%20')}",
            datetime.fromisoformat(m["created"].replace("Z", "+00:00")),
            (payload / m["path"]).stat().st_size,
            "application/pdf",
        )
        for m in manifest
        if m["path"].startswith("Downloads/")
    ]
    marks = [(u, t, installed + timedelta(days=1)) for u, t in intranet[:3]] + [
        ("https://outlook.office.com/mail/", "Outlook", installed + timedelta(days=1))
    ]
    for browser in ("chrome", "edge"):
        d = out / "browser" / browser
        d.mkdir(parents=True, exist_ok=True)
        chromium_history(
            d / "History",
            visits if browser == "chrome" else visits[::3],
            downloads if browser == "chrome" else [],
            searches,
        )
        (d / "Bookmarks").write_text(bookmarks_json(marks))
        (d / "Preferences").write_text(
            json.dumps(
                {
                    "profile": {"name": first, "exit_type": "Normal"},
                    "browser": {"has_seen_welcome_page": True},
                    "download": {"default_directory": f"C:\\Users\\{username}\\Downloads"},
                }
            )
        )
    fd = out / "browser" / "firefox"
    fd.mkdir(parents=True, exist_ok=True)
    firefox_places(fd / "places.sqlite", visits[1::4])
    firefox_cookies(
        fd / "cookies.sqlite", g, sorted({u.split("/")[2] for u, _, _, _ in visits})[:20]
    )
    firefox_formhistory(fd / "formhistory.sqlite", g, persona)
    (fd / "prefs.js").write_text(
        'user_pref("browser.startup.homepage_override.mstone", "ignore");\nuser_pref("app.normandy.first_run", false);\n'
        'user_pref("datareporting.policy.dataSubmissionPolicyBypassNotification", true);\n'
    )

    persona["mru"] = {
        "recent_docs": [
            Path(m["path"]).name
            for m in sorted(manifest, key=lambda m: m["modified"], reverse=True)[:12]
        ],
        "office_word": [
            f"C:\\Users\\{username}\\{m['path'].replace('/', chr(92))}"
            for m in manifest
            if m["path"].endswith(".docx")
        ],
        "office_excel": [
            f"C:\\Users\\{username}\\{m['path'].replace('/', chr(92))}"
            for m in manifest
            if m["path"].endswith(".xlsx")
        ],
        "typed_paths": [
            f"C:\\Users\\{username}\\Documents",
            f"\\\\fs01.{dom}\\shared",
            "C:\\Users\\Public",
        ],
        "run_mru": ["notepad", "calc", "control printers", "\\\\fs01." + dom + "\\shared"],
    }
    (out / "payload-manifest.json").write_text(
        json.dumps(sorted(manifest, key=lambda m: m["path"]), indent=1)
    )
    (out / "persona.json").write_text(json.dumps(persona, indent=2, sort_keys=True))
    return persona


# --- the Linux desktop persona (#4182) -----------------------------------------------------------------

LINUX_SITES = [  # url, title, weight, typed
    ("https://mail.google.com/mail/u/0/", "Inbox - Gmail", 30, 6),
    ("https://www.google.com/", "Google", 35, 10),
    ("https://calendar.google.com/calendar/u/0/r", "Google Calendar", 12, 2),
    ("https://www.linkedin.com/feed/", "Feed | LinkedIn", 8, 2),
    ("https://www.weather.com/", "National and Local Weather Radar", 6, 1),
    ("https://www.amazon.com/", "Amazon.com", 8, 3),
    ("https://en.wikipedia.org/wiki/Main_Page", "Wikipedia, the free encyclopedia", 6, 0),
    ("https://www.youtube.com/", "YouTube", 9, 2),
    ("https://www.bbc.com/news", "BBC News", 6, 0),
    ("https://www.reuters.com/", "Reuters", 4, 0),
    (
        "https://help.libreoffice.org/latest/en-US/text/scalc/main0000.html",
        "LibreOffice Calc Help",
        4,
        0,
    ),
    (
        "https://askubuntu.com/questions/tagged/printing",
        "Newest 'printing' Questions - Ask Ubuntu",
        3,
        0,
    ),
    ("https://ubuntu.com/download/desktop", "Download Ubuntu Desktop | Ubuntu", 2, 0),
    ("https://www.ups.com/track", "Tracking | UPS", 4, 0),
    ("https://github.com/", "GitHub", 3, 1),
    ("https://www.dropbox.com/home", "Files - Dropbox", 5, 1),
    ("https://www.espn.com/", "ESPN", 3, 1),
    ("https://www.zillow.com/", "Zillow: Real Estate", 2, 0),
]
LINUX_SEARCHES = [
    "libreoffice calc vlookup",
    "convert odt to pdf",
    "xfce dual monitor settings",
    "thunderbird filters move to folder",
    "how to unzip 7z file ubuntu",
    "quarterly estimated tax deadline",
    "printer offline ubuntu fix",
    "best lunch spots downtown",
    "pto request email template",
    "fedex office hours near me",
]
LINUX_TIMEZONES = ["America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles"]
DELL_LINUX = [
    ("Precision 3660 Tower", "Precision", "0PRR48", "2.21.0"),
    ("Precision 3460 Small Form Factor", "Precision", "0TM9J9", "2.17.0"),
    ("OptiPlex Tower Plus 7010", "OptiPlex", "0KRC95", "1.19.0"),
    ("Precision 3680 Tower", "Precision", "0VN1R8", "1.12.0"),
]
SHELL_HISTORY = [
    "ls",
    "ls -la",
    "cd Documents",
    "cd ..",
    "df -h",
    "free -h",
    "sudo apt update",
    "sudo apt upgrade",
    "top",
    "htop",
    "ping -c 3 google.com",
    "ip a",
    "lpstat -p",
    "ls Downloads",
    "cd Downloads",
    "unzip {zip}",
    "7z x {sevenz}",
    "libreoffice --calc &",
    "evince '{pdf}' &",
    "cat Desktop/todo.txt",
    "nano Desktop/todo.txt",
    "history | tail",
    "uname -a",
    "lsb_release -a",
    "ssh {user}@fs01.{dom}",
    "scp '{doc}' {user}@fs01.{dom}:shared/",
    "du -sh Documents",
    "find . -name '*.ods'",
    "sudo apt install vlc",
    "python3 --version",
    "java -version",
    "clear",
    "exit",
]


def odf_bytes(kind: str, title: str, rows: list) -> bytes:
    """A small OpenDocument file: kind "text" (.odt, rows = paragraphs) or "spreadsheet" (.ods, rows = lists)."""
    mime = f"application/vnd.oasis.opendocument.{kind}"
    if kind == "text":
        body = "".join(f"<text:p>{_x(str(p))}</text:p>" for p in [title] + rows)
        office = f"<office:text>{body}</office:text>"
    else:

        def cell(v):
            if isinstance(v, (int, float)):
                return f'<table:table-cell office:value-type="float" office:value="{v}"><text:p>{v}</text:p></table:table-cell>'
            return f'<table:table-cell office:value-type="string"><text:p>{_x(str(v))}</text:p></table:table-cell>'

        body = "".join(
            "<table:table-row>" + "".join(cell(v) for v in row) + "</table:table-row>"
            for row in rows
        )
        office = f'<office:spreadsheet><table:table table:name="Sheet1">{body}</table:table></office:spreadsheet>'
    content = (
        '<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" '
        f'office:version="1.3"><office:body>{office}</office:body></office:document-content>'
    )
    manifest = (
        '<?xml version="1.0" encoding="UTF-8"?><manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.3">'
        f'<manifest:file-entry manifest:full-path="/" manifest:media-type="{mime}"/>'
        '<manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/></manifest:manifest>'
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        info = zipfile.ZipInfo("mimetype", date_time=(2026, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_STORED  # ODF: first entry, uncompressed
        z.writestr(info, mime)
        for name, data in (("content.xml", content), ("META-INF/manifest.xml", manifest)):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)
    return buf.getvalue()


def xbel(entries: list) -> str:
    """GTK's recently-used.xbel: (absolute path, mime type, app, when)."""
    items = []
    for path, mime, app, when in entries:
        href = "file://" + path.replace(" ", "%20")
        stamp = when.strftime("%Y-%m-%dT%H:%M:%S.000000Z")
        items.append(
            f'  <bookmark href="{_x(href)}" added="{stamp}" modified="{stamp}" visited="{stamp}">\n    <info>\n'
            '      <metadata owner="http://freedesktop.org">\n'
            f'        <mime:mime-type type="{mime}"/>\n'
            f'        <bookmark:applications>\n          <bookmark:application name="{app}" exec="&apos;{app.lower()} %u&apos;" modified="{stamp}" count="{1 + len(path) % 4}"/>\n'
            "        </bookmark:applications>\n      </metadata>\n    </info>\n  </bookmark>"
        )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n<xbel version="1.0"\n      xmlns:bookmark="http://www.freedesktop.org/standards/desktop-bookmarks"\n'
        '      xmlns:mime="http://www.freedesktop.org/standards/shared-mime-info"\n>\n'
        + "\n".join(items)
        + "\n</xbel>\n"
    )


def mbox(g: Gen, persona: dict, count: int) -> str:
    dom = persona["organisation"]["domain"]
    subjects = [
        "Re: vendor renewals",
        "Q4 planning draft",
        "Lunch Thursday?",
        "Expense report approved",
        "Printer on 2F is fixed",
        "Updated phone list",
        "Reminder: benefits enrollment",
        "Your package has shipped",
        "Meeting moved to 2pm",
        "Invoice INV-{n} attached",
        "Parking permit renewal",
        "Holiday schedule",
        "Re: lease renewal letter",
    ]
    out = []
    when = datetime.fromisoformat(persona["installed_at"].replace("Z", "+00:00")) + timedelta(
        days=2
    )
    for i in range(count):
        when = min(when + timedelta(hours=g.r.randrange(5, 60)), REFERENCE)
        sender = f"{g.pick(GIVEN)} {g.pick(FAMILY)}"
        addr = sender.lower().replace(" ", ".") + "@" + dom
        subject = g.pick(subjects).replace("{n}", g.digits(5))
        stamp = when.strftime("%a, %d %b %Y %H:%M:%S +0000")
        out.append(
            f"From - {when.strftime('%a %b %d %H:%M:%S %Y')}\nX-Mozilla-Status: 0001\nX-Mozilla-Status2: 00000000\n"
            f"Return-Path: <{addr}>\nFrom: {sender} <{addr}>\nTo: {persona['user']['display_name']} <{persona['user']['email']}>\n"
            f"Subject: {subject}\nDate: {stamp}\nMessage-ID: <{g.hexs(16).lower()}.{i}@mail.{dom}>\nMIME-Version: 1.0\n"
            "Content-Type: text/plain; charset=UTF-8\n\n"
            f"Hi {persona['user']['first_name']},\n\n{g.pick(['Thanks, see you then.', 'Please have a look before Friday.', 'Sounds good to me.', 'Attached as discussed.', 'Let me know if anything is missing.'])}\n\n"
            f"Best,\n{sender.split()[0]}\n\n"
        )
    return "".join(out)


def build_ubuntu(seed: int, out: Path) -> dict:
    """The Linux desktop persona: same shape as `build`, Linux paths and apps."""
    g = Gen(seed, "ubuntu")
    first, last = g.pick(GIVEN), g.pick(FAMILY)
    org, dom, short = g.pick(ORGS)
    install_age = g.r.randrange(45, 120)
    installed = REFERENCE - timedelta(days=install_age)
    username = g.pick([first.lower(), f"{first[0]}{last}".lower()])
    model = g.pick(DELL_LINUX)
    # The Ubuntu installer proposes "<user>-<product name>" as the host name.
    hostname = f"{username}-{model[0].split()[0]}-{model[0].split()[1]}"[:30]
    disk = g.pick(DISKS)
    bios_date = REFERENCE - timedelta(days=g.r.randrange(200, 700))
    home = f"/home/{username}"
    persona = {
        "seed": seed,
        "os": "ubuntu",
        "reference_time": iso(REFERENCE),
        "user": {
            "first_name": first,
            "last_name": last,
            "display_name": f"{first} {last}",
            "username": username,
            "email": f"{first.lower()}.{last.lower()}@{dom}",
            "title": g.pick(TITLES),
            "uid": 1000,
        },
        "organisation": {"name": org, "domain": dom, "short": short},
        "hostname": hostname,
        "locale": "en-US",
        "timezone": g.pick(LINUX_TIMEZONES),
        "install_age_days": install_age,
        "installed_at": iso(installed),
        "printers": [
            {
                "name": f"{short}-{g.pick(['2F', '3F', 'Reception', 'Finance'])}-MFP",
                "uri": f"ipp://10.{g.r.randrange(10, 60)}.{g.r.randrange(1, 9)}.{g.r.randrange(20, 90)}/ipp/print",
            }
        ],
        "wifi_ssids": [
            s.replace("{org}", short).replace("{n}", g.digits(2)).replace("{hex}", g.hexs(4))
            for s in g.r.sample(SSIDS, 3)
        ],
        "hardware": {
            "system": {
                "manufacturer": "Dell Inc.",
                "product": model[0],
                "family": model[1],
                "version": "Not Specified",
                "serial": g.alnum(7),
                "sku": f"0{g.hexs(3)}",
                "uuid": f"4c4c4544-00{g.hexs(2).lower()}-{g.hexs(4).lower()}-80{g.hexs(2).lower()}-{g.hexs(12).lower()}",
            },
            "bios": {
                "vendor": "Dell Inc.",
                "version": model[3],
                "date": bios_date.strftime("%m/%d/%Y"),
            },
            "baseboard": {
                "manufacturer": "Dell Inc.",
                "product": model[2],
                "version": "A0" + str(g.r.randrange(0, 4)),
                "serial": f"/{g.alnum(7)}/CNWS{g.digits(4)}{g.alnum(4)}/",
            },
            "chassis": {"manufacturer": "Dell Inc.", "type": "desktop"},
            "disk": {"model": disk[0], "serial": g.fill(disk[1]), "size_gb": 120, "bus": "sata"},
            # The NIC's OUI is Dell's (00:1A:A0); the runner derives the last three octets per run.
            "nic_oui": "00:1a:a0",
            "nic_model": "e1000e",
            "memory_gib": 8,
            "vcpus": 4,
            "screen": "1280x800",
        },
    }
    payload = out / "payload"
    manifest = []

    def add(rel: str, data: bytes, created: datetime, modified: datetime | None = None):
        path = payload / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        modified = modified or created + timedelta(minutes=g.r.randrange(5, 600))
        manifest.append(
            {
                "path": rel,
                "created": iso(created),
                "modified": iso(min(modified, REFERENCE)),
                "accessed": iso(min(modified + timedelta(days=g.r.randrange(0, 10)), REFERENCE)),
            }
        )

    vendors = ["Acme Office", "Pioneer Freight", "Summit Print", "Delta Facilities", "Orchard IT"]
    for m in ["August", "September", "October", "November"]:
        rows = [["Vendor", "Invoice", "Amount", "Due"]] + [
            [
                f"{g.pick(vendors)} Inc.",
                f"INV-{g.digits(5)}",
                round(g.r.uniform(80, 9800), 2),
                f"{m[:3]} {g.r.randrange(1, 28)}",
            ]
            for _ in range(g.r.randrange(8, 30))
        ]
        add(
            f"Documents/Finance/{m} 2026 AP Summary.ods",
            odf_bytes("spreadsheet", m, rows),
            g.work_time(installed, REFERENCE),
        )
    add(
        "Documents/Finance/Budget 2027 draft.xlsx",
        xlsx_bytes(
            [["Item", "Q1", "Q2", "Q3", "Q4"]]
            + [
                [
                    g.pick(["Travel", "Software", "Facilities", "Training", "Hardware"]),
                    *[g.r.randrange(500, 9000) for _ in range(4)],
                ]
                for _ in range(10)
            ]
        ),
        g.work_time(REFERENCE - timedelta(days=20), REFERENCE),
    )
    for name, paras in [
        (
            "Meeting Notes - Ops Sync",
            [
                "Attendees: team leads",
                "Action: confirm vendor renewals before month end.",
                "Next sync Thursday 10:00.",
            ],
        ),
        (
            "Q4 Planning Draft",
            [
                "Goals for Q4 and budget assumptions.",
                "Headcount unchanged.",
                "Review travel policy update.",
            ],
        ),
        (
            "Onboarding Checklist",
            [
                "Laptop and badge",
                "Benefits enrollment within 30 days",
                "Complete security awareness training",
            ],
        ),
    ]:
        add(
            f"Documents/{name}.odt",
            odf_bytes("text", name, paras),
            g.work_time(installed, REFERENCE),
        )
    for name, paras in [
        (
            f"Letter to {g.pick(FAMILY)} re lease renewal",
            [
                "Dear tenant,",
                "Please find the renewal terms attached.",
                "Kind regards,",
                f"{first} {last}",
            ],
        ),
        (
            "Vendor contract summary",
            ["Term: 24 months", "Renewal notice: 60 days", "Owner: procurement"],
        ),
    ]:
        add(f"Documents/{name}.docx", docx_bytes(name, paras), g.work_time(installed, REFERENCE))
    for name in ("Benefits Guide 2026", "Expense Policy", f"Statement {g.digits(6)}", "W-9 Form"):
        add(
            f"Downloads/{name}.pdf",
            pdf_bytes(
                [name, org, "Generated document for internal use.", f"Reference {g.digits(8)}"]
            ),
            g.work_time(installed, REFERENCE),
        )
    zipname = f"scans-{g.digits(4)}.zip"
    add(
        f"Downloads/{zipname}",
        _zip({f"scan_{i:03d}.txt": f"page {i}" for i in range(1, 4)}),
        g.work_time(installed, REFERENCE),
    )
    add(
        "Desktop/todo.txt",
        "\n".join(
            [
                "- call facilities about badge reader",
                "- submit expenses",
                "- renew parking permit",
                "- send Q4 numbers to finance",
            ]
        ).encode()
        + b"\n",
        g.work_time(REFERENCE - timedelta(days=10), REFERENCE),
    )
    add(
        f"Desktop/{g.pick(['Contacts', 'Phone list', 'Vendors'])}.csv",
        (
            "Name,Company,Phone\n"
            + "\n".join(
                f"{g.pick(GIVEN)} {g.pick(FAMILY)},{g.pick(['Pioneer Freight', 'Summit Print', 'Orchard IT'])},555-01{g.digits(2)}"
                for _ in range(12)
            )
        ).encode()
        + b"\n",
        g.work_time(installed, REFERENCE),
    )
    add(
        "Templates/Letterhead.ott",
        odf_bytes("text", org, [f"{org}", "Street, City", ""]),
        installed + timedelta(days=3),
    )

    pdfs = [m["path"] for m in manifest if m["path"].endswith(".pdf")]
    docs = [m["path"] for m in manifest if m["path"].endswith((".odt", ".ods", ".docx", ".xlsx"))]
    fill = {
        "zip": zipname,
        "sevenz": f"photos-{g.digits(3)}.7z",
        "pdf": Path(pdfs[0]).name,
        "doc": f"Documents/{Path(docs[0]).name}",
        "user": username,
        "dom": dom,
    }
    history = [g.pick(SHELL_HISTORY).format(**fill) for _ in range(g.r.randrange(120, 260))]
    homefiles = out / "home"
    homefiles.mkdir(parents=True, exist_ok=True)
    (homefiles / ".bash_history").write_text("\n".join(history) + "\n")
    mime = {
        ".ods": "application/vnd.oasis.opendocument.spreadsheet",
        ".odt": "application/vnd.oasis.opendocument.text",
        ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ".pdf": "application/pdf",
        ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ".txt": "text/plain",
        ".csv": "text/csv",
        ".zip": "application/zip",
    }
    app = {".pdf": "Document Viewer", ".txt": "Mousepad", ".csv": "LibreOffice", ".zip": "Engrampa"}
    recent = sorted(manifest, key=lambda m: m["modified"], reverse=True)[:14]
    (homefiles / "recently-used.xbel").write_text(
        xbel(
            [
                (
                    f"{home}/{m['path']}",
                    mime.get(Path(m["path"]).suffix, "application/octet-stream"),
                    app.get(Path(m["path"]).suffix, "LibreOffice"),
                    datetime.fromisoformat(m["accessed"].replace("Z", "+00:00")),
                )
                for m in recent
            ]
        )
    )
    (homefiles / "gtk-bookmarks").write_text(
        f"file://{home}/Documents Documents\nfile://{home}/Documents/Finance Finance\nsftp://fs01.{dom}/shared shared on fs01\n"
    )
    (homefiles / "known_hosts").write_text(
        f"fs01.{dom} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{g.alnum(43)}\n"
    )

    pool = [(u, t, w, ty) for u, t, w, ty in LINUX_SITES] + [
        (u.format(dom=dom), t.format(short=short), 18, 3) for u, t in INTRANET
    ]
    weights = [p[2] for p in pool]
    visits = []
    for _ in range(g.r.randrange(450, 800)):
        url, title, _, typed = g.r.choices(pool, weights)[0]
        visits.append(
            (
                url,
                title,
                g.work_time(installed + timedelta(days=1), REFERENCE),
                g.r.random() < typed / 12,
            )
        )
    searches = []
    for term in g.r.sample(LINUX_SEARCHES, 8):
        url = "https://www.google.com/search?q=" + term.replace(" ", "+")
        visits.append((url, f"{term} - Google Search", g.work_time(installed, REFERENCE), False))
        searches.append((term, url))
    visits.sort(key=lambda v: v[2])
    downloads = [
        (
            f"{home}/{m['path']}",
            f"https://intranet.{dom}/files/{Path(m['path']).name.replace(' ', '%20')}",
            datetime.fromisoformat(m["created"].replace("Z", "+00:00")),
            (payload / m["path"]).stat().st_size,
            mime.get(Path(m["path"]).suffix, "application/octet-stream"),
        )
        for m in manifest
        if m["path"].startswith("Downloads/")
    ]
    intranet = [(u.format(dom=dom), t.format(short=short)) for u, t in INTRANET]
    marks = [(u, t, installed + timedelta(days=1)) for u, t in intranet[:3]] + [
        ("https://mail.google.com/mail/u/0/", "Gmail", installed + timedelta(days=1))
    ]
    d = out / "browser" / "chrome"
    d.mkdir(parents=True, exist_ok=True)
    chromium_history(d / "History", visits[::2], downloads, searches)
    (d / "Bookmarks").write_text(bookmarks_json(marks))
    (d / "Preferences").write_text(
        json.dumps(
            {
                "profile": {"name": first, "exit_type": "Normal"},
                "browser": {"has_seen_welcome_page": True},
                "download": {
                    "default_directory": f"{home}/Downloads",
                    "prompt_for_download": False,
                },
            }
        )
    )
    fd = out / "browser" / "firefox"
    fd.mkdir(parents=True, exist_ok=True)
    firefox_places(fd / "places.sqlite", visits[1::2])
    firefox_cookies(
        fd / "cookies.sqlite", g, sorted({u.split("/")[2] for u, _, _, _ in visits})[:20]
    )
    firefox_formhistory(fd / "formhistory.sqlite", g, persona)
    (fd / "prefs.js").write_text(
        'user_pref("browser.startup.homepage_override.mstone", "ignore");\nuser_pref("app.normandy.first_run", false);\n'
        'user_pref("datareporting.policy.dataSubmissionPolicyBypassNotification", true);\n'
        'user_pref("browser.aboutwelcome.enabled", false);\nuser_pref("trailhead.firstrun.didSeeAboutWelcome", true);\n'
        f'user_pref("browser.download.dir", "{home}/Downloads");\nuser_pref("browser.download.folderList", 2);\n'
    )
    md = out / "mail"
    md.mkdir(parents=True, exist_ok=True)
    (md / "Inbox").write_text(mbox(g, persona, g.r.randrange(18, 36)))
    persona["recent_documents"] = [m["path"] for m in recent]
    (out / "payload-manifest.json").write_text(
        json.dumps(sorted(manifest, key=lambda m: m["path"]), indent=1)
    )
    (out / "persona.json").write_text(json.dumps(persona, indent=2, sort_keys=True))
    return persona


# --- Debian ARM server (#4182) ----------------------------------------------------------------

ARM_SERVERS = [  # system product, baseboard, BIOS version, family (Ampere Altra servers)
    ("R152-P31-00", "MP32-AR1-00", "F31", "Server"),
    ("R272-P31-00", "MP32-AR2-00", "F17", "Server"),
    ("G242-P33-00", "MP32-AR1-00", "F29", "Server"),
]
ARM_ROLES = [
    ("build", "CI build runner and artifact cache"),
    ("nas", "file shares and nightly backups"),
    ("mon", "monitoring and log collection"),
]


def _tar_add(
    tar, path: str, data: bytes, mtime: datetime, uid: int = 0, gid: int = 0, mode: int = 0o644
):
    import tarfile

    info = tarfile.TarInfo(path.lstrip("/"))
    info.size, info.mtime, info.uid, info.gid, info.mode = (
        len(data),
        int(mtime.timestamp()),
        uid,
        gid,
        mode,
    )
    info.uname = info.gname = ""
    tar.addfile(info, io.BytesIO(data))


def _tar_dir(tar, path: str, mtime: datetime, uid: int = 0, gid: int = 0, mode: int = 0o755):
    import tarfile

    info = tarfile.TarInfo(path.lstrip("/"))
    info.type, info.mtime, info.uid, info.gid, info.mode = (
        tarfile.DIRTYPE,
        int(mtime.timestamp()),
        uid,
        gid,
        mode,
    )
    info.uname = info.gname = ""
    tar.addfile(info)


def build_debian_arm(seed: int, out: Path) -> dict:
    """An arm64 Debian server someone administers: an Ampere Altra box in a small
    company's rack (SMBIOS/ACPI identity for render-arm-domain.py), its admin
    account with shell history, scripts, notes and cron jobs, a web root and a
    backup log. DIR/persona.json plus DIR/rootfs.tar (numeric owners, backdated
    mtimes), unpacked over / by build-debian-arm-image.sh with virt-tar-in."""
    import tarfile

    g = Gen(seed, "debian-arm64")
    first, last = g.pick(GIVEN), g.pick(FAMILY)
    org, dom, short = g.pick(ORGS)
    role, role_text = g.pick(ARM_ROLES)
    username = f"{first[0]}{last}".lower()
    hostname = f"{short.lower()}-{role}{g.digits(2)}"
    install_age = g.r.randrange(90, 400)
    installed = REFERENCE - timedelta(days=install_age)
    model = g.pick(ARM_SERVERS)
    bios_date = REFERENCE - timedelta(days=g.r.randrange(300, 800))
    uid = 1000
    persona = {
        "seed": seed,
        "os": "debian-arm64",
        "reference_time": iso(REFERENCE),
        "user": {
            "first_name": first,
            "last_name": last,
            "display_name": f"{first} {last}",
            "username": username,
            "email": f"{first.lower()}.{last.lower()}@{dom}",
            "title": "Systems Administrator",
            "uid": uid,
        },
        "organisation": {"name": org, "domain": dom, "short": short},
        "hostname": hostname,
        "role": role_text,
        "locale": "en-US",
        "timezone": g.pick(LINUX_TIMEZONES),
        "install_age_days": install_age,
        "installed_at": iso(installed),
        "hardware": {
            "system": {
                "manufacturer": "GIGABYTE",
                "product": model[0],
                "family": model[3],
                "version": "0100",
                "serial": f"GIG{g.alnum(9)}",
                "sku": "01234567890123456789AB",
                "uuid": f"{g.hexs(8)}-{g.hexs(4)}-{g.hexs(4)}-{g.hexs(4)}-{g.hexs(12)}".lower(),
            },
            "bios": {
                "vendor": "GIGABYTE",
                "version": model[2],
                "date": bios_date.strftime("%m/%d/%Y"),
            },
            "baseboard": {
                "manufacturer": "GIGABYTE",
                "product": model[1],
                "version": "01000100",
                "serial": f"{g.alnum(14)}",
            },
            "chassis": {"manufacturer": "GIGABYTE", "type": "rack"},
            "cpu": {
                "model": "neoverse-n1",
                "manufacturer": "Ampere(R)",
                "version": "Ampere(R) Altra(R) Processor",
            },
            "disk": {
                "model": g.pick(
                    [
                        "SAMSUNG MZ7L3960HCJR-00A07",
                        "Micron_5400_MTFDDAK960TGA",
                        "INTEL SSDSC2KG960G8",
                    ]
                ),
                "serial": g.alnum(14),
                "size_gb": 480,
                "bus": "sata",
            },
            "nic_oui": "00:1a:a0",
            "nic_model": "e1000e",
            "memory_gib": 8,
            "vcpus": 4,
        },
    }
    home = f"/home/{username}"
    tar = tarfile.open(out / "rootfs.tar", "w", format=tarfile.GNU_FORMAT)

    def when(days_back_max=install_age - 2):
        return g.work_time(REFERENCE - timedelta(days=days_back_max), REFERENCE)

    for d, mode in [
        (home, 0o750),
        (f"{home}/bin", 0o755),
        (f"{home}/notes", 0o755),
        (f"{home}/.ssh", 0o700),
        (f"{home}/.config", 0o755),
        (f"{home}/projects", 0o755),
        (f"{home}/projects/infra", 0o755),
    ]:
        _tar_dir(tar, d, installed + timedelta(hours=2), uid, uid, mode)
    hosts = [
        f"{short.lower()}-{n}" for n in ("fw01", "sw-core", "nas02", "build03", "mon01", "dc01")
    ]
    history = []
    cmds = [
        "sudo apt update && sudo apt upgrade",
        "df -h",
        "free -m",
        "uptime",
        "journalctl -u nginx --since today",
        "sudo systemctl status cron",
        "htop",
        "ls -la /srv/backup",
        "tail -n 100 /var/log/syslog",
        "ip a",
        "git -C ~/projects/infra pull",
        "vim ~/notes/todo.md",
        "sudo du -sh /var/lib/* | sort -h | tail",
        "rsync -avh --delete /srv/www/ backup@{h}:/srv/mirror/www/",
        "ping -c 3 {h}",
        "ssh {h}",
        "sudo tail -f /var/log/nginx/access.log",
        "~/bin/rotate-logs.sh",
        "crontab -l",
        "sudo smartctl -a /dev/sda",
        "systemctl list-timers",
        "lscpu",
        "sudo apt autoremove",
        "cat /proc/loadavg",
        "docker ps 2>/dev/null || true",
        "python3 ~/projects/infra/check_certs.py",
        "openssl s_client -connect intranet.{dom}:443 </dev/null | head",
    ]
    for _ in range(g.r.randrange(350, 600)):
        history.append(g.pick(cmds).replace("{h}", g.pick(hosts)).replace("{dom}", dom))
    _tar_add(
        tar,
        f"{home}/.bash_history",
        ("\n".join(history) + "\n").encode(),
        REFERENCE - timedelta(hours=g.r.randrange(2, 30)),
        uid,
        uid,
        0o600,
    )
    _tar_add(
        tar,
        f"{home}/.gitconfig",
        f"[user]\n\tname = {first} {last}\n\temail = {first.lower()}.{last.lower()}@{dom}\n[pull]\n\trebase = true\n".encode(),
        installed + timedelta(days=1),
        uid,
        uid,
    )
    known = "".join(
        f"{h},10.{g.r.randrange(10, 60)}.{g.r.randrange(0, 9)}.{g.r.randrange(2, 250)} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{g.alnum(43)}\n"
        for h in hosts
    )
    _tar_add(tar, f"{home}/.ssh/known_hosts", known.encode(), when(), uid, uid, 0o600)
    _tar_add(
        tar,
        f"{home}/bin/rotate-logs.sh",
        b"#!/bin/sh\n# keep 30 days of app logs\nfind /srv/www/logs -name '*.log' -mtime +30 -delete\n",
        when(),
        uid,
        uid,
        0o755,
    )
    _tar_add(
        tar,
        f"{home}/bin/backup-www.sh",
        b"#!/bin/sh\nset -e\nstamp=$(date +%F)\ntar -czf /srv/backup/www-$stamp.tar.gz -C /srv www\nfind /srv/backup -name 'www-*.tar.gz' -mtime +14 -delete\necho \"$stamp ok\" >> /srv/backup/backup.log\n",
        when(),
        uid,
        uid,
        0o755,
    )
    todo = [
        f"- [ ] renew intranet.{dom} certificate before {(REFERENCE + timedelta(days=g.r.randrange(10, 60))).strftime('%b %d')}",
        "- [x] move nightly backup to 01:30",
        f"- [ ] ask {g.pick(GIVEN)} about the {g.pick(['UPS', 'switch firmware', 'rack PDU'])} replacement",
        "- [ ] upgrade to the next Debian point release",
        "- [x] add disk alerts to monitoring",
    ]
    _tar_add(
        tar,
        f"{home}/notes/todo.md",
        ("# todo\n\n" + "\n".join(todo) + "\n").encode(),
        when(20),
        uid,
        uid,
    )
    _tar_add(
        tar,
        f"{home}/notes/{role}-runbook.md",
        f"# {hostname} runbook\n\nRole: {role_text}.\nOwner: {first} {last} ({org}).\nPatch window: Sunday 06:00.\n".encode(),
        installed + timedelta(days=3),
        uid,
        uid,
    )
    _tar_add(
        tar,
        f"{home}/projects/infra/check_certs.py",
        b"#!/usr/bin/env python3\nimport ssl, socket, sys\nfor host in sys.argv[1:]:\n    print(host, ssl.get_server_certificate((host, 443))[:40])\n",
        when(),
        uid,
        uid,
        0o755,
    )
    _tar_add(
        tar,
        f"{home}/projects/infra/README.md",
        f"Ansible-free notes for the {short} rack.\n".encode(),
        when(),
        uid,
        uid,
    )
    cron = f"# m h dom mon dow command\n30 1 * * * /home/{username}/bin/backup-www.sh\n15 4 * * 0 /home/{username}/bin/rotate-logs.sh\n"
    # group "crontab" has no fixed gid; the realism boot sets it (realism-boot-arm.sh)
    _tar_add(
        tar,
        f"/var/spool/cron/crontabs/{username}",
        cron.encode(),
        installed + timedelta(days=4),
        uid,
        0,
        0o600,
    )
    _tar_dir(tar, "/srv/www", installed + timedelta(days=2))
    _tar_dir(tar, "/srv/www/logs", installed + timedelta(days=2))
    _tar_dir(tar, "/srv/backup", installed + timedelta(days=2))
    _tar_add(
        tar,
        "/srv/www/index.html",
        f"<!doctype html><title>{short} {role}</title><h1>{org}</h1><p>{role_text}</p>\n".encode(),
        installed + timedelta(days=2),
    )
    log, day = [], installed + timedelta(days=5)
    while day < REFERENCE:
        log.append(f"{day.strftime('%Y-%m-%d')} ok")
        day += timedelta(days=1)
    _tar_add(
        tar,
        "/srv/backup/backup.log",
        ("\n".join(log) + "\n").encode(),
        REFERENCE - timedelta(hours=15),
    )
    _tar_add(
        tar,
        "/etc/motd",
        f"\n{hostname}: {role_text}\nAdmin: {first} {last} <{first.lower()}.{last.lower()}@{dom}>\n\n".encode(),
        installed + timedelta(days=1),
    )
    tar.close()
    (out / "persona.json").write_text(json.dumps(persona, indent=2), encoding="utf-8")
    return persona


# --- Android 14 phone (#4182) ------------------------------------------------------------------


def png_bytes(width: int, height: int, seed: int) -> bytes:
    """A small screenshot-like PNG (flat bands of colour), stdlib only."""
    import struct
    import zlib

    r = random.Random(seed)
    bands = [
        (r.randrange(40, 250), r.randrange(40, 250), r.randrange(40, 250))
        for _ in range(r.randrange(3, 7))
    ]
    rows = []
    for y in range(height):
        c = bands[min(len(bands) - 1, y * len(bands) // height)]
        rows.append(b"\0" + bytes(c) * width)

    def chunk(kind, data):
        return (
            struct.pack(">I", len(data))
            + kind
            + data
            + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
        )

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(b"".join(rows), 9))
        + chunk(b"IEND", b"")
    )


def build_android(seed: int, out: Path) -> dict:
    """An Android 14 phone someone has used for months: owner and device name,
    contacts, SMS threads, a call log, calendar events, saved Wi-Fi networks,
    screenshots and downloads. DIR/persona.json (applied over adb by
    linux-android/build-android-image.sh) plus DIR/media/ (pushed to /sdcard)."""
    g = Gen(seed, "android14")
    first, last = g.pick(GIVEN), g.pick(FAMILY)
    org, dom, short = g.pick(ORGS)
    install_age = g.r.randrange(60, 300)
    installed = REFERENCE - timedelta(days=install_age)
    area = g.pick(["212", "312", "415", "617", "206", "303", "512", "646"])

    def phone():
        return f"+1{g.pick(['212', '312', '415', '617', '206', '303', '512', '646', area, area])}{g.digits(7)}"

    contacts, seen = [], set()
    for _ in range(g.r.randrange(30, 60)):
        cf, cl = g.pick(GIVEN), g.pick(FAMILY)
        if (cf, cl) in seen or (cf, cl) == (first, last):
            continue
        seen.add((cf, cl))
        email = (
            f"{cf.lower()}.{cl.lower()}@{g.pick([dom, 'mail.example', 'inbox.example'])}"
            if g.r.random() < 0.6
            else ""
        )
        contacts.append({"name": f"{cf} {cl}", "phone": phone(), "email": email})
    for label in ["Mom", "Dentist", f"{short} Front Desk", "Pizza Palace", "Car Service", "Dad"]:
        contacts.append({"name": label, "phone": phone(), "email": ""})
    texts = [
        "Running 10 min late",
        "Can you send me the file?",
        "Sounds good!",
        "Call me when you can",
        "Lunch tomorrow?",
        "Thanks!",
        "Got it",
        "Are we still on for Friday?",
        "Happy birthday!!",
        "Meeting moved to 3",
        "On my way",
        "Did you see the email from finance?",
        "ok",
        "See you there",
        "Your appointment is confirmed for Tue 10:30. Reply C to confirm.",
        "Your verification code is " + g.digits(6),
    ]
    sms = []
    for c in g.r.sample(contacts, min(14, len(contacts))):
        when = g.work_time(installed, REFERENCE)
        for _ in range(g.r.randrange(2, 9)):
            sms.append(
                {
                    "address": c["phone"],
                    "body": g.pick(texts),
                    "date": iso(when),
                    "type": g.pick(["inbox", "inbox", "sent"]),
                }
            )
            when = min(when + timedelta(minutes=g.r.randrange(1, 300)), REFERENCE)
    calls = []
    for _ in range(g.r.randrange(80, 180)):
        c = g.pick(contacts)
        calls.append(
            {
                "number": c["phone"],
                "name": c["name"],
                "date": iso(g.work_time(installed, REFERENCE)),
                "duration": g.r.randrange(0, 900),
                "type": g.pick(["incoming", "outgoing", "outgoing", "missed"]),
            }
        )
    events = []
    for _ in range(g.r.randrange(15, 30)):
        start = g.work_time(REFERENCE - timedelta(days=40), REFERENCE + timedelta(days=30))
        events.append(
            {
                "title": g.pick(
                    [
                        "Team sync",
                        "Dentist",
                        "1:1",
                        "Quarterly review",
                        "Gym",
                        "Pick up kids",
                        "Vendor call",
                        "Flight to Denver",
                        "Birthday dinner",
                        "Budget deadline",
                    ]
                ),
                "start": iso(start),
                "minutes": g.pick([30, 30, 60, 60, 90]),
            }
        )
    model = g.pick([("Pixel 7", "panther"), ("Pixel 7a", "lynx"), ("Pixel 8", "shiba")])
    persona = {
        "seed": seed,
        "os": "android14",
        "reference_time": iso(REFERENCE),
        "user": {
            "first_name": first,
            "last_name": last,
            "display_name": f"{first} {last}",
            "username": f"{first.lower()}.{last.lower()}",
            "email": f"{first.lower()}.{last.lower()}@{dom}",
            "uid": 10000,
        },
        "organisation": {"name": org, "domain": dom, "short": short},
        "hostname": f"{first}'s {model[0]}",
        "device_name": f"{first}'s {model[0]}",
        "model_label": model[0],
        "locale": "en-US",
        "timezone": g.pick(LINUX_TIMEZONES),
        "install_age_days": install_age,
        "installed_at": iso(installed),
        "wifi_ssids": [
            s.replace("{org}", short).replace("{n}", g.digits(2)).replace("{hex}", g.hexs(4))
            for s in g.r.sample(SSIDS, 4)
        ],
        "contacts": contacts,
        "sms": sorted(sms, key=lambda m: m["date"]),
        "calls": sorted(calls, key=lambda c: c["date"]),
        "calendar": sorted(events, key=lambda e: e["start"]),
        "hardware": {
            "display": "1080x2400",
            "density": 420,
            "memory_gib": 6,
            "vcpus": 4,
            "data_gb": 32,
        },
    }
    media = out / "media"
    manifest = []
    for i in range(g.r.randrange(8, 16)):
        when = g.work_time(installed, REFERENCE)
        name = f"Pictures/Screenshots/Screenshot_{when.strftime('%Y%m%d-%H%M%S')}.png"
        (media / name).parent.mkdir(parents=True, exist_ok=True)
        (media / name).write_bytes(png_bytes(270, 600, seed * 100 + i))
        manifest.append({"path": name, "modified": iso(when)})
    for title in ["Boarding pass", "Lease renewal", "Benefits summary 2027", "Receipt"]:
        when = g.work_time(installed, REFERENCE)
        name = f"Download/{title}.pdf"
        (media / name).parent.mkdir(parents=True, exist_ok=True)
        (media / name).write_bytes(
            pdf_bytes([title, f"{first} {last}", org, when.strftime("%B %d, %Y")])
        )
        manifest.append({"path": name, "modified": iso(when)})
    persona["media"] = manifest
    (out / "persona.json").write_text(json.dumps(persona, indent=2), encoding="utf-8")
    return persona


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument(
        "--os",
        required=True,
        choices=("win11", "win10", "server2025", "ubuntu", "debian-arm64", "android14"),
    )
    parser.add_argument("--out", required=True)
    parser.add_argument(
        "--reference",
        default="",
        help="ubuntu only: the persona's 'now' (UTC ISO); the build passes yesterday",
    )
    args = parser.parse_args(argv)
    if args.reference:
        if args.os not in ("ubuntu", "debian-arm64", "android14"):
            parser.error("--reference applies to --os ubuntu, debian-arm64 and android14")
        global REFERENCE
        REFERENCE = (
            datetime.fromisoformat(args.reference.replace("Z", "+00:00"))
            .astimezone(UTC)
            .replace(minute=0, second=0, microsecond=0)
        )
    out = Path(args.out)
    if out.exists() and any(out.iterdir()):
        parser.error(f"{out} is not empty")
    out.mkdir(parents=True, exist_ok=True)
    if args.os == "ubuntu":
        persona = build_ubuntu(args.seed, out)
    elif args.os == "debian-arm64":
        persona = build_debian_arm(args.seed, out)
    elif args.os == "android14":
        persona = build_android(args.seed, out)
    else:
        persona = build(args.seed, args.os, out)
    blob = json.dumps(persona).lower()
    bad = [w for w in FORBIDDEN if w in blob]
    if bad:
        raise SystemExit(f"generated persona contains forbidden strings: {bad}")
    print(
        json.dumps(
            {
                "hostname": persona["hostname"],
                "username": persona["user"]["username"],
                "out": str(out),
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
