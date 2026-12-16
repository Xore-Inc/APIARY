//! A run's reports and exports, built here from its stored record
//! (APIARY#4560): the text report, the JSON summary, the IOC list (JSON and
//! CSV), a STIX 2.1 bundle and a MISP event. The run archive
//! (`run_zip`) carries them under `report/`.
//!
//! Every output is a pure function of the record: its ids are UUID v5 of
//! the run's key and the generator version, and its times are the run's own,
//! so the same record always gives the same bytes. The STIX bundle and the
//! MISP event are validated against the OASIS STIX 2.1 validator and PyMISP's
//! strict event schema in CI (`scripts/validate-run-exports.py`) on the golden
//! files in `src/run_exports_golden/`, which a test here keeps equal to what
//! this code renders.

use std::collections::BTreeSet;
use std::net::IpAddr;

use chrono::{DateTime, NaiveDateTime, SecondsFormat, Utc};
use serde_json::{json, Value};
use sha1::{Digest, Sha1};

use crate::run_viewer::{list, text};

/// Names the code that rendered an export; part of every id it mints.
pub const GENERATOR: &str = "apiary-backend run-exports 1";

/// The UUID v5 namespace of every id these exports mint.
const NAMESPACE: [u8; 16] = [
    0x6f, 0x1e, 0x0c, 0x2a, 0x6b, 0x1d, 0x4b, 0x7e, 0x9a, 0x51, 0x3c, 0x0f, 0x8d, 0x2e, 0x7a, 0x44,
];

/// The APIARY identity every STIX object is created by: one id and one time
/// for every bundle.
const IDENTITY_CREATED: &str = "2026-12-13T00:00:00.000Z";

/// When a record carries no time at all, so the outputs stay reproducible.
const NO_TIME: &str = "1970-01-01T00:00:00.000Z";

/// One file of the exports.
pub struct ExportFile {
    pub path: &'static str,
    pub bytes: Vec<u8>,
    pub what: &'static str,
}

/// Every export of a run, `kind` and `id` as for the run archive: `sandbox`
/// and its record, or `cape` and CAPE's stored analysis.
pub fn build(kind: &str, id: &str, record: &Value) -> Vec<ExportFile> {
    let facts = if kind == "cape" { cape_facts(id, record) } else { sandbox_facts(id, record) };
    let pretty = |v: Value| format!("{}\n", serde_json::to_string_pretty(&v).unwrap_or_default()).into_bytes();
    vec![
        ExportFile { path: "report/report.txt", bytes: text_report(&facts).into_bytes(), what: "the text report" },
        ExportFile { path: "report/summary.json", bytes: pretty(summary(&facts)), what: "the JSON summary" },
        ExportFile { path: "report/iocs.json", bytes: pretty(iocs_json(&facts)), what: "the indicators of compromise, JSON" },
        ExportFile { path: "report/iocs.csv", bytes: iocs_csv(&facts).into_bytes(), what: "the indicators of compromise, CSV" },
        ExportFile { path: "report/stix-2.1.json", bytes: pretty(stix_bundle(&facts)), what: "a STIX 2.1 bundle" },
        ExportFile { path: "report/misp-event.json", bytes: pretty(misp_event(&facts)), what: "a MISP event" },
    ]
}

// ---------------------------------------------------------------------------
// What a record says.

#[derive(Default)]
struct Facts {
    kind: String,
    id: String,
    name: String,
    sha256: String,
    sha1: String,
    md5: String,
    file_type: String,
    platform: String,
    /// malicious, suspicious, clean or unknown.
    verdict: String,
    verdict_label: String,
    score: String,
    started: String,
    ended: String,
    techniques: Vec<String>,
    signatures: Vec<Signature>,
    iocs: Vec<Ioc>,
}

struct Signature {
    name: String,
    description: String,
    severity: i64,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum IocKind {
    Sha256,
    Sha1,
    Md5,
    Ipv4,
    Ipv6,
    Domain,
    Url,
    Mutex,
    RegistryKey,
    FilePath,
}

impl IocKind {
    fn name(self) -> &'static str {
        match self {
            IocKind::Sha256 => "sha256",
            IocKind::Sha1 => "sha1",
            IocKind::Md5 => "md5",
            IocKind::Ipv4 => "ipv4",
            IocKind::Ipv6 => "ipv6",
            IocKind::Domain => "domain",
            IocKind::Url => "url",
            IocKind::Mutex => "mutex",
            IocKind::RegistryKey => "registry-key",
            IocKind::FilePath => "file-path",
        }
    }
}

struct Ioc {
    kind: IocKind,
    value: String,
    /// Where the record saw it: sample, target, contacted, resolved,
    /// requested, dropped, written, created or static (named by the static
    /// analysis only, never seen at run time).
    context: &'static str,
}

impl Ioc {
    fn observed(&self) -> bool {
        self.context != "static"
    }
}

/// Collects IOCs, each (kind, value) once, the first context kept.
#[derive(Default)]
struct IocSet {
    seen: BTreeSet<(IocKind, String)>,
    list: Vec<Ioc>,
}

impl IocSet {
    fn add(&mut self, kind: IocKind, value: &str, context: &'static str) {
        let value = value.trim();
        let value = match kind {
            IocKind::Sha256 | IocKind::Sha1 | IocKind::Md5 => {
                let want = match kind {
                    IocKind::Sha256 => 64,
                    IocKind::Sha1 => 40,
                    _ => 32,
                };
                if value.len() != want || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return;
                }
                value.to_ascii_lowercase()
            }
            IocKind::Domain => {
                let d = value.trim_end_matches('.').to_ascii_lowercase();
                let ok = d.contains('.')
                    && d.len() <= 253
                    && d.parse::<IpAddr>().is_err()
                    && d.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
                if !ok {
                    return;
                }
                d
            }
            IocKind::Ipv4 | IocKind::Ipv6 => match value.parse::<IpAddr>() {
                Ok(ip) if public(ip) => {
                    let kind = if ip.is_ipv4() { IocKind::Ipv4 } else { IocKind::Ipv6 };
                    return self.push(kind, ip.to_string(), context);
                }
                _ => return,
            },
            _ => {
                if value.is_empty() || value.len() > 2048 || value.chars().any(char::is_control) {
                    return;
                }
                value.to_string()
            }
        };
        self.push(kind, value, context);
    }

    fn push(&mut self, kind: IocKind, value: String, context: &'static str) {
        if self.seen.insert((kind, value.clone())) {
            self.list.push(Ioc { kind, value, context });
        }
    }

    fn add_all(&mut self, kind: IocKind, values: &[Value], context: &'static str) {
        for v in values {
            if let Some(s) = v.as_str() {
                self.add(kind, s, context);
            }
        }
    }

    fn done(mut self) -> Vec<Ioc> {
        self.list.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.value.cmp(&b.value)));
        self.list
    }
}

/// An address someone else could act on: not private, loopback, link-local,
/// multicast, broadcast or the sandbox's own 198.18.0.0/15 gateway range.
fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || a == 0
                || (a == 100 && (64..128).contains(&b))
                || (a == 198 && (b == 18 || b == 19)))
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            !(v6.is_loopback() || v6.is_multicast() || v6.is_unspecified() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80)
        }
    }
}

/// A record's time as STIX wants it (UTC, milliseconds), or "".
fn iso(raw: &str) -> String {
    let raw = raw.trim();
    let parsed = DateTime::parse_from_rfc3339(raw)
        .map(|t| t.with_timezone(&Utc))
        .ok()
        .or_else(|| DateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S%.f%z").map(|t| t.with_timezone(&Utc)).ok())
        .or_else(|| NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S%.f").map(|t| t.and_utc()).ok());
    parsed.map(|t| t.to_rfc3339_opts(SecondsFormat::Millis, true)).unwrap_or_default()
}

fn first<'a>(values: &[&'a str]) -> &'a str {
    values.iter().copied().find(|v| !v.trim().is_empty()).unwrap_or("")
}

fn sandbox_facts(id: &str, record: &Value) -> Facts {
    let s = &record["sandbox"];
    let hashes = &s["hashes"];
    let sha256 = first(&[text(hashes, "sha256"), text(s, "sha256"), text(&record["file"]["hash"], "sha256")]).to_ascii_lowercase();
    let target_url = first(&[text(&s["target"], "url"), text(&record["target"], "url")]);
    let verdict = crate::run_viewer::verdict(s, true);
    let mut iocs = IocSet::default();
    if target_url.is_empty() {
        iocs.add(IocKind::Sha256, &sha256, "sample");
        iocs.add(IocKind::Sha1, text(hashes, "sha1"), "sample");
        iocs.add(IocKind::Md5, text(hashes, "md5"), "sample");
    } else {
        iocs.add(IocKind::Url, target_url, "target");
    }
    let found = &s["iocs"];
    iocs.add_all(IocKind::Ipv4, list(found, "confirmed_remote_ips"), "contacted");
    iocs.add_all(IocKind::Ipv4, list(found, "remote_ips"), "contacted");
    iocs.add_all(IocKind::Domain, list(found, "dns_domains"), "resolved");
    iocs.add_all(IocKind::Url, list(found, "download_urls"), "requested");
    iocs.add_all(IocKind::Ipv4, list(found, "static_remote_ips"), "static");
    iocs.add_all(IocKind::Domain, list(found, "static_dns_domains"), "static");
    iocs.add_all(IocKind::Url, list(found, "static_download_urls"), "static");
    for f in list(s, "files_written") {
        iocs.add(IocKind::FilePath, text(f, "path"), "written");
    }
    Facts {
        kind: "sandbox".into(),
        id: id.into(),
        name: first(&[target_url, text(s, "capture_name"), text(&record["file"], "name"), &sha256]).into(),
        sha1: text(hashes, "sha1").to_ascii_lowercase(),
        md5: text(hashes, "md5").to_ascii_lowercase(),
        sha256,
        file_type: text(s, "file_type").into(),
        platform: text(s, "platform").into(),
        verdict: text(&verdict, "level").into(),
        verdict_label: text(&verdict, "label").into(),
        score: text(&verdict, "score").into(),
        started: iso(first(&[text(s, "payload_started_at"), text(s, "started_at")])),
        ended: iso(text(s, "completed_at")),
        techniques: crate::run_viewer::techniques(s),
        signatures: list(&s["ids"], "signatures")
            .iter()
            .map(|g| Signature {
                name: text(g, "signature").into(),
                description: text(g, "category").into(),
                severity: g["severity"].as_i64().unwrap_or(0),
            })
            .filter(|g| !g.name.is_empty())
            .collect(),
        iocs: iocs.done(),
    }
}

fn cape_facts(id: &str, record: &Value) -> Facts {
    let c = &record["cape"];
    let r = &c["report"];
    let file = &r["target"]["file"];
    let sha256 = first(&[text(file, "sha256"), text(c, "sha256"), id]).to_ascii_lowercase();
    let target_url = if text(&r["target"], "category") == "url" { text(&r["target"], "url") } else { "" };
    let status = text(r, "malstatus").to_ascii_lowercase();
    let (verdict, label) = match status.as_str() {
        "malicious" => ("malicious", "Malicious activity"),
        "suspicious" => ("suspicious", "Suspicious activity"),
        "clean" | "benign" => ("clean", "No threats detected"),
        _ => ("unknown", "No verdict"),
    };
    let score = r["malscore"].as_f64().or_else(|| c["score"].as_f64());
    let net = &r["network"];
    let mut iocs = IocSet::default();
    if target_url.is_empty() {
        iocs.add(IocKind::Sha256, &sha256, "sample");
        iocs.add(IocKind::Sha1, text(file, "sha1"), "sample");
        iocs.add(IocKind::Md5, text(file, "md5"), "sample");
    } else {
        iocs.add(IocKind::Url, target_url, "target");
    }
    for host in list(net, "hosts") {
        iocs.add(IocKind::Ipv4, host.as_str().unwrap_or_else(|| text(host, "ip")), "contacted");
    }
    for flow in list(net, "tcp").iter().chain(list(net, "udp")) {
        iocs.add(IocKind::Ipv4, text(flow, "dst"), "contacted");
    }
    for d in list(net, "domains") {
        iocs.add(IocKind::Domain, text(d, "domain"), "resolved");
    }
    for d in list(net, "dns") {
        iocs.add(IocKind::Domain, text(d, "request"), "resolved");
    }
    for h in list(net, "http") {
        iocs.add(IocKind::Url, text(h, "uri"), "requested");
    }
    for d in list(r, "dropped") {
        iocs.add(IocKind::Sha256, text(d, "sha256"), "dropped");
        for p in list(d, "guest_paths") {
            iocs.add(IocKind::FilePath, p.as_str().unwrap_or(""), "dropped");
        }
    }
    let behaviour = &r["behavior"]["summary"];
    iocs.add_all(IocKind::Mutex, list(behaviour, "mutexes"), "created");
    iocs.add_all(IocKind::RegistryKey, list(behaviour, "write_keys"), "written");
    let mut techniques = BTreeSet::new();
    for t in list(r, "ttps") {
        for id in list(t, "ttps") {
            if let Some(id) = id.as_str().filter(|s| !s.is_empty()) {
                techniques.insert(id.to_string());
            }
        }
    }
    Facts {
        kind: "cape".into(),
        id: id.into(),
        name: first(&[target_url, text(file, "name"), &sha256]).into(),
        sha1: text(file, "sha1").to_ascii_lowercase(),
        md5: text(file, "md5").to_ascii_lowercase(),
        sha256,
        file_type: text(file, "type").into(),
        platform: text(&r["info"]["machine"], "platform").into(),
        verdict: verdict.into(),
        verdict_label: label.into(),
        score: score.map(|s| format!("Score {s:.1} / 10")).unwrap_or_default(),
        started: iso(first(&[text(&r["info"], "started"), text(c, "started_at")])),
        ended: iso(first(&[text(&r["info"], "ended"), text(c, "completed_at")])),
        techniques: techniques.into_iter().collect(),
        signatures: list(r, "signatures")
            .iter()
            .map(|g| Signature {
                name: text(g, "name").into(),
                description: text(g, "description").into(),
                severity: g["severity"].as_i64().unwrap_or(0),
            })
            .filter(|g| !g.name.is_empty())
            .collect(),
        iocs: iocs.done(),
    }
}

// ---------------------------------------------------------------------------
// Ids.

/// RFC 4122 UUID v5 (SHA-1, name-based) in `namespace`.
fn uuid_v5(namespace: &[u8; 16], name: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(namespace);
    hasher.update(name.as_bytes());
    let digest = hasher.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

impl Facts {
    /// A stable id for `what` of this run, under this generator.
    fn uuid(&self, what: &str) -> String {
        uuid_v5(&NAMESPACE, &format!("{}:{}:{GENERATOR}:{what}", self.kind, self.id))
    }

    /// The time every export is stamped with: when the run ended (or started).
    fn time(&self) -> &str {
        first(&[&self.ended, &self.started, NO_TIME])
    }

    fn engine(&self) -> &'static str {
        if self.kind == "cape" { "CAPE sandbox" } else { "APIARY sandbox" }
    }
}

// ---------------------------------------------------------------------------
// The outputs.

fn summary(f: &Facts) -> Value {
    let mut counts = serde_json::Map::new();
    for ioc in &f.iocs {
        let n = counts.entry(ioc.kind.name()).or_insert(json!(0));
        *n = json!(n.as_u64().unwrap_or(0) + 1);
    }
    json!({
        "schema": "apiary.run-summary/1",
        "id": f.uuid("summary"),
        "generator": GENERATOR,
        "run": {"kind": f.kind, "id": f.id, "engine": f.engine()},
        "sample": {"name": f.name, "sha256": f.sha256, "sha1": f.sha1, "md5": f.md5, "type": f.file_type},
        "platform": f.platform,
        "started": f.started,
        "ended": f.ended,
        "verdict": {"level": f.verdict, "label": f.verdict_label, "score": f.score},
        "techniques": f.techniques,
        "signatures": f.signatures.iter().map(|s| json!({"name": s.name, "description": s.description, "severity": s.severity})).collect::<Vec<_>>(),
        "ioc_counts": counts,
    })
}

fn iocs_json(f: &Facts) -> Value {
    json!({
        "schema": "apiary.run-iocs/1",
        "id": f.uuid("iocs"),
        "generator": GENERATOR,
        "run": {"kind": f.kind, "id": f.id},
        "iocs": f.iocs.iter().map(|i| json!({"type": i.kind.name(), "value": i.value, "context": i.context})).collect::<Vec<_>>(),
    })
}

/// One CSV field: quoted when it needs to be, and never read as a formula
/// by a spreadsheet (a leading `=`, `+`, `-`, `@`, tab or CR gets a `'`).
fn csv_field(value: &str) -> String {
    let value = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{value}") } else { value.to_string() };
    if value.contains([',', '"', '\n', '\r']) || value.starts_with('\'') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value
    }
}

fn iocs_csv(f: &Facts) -> String {
    let mut out = String::from("type,value,context\n");
    for i in &f.iocs {
        out += &format!("{},{},{}\n", i.kind.name(), csv_field(&i.value), i.context);
    }
    out
}

fn text_report(f: &Facts) -> String {
    let mut out = String::new();
    let line = |out: &mut String, label: &str, value: &str| {
        if !value.is_empty() {
            *out += &format!("{label:<12}{value}\n");
        }
    };
    out += &format!("APIARY run report: {}\n", f.name);
    out += &format!("{}\n\n", "=".repeat(19 + f.name.chars().count()));
    line(&mut out, "Run", &format!("{} {}", f.kind, f.id));
    line(&mut out, "Engine", f.engine());
    line(&mut out, "Verdict", &[f.verdict_label.as_str(), f.score.as_str()].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(", "));
    line(&mut out, "Platform", &f.platform);
    line(&mut out, "File type", &f.file_type);
    line(&mut out, "SHA-256", &f.sha256);
    line(&mut out, "SHA-1", &f.sha1);
    line(&mut out, "MD5", &f.md5);
    line(&mut out, "Started", &f.started);
    line(&mut out, "Ended", &f.ended);
    out += &format!("\nATT&CK techniques ({})\n", f.techniques.len());
    for t in &f.techniques {
        out += &format!("  {t}\n");
    }
    out += &format!("\nSignatures ({})\n", f.signatures.len());
    for s in &f.signatures {
        let detail = if s.description.is_empty() { String::new() } else { format!(": {}", s.description) };
        out += &format!("  [severity {}] {}{detail}\n", s.severity, s.name);
    }
    out += &format!("\nIndicators of compromise ({})\n", f.iocs.len());
    for i in &f.iocs {
        out += &format!("  {:<13}{:<10}{}\n", i.kind.name(), i.context, i.value);
    }
    out += &format!("\nGenerated by {GENERATOR}; id {}.\n", f.uuid("report"));
    out
}

/// What an IOC's context means, in words.
fn context_text(context: &str) -> &'static str {
    match context {
        "sample" => "the submitted sample",
        "target" => "the submitted URL",
        "contacted" => "an address the run contacted",
        "resolved" => "a name the run resolved",
        "requested" => "a URL the run requested",
        "dropped" => "a file the run dropped",
        "written" => "a file the run wrote",
        "created" => "created during the run",
        "static" => "named by the static analysis only, not seen at run time",
        _ => "seen in the run",
    }
}

/// A string inside a STIX pattern literal.
fn stix_quote(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\'', "\\'")
}

fn stix_pattern(ioc: &Ioc) -> Option<String> {
    let v = stix_quote(&ioc.value);
    Some(match ioc.kind {
        IocKind::Sha256 => format!("[file:hashes.'SHA-256' = '{v}']"),
        IocKind::Sha1 => format!("[file:hashes.'SHA-1' = '{v}']"),
        IocKind::Md5 => format!("[file:hashes.MD5 = '{v}']"),
        IocKind::Ipv4 => format!("[ipv4-addr:value = '{v}']"),
        IocKind::Ipv6 => format!("[ipv6-addr:value = '{v}']"),
        IocKind::Domain => format!("[domain-name:value = '{v}']"),
        IocKind::Url => format!("[url:value = '{v}']"),
        IocKind::Mutex => format!("[mutex:name = '{v}']"),
        IocKind::RegistryKey => format!("[windows-registry-key:key = '{v}']"),
        IocKind::FilePath => return None,
    })
}

fn stix_bundle(f: &Facts) -> Value {
    let time = f.time().to_string();
    let identity = format!("identity--{}", uuid_v5(&NAMESPACE, "identity:APIARY"));
    let indicator_types = match f.verdict.as_str() {
        "malicious" => vec!["malicious-activity"],
        "suspicious" => vec!["anomalous-activity"],
        _ => vec!["unknown"],
    };
    let mut objects = vec![json!({
        "type": "identity",
        "spec_version": "2.1",
        "id": identity,
        "created": IDENTITY_CREATED,
        "modified": IDENTITY_CREATED,
        "name": "APIARY",
        "identity_class": "system",
    })];
    let mut analysis = json!({
        "type": "malware-analysis",
        "spec_version": "2.1",
        "id": format!("malware-analysis--{}", f.uuid("malware-analysis")),
        "created": time,
        "modified": time,
        "created_by_ref": identity,
        "product": if f.kind == "cape" { "cape" } else { "apiary-sandbox" },
        "result": match f.verdict.as_str() { "malicious" => "malicious", "suspicious" => "suspicious", "clean" => "benign", _ => "unknown" },
    });
    if !f.started.is_empty() {
        analysis["analysis_started"] = json!(f.started);
    }
    if !f.ended.is_empty() {
        analysis["analysis_ended"] = json!(f.ended);
    }
    objects.push(analysis);
    for t in &f.techniques {
        let path = t.replace('.', "/");
        objects.push(json!({
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": format!("attack-pattern--{}", uuid_v5(&NAMESPACE, &format!("attack-pattern:{t}"))),
            "created": time,
            "modified": time,
            "created_by_ref": identity,
            "name": t,
            "external_references": [{"source_name": "mitre-attack", "external_id": t, "url": format!("https://attack.mitre.org/techniques/{path}/")}],
        }));
    }
    for ioc in &f.iocs {
        let Some(pattern) = stix_pattern(ioc) else { continue };
        objects.push(json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": format!("indicator--{}", f.uuid(&format!("indicator:{}:{}", ioc.kind.name(), ioc.value))),
            "created": time,
            "modified": time,
            "created_by_ref": identity,
            "name": format!("{} {} ({})", ioc.kind.name(), ioc.value, ioc.context),
            "description": format!("{} of {} by the {}: {}.", ioc.kind.name(), f.name, f.engine(), context_text(ioc.context)),
            "indicator_types": if ioc.observed() { indicator_types.clone() } else { vec!["unknown"] },
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": time,
        }));
    }
    let refs: Vec<Value> = objects.iter().map(|o| o["id"].clone()).collect();
    objects.push(json!({
        "type": "report",
        "spec_version": "2.1",
        "id": format!("report--{}", f.uuid("report")),
        "created": time,
        "modified": time,
        "created_by_ref": identity,
        "name": format!("{} run: {}", f.engine(), f.name),
        "description": format!("{} of {}. {}{}", f.engine(), f.name, f.verdict_label, if f.score.is_empty() { String::new() } else { format!(", {}", f.score) }),
        "report_types": ["threat-report"],
        "published": time,
        "object_refs": refs,
    }));
    json!({"type": "bundle", "id": format!("bundle--{}", f.uuid("bundle")), "objects": objects})
}

fn misp_event(f: &Facts) -> Value {
    let time = f.time();
    let stamp = DateTime::parse_from_rfc3339(time).map(|t| t.timestamp()).unwrap_or(0).to_string();
    let date = time.get(..10).unwrap_or("1970-01-01");
    let threat_level = match f.verdict.as_str() {
        "malicious" => "1",
        "suspicious" => "2",
        "clean" => "3",
        _ => "4",
    };
    let attributes: Vec<Value> = f
        .iocs
        .iter()
        .map(|i| {
            let (kind, category) = match (i.kind, i.context) {
                (IocKind::Sha256, "dropped") => ("sha256", "Artifacts dropped"),
                (IocKind::Sha256, _) => ("sha256", "Payload delivery"),
                (IocKind::Sha1, _) => ("sha1", "Payload delivery"),
                (IocKind::Md5, _) => ("md5", "Payload delivery"),
                (IocKind::Ipv4 | IocKind::Ipv6, _) => ("ip-dst", "Network activity"),
                (IocKind::Domain, _) => ("domain", "Network activity"),
                (IocKind::Url, _) => ("url", "Network activity"),
                (IocKind::Mutex, _) => ("mutex", "Artifacts dropped"),
                (IocKind::RegistryKey, _) => ("regkey", "Persistence mechanism"),
                (IocKind::FilePath, _) => ("filename", "Artifacts dropped"),
            };
            json!({
                "uuid": f.uuid(&format!("misp-attribute:{}:{}", i.kind.name(), i.value)),
                "type": kind,
                "category": category,
                "value": i.value,
                "to_ids": f.verdict == "malicious" && i.observed() && i.kind != IocKind::FilePath,
                "comment": i.context,
                "timestamp": stamp,
                "distribution": "5",
                "disable_correlation": false,
            })
        })
        .collect();
    let mut tags = vec![json!({"name": "tlp:amber"})];
    tags.extend(f.techniques.iter().map(|t| json!({"name": format!("mitre-attack:{t}")})));
    json!({"Event": {
        "uuid": f.uuid("misp-event"),
        "info": format!("{} run: {} ({})", f.engine(), f.name, f.verdict_label),
        "date": date,
        "timestamp": stamp,
        "threat_level_id": threat_level,
        "analysis": "2",
        "distribution": "0",
        "published": false,
        "Attribute": attributes,
        "Tag": tags,
    }})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_candidates_do_not_become_process_claims_in_exports() {
        let mut doc = json!({"sandbox": {
            "network_summary": {"connections": [{"proto":"tcp", "dst":"203.0.113.9:443", "packets":4}]},
            "iocs": {"remote_ips":["203.0.113.9"]}
        }});
        let baseline = build("sandbox", "job", &doc);
        doc["sandbox"]["network_summary"]["events"] = json!([
            "Editor.exe tcp 203.0.113.9:443", "Reader.exe tcp 203.0.113.9:443"
        ]);
        // The archive's derived reports export observations, not endpoint owners.
        for (before, after) in baseline.iter().zip(build("sandbox", "job", &doc)) {
            assert_eq!(before.bytes, after.bytes, "{}", before.path);
        }
    }

    #[test]
    fn unscored_sandbox_exports_keep_observations_without_claiming_a_verdict() {
        let mut doc = json!({"sandbox":{"run_status":"completed","iocs":{"dns_domains":["example.org"]}}});
        let facts = sandbox_facts("job", &doc);
        assert_eq!(summary(&facts)["verdict"]["level"], "unknown");
        assert_eq!(summary(&facts)["verdict"]["score"], "no score");
        assert_eq!(summary(&facts)["run"]["engine"], "APIARY sandbox");
        let bundle = stix_bundle(&facts);
        assert!(list(&bundle, "objects").iter().any(|o| o["type"] == "malware-analysis" && o["result"] == "unknown"));
        let event = misp_event(&facts);
        assert_eq!(event["Event"]["threat_level_id"], "4");
        assert_eq!(event["Event"]["Attribute"][0]["value"], "example.org");
        assert_eq!(event["Event"]["Attribute"][0]["to_ids"], false);
        doc["sandbox"]["risk_score"] = json!(0);
        assert_eq!(summary(&sandbox_facts("job", &doc))["verdict"]["level"], "clean");
    }

    #[test]
    fn uuid_v5_matches_rfc_4122() {
        // The DNS namespace and "python.org": Python's uuid.uuid5 answer.
        let dns = [0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8];
        assert_eq!(uuid_v5(&dns, "python.org"), "886313e1-3b8a-5372-9b90-0c9aee199e5d");
    }

    #[test]
    fn only_addresses_others_can_act_on_are_indicators() {
        let mut set = IocSet::default();
        for ip in ["10.40.50.2", "198.18.0.1", "224.0.0.251", "127.0.0.1", "fe80::1", "203.0.113.7", "2001:db8::1"] {
            set.add(IocKind::Ipv4, ip, "contacted");
        }
        let got: Vec<(&str, String)> = set.done().into_iter().map(|i| (i.kind.name(), i.value)).collect();
        assert_eq!(got, vec![("ipv4", "203.0.113.7".to_string()), ("ipv6", "2001:db8::1".to_string())]);
    }

    #[test]
    fn a_csv_cell_never_starts_a_formula() {
        assert_eq!(csv_field("=cmd|' /C calc'!A0"), "\"'=cmd|' /C calc'!A0\"");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("example.net"), "example.net");
    }

    #[test]
    fn a_pattern_literal_escapes_quotes_and_backslashes() {
        let ioc = Ioc { kind: IocKind::RegistryKey, value: "HKCU\\Run\\it's".into(), context: "written" };
        assert_eq!(stix_pattern(&ioc).unwrap(), "[windows-registry-key:key = 'HKCU\\\\Run\\\\it\\'s']");
    }

    /// The golden files are what this code renders for the two fixture
    /// records; CI validates them against STIX 2.1 and MISP. Re-render them
    /// with `UPDATE_RUN_EXPORTS_GOLDEN=1 cargo test run_exports`.
    #[test]
    fn golden_exports_are_what_the_code_renders() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/run_exports_golden");
        let update = std::env::var_os("UPDATE_RUN_EXPORTS_GOLDEN").is_some();
        let mut stale = Vec::new();
        for (kind, id) in [("sandbox", "windows-20261213T010000Z-0123456789ab"), ("cape", "ab6c0e2b8f4ad1e1c3b4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7081920")] {
            let record: Value = serde_json::from_str(&std::fs::read_to_string(dir.join(format!("{kind}.record.json"))).expect("fixture record")).expect("fixture JSON");
            for file in build(kind, id, &record) {
                let name = format!("{kind}.{}", file.path.trim_start_matches("report/"));
                let path = dir.join(&name);
                if update {
                    std::fs::write(&path, &file.bytes).expect("write golden");
                } else if std::fs::read(&path).ok().as_deref() != Some(file.bytes.as_slice()) {
                    stale.push(name);
                }
            }
        }
        assert!(stale.is_empty(), "stale golden exports (re-render with UPDATE_RUN_EXPORTS_GOLDEN=1): {stale:?}");
    }
}
