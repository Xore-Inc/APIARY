//! Report definitions share one versioned document. Each scheduled PDF
//! has an occurrence ID, so a restart can recover the artifact before
//! checkpointing its schedule. Manual generation always uses a fresh ID.

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{es::WriteError, AppState};

pub const DEFINITIONS_INDEX: &str = "dashboard-reports-definitions-v1";
const DEFINITIONS_DOC_ID: &str = "definitions";
pub const GENERATED_INDEX: &str = "dashboard-generated-reports-v1";

const MAX_REPORT_DEFINITIONS: usize = 200;
pub const MAX_GENERATED_REPORTS_DEFAULT: usize = 100;
const MAX_REPORT_APPENDIX: i64 = 500;
const MAX_REPORT_NAME: usize = 60;

// ---------------------------------------------------------------------------
// Element catalog — string literals MUST match report_pdf.rs's ELEMENT_*.
// ---------------------------------------------------------------------------

pub struct ElementInfo {
    pub id: &'static str,
    pub label: &'static str,
    pub description: &'static str,
}

pub const REPORT_ELEMENT_CATALOG: &[ElementInfo] = &[
    ElementInfo {
        id: crate::report_pdf::ELEMENT_COVER,
        label: "Cover",
        description: "Title, scope, author, observed window, and classification line",
    },
    ElementInfo {
        id: crate::report_pdf::ELEMENT_METRICS,
        label: "Metric grid",
        description:
            "Headline counts: events, sources, alerts, logins, payloads, sessions, risk rating",
    },
    ElementInfo {
        id: crate::report_pdf::ELEMENT_ASSESSMENT,
        label: "Assessment",
        description: "Deterministic triage score explanation and rating",
    },
    ElementInfo {
        id: crate::report_pdf::ELEMENT_FINDINGS,
        label: "Key findings",
        description: "Derived findings from the matching telemetry",
    },
    ElementInfo {
        id: crate::report_pdf::ELEMENT_RECOMMENDATIONS,
        label: "Recommended actions",
        description: "Derived defensive next steps",
    },
    ElementInfo {
        id: crate::report_pdf::ELEMENT_TOP_SENSORS,
        label: "Top sensors",
        description: "Sensor volume ranking",
    },
    ElementInfo {
        id: crate::report_pdf::ELEMENT_TOP_SOURCES,
        label: "Top source addresses",
        description: "Source IP volume ranking",
    },
    ElementInfo {
        id: crate::report_pdf::ELEMENT_TOP_SIGNATURES,
        label: "Top alert signatures",
        description: "IDS / honeypot signature ranking",
    },
    ElementInfo {
        id: crate::report_pdf::ELEMENT_TOP_ASNS,
        label: "Top autonomous systems",
        description: "ASN / organization ranking",
    },
    ElementInfo {
        id: crate::report_pdf::ELEMENT_TOP_COUNTRIES,
        label: "Top countries",
        description: "Country ranking (contextual GeoIP lead only)",
    },
    ElementInfo {
        id: crate::report_pdf::ELEMENT_TOP_PORTS,
        label: "Top destination ports",
        description: "Targeted port ranking",
    },
    ElementInfo {
        id: crate::report_pdf::ELEMENT_OPERATIONAL_ALERTS,
        label: "Operational alerts",
        description: "Dashboard operational alert state matching the scope",
    },
    ElementInfo {
        id: crate::report_pdf::ELEMENT_EVENT_APPENDIX,
        label: "Event appendix",
        description: "Representative newest matching event records (bounded)",
    },
    ElementInfo {
        id: crate::report_pdf::ELEMENT_PARAMETERS,
        label: "Parameters and limitations",
        description: "Applied filters, data source, and evidentiary limitations",
    },
];

fn known_report_element(id: &str) -> bool {
    REPORT_ELEMENT_CATALOG
        .iter()
        .any(|element| element.id == id)
}

// ---------------------------------------------------------------------------
// Template catalog
// ---------------------------------------------------------------------------

/// Which artifact-referenced renderer (if any) a template dispatches to.
/// A template is exactly one of these — the prior three independent bools
/// allowed representing an invalid "two true" template that no renderer
/// actually handles.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReportTemplateKind {
    Generic,
    Sandbox,
    Payload,
    Ghidra,
}

pub struct ReportTemplate {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub title: &'static str,
    pub theme: &'static str,
    pub window: &'static str,
    pub elements: &'static [&'static str],
    pub kind: ReportTemplateKind,
}

pub fn report_template_catalog() -> Vec<ReportTemplate> {
    use crate::report_pdf::*;
    vec![
        ReportTemplate {
            id: "executive", name: "Executive report",
            description: "Management-ready summary of the observation window: headline metrics, assessment, findings, and recommendations.",
            title: "Honeypot Executive Security Report", theme: "dark", window: "24h",
            elements: &[ELEMENT_COVER, ELEMENT_METRICS, ELEMENT_ASSESSMENT, ELEMENT_FINDINGS, ELEMENT_RECOMMENDATIONS, ELEMENT_TOP_SOURCES, ELEMENT_TOP_COUNTRIES, ELEMENT_PARAMETERS],
            kind: ReportTemplateKind::Generic,
        },
        ReportTemplate {
            id: "security", name: "Full security report",
            description: "Complete defensive picture: every metric, ranking, operational alert, and a bounded evidence appendix.",
            title: "Honeypot Security Operations Report", theme: "dark", window: "24h",
            elements: &[ELEMENT_COVER, ELEMENT_METRICS, ELEMENT_ASSESSMENT, ELEMENT_FINDINGS, ELEMENT_RECOMMENDATIONS, ELEMENT_TOP_SENSORS, ELEMENT_TOP_SOURCES, ELEMENT_TOP_SIGNATURES, ELEMENT_TOP_ASNS, ELEMENT_TOP_COUNTRIES, ELEMENT_TOP_PORTS, ELEMENT_OPERATIONAL_ALERTS, ELEMENT_EVENT_APPENDIX, ELEMENT_PARAMETERS],
            kind: ReportTemplateKind::Generic,
        },
        ReportTemplate {
            id: "threat", name: "Threat landscape",
            description: "Who and what is attacking: signatures, autonomous systems, countries, and targeted ports over a longer window.",
            title: "Honeypot Threat Landscape Report", theme: "dark", window: "7d",
            elements: &[ELEMENT_COVER, ELEMENT_METRICS, ELEMENT_TOP_SIGNATURES, ELEMENT_TOP_ASNS, ELEMENT_TOP_COUNTRIES, ELEMENT_TOP_PORTS, ELEMENT_FINDINGS, ELEMENT_PARAMETERS],
            kind: ReportTemplateKind::Generic,
        },
        ReportTemplate {
            id: "incident", name: "Incident investigation",
            description: "Scoped deep-dive for one IP, session, network, or signature with operational alerts and an extended event appendix.",
            title: "Honeypot Incident Investigation Report", theme: "dark", window: "24h",
            elements: &[ELEMENT_COVER, ELEMENT_METRICS, ELEMENT_ASSESSMENT, ELEMENT_FINDINGS, ELEMENT_RECOMMENDATIONS, ELEMENT_OPERATIONAL_ALERTS, ELEMENT_EVENT_APPENDIX, ELEMENT_PARAMETERS],
            kind: ReportTemplateKind::Generic,
        },
        ReportTemplate {
            id: "sensors", name: "Sensor and collection health",
            description: "Collection coverage and operational state: sensor volumes plus open operational alerts.",
            title: "Honeypot Sensor and Collection Health Report", theme: "dark", window: "24h",
            elements: &[ELEMENT_COVER, ELEMENT_METRICS, ELEMENT_TOP_SENSORS, ELEMENT_OPERATIONAL_ALERTS, ELEMENT_PARAMETERS],
            kind: ReportTemplateKind::Generic,
        },
        ReportTemplate {
            id: "sandbox", name: "Sandbox analysis",
            description: "Dynamic-analysis report for one sandbox job: assessment, process / socket / network evidence, and ATT&CK mapping.",
            title: "Sandbox Dynamic Analysis Report", theme: "dark", window: "",
            elements: &[], kind: ReportTemplateKind::Sandbox,
        },
        ReportTemplate {
            id: "payload", name: "Payload analysis",
            description: "Static/dynamic analysis report for one captured payload: classification, IOCs, YARA, sandbox runs, and any GitHub-analysis verdict.",
            title: "Payload Analysis Report", theme: "dark", window: "",
            elements: &[], kind: ReportTemplateKind::Payload,
        },
        ReportTemplate {
            id: "ghidra", name: "Ghidra static analysis",
            description: "Headless-decompilation report for one captured payload: functions, strings, imports, capa capabilities, FLOSS-deobfuscated strings, fuzzy hashes, and structural (lief) info.",
            title: "Ghidra Static Analysis Report", theme: "dark", window: "",
            elements: &[], kind: ReportTemplateKind::Ghidra,
        },
        ReportTemplate {
            id: "custom", name: "Custom report",
            description: "Blank canvas: pick every element, the scope, the theme, and the branding yourself.",
            title: "Honeypot Custom Report", theme: "dark", window: "",
            elements: &[ELEMENT_COVER, ELEMENT_METRICS, ELEMENT_PARAMETERS],
            kind: ReportTemplateKind::Generic,
        },
    ]
}

fn report_template_by_id(id: &str) -> Option<ReportTemplate> {
    report_template_catalog().into_iter().find(|t| t.id == id)
}

pub fn report_window_duration(window: &str) -> Option<chrono::Duration> {
    match window {
        "1h" => Some(chrono::Duration::hours(1)),
        "6h" => Some(chrono::Duration::hours(6)),
        "24h" => Some(chrono::Duration::hours(24)),
        "7d" => Some(chrono::Duration::days(7)),
        "30d" => Some(chrono::Duration::days(30)),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Definition types
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
pub struct ReportBranding {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub author: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub header_left: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub header_right: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub footer_left: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub classification: String,
}

impl ReportBranding {
    pub fn to_pdf_branding(&self) -> crate::report_pdf::PdfBranding {
        crate::report_pdf::PdfBranding {
            header_left: self.header_left.clone(),
            header_right: self.header_right.clone(),
            footer_left: self.footer_left.clone(),
            classification: self.classification.clone(),
            author: self.author.clone(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
pub struct ReportScope {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub window: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub network: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sensor: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub port: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signature: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub country: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub asn: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub text: String,
    #[serde(default, skip_serializing_if = "String::is_empty", rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub job: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hash: String,
}

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
pub struct ReportSchedule {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub frequency: String,
    #[serde(default)]
    pub hour: i64,
    #[serde(default)]
    pub minute: i64,
    #[serde(default)]
    pub weekday: i64,
    #[serde(default)]
    pub month_day: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_run_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub next_run_at: String,
    /// Consecutive scheduled runs that ended in Err or panic (#2181),
    /// cleared by any success. At SCHEDULE_QUARANTINE_FAILURES the schedule
    /// parks itself by flipping `enabled` (persisted — the marker survives
    /// restarts) so a permanently poisoned definition stops being recycled
    /// due every interval; an operator re-arms it via the normal API.
    #[serde(default, skip_serializing_if = "failures_is_zero")]
    pub failures: u32,
}

fn failures_is_zero(failures: &u32) -> bool {
    *failures == 0
}

/// Computes the first fire time strictly after `from`, mirroring
/// nextScheduleRun's daily/weekly/monthly walk exactly.
pub fn next_schedule_run(
    schedule: &ReportSchedule,
    from: chrono::DateTime<chrono::Utc>,
) -> chrono::DateTime<chrono::Utc> {
    let mut candidate = from
        .date_naive()
        .and_hms_opt(
            schedule.hour.clamp(0, 23) as u32,
            schedule.minute.clamp(0, 59) as u32,
            0,
        )
        .unwrap()
        .and_utc();
    match schedule.frequency.as_str() {
        "daily" => {
            if candidate <= from {
                candidate += chrono::Duration::days(1);
            }
        }
        "weekly" => {
            for _ in 0..8 {
                // chrono weekday: Mon=0..Sun=6; Go's time.Weekday: Sun=0..Sat=6.
                let go_weekday = (candidate.weekday().num_days_from_sunday()) as i64;
                if go_weekday == schedule.weekday && candidate > from {
                    break;
                }
                candidate += chrono::Duration::days(1);
            }
        }
        "monthly" => {
            for _ in 0..62 {
                if candidate.day() as i64 == schedule.month_day && candidate > from {
                    break;
                }
                candidate += chrono::Duration::days(1);
            }
        }
        _ => {}
    }
    candidate
}

use chrono::Datelike;

fn validate_report_schedule(schedule: &Option<ReportSchedule>) -> Result<(), String> {
    let Some(schedule) = schedule else {
        return Ok(());
    };
    if !schedule.enabled {
        return Ok(());
    }
    match schedule.frequency.as_str() {
        "daily" => {}
        "weekly" => {
            if !(0..=6).contains(&schedule.weekday) {
                return Err("schedule.weekday must be between 0 (Sunday) and 6 (Saturday)".into());
            }
        }
        "monthly" => {
            if !(1..=28).contains(&schedule.month_day) {
                return Err("schedule.month_day must be between 1 and 28".into());
            }
        }
        _ => return Err("schedule.frequency must be one of daily, weekly, monthly".into()),
    }
    if !(0..=23).contains(&schedule.hour) {
        return Err("schedule.hour must be between 0 and 23 (UTC)".into());
    }
    if !(0..=59).contains(&schedule.minute) {
        return Err("schedule.minute must be between 0 and 59".into());
    }
    Ok(())
}

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
pub struct ReportDefinition {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub template: String,
    #[serde(default)]
    pub theme: String,
    #[serde(default)]
    pub branding: ReportBranding,
    #[serde(default)]
    pub scope: ReportScope,
    #[serde(default)]
    pub elements: Vec<String>,
    #[serde(default)]
    pub appendix_limit: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<ReportSchedule>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub created: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub updated: String,
}

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
pub struct GeneratedReportMeta {
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub definition_id: String,
    pub name: String,
    pub template: String,
    pub theme: String,
    pub title: String,
    pub size_bytes: i64,
    pub created_at: String,
    pub origin: String,
    /// The report names no canarytoken, so it is every signed-in reader's.
    #[serde(default)]
    pub viewer_readable: bool,
}

/// Validates a definition against Go's validateDefinitionFields, field for
/// field. Returns a human-readable message (mapped to 400/422 by the
/// caller), never panics on out-of-range input.
pub fn validate_definition_fields(def: &ReportDefinition) -> Result<(), String> {
    let name = def.name.trim();
    if name.is_empty() || def.name.chars().count() > MAX_REPORT_NAME {
        return Err(format!(
            "name is required and must be at most {MAX_REPORT_NAME} characters"
        ));
    }
    let Some(template) = report_template_by_id(&def.template) else {
        return Err("template must be one of the published report templates".into());
    };
    if def.theme != "dark" && def.theme != "light" {
        return Err("theme must be dark or light".into());
    }
    match template.kind {
        ReportTemplateKind::Sandbox => {
            if def.scope.job.trim().is_empty() {
                return Err(
                    "scope.job selects the sandbox analysis run for the sandbox template".into(),
                );
            }
            if !def.scope.hash.is_empty() {
                return Err("scope.hash is only valid for the payload and ghidra templates".into());
            }
            if !def.elements.is_empty() {
                return Err(
                    "elements are fixed for the sandbox template; only theme and branding apply".into(),
                );
            }
        }
        ReportTemplateKind::Payload | ReportTemplateKind::Ghidra => {
            if !hash_name(&def.scope.hash) {
                return Err(
                    "scope.hash selects the captured payload for the payload and ghidra templates"
                        .into(),
                );
            }
            if !def.scope.job.is_empty() {
                return Err("scope.job is only valid for the sandbox template".into());
            }
            if !def.elements.is_empty() {
                return Err("elements are fixed for the payload and ghidra templates; only theme and branding apply".into());
            }
        }
        ReportTemplateKind::Generic => {
            if !def.scope.job.is_empty() {
                return Err("scope.job is only valid for the sandbox template".into());
            }
            if !def.scope.hash.is_empty() {
                return Err("scope.hash is only valid for the payload and ghidra templates".into());
            }
            if def.elements.is_empty() || def.elements.len() > REPORT_ELEMENT_CATALOG.len() {
                return Err(format!(
                    "elements must select between 1 and {} report elements",
                    REPORT_ELEMENT_CATALOG.len()
                ));
            }
            let mut seen = std::collections::HashSet::new();
            for element in &def.elements {
                if !known_report_element(element) {
                    return Err("elements contains an unknown report element".into());
                }
                if !seen.insert(element.clone()) {
                    return Err("elements must not repeat a report element".into());
                }
            }
        }
    }
    if !(0..=MAX_REPORT_APPENDIX).contains(&def.appendix_limit) {
        return Err(format!(
            "appendix_limit must be between 0 and {MAX_REPORT_APPENDIX}"
        ));
    }
    if !def.scope.window.is_empty() && report_window_duration(&def.scope.window).is_none() {
        return Err("scope.window must be one of 1h, 6h, 24h, 7d, 30d".into());
    }
    match def.scope.kind.as_str() {
        "" | "login" | "command" | "alert" | "download" => {}
        _ => return Err("scope.type must be one of login, command, alert, download".into()),
    }
    let scope_caps: &[(&str, &str, usize)] = &[
        (&def.scope.ip, "scope.ip", 64),
        (&def.scope.network, "scope.network", 64),
        (&def.scope.sensor, "scope.sensor", 64),
        (&def.scope.port, "scope.port", 16),
        (&def.scope.signature, "scope.signature", 120),
        (&def.scope.country, "scope.country", 64),
        (&def.scope.asn, "scope.asn", 32),
        (&def.scope.text, "scope.text", 200),
        (&def.scope.session, "scope.session", 128),
        (&def.scope.job, "scope.job", 128),
    ];
    for (value, field, max) in scope_caps {
        if value.len() > *max {
            return Err(format!("{field} must be at most {max} characters"));
        }
    }
    let branding_caps: &[(&str, &str, usize)] = &[
        (&def.branding.title, "branding.title", 80),
        (&def.branding.author, "branding.author", 60),
        (&def.branding.header_left, "branding.header_left", 60),
        (&def.branding.header_right, "branding.header_right", 60),
        (&def.branding.footer_left, "branding.footer_left", 80),
        (&def.branding.classification, "branding.classification", 120),
    ];
    for (value, field, max) in branding_caps {
        if value.len() > *max {
            return Err(format!("{field} must be at most {max} characters"));
        }
    }
    validate_report_schedule(&def.schedule)?;
    Ok(())
}

fn hash_name(value: &str) -> bool {
    (value.len() == 64 || value.len() == 32) && value.chars().all(|c| c.is_ascii_hexdigit())
}

fn new_report_id(prefix: &str) -> String {
    use rand::Rng;
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    format!(
        "{prefix}{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

fn valid_report_id(id: &str, prefix: &str) -> bool {
    id.strip_prefix(prefix)
        .is_some_and(|rest| rest.len() == 32 && rest.chars().all(|c| c.is_ascii_hexdigit()))
}

// ---------------------------------------------------------------------------
// Singleton document CRUD (dashboard-reports-definitions-v1)
// ---------------------------------------------------------------------------

/// What a caller is told when the definitions cannot be read or written.
pub const STORE_UNAVAILABLE: &str = "report definition store unavailable";

/// A refusal in this module's own words is passed on; anything else is the
/// store's error, which goes to the log.
fn edit_error(error: anyhow::Error) -> String {
    let message = error.to_string();
    if message.starts_with("report definition") || message == "no report definition with this id" {
        return message;
    }
    tracing::error!(error = %error, "report definition write failed");
    STORE_UNAVAILABLE.into()
}

/// Every writer shares this singleton, including the manual editor. Retry
/// a conflict against the latest document and re-check the target each time.
async fn edit_definitions<T>(
    state: &AppState,
    mut edit: impl FnMut(&mut Vec<ReportDefinition>) -> anyhow::Result<Option<T>>,
) -> anyhow::Result<Option<T>> {
    for attempt in 0..4 {
        if attempt > 0 {
            report_retry(state);
        }
        let current = state.es.get_doc_meta(DEFINITIONS_INDEX, DEFINITIONS_DOC_ID).await?;
        let (mut doc, version) = match current {
            Some((doc, seq, term)) => (doc, Some((seq, term))),
            None => (json!({"schema_version": 1, "revision": 0, "payload": {"definitions": []}}), None),
        };
        let mut definitions = serde_json::from_value(doc["payload"]["definitions"].take())?;
        let Some(result) = edit(&mut definitions)? else { return Ok(None) };
        doc["payload"]["definitions"] = json!(definitions);
        doc["revision"] = json!(doc["revision"].as_u64().unwrap_or(0) + 1);
        doc["updated"] = json!(chrono::Utc::now().to_rfc3339());
        let write = match version {
            Some((seq, term)) => state.es.index_doc_cas(DEFINITIONS_INDEX, DEFINITIONS_DOC_ID, doc, seq, term).await,
            None => state.es.index_doc_create(DEFINITIONS_INDEX, DEFINITIONS_DOC_ID, doc).await,
        };
        match write {
            Ok(()) => return Ok(Some(result)),
            Err(WriteError::Conflict) => continue,
            Err(error) => return Err(error.into()),
        }
    }
    anyhow::bail!("report definitions changed concurrently")
}

pub async fn list_definitions(state: &AppState) -> anyhow::Result<Vec<ReportDefinition>> {
    let Some(mut doc) = state.es.get_doc(DEFINITIONS_INDEX, DEFINITIONS_DOC_ID).await? else {
        return Ok(Vec::new());
    };
    Ok(serde_json::from_value(doc["payload"]["definitions"].take())?)
}

pub async fn get_definition(
    state: &AppState,
    id: &str,
) -> anyhow::Result<Option<ReportDefinition>> {
    Ok(list_definitions(state)
        .await?
        .into_iter()
        .find(|d| d.id == id))
}

/// Creates (empty id) or replaces (existing id) a definition. Recomputes
/// next_run_at on every save, matching Go's putDefinition.
pub async fn put_definition(
    state: &AppState,
    mut def: ReportDefinition,
) -> Result<ReportDefinition, String> {
    let now = chrono::Utc::now();
    let creating = def.id.is_empty();
    if creating {
        def.id = new_report_id("rep_");
        def.created = now.to_rfc3339();
    } else if !valid_report_id(&def.id, "rep_") {
        return Err("id must be a server-assigned report id".into());
    }
    def.name = def.name.trim().to_string();
    def.updated = now.to_rfc3339();
    if let Some(schedule) = def.schedule.as_mut() {
        if schedule.enabled {
            schedule.next_run_at = next_schedule_run(schedule, now).to_rfc3339();
        } else {
            schedule.next_run_at.clear();
        }
    }
    validate_definition_fields(&def)?;

    let mut original = None;
    edit_definitions(state, |definitions| {
        if creating {
            anyhow::ensure!(definitions.len() < MAX_REPORT_DEFINITIONS, "report definition limit reached ({MAX_REPORT_DEFINITIONS})");
            definitions.push(def.clone());
        } else {
            let existing = definitions.iter_mut().find(|d| d.id == def.id)
                .ok_or_else(|| anyhow::anyhow!("no report definition with this id"))?;
            // A retry can merge changes to other definitions, but must
            // never replay a stale replacement over a changed target.
            let previous = original.get_or_insert_with(|| json!(existing));
            anyhow::ensure!(*previous == json!(existing), "report definition changed concurrently");
            def.created = existing.created.clone();
            *existing = def.clone();
        }
        Ok(Some(()))
    }).await.map_err(edit_error)?;
    Ok(def)
}

pub async fn delete_definition(state: &AppState, id: &str) -> Result<(), String> {
    let mut original = None;
    edit_definitions(state, |definitions| {
        let index = definitions.iter().position(|d| d.id == id)
            .ok_or_else(|| anyhow::anyhow!("no report definition with this id"))?;
        let previous = original.get_or_insert_with(|| json!(definitions[index]));
        anyhow::ensure!(*previous == json!(definitions[index]), "report definition changed concurrently");
        definitions.remove(index);
        Ok(Some(()))
    }).await.map_err(edit_error)?;
    Ok(())
}

/// Definitions whose schedule is enabled and due (next_run_at <= now).
pub async fn due_definitions(state: &AppState) -> anyhow::Result<Vec<ReportDefinition>> {
    let now = chrono::Utc::now();
    Ok(list_definitions(state)
        .await?
        .into_iter()
        .filter(|d| {
            d.schedule.as_ref().is_some_and(|s| {
                s.enabled
                    && !s.next_run_at.is_empty()
                    && chrono::DateTime::parse_from_rfc3339(&s.next_run_at)
                        .map(|at| at.with_timezone(&chrono::Utc) <= now)
                        .unwrap_or(false)
            })
        })
        .collect())
}

/// Definitions are re-scheduled on every user save. Their server-stamped
/// updated time is the revision, unchanged by checkpoints or sibling edits.
/// Include cadence for legacy definitions without a timestamp. Preserve the
/// gen_ + 32 hex format used by the download and delete endpoints.
pub(crate) fn occurrence_id(def: &ReportDefinition) -> Option<String> {
    use sha2::{Digest, Sha256};
    let schedule = def.schedule.as_ref().filter(|s| s.enabled)?;
    let due = chrono::DateTime::parse_from_rfc3339(&schedule.next_run_at).ok()?.to_utc();
    let key = json!([def.id, def.updated, schedule.frequency, schedule.hour,
        schedule.minute, schedule.weekday, schedule.month_day, due]);
    let digest = Sha256::digest(key.to_string());
    Some(format!("gen_{}", digest[..16].iter().map(|b| format!("{b:02x}")).collect::<String>()))
}

fn report_retry(state: &AppState) {
    state.observability.metrics.report_retries.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// A prior worker may have stored the PDF and lost its checkpoint. Reads
/// by ID are realtime, including just after an ambiguous create response.
pub(crate) async fn scheduled_success(state: &AppState, id: &str) -> anyhow::Result<Option<GeneratedReportMeta>> {
    let Some(doc) = state.es.get_doc(GENERATED_INDEX, id).await? else { return Ok(None) };
    anyhow::ensure!(doc["id"] == id && doc["origin"] == "schedule"
        && doc["pdf_base64"].as_str().is_some_and(|s| !s.is_empty()), "invalid scheduled report artifact");
    let meta = serde_json::from_value(doc)?;
    report_retry(state);
    Ok(Some(meta))
}

/// Recheck the original occurrence after every conflict. An edit, deletion
/// or another worker advancing this schedule makes the checkpoint a no-op.
pub(crate) async fn mark_scheduled_run(
    state: &AppState,
    id: &str,
    occurrence: &str,
    ran_at: chrono::DateTime<chrono::Utc>,
    success: bool,
) -> anyhow::Result<()> {
    let parked = edit_definitions(state, |definitions| {
        let Some(def) = definitions.iter_mut().find(|d| d.id == id) else { return Ok(None) };
        if occurrence_id(def).as_deref() != Some(occurrence) {
            return Ok(None);
        }
        let schedule = def.schedule.as_mut().expect("an occurrence requires a schedule");
        Ok(Some(apply_scheduled_outcome(schedule, ran_at, success)))
    }).await?;
    if parked == Some(true) {
        tracing::warn!(id, "scheduled report quarantined after consecutive failures (#2181)");
    }
    Ok(())
}

/// Consecutive failed scheduled runs before a definition quarantines itself
/// out of due_definitions (#2181). Five is high enough that a blip-day
/// daily report survives nearly a week of retries, low enough that a
/// permanently poisoned one stops cycling within five intervals.
pub(crate) const SCHEDULE_QUARANTINE_FAILURES: u32 = 5;

/// The exact bookkeeping one scheduled run applies to a schedule in place:
/// next_run_at always advances, success stamps last_run_at and clears the
/// failure streak, failure advances it. Returns true only when THIS failure
/// crossed the quarantine line (the persisted `enabled=false` is what keeps
/// a parked definition out of due_definitions' primary queue).
///
/// Kept pure so the quarantine policy stays testable without Elasticsearch.
pub(crate) fn apply_scheduled_outcome(
    schedule: &mut ReportSchedule,
    ran_at: chrono::DateTime<chrono::Utc>,
    success: bool,
) -> bool {
    let mut parked_now = false;
    if success {
        schedule.last_run_at = ran_at.to_rfc3339();
        schedule.failures = 0;
    } else {
        schedule.failures += 1;
        if schedule.failures >= SCHEDULE_QUARANTINE_FAILURES && schedule.enabled {
            schedule.enabled = false;
            parked_now = true;
        }
    }
    schedule.next_run_at = next_schedule_run(schedule, ran_at).to_rfc3339();
    parked_now
}

// ---------------------------------------------------------------------------
// Generated-report storage (dashboard-generated-reports-v1)
// ---------------------------------------------------------------------------

const GENERATED_MAX_BYTES: usize = 24 << 20;

fn generated_document(
    meta: &GeneratedReportMeta,
    pdf: Vec<u8>,
    limit: usize,
) -> anyhow::Result<serde_json::Value> {
    let mut doc = serde_json::to_value(meta)?;
    doc["pdf_base64"] = serde_json::Value::String(String::new());
    // Standard padded base64 contains no JSON escape characters. Count the
    // serialized envelope once, including quotes and escaped metadata.
    let envelope = serde_json::to_vec(&doc)?.len();
    let fits = base64::encoded_len(pdf.len(), true)
        .and_then(|len| envelope.checked_add(len))
        .is_some_and(|len| len <= limit);
    anyhow::ensure!(fits, "generated report exceeds the {limit}-byte storage cap");
    let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, pdf);
    doc["pdf_base64"] = serde_json::Value::String(encoded);
    Ok(doc)
}

/// Only the worker provides an occurrence ID. A caller-supplied origin
/// is display metadata and cannot change manual generation semantics.
pub async fn add_generated(
    state: &AppState,
    mut meta: GeneratedReportMeta,
    pdf: Vec<u8>,
    occurrence: Option<&str>,
) -> anyhow::Result<GeneratedReportMeta> {
    if pdf.is_empty() {
        anyhow::bail!("refusing to record an empty report PDF");
    }
    meta.id = occurrence.map(str::to_owned).unwrap_or_else(|| new_report_id("gen_"));
    meta.size_bytes = pdf.len() as i64;
    meta.created_at = chrono::Utc::now().to_rfc3339();
    if meta.origin.is_empty() {
        meta.origin = "manual".into();
    }
    let doc = generated_document(&meta, pdf, GENERATED_MAX_BYTES)?;
    if let Some(id) = occurrence {
        match state.es.index_doc_create(GENERATED_INDEX, id, doc).await {
            Ok(()) => {}
            Err(WriteError::Conflict) => return scheduled_success(state, id).await?
                .ok_or_else(|| anyhow::anyhow!("scheduled report missing after create conflict")),
            Err(error) => return Err(error.into()),
        }
    } else {
        state.es.index_doc_listed(GENERATED_INDEX, &meta.id, doc).await?;
    }
    prune_generated(state).await;
    Ok(meta)
}

/// Deletes one generated-report artifact by its own `id` (the ES `_id`,
/// per `add_generated`'s `index_doc(GENERATED_INDEX, &meta.id, doc)`) —
/// the per-report delete reports.html's Library grid had (#1682) and the
/// port dropped. `delete_doc` is already idempotent on a missing id.
pub async fn delete_generated(state: &AppState, id: &str) -> anyhow::Result<()> {
    state.es.delete_doc_listed(GENERATED_INDEX, id).await
}

async fn prune_generated(state: &AppState) {
    let Ok(all) = list_generated(state).await else {
        return;
    };
    if all.len() <= MAX_GENERATED_REPORTS_DEFAULT {
        return;
    }
    for meta in &all[..all.len() - MAX_GENERATED_REPORTS_DEFAULT] {
        let _ = state.es.delete_doc(GENERATED_INDEX, &meta.id).await;
    }
}

/// Every generated report's metadata (never the PDF bytes), oldest first —
/// mirrors listGenerated's own ordering.
pub async fn list_generated(state: &AppState) -> anyhow::Result<Vec<GeneratedReportMeta>> {
    let result = state
        .es
        .search_index(
            &[GENERATED_INDEX],
            json!({"size": 10000, "_source": {"excludes": ["pdf_base64"]}, "sort": [{"created_at": {"order": "asc", "unmapped_type": "date"}}]}),
        )
        .await?;
    Ok(result["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|hit| serde_json::from_value(hit["_source"].clone()).ok())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_cap_counts_escaped_metadata_and_padded_base64_exactly() {
        let meta = GeneratedReportMeta {
            title: "Résumé \"Q1\"\n".into(),
            ..Default::default()
        };
        for len in 1..=6 {
            let pdf = vec![255; len];
            let mut expected = serde_json::to_value(&meta).unwrap();
            expected["pdf_base64"] = json!(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD, &pdf,
            ));
            let exact = serde_json::to_vec(&expected).unwrap().len();
            assert_eq!(generated_document(&meta, pdf.clone(), exact).unwrap(), expected);
            let error = generated_document(&meta, pdf, exact - 1).unwrap_err();
            assert!(error.to_string().contains("storage cap"));
        }
    }

    fn daily_schedule() -> ReportSchedule {
        ReportSchedule {
            enabled: true,
            frequency: "daily".into(),
            hour: 5,
            minute: 30,
            weekday: 0,
            month_day: 1,
            last_run_at: String::new(),
            next_run_at: "2026-08-26T05:30:00+00:00".into(),
            failures: 0,
        }
    }

    fn ran_at(days_from_now: i64) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now() + chrono::Duration::days(days_from_now)
    }

    #[test]
    fn a_successful_scheduled_run_resets_the_failure_streak() {
        // Two stale failures, then the definition renders fine again — it
        // must carry zero history into its next run.
        let mut schedule = daily_schedule();
        apply_scheduled_outcome(&mut schedule, ran_at(0), false);
        apply_scheduled_outcome(&mut schedule, ran_at(1), false);

        assert!(!apply_scheduled_outcome(&mut schedule, ran_at(2), true));
        assert_eq!(schedule.failures, 0);
        assert!(schedule.enabled, "a healthy schedule is never parked");
        assert!(!schedule.last_run_at.is_empty(), "success stamps last_run_at");
        let next = chrono::DateTime::parse_from_rfc3339(&schedule.next_run_at).unwrap();
        assert!(next > ran_at(2), "next_run_at still advances");
    }

    #[test]
    fn failures_below_the_threshold_never_park_the_schedule() {
        let mut schedule = daily_schedule();
        for day in 0..(SCHEDULE_QUARANTINE_FAILURES - 1) as i64 {
            assert!(
                !apply_scheduled_outcome(&mut schedule, ran_at(day), false),
                "failure {} must not quarantine yet",
                day + 1
            );
            assert!(schedule.enabled);
            assert_eq!(schedule.failures, (day + 1) as u32);
        }
    }

    #[test]
    fn crossing_the_threshold_parks_the_schedule_behind_its_own_disabled_flag() {
        // The poisoned definition's durable marker IS persisted `enabled`:
        // due_definitions filters on it, so the record leaves the primary
        // queue instead of being recycled every interval forever.
        let mut schedule = daily_schedule();
        for day in 0..SCHEDULE_QUARANTINE_FAILURES {
            apply_scheduled_outcome(&mut schedule, ran_at(day as i64), false);
        }
        assert_eq!(schedule.failures, SCHEDULE_QUARANTINE_FAILURES);
        assert!(!schedule.enabled, "crossing the threshold disables the schedule");
        let next = chrono::DateTime::parse_from_rfc3339(&schedule.next_run_at).unwrap();
        assert!(
            next > ran_at((SCHEDULE_QUARANTINE_FAILURES - 1) as i64),
            "even the parking run advances next_run_at so re-enablement starts from now"
        );
    }

    #[test]
    fn an_already_parked_schedule_does_not_repark_on_later_failures() {
        // Once parked (enabled=false), later bookkeeping must keep reporting
        // parked_now=false — that flag drives exactly one loud warn line,
        // and only at the transition.
        let mut schedule = daily_schedule();
        for _ in 0..SCHEDULE_QUARANTINE_FAILURES {
            apply_scheduled_outcome(&mut schedule, ran_at(0), false);
        }
        assert!(!schedule.enabled);
        assert!(!apply_scheduled_outcome(&mut schedule, ran_at(1), false));
        assert_eq!(schedule.failures, SCHEDULE_QUARANTINE_FAILURES + 1);
    }

    #[test]
    fn a_reenabled_quarantined_schedule_recovers_cleanly() {
        let mut schedule = daily_schedule();
        for _ in 0..SCHEDULE_QUARANTINE_FAILURES {
            apply_scheduled_outcome(&mut schedule, ran_at(0), false);
        }
        // Operator fixed the render and re-armed via the API.
        schedule.enabled = true;
        assert!(!apply_scheduled_outcome(&mut schedule, ran_at(1), true));
        assert_eq!(schedule.failures, 0, "recovery clears the streak entirely");
        assert!(schedule.enabled);
    }

    fn custom_definition() -> ReportDefinition {
        ReportDefinition {
            id: String::new(),
            name: "Weekly overview".into(),
            template: "custom".into(),
            theme: "dark".into(),
            branding: ReportBranding::default(),
            scope: ReportScope {
                window: "24h".into(),
                ..Default::default()
            },
            elements: vec![
                crate::report_pdf::ELEMENT_COVER.into(),
                crate::report_pdf::ELEMENT_METRICS.into(),
            ],
            appendix_limit: 0,
            schedule: None,
            created: String::new(),
            updated: String::new(),
        }
    }

    #[test]
    fn validates_a_well_formed_custom_definition() {
        assert!(validate_definition_fields(&custom_definition()).is_ok());
    }

    #[test]
    fn rejects_unknown_template() {
        let mut def = custom_definition();
        def.template = "not-a-template".into();
        assert!(validate_definition_fields(&def).is_err());
    }

    #[test]
    fn rejects_empty_elements_for_generic_template() {
        let mut def = custom_definition();
        def.elements.clear();
        assert!(validate_definition_fields(&def).is_err());
    }

    #[test]
    fn rejects_scope_hash_on_generic_template() {
        let mut def = custom_definition();
        def.scope.hash = "a".repeat(64);
        assert!(validate_definition_fields(&def).is_err());
    }

    #[test]
    fn accepts_sandbox_template_with_job_and_no_elements() {
        let mut def = custom_definition();
        def.template = "sandbox".into();
        def.elements.clear();
        def.scope = ReportScope {
            job: "job-123".into(),
            ..Default::default()
        };
        assert!(validate_definition_fields(&def).is_ok());
    }

    #[test]
    fn next_schedule_run_daily_moves_forward() {
        let schedule = ReportSchedule {
            enabled: true,
            frequency: "daily".into(),
            hour: 3,
            minute: 30,
            ..Default::default()
        };
        let from = chrono::Utc::now();
        let next = next_schedule_run(&schedule, from);
        assert!(next > from);
        assert!(next - from <= chrono::Duration::days(1));
    }

    #[test]
    fn next_schedule_run_weekly_lands_on_requested_weekday() {
        let schedule = ReportSchedule {
            enabled: true,
            frequency: "weekly".into(),
            hour: 9,
            minute: 0,
            weekday: 3,
            ..Default::default()
        };
        let from = chrono::Utc::now();
        let next = next_schedule_run(&schedule, from);
        assert!(next > from);
        assert_eq!(next.weekday().num_days_from_sunday() as i64, 3);
    }
}
