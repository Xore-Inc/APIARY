//! Payload Workbench types, analyzer registry, validation, and idempotency,
//! ported from dashboard/workbench_domain.go. Persistence lives in
//! workbench_es.rs; run creation/reconciliation/actions in
//! workbench_orchestrator.rs.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::run_options::RunOptions;

pub const SCHEMA_VERSION: i64 = 1;
pub const MAX_RUNS: usize = 500;
/// Most retained runs one account may hold, so one operator cannot take the
/// whole of `MAX_RUNS` (#3977).
pub const MAX_RUNS_PER_OWNER: usize = 100;
/// Most stored runs one account may hold, archived ones included: the rest of
/// `MAX_RUNS` stays free for other accounts.
pub const MAX_RETAINED_PER_OWNER: usize = MAX_RUNS / 5 * 4;
pub const MAX_RECIPES: usize = 100;
pub const MAX_QUEUE_DEPTH: usize = 200;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct WorkbenchOptions {
    pub timeout_seconds: i64,
    pub max_queue_age_seconds: i64,
    pub retry_limit: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct WorkbenchSelection {
    pub analyzer_id: String,
    #[serde(default)]
    pub options: WorkbenchOptions,
    /// Phase 1 run options (#4102) for the sandbox routes; empty elsewhere.
    #[serde(default)]
    pub run: RunOptions,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct WorkbenchRecipe {
    #[serde(default)]
    pub schema_version: i64,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub revision: i64,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub owner: String,
    pub scope: String,
    #[serde(default)]
    pub created_at: String,
    pub analyzers: Vec<WorkbenchSelection>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct WorkbenchChild {
    pub analyzer_id: String,
    pub display_name: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub result_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target_hash: String,
    pub options: WorkbenchOptions,
    pub created_at: String,
    pub updated_at: String,
    pub deadline: String,
    pub queue_deadline: String,
    pub attempts: i64,
    pub retryable: bool,
    pub cancelable: bool,
    pub detonates: bool,
    #[serde(rename = "gpu_consuming")]
    pub gpu: bool,
    pub local_only: bool,
    pub stale: bool,
    /// The analyzer's full result when it keeps one: the deterministic
    /// analysis's risk, IOCs and rule matches. Null for every other analyzer,
    /// and for runs recorded before it was kept.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub result: serde_json::Value,
    /// The normalized run options this child was submitted with (#4102).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_options: Option<RunOptions>,
    /// The sandbox job id this child's result came from (#4102). Retention uses it
    /// to purge the job's export files.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub job: String,
    /// When the reconcile first saw the host working on this child (#4621).
    /// Its analysis time counts from here, not from when it was queued.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub started_at: String,
}

/// A missing, null or legacy empty timestamp means unset. Never trim or
/// parse nonempty values here: even a malformed revocation denies access.
pub(crate) fn nullable_stamp<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(d)?.unwrap_or_default())
}

/// A share link's record on its run (#4102): who made it, when it expires, and
/// whether it was revoked. The signed token lives with the BFF; this record is
/// what decides whether the token still grants the view.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct RunShare {
    pub id: String,
    pub created_by: String,
    #[serde(deserialize_with = "nullable_stamp")]
    pub created_at: String,
    #[serde(deserialize_with = "nullable_stamp")]
    pub expires_at: String,
    #[serde(deserialize_with = "nullable_stamp")]
    pub revoked_at: String,
    /// The creator's note for whom the link is (e.g. "for vendor X"); may be empty.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub label: String,
    /// Who revoked the link, when it was not the run's owner (dash#557: an
    /// administrator may revoke links on any account's run). Empty otherwise.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub revoked_by: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct WorkbenchRun {
    #[serde(default)]
    pub schema_version: i64,
    pub id: String,
    pub payload_sha256: String,
    pub payload_kind: String,
    pub owner: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub recipe_id: String,
    #[serde(default)]
    pub recipe_revision: i64,
    #[serde(default)]
    pub recipe_name: String,
    #[serde(default)]
    pub recipe_snapshot: Vec<WorkbenchSelection>,
    /// "only_me" or "team" (#4102). Empty on runs created before privacy existed,
    /// which read as only_me.
    #[serde(default)]
    pub visibility: String,
    /// RFC 3339 expiry for the retention sweep, or empty to keep the run.
    #[serde(default, deserialize_with = "nullable_stamp")]
    pub expires_at: String,
    /// Share links issued for this run (#4102).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shares: Vec<RunShare>,
    /// #4221: the URL a URL run analyzes. `payload_sha256` is then the URL's
    /// target key (run_target::url_key), not a sample.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<crate::run_target::UrlTarget>,
    /// #4223: the tools collection placed into the guest before the run.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<crate::run_tools::ToolRef>,
    /// #4226: the retention purge's progress: requested, verified (with what
    /// was removed), or the reason it is waiting.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub purge: serde_json::Value,
    pub idempotency_key: String,
    pub state: String,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub children: Vec<WorkbenchChild>,
    /// apiary-dashboard#607: an archived run is out of the owner's run count
    /// and hidden from the run list by default. Nothing of it is deleted: it
    /// stays readable and can be restored.
    #[serde(default)]
    pub archived: bool,
    /// When it was archived (RFC 3339) and by whom; empty when not archived.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub archived_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub archived_by: String,
}

/// Archives or restores `run` for `actor` (apiary-dashboard#607). False when
/// it is already in that state, so the caller writes nothing.
pub fn set_archived(run: &mut WorkbenchRun, archived: bool, actor: &str, now: &str) -> bool {
    if run.archived == archived {
        return false;
    }
    run.archived = archived;
    if archived {
        run.archived_at = now.to_string();
        run.archived_by = actor.to_string();
    } else {
        run.archived_at.clear();
        run.archived_by.clear();
    }
    true
}

#[derive(Serialize, Clone, Copy, Debug, Default)]
pub struct WorkbenchOptionSchema {
    pub timeout_min_seconds: i64,
    pub timeout_max_seconds: i64,
    pub queue_age_min_seconds: i64,
    pub queue_age_max_seconds: i64,
    pub retry_limit_max: i64,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct WorkbenchAnalyzer {
    pub id: String,
    pub display_name: String,
    pub description: String,
    pub accepted_kinds: Vec<String>,
    pub availability: String,
    pub available: bool,
    pub applicable: bool,
    pub reason: String,
    pub result_link_shape: String,
    pub required_role: String,
    pub confirmation: String,
    #[serde(rename = "concurrency_class")]
    pub concurrency: String,
    pub local_only: bool,
    #[serde(rename = "externally_publishing")]
    pub externally_sends: bool,
    pub detonates: bool,
    #[serde(rename = "gpu_consuming")]
    pub gpu: bool,
    pub requires_opt_in: bool,
    pub default_options: WorkbenchOptions,
    pub option_schema: WorkbenchOptionSchema,
    /// The route's run-option spec (#4102): duration bounds and each option's
    /// supported flag with its reason. Null for routes without run options.
    pub run_options: Value,
}

pub fn default_options(id: &str) -> WorkbenchOptions {
    match id {
        "ghidra" => WorkbenchOptions {
            timeout_seconds: 7200,
            max_queue_age_seconds: 1800,
            retry_limit: 1,
        },
        "linux-sandbox" | "windows-sandbox" | "browser-check" => WorkbenchOptions {
            timeout_seconds: 1800,
            max_queue_age_seconds: 900,
            retry_limit: 1,
        },
        // #4225: capa, FLOSS and LIEF on the statictools sidecar, no GPU.
        "statictools" => WorkbenchOptions {
            timeout_seconds: 1800,
            max_queue_age_seconds: 1800,
            retry_limit: 1,
        },
        _ => WorkbenchOptions {
            timeout_seconds: 60,
            max_queue_age_seconds: 60,
            retry_limit: 0,
        },
    }
}

pub fn validate_options(id: &str, options: &mut WorkbenchOptions) -> Result<(), String> {
    if options.timeout_seconds == 0
        && options.max_queue_age_seconds == 0
        && options.retry_limit == 0
    {
        *options = default_options(id);
    }
    if !(0..=3).contains(&options.retry_limit) {
        return Err("retry_limit must be between 0 and 3".into());
    }
    let (min_timeout, max_timeout) = if id == "deterministic" {
        (5, 300)
    } else {
        (10, 86400)
    };
    if options.timeout_seconds < min_timeout || options.timeout_seconds > max_timeout {
        return Err(format!(
            "timeout_seconds must be between {min_timeout} and {max_timeout}"
        ));
    }
    if !(10..=86400).contains(&options.max_queue_age_seconds) {
        return Err("max_queue_age_seconds must be between 10 and 86400".into());
    }
    Ok(())
}

const ALLOWED_ANALYZERS: &[&str] = &[
    "deterministic",
    "ghidra",
    "linux-sandbox",
    "windows-sandbox",
    "windows-ghosts",
    "revdeck",
    "cape",
    // #4221: a disposable browser opens a URL in a Windows sandbox guest.
    "browser-check",
    // #4225: the static tools on their own.
    "statictools",
];

pub fn validate_selections(
    mut selections: Vec<WorkbenchSelection>,
) -> Result<Vec<WorkbenchSelection>, String> {
    if selections.is_empty() || selections.len() > 5 {
        return Err("select between one and five analyzers".into());
    }
    let mut seen = std::collections::HashSet::new();
    for selection in &mut selections {
        selection.analyzer_id = selection.analyzer_id.trim().to_string();
        if !ALLOWED_ANALYZERS.contains(&selection.analyzer_id.as_str())
            || !seen.insert(selection.analyzer_id.clone())
        {
            return Err(format!(
                "unknown or duplicate analyzer \"{}\"",
                selection.analyzer_id
            ));
        }
        validate_options(&selection.analyzer_id, &mut selection.options)
            .map_err(|error| format!("{}: {error}", selection.analyzer_id))?;
    }
    selections.sort_by(|a, b| a.analyzer_id.cmp(&b.analyzer_id));
    Ok(selections)
}

/// A spool directory that exists (and is writable, for a request spool), on
/// whichever host serves it (#3582).
fn directory_usable(root: crate::host_fs::Root, writable: bool) -> bool {
    crate::host_fs::host().usable(root, writable)
}

fn availability_name(configured: bool, healthy: bool) -> &'static str {
    if !configured {
        "unconfigured"
    } else if !healthy {
        "unavailable"
    } else {
        "configured"
    }
}

fn analyzer_reason(
    applicable: bool,
    configured: bool,
    healthy: bool,
    incompatible: &str,
    unconfigured: &str,
    unhealthy: &str,
) -> String {
    if !applicable {
        incompatible.to_string()
    } else if !configured {
        unconfigured.to_string()
    } else if !healthy {
        unhealthy.to_string()
    } else {
        "ready".to_string()
    }
}

/// Sync duplicate of worker.rs's read_spool_status's staleness half only
/// (that one is async/tokio::fs-based and module-private, built for the
/// alert-notifier's 60s loop) — the registry is computed synchronously
/// inline in an HTTP handler, so a second, plain version through the host
/// seam is simpler than threading async through workbenchRegistry's whole
/// call tree for one bool. Same "stale if status.json says
/// worker_state=running but updated_at is >10min old" contract as
/// loadGhidraStatus.
pub fn spool_status_stale(results: crate::host_fs::Root, request: crate::host_fs::Root) -> bool {
    use crate::host_fs::{host, ListFilter};
    let fs = host();
    if !fs.configured(results) {
        return false;
    }
    let Ok((body, _)) = fs.read(results, "status.json", 1024 * 1024) else {
        return true;
    };
    let Ok(value) = serde_json::from_slice::<Value>(&body) else {
        return true;
    };
    if value["worker_state"].as_str() != Some("running") {
        return false;
    }
    let Some(age) = fs.stat(results, "status.json").ok().and_then(|entry| entry.age()) else {
        return true;
    };
    if age <= std::time::Duration::from_secs(600) {
        return false;
    }
    // Re-check the live spool the same way worker.rs's read_spool_status
    // does: a stale status.json over a genuinely empty queue is a quiet
    // honeypot, not a dead worker.
    match fs.list(request, &ListFilter { suffix: ".request".into(), ..Default::default() }) {
        Ok(entries) => !entries.is_empty(),
        Err(_) => true,
    }
}

/// The analyzer catalog, scoped to one payload's classification — mirrors
/// workbenchRegistry exactly, including the "cape" entry, which is listed
/// (and can be selected/validated) but has no dispatch case in
/// submit_child: same "not implemented yet" gap the Go source itself has
/// today (its own comment: "#315's golden image doesn't exist yet").
pub fn registry(
    classification: &crate::payload_kind::PayloadClassification,
) -> Vec<WorkbenchAnalyzer> {
    let mut analyzers = registry_base(classification);
    let readiness = crate::analyzer_readiness::load();
    let now = chrono::Utc::now();
    for analyzer in &mut analyzers {
        analyzer.run_options = crate::run_options::spec_json_live(&analyzer.id, readiness.as_ref(), now);
    }
    analyzers
}

/// The classification a URL target gets (#4221): no file, so no static,
/// code or publishing analyzer applies; the routes that open URLs say so in
/// their own applicability.
pub fn url_classification() -> crate::payload_kind::PayloadClassification {
    crate::payload_kind::PayloadClassification {
        code: "url".into(),
        label: "URL".into(),
        platform: "Any".into(),
        category: "url".into(),
        analysis_path: "browser".into(),
        dynamic: true,
        truncated: false,
    }
}

const URL_NOT_FILE: &str = "a URL is not a file; this analyzer reads a sample's bytes";

fn registry_base(
    classification: &crate::payload_kind::PayloadClassification,
) -> Vec<WorkbenchAnalyzer> {
    let url_target = classification.code == "url";
    let option_schema = WorkbenchOptionSchema {
        timeout_min_seconds: 10,
        timeout_max_seconds: 86400,
        queue_age_min_seconds: 10,
        queue_age_max_seconds: 86400,
        retry_limit_max: 3,
    };
    let local_schema = WorkbenchOptionSchema {
        timeout_min_seconds: 5,
        timeout_max_seconds: 300,
        ..option_schema
    };

    let code_like = classification.category == "executable"
        || classification.category == "library"
        || classification.category == "binary";

    use crate::host_fs::Root;
    let pair = |request: Root, results: Root| directory_usable(request, true) && directory_usable(results, false);

    let ghidra_configured = pair(Root::GhidraRequests, Root::GhidraResults);
    let ghidra_healthy = ghidra_configured && !spool_status_stale(Root::GhidraResults, Root::GhidraRequests);

    let revdeck_configured = pair(Root::RevdeckRequests, Root::RevdeckResults);

    let cape_configured = pair(Root::CapeRequests, Root::CapeResults);

    // The GitHub analysis is not a workbench route (the dialog queues it through
    // /api/v1/github-analysis/submit), but the dialog's analyzer picker reads
    // its readiness here, with the rest. Its request spool is all it needs.
    let github_configured = directory_usable(Root::GithubAnalysisRequests, true);

    let linux_applicable = !url_target && classification.dynamic && classification.platform != "Windows";
    let windows_applicable = !url_target && classification.dynamic && classification.platform == "Windows";
    // #4522: the Windows sandbox also opens Office and PDF documents (shell association).
    let windows_sandbox_applicable = !url_target && crate::payload_kind::opens_in_windows_guest(classification);

    // The Linux spool keeps its /sandbox-requests and /sandbox-results defaults (host_fs::Root).
    let linux_configured = pair(Root::SandboxRequests, Root::SandboxResults);
    let windows_configured = pair(Root::WindowsSandboxRequests, Root::WindowsSandboxResults);
    let ghosts_configured = pair(Root::GhostsSandboxRequests, Root::GhostsSandboxResults);

    // #4031: a route is ready only when its spool is usable AND the host probe
    // (analyzer_readiness.rs) reports it ready. (available, reason) per route.
    let readiness = crate::analyzer_readiness::load();
    let now = chrono::Utc::now();
    let verdict = |configured: bool, unconfigured: &str, route: &str| {
        crate::analyzer_readiness::verdict(
            configured,
            unconfigured,
            crate::analyzer_readiness::probe_for(route, readiness.as_ref(), now),
        )
    };
    let linux = verdict(linux_configured, "Linux sandbox spool is not configured", "linux-sandbox");
    let windows = verdict(windows_configured, "Windows sandbox spool is not configured", "windows-sandbox");
    let ghosts = verdict(ghosts_configured, "GHOSTS sandbox spool is not configured", "windows-ghosts");
    let revdeck = verdict(revdeck_configured, "Rev\u{b7}Deck spool is not configured", "revdeck");
    let cape = verdict(cape_configured, "CAPE spool is not configured", "cape");
    // #4225: statictools share the Ghidra spool; the host probe reports the
    // statictools sidecar on its own (route "statictools").
    let statictools_configured = ghidra_configured;
    let statictools = verdict(statictools_configured, "Ghidra spool is not configured", "statictools");

    vec![
        WorkbenchAnalyzer {
            id: "deterministic".into(),
            display_name: "Deterministic local analysis".into(),
            description: "Hashes, type, entropy, strings, IOC extraction, YARA and bounded structural checks. The sample is never executed.".into(),
            accepted_kinds: vec!["all".into()],
            availability: "configured".into(),
            available: true,
            applicable: !url_target,
            reason: if url_target { URL_NOT_FILE.into() } else { "available for every captured payload".into() },
            result_link_shape: "/payload-analysis/{sha256}".into(),
            required_role: "admin".into(),
            confirmation: "none".into(),
            concurrency: "cpu".into(),
            local_only: true,
            default_options: default_options("deterministic"),
            option_schema: local_schema,
            ..Default::default()
        },
        WorkbenchAnalyzer {
            id: "ghidra".into(),
            display_name: "Ghidra headless".into(),
            description: "Disassembly plus deterministic statictools and the approved local advisory model slot.".into(),
            accepted_kinds: vec!["executable".into(), "library".into(), "binary".into()],
            availability: availability_name(ghidra_configured, ghidra_healthy).into(),
            available: ghidra_healthy,
            applicable: code_like,
            reason: analyzer_reason(code_like, ghidra_configured, ghidra_healthy, if url_target { URL_NOT_FILE } else { "payload does not contain a supported code image" }, "Ghidra spool is not configured", "Ghidra status is stale"),
            result_link_shape: "/ghidra/{sha256}".into(),
            required_role: "admin".into(),
            confirmation: "none".into(),
            concurrency: "shared-gpu".into(),
            local_only: true,
            gpu: true,
            default_options: default_options("ghidra"),
            option_schema,
            ..Default::default()
        },
        WorkbenchAnalyzer {
            id: "linux-sandbox".into(),
            display_name: "Linux sandbox".into(),
            description: "Dynamic detonation on the isolated Linux desktop guest (Ubuntu LTS with XFCE, LibreOffice, Firefox and Chrome; #4182): programs and scripts under strace, documents in LibreOffice, URLs in the browser, behind the route's network modes.".into(),
            accepted_kinds: vec!["linux".into(), "cross-platform".into(), "document".into(), "url".into()],
            availability: availability_name(linux_configured, linux.0).into(),
            available: linux.0,
            // #4182: URL runs open in the desktop's browser; which browsers the
            // image has comes from its inventory at run creation.
            applicable: linux_applicable || url_target,
            reason: if linux_applicable || url_target {
                linux.1.clone()
            } else if classification.truncated {
                "truncated ELF (#4043): the capture is cut short of its own segments and would fault at load, so no Linux detonation route applies".into()
            } else {
                "payload is not compatible with the Linux detonation route".into()
            },
            result_link_shape: "/payloads/{sha256}/sandbox".into(),
            required_role: "admin".into(),
            confirmation: "detonation".into(),
            concurrency: "linux-kvm".into(),
            local_only: true,
            detonates: true,
            default_options: default_options("linux-sandbox"),
            option_schema,
            ..Default::default()
        },
        WorkbenchAnalyzer {
            id: "windows-sandbox".into(),
            display_name: "Windows sandbox".into(),
            description: "Dynamic detonation in the isolated Windows KVM runner. The protected live VM cannot be selected here.".into(),
            accepted_kinds: vec!["windows".into(), "url".into()],
            availability: availability_name(windows_configured, windows.0).into(),
            available: windows.0,
            applicable: windows_sandbox_applicable || url_target,
            reason: if windows_sandbox_applicable || url_target { windows.1.clone() } else { "payload is not compatible with the Windows detonation route".into() },
            result_link_shape: "/payloads/{sha256}/sandbox".into(),
            required_role: "admin".into(),
            confirmation: "detonation".into(),
            concurrency: "windows-kvm".into(),
            local_only: true,
            detonates: true,
            default_options: default_options("windows-sandbox"),
            option_schema,
            ..Default::default()
        },
        WorkbenchAnalyzer {
            id: "windows-ghosts".into(),
            display_name: "Windows sandbox (WAN-permitted, GHOSTS)".into(),
            description: "Real internet access. Dynamic detonation on a separate, WAN-permitted Windows guest with a GHOSTS-driven NPC persona.".into(),
            accepted_kinds: vec!["windows".into()],
            availability: availability_name(ghosts_configured, ghosts.0).into(),
            available: ghosts.0,
            applicable: windows_applicable,
            reason: if windows_applicable { ghosts.1.clone() } else { "payload is not compatible with the Windows detonation route".into() },
            result_link_shape: "/payloads/{sha256}/sandbox".into(),
            required_role: "admin".into(),
            confirmation: "detonation".into(),
            concurrency: "windows-ghosts-kvm".into(),
            local_only: true,
            detonates: true,
            requires_opt_in: true,
            default_options: default_options("windows-sandbox"),
            option_schema,
            ..Default::default()
        },
        WorkbenchAnalyzer {
            id: "revdeck".into(),
            display_name: "Rev\u{b7}Deck / GhidrAssist".into(),
            description: "Rev\u{b7}Deck's own bounded, autonomous tool-calling loop against the Ghidra REST service, run standalone.".into(),
            accepted_kinds: vec!["executable".into(), "library".into()],
            availability: availability_name(revdeck_configured, revdeck.0).into(),
            available: revdeck.0,
            applicable: code_like,
            reason: if code_like { revdeck.1.clone() } else if url_target { URL_NOT_FILE.into() } else { "payload does not contain a supported code image".into() },
            result_link_shape: "/revdeck/{sha256}".into(),
            required_role: "admin".into(),
            confirmation: "none".into(),
            concurrency: "shared-gpu".into(),
            local_only: true,
            gpu: true,
            default_options: default_options("ghidra"),
            option_schema,
            ..Default::default()
        },
        WorkbenchAnalyzer {
            id: "cape".into(),
            display_name: "CAPE sandbox".into(),
            description: "Dynamic detonation in a dedicated CAPE-managed Windows guest, isolated from win11-sandbox. Purpose-built for debugger-class time evasion.".into(),
            accepted_kinds: vec!["windows".into()],
            availability: availability_name(cape_configured, cape.0).into(),
            available: cape.0,
            applicable: windows_applicable,
            reason: if windows_applicable {
                cape.1.clone()
            } else if url_target {
                "CAPE's URL tasks are not wired to the run dialog; URL runs use the Windows sandbox or the Browser-only check".into()
            } else {
                "payload is not compatible with the Windows detonation route".into()
            },
            result_link_shape: "/cape/{sha256}".into(),
            required_role: "admin".into(),
            confirmation: "detonation".into(),
            concurrency: "cape-kvm".into(),
            local_only: true,
            detonates: true,
            default_options: default_options("windows-sandbox"),
            option_schema,
            ..Default::default()
        },
        // #4225: capa, FLOSS and LIEF without Ghidra: a statictools request in
        // the Ghidra spool, drained by the host worker without the Ghidra REST
        // service or the GPU.
        WorkbenchAnalyzer {
            id: "statictools".into(),
            display_name: "Static tools (capa, FLOSS, LIEF)".into(),
            description: "Capabilities (capa), decoded strings (FLOSS), structure (LIEF) and fuzzy hashes, without Ghidra or the GPU. The sample is never executed.".into(),
            accepted_kinds: vec!["executable".into(), "library".into(), "binary".into()],
            availability: availability_name(statictools_configured, statictools.0).into(),
            available: statictools.0,
            applicable: code_like,
            reason: if !code_like {
                if url_target { URL_NOT_FILE.into() } else { "payload does not contain a supported code image".into() }
            } else {
                statictools.1.clone()
            },
            result_link_shape: "/ghidra/{sha256}".into(),
            required_role: "admin".into(),
            confirmation: "none".into(),
            concurrency: "cpu".into(),
            local_only: true,
            default_options: default_options("statictools"),
            option_schema,
            ..Default::default()
        },
        // #4221: the Browser-only check, a disposable browser in a Windows
        // sandbox guest (same host, spool, images and network modes).
        WorkbenchAnalyzer {
            id: "browser-check".into(),
            display_name: "Browser-only check".into(),
            description: "Opens the link in a disposable browser in a Windows sandbox guest, in the guarded network by default: page capture, redirects, downloads (kept as payloads, never run outside the guest), screenshots and network.".into(),
            accepted_kinds: vec!["url".into()],
            availability: availability_name(windows_configured, windows.0).into(),
            available: windows.0,
            applicable: url_target,
            reason: if url_target { windows.1.clone() } else { "the Browser-only check opens a URL; it does not take a file".into() },
            result_link_shape: "/payloads/{sha256}/sandbox".into(),
            required_role: "admin".into(),
            confirmation: "detonation".into(),
            concurrency: "windows-kvm".into(),
            local_only: true,
            detonates: true,
            default_options: default_options("browser-check"),
            option_schema,
            ..Default::default()
        },
        WorkbenchAnalyzer {
            id: "github".into(),
            display_name: "GitHub analysis (public)".into(),
            description: "Uploads the sample, password-protected, to the public repository Xore/Honeypot for third-party scanning. The scan results and the generated rules become public there; the archive is removed after success.".into(),
            accepted_kinds: vec!["all".into()],
            availability: availability_name(github_configured, github_configured).into(),
            available: github_configured,
            applicable: !url_target,
            reason: if url_target {
                URL_NOT_FILE.into()
            } else if github_configured {
                "ready".into()
            } else {
                "GitHub analysis publishing is not configured on this host".into()
            },
            result_link_shape: "/github-analysis/{sha256}".into(),
            required_role: "admin".into(),
            confirmation: "publish".into(),
            concurrency: "github".into(),
            local_only: false,
            externally_sends: true,
            requires_opt_in: true,
            default_options: default_options("github"),
            option_schema: local_schema,
            ..Default::default()
        },
    ]
}

pub fn analyzer_by_id<'a>(
    items: &'a [WorkbenchAnalyzer],
    id: &str,
) -> Option<&'a WorkbenchAnalyzer> {
    items.iter().find(|item| item.id == id)
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn random_id(prefix: &str) -> String {
    use rand::Rng;
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    format!("{prefix}_{}", to_hex(&bytes))
}

pub fn idempotency_key(
    hash: &str,
    recipe_id: &str,
    revision: i64,
    owner: &str,
    selections: &[WorkbenchSelection],
    privacy: &crate::run_options::RunPrivacy,
) -> String {
    let body = serde_json::to_string(selections).unwrap_or_default();
    let privacy = serde_json::to_string(privacy).unwrap_or_default();
    let material = format!("{hash}\x00{recipe_id}\x00{revision}\x00{owner}\x00{body}\x00{privacy}");
    let digest = Sha256::digest(material.as_bytes());
    to_hex(&digest)
}

/// How long an identical submit counts as the same one (#4582): a double
/// click or a retried request within this window lands on the run already in
/// flight. Any later submit of the same sample and options is a new run.
pub const SUBMIT_WINDOW_SECONDS: i64 = 30;

/// The run id for a submit (#4582): the identical-submit key, the window it
/// falls in, and a salt (empty for the window's own id). Ids stay
/// `run_` + 64 hex.
pub fn run_id_for(idempotency: &str, window: i64, salt: &str) -> String {
    let digest = Sha256::digest(format!("{idempotency}\x00{window}\x00{salt}").as_bytes());
    format!("run_{}", to_hex(&digest))
}

/// The windows an identical submit at `unix_seconds` may share a run with:
/// its own and the one before, so a pair straddling a boundary still matches.
pub fn submit_windows(unix_seconds: i64) -> [i64; 2] {
    let own = unix_seconds.div_euclid(SUBMIT_WINDOW_SECONDS);
    [own, own - 1]
}

pub fn valid_id(id: &str, prefix: &str) -> bool {
    match id.strip_prefix(prefix) {
        Some(rest) => rest.len() == 32 && rest.chars().all(|c| c.is_ascii_hexdigit()),
        None => false,
    }
}

pub fn valid_run_id(id: &str) -> bool {
    match id.strip_prefix("run_") {
        Some(rest) => rest.len() == 64 && rest.chars().all(|c| c.is_ascii_hexdigit()),
        None => false,
    }
}

/// States a run or child never leaves. Public because the reconcile
/// sweeper (#1801) excludes them in the Elasticsearch query rather than
/// fetching every run and discarding most of them.
pub const TERMINAL_STATES: &[&str] = &["completed", "skipped", "failed", "timed_out", "cancelled"];

pub fn is_terminal_state(state: &str) -> bool {
    TERMINAL_STATES.contains(&state)
}

/// Recomputes run.state from its children's states and bumps updated_at —
/// mirrors updateWorkbenchRunState's priority order exactly (running beats
/// partial beats completed beats timed_out beats failed beats cancelled).
pub fn update_run_state(run: &mut WorkbenchRun) {
    let mut counts = std::collections::HashMap::new();
    for child in &run.children {
        *counts.entry(child.state.clone()).or_insert(0i64) += 1;
    }
    let get = |state: &str| *counts.get(state).unwrap_or(&0);
    run.state = if get("queued") + get("claimed") + get("running") > 0 {
        "running"
    } else if get("unknown") > 0 {
        // Keep unresolved runs eligible for reconciliation and submit deduplication.
        "unknown"
    } else if get("completed") > 0
        && get("failed") + get("timed_out") + get("cancelled") + get("skipped") > 0
    {
        "partial"
    } else if get("completed") > 0 {
        "completed"
    } else if get("timed_out") > 0 {
        "timed_out"
    } else if get("failed") > 0 {
        "failed"
    } else if get("cancelled") > 0 {
        "cancelled"
    } else {
        "completed"
    }
    .to_string();
    run.updated_at = chrono::Utc::now().to_rfc3339();
}

#[cfg(test)]
mod registry_tests {
    use super::*;

    fn classify(bytes: &[u8]) -> crate::payload_kind::PayloadClassification {
        crate::payload_kind::classify_payload(bytes)
    }

    /// #4102 addendum 6: the dialog's analyzer picker reads the GitHub analysis's
    /// readiness from the catalog. It is listed for every payload, says it
    /// publishes, and is never one of the workbench's own routes.
    #[test]
    fn the_catalog_lists_the_github_analysis_as_an_opt_in_publisher() {
        for head in [&b"MZ\x90\x00"[..], &b"\x7fELF\x02\x01\x01\x00"[..], &b"#!/bin/sh\n"[..]] {
            let registry = registry_base(&classify(head));
            let github = analyzer_by_id(&registry, "github").expect("github row");
            assert!(github.applicable, "any captured payload can be published");
            assert!(github.externally_sends && !github.local_only);
            assert!(github.requires_opt_in, "never picked by default");
            assert_eq!(github.confirmation, "publish");
            assert!(!ALLOWED_ANALYZERS.contains(&"github"), "a workbench run cannot carry it");
        }
    }

    /// #4522: a PDF or Office document can go to the Windows sandbox (Acrobat,
    /// Office), but not to CAPE (no Office) or the GHOSTS guest.
    #[test]
    fn documents_go_to_the_windows_sandbox_only() {
        let registry = registry_base(&classify(b"%PDF-1.7\n1 0 obj"));
        let applicable = |id: &str| analyzer_by_id(&registry, id).expect("row").applicable;
        assert!(applicable("windows-sandbox"));
        assert!(!applicable("cape"));
        assert!(!applicable("windows-ghosts"));
        let registry = registry_base(&classify(b"just some notes\n"));
        assert!(!analyzer_by_id(&registry, "windows-sandbox").expect("row").applicable);
    }

    #[test]
    fn an_identical_submit_shares_a_run_only_within_its_window() {
        let key = "k".repeat(64);
        let a = run_id_for(&key, 100, "");
        assert!(valid_run_id(&a));
        assert_eq!(a, run_id_for(&key, 100, ""), "the same window is the same run");
        assert_ne!(a, run_id_for(&key, 101, ""), "a later window is a new run");
        assert_ne!(a, run_id_for(&key, 100, "1"), "a salted id is a new run");
        assert_eq!(submit_windows(SUBMIT_WINDOW_SECONDS * 7), [7, 6]);
        assert_eq!(submit_windows(SUBMIT_WINDOW_SECONDS * 7 + SUBMIT_WINDOW_SECONDS - 1), [7, 6]);
    }
}
