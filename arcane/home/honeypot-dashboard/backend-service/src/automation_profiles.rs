//! Automation profiles (APIARY #4338 part B): what the automated user in a
//! sandbox guest does (click through installers and dialogs, open documents,
//! enable macros, browse, type, move the mouse, scroll), its timing, and which
//! analyzers a run with the profile adds.
//!
//! Profiles are team resources, stored server-side in Elasticsearch: every
//! signed-in operator lists them and picks one in the run dialog or a preset;
//! the profile's creator or an admin edits or deletes it. Built-in profiles
//! live in code and cannot be changed. Each profile may be the default for
//! payload types (PE, ELF, document, URL, email); a custom default wins over
//! the built-in one, and the run option `automation_profile: "auto"` resolves
//! to it when the run is created.
//!
//! A run never stores a reference that could change under it: at creation the
//! chosen profile is resolved and its actions and timing are embedded in the
//! run options (`RunOptions::automation`), which the sandbox runners read from
//! the request marker (Windows: the version 3 guest orchestrator; Linux: the
//! interaction module; CAPE: its human module).

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::es::Es;

pub const PROFILES_INDEX: &str = "dashboard-automation-profiles-v1";
pub const SCHEMA_VERSION: i64 = 1;
pub const MAX_PROFILES: usize = 200;
pub const PROFILE_TYPES: &[&str] = &["pe", "elf", "document", "url", "email"];
/// Analyzers a profile may add to its runs (the sandbox's companions).
pub const AFTER_ANALYZERS: &[&str] = &["deterministic", "ghidra", "revdeck", "cape"];
const MAX_LABELS: usize = 20;
const MAX_LABEL_CHARS: usize = 40;
const MAX_URLS: usize = 5;
/// #4370: the Windows guest resumes after the automation's reboot (the
/// orchestrator's resume step, the telemetry collector reconnects); the other
/// routes ignore a profile's reboot, for this reason.
pub const REBOOT_ROUTES: &[&str] = &[crate::run_options::WINDOWS_ROUTE];
pub const REBOOT_UNSUPPORTED: &str = "Not on this route: the Linux guest ends its job on a reboot by design (#4047) and CAPE keeps its own analysis cycle, so a profile's reboot is skipped here. The Windows guest reboots once and resumes.";
pub const REBOOT_AFTER_DEFAULT: u32 = 60;
pub const REBOOT_AFTER_RANGE: std::ops::RangeInclusive<u32> = 10..=600;

/// Why a route does not run a profile's reboot ("" when it does).
pub fn reboot_reason(route: &str) -> &'static str {
    if REBOOT_ROUTES.contains(&route) { "" } else { REBOOT_UNSUPPORTED }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct AutomationActions {
    pub click_dialogs: bool,
    pub extra_labels: Vec<String>,
    pub move_mouse: bool,
    pub scroll: bool,
    pub type_text: bool,
    pub open_documents: bool,
    pub enable_macros: bool,
    pub browse_urls: Vec<String>,
    pub reboot: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct AutomationTiming {
    pub start_delay_seconds: u32,
    pub interval_min_ms: u32,
    pub interval_max_ms: u32,
    /// #4370: seconds after the sample started when the automation reboots the
    /// guest (only with `actions.reboot`, once per run, Windows guests).
    pub reboot_after_seconds: u32,
}

impl Default for AutomationTiming {
    fn default() -> Self {
        Self { start_delay_seconds: 0, interval_min_ms: 800, interval_max_ms: 2500, reboot_after_seconds: REBOOT_AFTER_DEFAULT }
    }
}

/// What a run carries of its profile (resolved at creation, never a reference).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct AutomationSpec {
    pub id: String,
    pub name: String,
    pub actions: AutomationActions,
    pub timing: AutomationTiming,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct AutomationProfile {
    pub schema_version: i64,
    pub id: String,
    pub owner: String,
    pub name: String,
    pub description: String,
    pub builtin: bool,
    pub actions: AutomationActions,
    pub timing: AutomationTiming,
    pub analyzers_after: Vec<String>,
    pub defaults_for: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl AutomationProfile {
    pub fn spec(&self) -> AutomationSpec {
        AutomationSpec { id: self.id.clone(), name: self.name.clone(), actions: self.actions.clone(), timing: self.timing.clone() }
    }
}

/// The editable part, as the dashboard sends it.
#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ProfileInput {
    pub name: String,
    pub description: String,
    pub actions: AutomationActions,
    pub timing: AutomationTiming,
    pub analyzers_after: Vec<String>,
    pub defaults_for: Vec<String>,
}

fn builtin(id: &str, name: &str, description: &str, actions: AutomationActions, timing: AutomationTiming, after: &[&str], types: &[&str]) -> AutomationProfile {
    AutomationProfile {
        schema_version: SCHEMA_VERSION,
        id: id.into(),
        owner: "built-in".into(),
        name: name.into(),
        description: description.into(),
        builtin: true,
        actions,
        timing,
        analyzers_after: after.iter().map(|s| s.to_string()).collect(),
        defaults_for: types.iter().map(|s| s.to_string()).collect(),
        created_at: String::new(),
        updated_at: String::new(),
    }
}

/// The profiles every installation has.
pub fn builtins() -> Vec<AutomationProfile> {
    let t = |min, max| AutomationTiming { start_delay_seconds: 0, interval_min_ms: min, interval_max_ms: max, ..Default::default() };
    vec![
        builtin(
            "builtin-installer",
            "Installer click-through",
            "Clicks the affirmative button of every installer page and dialog (Next, I Agree, Install, Finish, Yes) and moves the mouse like a person.",
            AutomationActions { click_dialogs: true, move_mouse: true, extra_labels: vec!["Next >".into(), "I Agree".into(), "Install".into(), "Finish".into()], ..Default::default() },
            t(600, 1500),
            &["deterministic"],
            &["pe"],
        ),
        builtin(
            "builtin-document",
            "Document reader",
            "Reads the document: switches a read-only document to editing (Edit Document), enables content and macros when the office suite asks, scrolls, clicks dialogs away.",
            AutomationActions { click_dialogs: true, enable_macros: true, scroll: true, move_mouse: true, ..Default::default() },
            t(1200, 3500),
            &["deterministic"],
            &["document", "email"],
        ),
        builtin(
            "builtin-browser",
            "Web user",
            "Moves the mouse, scrolls the page and clicks dialogs away, like someone reading a web page.",
            AutomationActions { click_dialogs: true, move_mouse: true, scroll: true, ..Default::default() },
            t(1500, 4000),
            &[],
            &["url"],
        ),
        builtin(
            "builtin-console",
            "Present user",
            "A user who is there but does little: mouse movement and dialog clicks only (the Linux guest's console user).",
            AutomationActions { click_dialogs: true, move_mouse: true, ..Default::default() },
            t(2000, 6000),
            &[],
            &["elf"],
        ),
    ]
}

fn valid_custom_id(id: &str) -> bool {
    crate::workbench_domain::valid_id(id, "profile_")
}

pub fn valid_profile_ref(id: &str) -> bool {
    valid_custom_id(id) || builtins().iter().any(|p| p.id == id)
}

/// Checks and normalizes a profile's editable part.
pub fn normalize_input(mut input: ProfileInput) -> Result<ProfileInput, String> {
    input.name = input.name.trim().to_string();
    if input.name.is_empty() || input.name.chars().count() > 80 || input.name.chars().any(char::is_control) {
        return Err("a profile name is 1 to 80 characters without control characters".into());
    }
    input.description = input.description.trim().to_string();
    if input.description.chars().count() > 500 || input.description.chars().any(|c| c.is_control() && c != '\n') {
        return Err("the description is at most 500 characters".into());
    }
    let a = &mut input.actions;
    a.extra_labels = a.extra_labels.iter().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
    if a.extra_labels.len() > MAX_LABELS {
        return Err(format!("at most {MAX_LABELS} extra button labels"));
    }
    for label in &a.extra_labels {
        if label.chars().count() > MAX_LABEL_CHARS || label.chars().any(char::is_control) {
            return Err(format!("button label {label:?} is longer than {MAX_LABEL_CHARS} characters or has control characters"));
        }
    }
    if a.browse_urls.len() > MAX_URLS {
        return Err(format!("at most {MAX_URLS} URLs to browse"));
    }
    // The guest opens these inside its own network mode; the same rules as a
    // URL target (scheme, host shape, no credentials, no internal addresses).
    a.browse_urls = a
        .browse_urls
        .iter()
        .map(|u| crate::run_target::normalize_url(u.trim()).map_err(|e| format!("browse URL {u:?}: {e}")))
        .collect::<Result<_, _>>()?;
    let t = &input.timing;
    if t.start_delay_seconds > 120 {
        return Err("the start delay is at most 120 seconds".into());
    }
    if !(100..=30_000).contains(&t.interval_min_ms) || !(200..=60_000).contains(&t.interval_max_ms) || t.interval_max_ms <= t.interval_min_ms {
        return Err("the step interval is 100 ms to 60 s, its maximum above its minimum".into());
    }
    if !REBOOT_AFTER_RANGE.contains(&t.reboot_after_seconds) {
        return Err(format!("the reboot comes {} to {} seconds after the sample started", REBOOT_AFTER_RANGE.start(), REBOOT_AFTER_RANGE.end()));
    }
    let mut after = Vec::new();
    for id in input.analyzers_after.iter().map(|s| s.trim().to_string()) {
        if !AFTER_ANALYZERS.contains(&id.as_str()) {
            return Err(format!("unknown analyzer {id:?} (one of {})", AFTER_ANALYZERS.join(", ")));
        }
        if !after.contains(&id) {
            after.push(id);
        }
    }
    input.analyzers_after = after;
    let mut types = Vec::new();
    for ty in input.defaults_for.iter().map(|s| s.trim().to_string()) {
        if !PROFILE_TYPES.contains(&ty.as_str()) {
            return Err(format!("unknown payload type {ty:?} (one of {})", PROFILE_TYPES.join(", ")));
        }
        if !types.contains(&ty) {
            types.push(ty);
        }
    }
    input.defaults_for = types;
    Ok(input)
}

/// The payload type a classification (or a URL target) maps to for defaults.
pub fn payload_type(code: &str, category: &str, label: &str, url_run: bool) -> Option<&'static str> {
    if url_run {
        return Some("url");
    }
    let label = label.to_ascii_lowercase();
    if code == "eml" || code == "email" || label.contains("e-mail") || label.contains("email message") {
        return Some("email");
    }
    match code {
        c if c.starts_with("pe-") || c == "msi" => Some("pe"),
        c if c.starts_with("elf") => Some("elf"),
        _ if category == "document" => Some("document"),
        _ => None,
    }
}

async fn custom(es: &Es) -> anyhow::Result<Vec<AutomationProfile>> {
    let result = es
        .search_index(
            &[PROFILES_INDEX],
            json!({
                "size": MAX_PROFILES,
                "query": {"bool": {"filter": [{"term": {"schema_version": SCHEMA_VERSION}}]}},
                "sort": [{"created_at": {"order": "asc", "unmapped_type": "date"}}]
            }),
        )
        .await?;
    Ok(result["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|hit| serde_json::from_value::<AutomationProfile>(hit["_source"].clone()).ok())
        .filter(|p| valid_custom_id(&p.id) && !p.builtin)
        .collect())
}

/// Built-ins first, then the team's profiles. An index that does not exist yet
/// is an empty list.
pub async fn list(es: &Es) -> anyhow::Result<Vec<AutomationProfile>> {
    let mut all = builtins();
    match custom(es).await {
        Ok(found) => all.extend(found),
        Err(err) if err.to_string().contains("index_not_found") => {}
        Err(err) => return Err(err),
    }
    Ok(all)
}

pub async fn get(es: &Es, id: &str) -> Option<AutomationProfile> {
    if let Some(found) = builtins().into_iter().find(|p| p.id == id) {
        return Some(found);
    }
    if !valid_custom_id(id) {
        return None;
    }
    let doc = es.get_doc(PROFILES_INDEX, id).await.ok().flatten()?;
    serde_json::from_value::<AutomationProfile>(doc).ok().filter(|p| p.id == id && !p.builtin)
}

/// The default profile for a payload type: the most recently updated custom
/// profile naming it, else the built-in one.
pub fn default_for<'a>(profiles: &'a [AutomationProfile], ty: &str) -> Option<&'a AutomationProfile> {
    profiles
        .iter()
        .filter(|p| !p.builtin && p.defaults_for.iter().any(|t| t == ty))
        .max_by(|a, b| a.updated_at.cmp(&b.updated_at))
        .or_else(|| profiles.iter().find(|p| p.builtin && p.defaults_for.iter().any(|t| t == ty)))
}

pub async fn create(es: &Es, owner: &str, input: ProfileInput) -> Result<AutomationProfile, String> {
    let input = normalize_input(input)?;
    let existing = custom(es).await.unwrap_or_default();
    if existing.len() >= MAX_PROFILES {
        return Err(format!("the team keeps at most {MAX_PROFILES} profiles; delete one first"));
    }
    let now = chrono::Utc::now().to_rfc3339();
    let profile = AutomationProfile {
        schema_version: SCHEMA_VERSION,
        id: crate::workbench_domain::random_id("profile"),
        owner: owner.to_string(),
        name: input.name,
        description: input.description,
        builtin: false,
        actions: input.actions,
        timing: input.timing,
        analyzers_after: input.analyzers_after,
        defaults_for: input.defaults_for,
        created_at: now.clone(),
        updated_at: now,
    };
    es.index_doc_listed(PROFILES_INDEX, &profile.id, json!(profile)).await.map_err(|e| e.to_string())?;
    Ok(profile)
}

/// Who may change a profile: its creator or an admin; nobody a built-in.
pub fn may_edit(profile: &AutomationProfile, actor: &str, admin: bool) -> Result<(), String> {
    if profile.builtin {
        return Err("built-in profiles cannot be changed; save a copy under a new name".into());
    }
    if profile.owner != actor && !admin {
        return Err("only the profile's creator or an admin can change it".into());
    }
    Ok(())
}

pub async fn update(es: &Es, actor: &str, admin: bool, id: &str, input: ProfileInput) -> Result<AutomationProfile, (u16, String)> {
    let input = normalize_input(input).map_err(|e| (400, e))?;
    let mut profile = get(es, id).await.ok_or((404, "profile not found".to_string()))?;
    may_edit(&profile, actor, admin).map_err(|e| (403, e))?;
    profile.name = input.name;
    profile.description = input.description;
    profile.actions = input.actions;
    profile.timing = input.timing;
    profile.analyzers_after = input.analyzers_after;
    profile.defaults_for = input.defaults_for;
    profile.updated_at = chrono::Utc::now().to_rfc3339();
    es.index_doc_listed(PROFILES_INDEX, &profile.id, json!(profile)).await.map_err(|e| (502, e.to_string()))?;
    Ok(profile)
}

pub async fn delete(es: &Es, actor: &str, admin: bool, id: &str) -> Result<(), (u16, String)> {
    let profile = get(es, id).await.ok_or((404, "profile not found".to_string()))?;
    may_edit(&profile, actor, admin).map_err(|e| (403, e))?;
    es.delete_doc_listed(PROFILES_INDEX, id).await.map_err(|e| (502, e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> ProfileInput {
        ProfileInput { name: "Mine".into(), timing: AutomationTiming::default(), ..Default::default() }
    }

    #[test]
    fn builtins_are_valid_and_cover_every_type() {
        for p in builtins() {
            let checked = normalize_input(ProfileInput {
                name: p.name.clone(),
                description: p.description.clone(),
                actions: p.actions.clone(),
                timing: p.timing.clone(),
                analyzers_after: p.analyzers_after.clone(),
                defaults_for: p.defaults_for.clone(),
            });
            assert!(checked.is_ok(), "{}: {checked:?}", p.id);
            assert!(valid_profile_ref(&p.id));
        }
        for ty in PROFILE_TYPES {
            assert!(default_for(&builtins(), ty).is_some(), "{ty}");
        }
    }

    #[test]
    fn a_custom_default_wins_over_the_builtin() {
        let mut all = builtins();
        all.push(AutomationProfile { id: format!("profile_{}", "a".repeat(32)), defaults_for: vec!["pe".into()], updated_at: "2026-12-04T00:00:00Z".into(), ..Default::default() });
        assert_eq!(default_for(&all, "pe").unwrap().id, format!("profile_{}", "a".repeat(32)));
        assert_eq!(default_for(&all, "url").unwrap().id, "builtin-browser");
    }

    #[test]
    fn inputs_are_bounded() {
        assert!(normalize_input(input()).is_ok());
        let bad = |f: &dyn Fn(&mut ProfileInput)| {
            let mut i = input();
            f(&mut i);
            normalize_input(i).is_err()
        };
        assert!(bad(&|i| i.name = " ".into()));
        assert!(!bad(&|i| i.actions.reboot = true));
        assert!(bad(&|i| i.timing.reboot_after_seconds = 5));
        assert!(bad(&|i| i.timing.reboot_after_seconds = 601));
        assert!(bad(&|i| i.actions.extra_labels = vec!["x".into(); 21]));
        assert!(bad(&|i| i.actions.extra_labels = vec!["y".repeat(41)]));
        assert!(bad(&|i| i.actions.browse_urls = vec!["file:///etc/passwd".into()]));
        assert!(bad(&|i| i.timing.interval_min_ms = 50));
        assert!(bad(&|i| i.timing = AutomationTiming { start_delay_seconds: 0, interval_min_ms: 900, interval_max_ms: 800, ..Default::default() }));
        assert!(bad(&|i| i.analyzers_after = vec!["windows-sandbox".into()]));
        assert!(bad(&|i| i.defaults_for = vec!["apk".into()]));
        let mut i = input();
        i.analyzers_after = vec!["ghidra".into(), "ghidra".into()];
        i.defaults_for = vec![" pe ".into()];
        let out = normalize_input(i).unwrap();
        assert_eq!(out.analyzers_after, ["ghidra"]);
        assert_eq!(out.defaults_for, ["pe"]);
    }

    #[test]
    fn reboot_runs_on_windows_only_and_old_profiles_get_the_default_delay() {
        assert_eq!(reboot_reason("windows-sandbox"), "");
        assert_eq!(reboot_reason("linux-sandbox"), REBOOT_UNSUPPORTED);
        assert_eq!(reboot_reason("cape"), REBOOT_UNSUPPORTED);
        // A profile stored before #4370 has no reboot_after_seconds.
        let old: AutomationTiming = serde_json::from_value(json!({"start_delay_seconds": 0, "interval_min_ms": 800, "interval_max_ms": 2500})).unwrap();
        assert_eq!(old.reboot_after_seconds, REBOOT_AFTER_DEFAULT);
    }

    #[test]
    fn edits_are_for_the_creator_or_an_admin() {
        let p = AutomationProfile { owner: "alice".into(), ..Default::default() };
        assert!(may_edit(&p, "alice", false).is_ok());
        assert!(may_edit(&p, "bob", false).is_err());
        assert!(may_edit(&p, "bob", true).is_ok());
        assert!(may_edit(&builtins()[0], "bob", true).is_err());
    }

    #[test]
    fn payload_types_for_defaults() {
        assert_eq!(payload_type("pe-exe", "executable", "", false), Some("pe"));
        assert_eq!(payload_type("elf-exe", "executable", "", false), Some("elf"));
        assert_eq!(payload_type("pdf", "document", "", false), Some("document"));
        assert_eq!(payload_type("text", "text", "", true), Some("url"));
        assert_eq!(payload_type("zip", "archive", "", false), None);
    }

    #[test]
    fn a_run_spec_round_trips_as_the_runners_read_it() {
        let spec = builtins()[0].spec();
        let value = serde_json::to_value(&spec).unwrap();
        assert_eq!(value["actions"]["click_dialogs"], true);
        assert_eq!(value["timing"]["interval_min_ms"], 600);
        let back: AutomationSpec = serde_json::from_value(value).unwrap();
        assert_eq!(back, spec);
    }
}
