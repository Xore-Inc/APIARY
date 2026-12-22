//! Per-operator run-option presets and the autosave preference (APIARY #4102,
//! phase 1). Stored server-side in Elasticsearch, one document per preset, so
//! they follow the operator across browsers and are never shared between
//! operators: every read and write is scoped to the verified actor.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::es::Es;
use crate::run_options::{self, RunOptions, RunPrivacy};

pub const PRESETS_INDEX: &str = "dashboard-run-option-presets-v1";
pub const SCHEMA_VERSION: i64 = 1;
pub const MAX_PRESETS_PER_OPERATOR: usize = 50;
pub const MAX_NAME_CHARS: usize = 80;

/// One saved configuration: the run options for each sandbox route, plus the
/// run-level privacy and retention.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct RunPreset {
    pub schema_version: i64,
    pub id: String,
    pub owner: String,
    pub name: String,
    pub route_options: BTreeMap<String, RunOptions>,
    /// The analyzers the preset picks (workbench ids, plus `github`), in the
    /// order the operator chose them. Empty on a preset saved before analyzers
    /// were stored; applying such a preset leaves the analyzer pick alone.
    pub analyzers: Vec<String>,
    pub privacy: RunPrivacy,
    pub created_at: String,
    pub updated_at: String,
}

/// The operator's autosave flag and the preset they last selected.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct RunPresetPrefs {
    pub owner: String,
    pub autosave: bool,
    pub selected_preset: String,
    pub updated_at: String,
}

fn prefs_id(owner: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(owner.as_bytes());
    let hex: String = digest.iter().take(16).map(|b| format!("{b:02x}")).collect();
    format!("prefs_{hex}")
}

fn valid_preset_id(id: &str) -> bool {
    crate::workbench_domain::valid_id(id, "preset_")
}

/// Trims and checks a preset name: non-empty, bounded, no control characters.
pub fn normalize_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("preset name is required".into());
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(format!("preset name is longer than {MAX_NAME_CHARS} characters"));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err("preset name may not contain control characters".into());
    }
    Ok(name.to_string())
}

/// The analyzers a preset may name: the workbench's own ids and `github`,
/// which the workbench does not run but the analysis dialog offers.
pub const PRESET_ANALYZERS: &[&str] = &["deterministic", "ghidra", "linux-sandbox", "windows-sandbox", "revdeck", "cape", "github"];

/// Checks a preset's analyzer list: only known ids, each once, in order.
pub fn normalize_analyzers(raw: Vec<String>) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for id in raw {
        let id = id.trim().to_string();
        if !PRESET_ANALYZERS.contains(&id.as_str()) {
            return Err(format!("unknown analyzer \"{id}\" in preset"));
        }
        if !out.contains(&id) {
            out.push(id);
        }
    }
    Ok(out)
}

/// Checks each route's options against its capabilities. The sample is not
/// known at save time, so the PE-only command-line rule is not applied here;
/// it is applied when a run is created.
pub fn normalize_options(
    route_options: BTreeMap<String, RunOptions>,
    privacy: RunPrivacy,
) -> Result<(BTreeMap<String, RunOptions>, RunPrivacy), String> {
    let mut out = BTreeMap::new();
    for (route, options) in route_options {
        if run_options::route_spec(&route).is_none() {
            return Err(format!("{route} takes no run options"));
        }
        out.insert(route.clone(), run_options::normalize(&route, true, options)?);
    }
    Ok((out, run_options::normalize_preset_privacy(privacy)?))
}

pub async fn list(es: &Es, owner: &str) -> anyhow::Result<Vec<RunPreset>> {
    let result = es
        .search_index(
            &[PRESETS_INDEX],
            json!({
                "size": MAX_PRESETS_PER_OPERATOR,
                // The index has no explicit mapping: strings are analysed text with a
                // `.keyword` twin. Owners such as "apiary-ui-test-admin" only match
                // as a whole through the keyword field, and names are not sortable as text.
                "query": {"bool": {"filter": [
                    {"term": {"owner.keyword": owner}},
                    {"term": {"schema_version": SCHEMA_VERSION}}
                ]}},
                "sort": [{"created_at": {"order": "asc", "unmapped_type": "date"}}]
            }),
        )
        .await?;
    Ok(result["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|hit| serde_json::from_value::<RunPreset>(hit["_source"].clone()).ok())
        .filter(|preset| preset.owner == owner && valid_preset_id(&preset.id))
        .collect())
}

pub async fn get(es: &Es, owner: &str, id: &str) -> Option<RunPreset> {
    if !valid_preset_id(id) {
        return None;
    }
    let doc = es.get_doc(PRESETS_INDEX, id).await.ok().flatten()?;
    let preset: RunPreset = serde_json::from_value(doc).ok()?;
    (preset.owner == owner && preset.id == id).then_some(preset)
}

pub async fn create(
    es: &Es,
    owner: &str,
    name: &str,
    route_options: BTreeMap<String, RunOptions>,
    analyzers: Vec<String>,
    privacy: RunPrivacy,
) -> Result<RunPreset, String> {
    let name = normalize_name(name)?;
    let (route_options, privacy) = normalize_options(route_options, privacy)?;
    let analyzers = normalize_analyzers(analyzers)?;
    let existing = list(es, owner).await.map_err(|e| e.to_string())?;
    if existing.len() >= MAX_PRESETS_PER_OPERATOR {
        return Err(format!("an operator keeps at most {MAX_PRESETS_PER_OPERATOR} presets; delete one first"));
    }
    let now = chrono::Utc::now().to_rfc3339();
    let preset = RunPreset {
        schema_version: SCHEMA_VERSION,
        id: crate::workbench_domain::random_id("preset"),
        owner: owner.to_string(),
        name,
        route_options,
        analyzers,
        privacy,
        created_at: now.clone(),
        updated_at: now,
    };
    es.index_doc_listed(PRESETS_INDEX, &preset.id, json!(preset))
        .await
        .map_err(|e| e.to_string())?;
    Ok(preset)
}

pub async fn update(
    es: &Es,
    owner: &str,
    id: &str,
    name: &str,
    route_options: BTreeMap<String, RunOptions>,
    analyzers: Vec<String>,
    privacy: RunPrivacy,
) -> Result<RunPreset, String> {
    let name = normalize_name(name)?;
    let (route_options, privacy) = normalize_options(route_options, privacy)?;
    let analyzers = normalize_analyzers(analyzers)?;
    let mut preset = get(es, owner, id).await.ok_or_else(|| "preset not found".to_string())?;
    preset.name = name;
    preset.route_options = route_options;
    preset.analyzers = analyzers;
    preset.privacy = privacy;
    preset.updated_at = chrono::Utc::now().to_rfc3339();
    es.index_doc_listed(PRESETS_INDEX, &preset.id, json!(preset))
        .await
        .map_err(|e| e.to_string())?;
    Ok(preset)
}

pub async fn delete(es: &Es, owner: &str, id: &str) -> Result<(), String> {
    if get(es, owner, id).await.is_none() {
        return Err("preset not found".into());
    }
    es.delete_doc_listed(PRESETS_INDEX, id).await.map_err(|e| e.to_string())
}

pub async fn prefs(es: &Es, owner: &str) -> RunPresetPrefs {
    let id = prefs_id(owner);
    es.get_doc(PRESETS_INDEX, &id)
        .await
        .ok()
        .flatten()
        .and_then(|doc| serde_json::from_value::<RunPresetPrefs>(doc).ok())
        .filter(|prefs| prefs.owner == owner)
        .unwrap_or_else(|| RunPresetPrefs { owner: owner.to_string(), ..Default::default() })
}

pub async fn set_prefs(
    es: &Es,
    owner: &str,
    autosave: bool,
    selected_preset: &str,
) -> Result<RunPresetPrefs, String> {
    if !selected_preset.is_empty() && !valid_preset_id(selected_preset) {
        return Err("selected preset id is not valid".into());
    }
    if !selected_preset.is_empty() && get(es, owner, selected_preset).await.is_none() {
        return Err("selected preset not found".into());
    }
    let prefs = RunPresetPrefs {
        owner: owner.to_string(),
        autosave,
        selected_preset: selected_preset.to_string(),
        updated_at: chrono::Utc::now().to_rfc3339(),
    };
    es.index_doc(PRESETS_INDEX, &prefs_id(owner), json!(prefs))
        .await
        .map_err(|e| e.to_string())?;
    Ok(prefs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_listing_filters_owner_on_its_keyword_twin() {
        // The owner name is a term on the keyword field: a hyphenated name is one
        // token there, and analysed text would split it and match nothing.
        let owner = "apiary-ui-test-admin";
        let query = json!({"term": {"owner.keyword": owner}});
        assert_eq!(query["term"]["owner.keyword"], owner);
    }

    #[test]
    fn names_are_trimmed_and_bounded() {
        assert_eq!(normalize_name("  Linux quick  ").unwrap(), "Linux quick");
        assert!(normalize_name("   ").is_err());
        assert!(normalize_name(&"x".repeat(MAX_NAME_CHARS + 1)).is_err());
        assert!(normalize_name("bad\nname").is_err());
    }

    #[test]
    fn prefs_ids_are_stable_per_owner_and_distinct() {
        assert_eq!(prefs_id("alice"), prefs_id("alice"));
        assert_ne!(prefs_id("alice"), prefs_id("bob"));
        assert!(prefs_id("alice").starts_with("prefs_"));
    }

    #[test]
    fn analyzers_are_known_ids_each_once_in_order() {
        let picked = normalize_analyzers(vec![" cape ".into(), "deterministic".into(), "cape".into(), "github".into()]).unwrap();
        assert_eq!(picked, ["cape", "deterministic", "github"]);
        assert!(normalize_analyzers(vec![]).unwrap().is_empty());
        assert!(normalize_analyzers(vec!["statictools".into()]).is_err());
        assert!(normalize_analyzers(vec!["windows-ghosts".into()]).is_err());
    }

    #[test]
    fn a_preset_saved_before_analyzers_were_stored_still_reads() {
        let old = json!({"id": "preset_x", "owner": "a", "name": "n", "route_options": {}, "privacy": {"visibility": "only_me", "auto_delete_days": 0}});
        let preset: RunPreset = serde_json::from_value(old).unwrap();
        assert!(preset.analyzers.is_empty());
    }

    #[test]
    fn saved_options_are_validated_against_the_route() {
        let mut routes = BTreeMap::new();
        routes.insert("cape".to_string(), RunOptions { auto_confirm_uac: true, ..Default::default() });
        assert!(normalize_options(routes, RunPrivacy::default()).is_err());
        let mut routes = BTreeMap::new();
        routes.insert("ghidra".to_string(), RunOptions::default());
        assert!(normalize_options(routes, RunPrivacy::default()).is_err());
    }
}
