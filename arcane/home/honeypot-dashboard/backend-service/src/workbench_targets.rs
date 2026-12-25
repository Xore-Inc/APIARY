//! `GET /api/v1/workbench/targets` (apiary-dashboard#578): the captured
//! samples the new-run dialog's sample picker offers, as the picker shows
//! them.
//!
//! The dialog used to read the payload inventory's first 100 rows whole
//! (about 270 KB, previews and all, plus a source census it never showed)
//! and build each option's label in the browser. This answers only the
//! options: the newest `size` samples matching the operator's text (the
//! payload list's own free-text match on hash prefix, kind, platform, MIME
//! type, source and analysis path), each with its label written out, plus
//! the sample the dialog has selected when the search does not list it.

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::contract;
use crate::display;
use crate::AppState;

const INDEX: &str = "dashboard-payload-inventory-v1";
/// Options per answer unless the caller asks for another number.
pub const DEFAULT_SIZE: usize = 20;
/// The most options one answer carries.
pub const MAX_SIZE: usize = 50;
/// The fields an option is built from; nothing else of the document is read.
const FIELDS: &[&str] = &["Hash", "Kind", "Platform"];

#[derive(Deserialize, Default, Debug)]
pub struct TargetsQuery {
    /// Free text, as the payload list takes it.
    #[serde(default)]
    pub q: Option<String>,
    /// The sample the dialog has selected: listed even when the search does not find it.
    #[serde(default)]
    pub selected: Option<String>,
    #[serde(default)]
    pub size: Option<usize>,
}

/// A SHA-256 as the inventory keys it, or None.
fn sha256(text: Option<&str>) -> Result<Option<String>, String> {
    match text.map(str::trim).filter(|t| !t.is_empty()) {
        None => Ok(None),
        Some(hash) if hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) => Ok(Some(hash.to_ascii_lowercase())),
        Some(_) => Err("selected takes a SHA-256".into()),
    }
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

/// One picker option: the hash, and `0123456789abcdef… · kind · platform`.
fn option(source: &Value) -> Option<Value> {
    let hash = text(&source["Hash"]);
    if hash.is_empty() {
        return None;
    }
    let short = hash.get(..16).unwrap_or(hash);
    let or_dash = |v: &str| if v.is_empty() { "—".to_string() } else { v.to_string() };
    Some(json!({
        "value": hash,
        "label": format!("{short}… · {} · {}", or_dash(text(&source["Kind"])), or_dash(text(&source["Platform"]))),
    }))
}

fn search_body(q: Option<&str>, size: usize) -> Value {
    let query = q.and_then(crate::stores::payload_search_filter).unwrap_or_else(|| json!({"match_all": {}}));
    json!({
        "size": size,
        "track_total_hits": true,
        "_source": FIELDS,
        "query": query,
        "sort": [{"MtimeUTC": {"order": "desc", "unmapped_type": "date"}}],
    })
}

/// The answer: the options (the selected sample first when the search did
/// not list it), how many samples match, and the line under the list.
fn answer(result: &Value, selected: Option<(&str, Option<Value>)>, searched: bool) -> Value {
    let mut options: Vec<Value> = result["hits"]["hits"].as_array().into_iter().flatten().filter_map(|hit| option(&hit["_source"])).collect();
    let total = result["hits"]["total"]["value"].as_u64().unwrap_or(0);
    let listed = options.len() as u64;
    if let Some((hash, found)) = selected {
        if !options.iter().any(|o| o["value"] == hash) {
            if let Some(found) = found {
                options.insert(0, found);
            }
        }
    }
    let note = if total == 0 {
        if searched { "No captured sample matches." } else { "No sample is captured yet." }.to_string()
    } else if total > listed {
        format!("The newest {} of {} shown. Type to search.", display::count(listed), display::count(total))
    } else {
        String::new()
    };
    json!({"options": options, "total": total, "note": note})
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/targets",
    summary = "The captured samples the new-run dialog offers: the newest matches of the operator's text as picker options, labels written out (apiary-dashboard#578).",
    params(
        ("q" = inline(Option<String>), Query, description = "Free text, matched like the payload list's: hash prefix, kind, platform, MIME type, source, analysis path. A viewer's text is a whole value."),
        ("selected" = inline(Option<String>), Query, description = "The SHA-256 the dialog has selected: its option is included even when the search does not list it."),
        ("size" = inline(Option<contract::PositiveCount>), Query, description = "Options per answer, default 20, at most 50."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 403, description = "A viewer: the search text asks for a part of a word (`*`, `?`); the text says so.", body = String, content_type = "text/plain"),
        (status = 503, description = "A viewer: the search took longer than 10 seconds, or too many viewers' searches are running; the text says which.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn targets(State(state): State<AppState>, Query(q): Query<TargetsQuery>) -> Result<Json<Value>, (StatusCode, String)> {
    let selected = sha256(q.selected.as_deref()).map_err(|m| (StatusCode::BAD_REQUEST, m))?;
    let size = q.size.unwrap_or(DEFAULT_SIZE).clamp(1, MAX_SIZE);
    let text = q.q.as_deref().map(str::trim).filter(|t| !t.is_empty());
    if crate::credential_view::accounts_only() {
        crate::viewer_search::whole_words(text.unwrap_or_default())?;
    }
    let bad = |error: anyhow::Error| {
        tracing::warn!(error = %error, "workbench targets: search failed");
        (StatusCode::BAD_GATEWAY, "the payload inventory could not be read".to_string())
    };
    let pick = async {
        match &selected {
            None => Ok(None),
            Some(hash) => state
                .es
                .search_index(&[INDEX], json!({"size": 1, "_source": FIELDS, "query": {"term": {"Hash": hash}}}))
                .await
                .map(|r| r["hits"]["hits"].get(0).and_then(|hit| option(&hit["_source"]))),
        }
    };
    let (result, found) = tokio::join!(state.es.search_index(&[INDEX], search_body(text, size)), pick);
    let result = result.map_err(bad)?;
    let found = found.map_err(bad)?;
    Ok(Json(answer(&result, selected.as_deref().map(|h| (h, found)), text.is_some())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(hash: &str, kind: &str, platform: &str) -> Value {
        json!({"_source": {"Hash": hash, "Kind": kind, "Platform": platform}})
    }

    #[test]
    fn options_read_like_the_picker_did() {
        let hash = "0123456789abcdef".repeat(4);
        let o = option(&hit(&hash, "ELF executable", "Linux")["_source"]).unwrap();
        assert_eq!(o["value"], hash);
        assert_eq!(o["label"], "0123456789abcdef… · ELF executable · Linux");
        assert_eq!(option(&hit(&hash, "", "")["_source"]).unwrap()["label"], "0123456789abcdef… · — · —");
        assert!(option(&json!({})).is_none());
    }

    #[test]
    fn the_selected_sample_is_listed_first_when_the_search_misses_it() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let result = json!({"hits": {"total": {"value": 3789}, "hits": [hit(&a, "k", "p")]}});
        let found = option(&hit(&b, "k", "p")["_source"]);
        let out = answer(&result, Some((b.as_str(), found)), false);
        assert_eq!(out["options"][0]["value"], b);
        assert_eq!(out["options"][1]["value"], a);
        assert_eq!(out["note"], "The newest 1 of 3,789 shown. Type to search.");
        // Already listed: not repeated.
        let again = answer(&result, Some((a.as_str(), option(&hit(&a, "k", "p")["_source"]))), false);
        assert_eq!(again["options"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn empty_answers_say_why() {
        let none = json!({"hits": {"total": {"value": 0}, "hits": []}});
        assert_eq!(answer(&none, None, true)["note"], "No captured sample matches.");
        assert_eq!(answer(&none, None, false)["note"], "No sample is captured yet.");
    }

    #[test]
    fn selected_takes_only_a_sha256() {
        assert_eq!(sha256(Some("")), Ok(None));
        assert_eq!(sha256(Some(&"A".repeat(64))), Ok(Some("a".repeat(64))));
        assert!(sha256(Some("abc")).is_err());
        assert!(sha256(Some(&"z".repeat(64))).is_err());
    }

    #[test]
    fn the_search_reads_three_fields_newest_first() {
        let body = search_body(None, 20);
        assert_eq!(body["_source"], json!(["Hash", "Kind", "Platform"]));
        assert_eq!(body["sort"][0]["MtimeUTC"]["order"], "desc");
        assert_eq!(body["query"], json!({"match_all": {}}));
        assert!(search_body(Some("elf"), 20)["query"].is_object());
    }
}
