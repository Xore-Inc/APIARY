//! Time windows and cursor paging for the store lists (APIARY#4091).
//!
//! A store sorted by a date takes a window. `since` is `all` (no bound) or a
//! duration such as `24h` or `7d`; `from` and `to` are RFC 3339 instants that
//! replace it. A request with none of them is unbounded, as it always was.
//!
//! `paging=cursor` walks the store by `search_after` on one point-in-time
//! snapshot. The cursor carries the snapshot id and the last page's sort
//! values, so every page reads the same documents in the same order, newest
//! first, and the walk is not limited to Elasticsearch's 10,000-row offset
//! window. Callers that send no `paging` keep the offset read.

use base64::Engine as _;
use chrono::{DateTime, FixedOffset, Utc};
use serde::{Deserialize, Serialize};
use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use serde_json::{json, Map, Value};
use std::sync::LazyLock;

/// What a cursor answers with once its snapshot has been released. The
/// store handler maps it to 410 Gone, so the caller starts the list again.
pub const CURSOR_EXPIRED: &str = "the cursor has expired; start the list again";

/// How long a snapshot stays open between two pages of one walk.
pub const CURSOR_KEEP_ALIVE: &str = "2m";

/// The range clause that bounds `field` (a date), or None when the request
/// names no bound. `from` and `to` win over `since`. `since` is still checked
/// when they are set, so a bad value is refused rather than ignored.
pub fn window_clause(field: &str, since: Option<&str>, from: Option<&str>, to: Option<&str>) -> Result<Option<Value>, String> {
    let instant = |name: &str, value: Option<&str>| -> Result<Option<DateTime<FixedOffset>>, String> {
        match value.filter(|text| !text.is_empty()) {
            None => Ok(None),
            Some(text) => DateTime::parse_from_rfc3339(text)
                .map(Some)
                .map_err(|_| format!("{name} must be an RFC 3339 time, for example 2026-11-01T00:00:00Z")),
        }
    };
    let start = instant("from", from)?;
    let end = instant("to", to)?;
    if let (Some(start), Some(end)) = (start, end) {
        if end < start {
            return Err("to is before from".to_string());
        }
    }
    let since = since.filter(|text| !text.is_empty());
    if let Some(value) = since {
        if value != "all" && !is_duration(value) {
            return Err("since must be all, or a duration such as 24h or 7d".to_string());
        }
    }
    let mut bounds = Map::new();
    if start.is_some() || end.is_some() {
        if let Some(start) = start {
            bounds.insert("gte".to_string(), json!(start.with_timezone(&Utc).to_rfc3339()));
        }
        if let Some(end) = end {
            bounds.insert("lte".to_string(), json!(end.with_timezone(&Utc).to_rfc3339()));
        }
    } else {
        match since {
            None | Some("all") => return Ok(None),
            Some(duration) => {
                bounds.insert("gte".to_string(), json!(format!("now-{duration}")));
            }
        }
    }
    Ok(Some(json!({"range": {field: bounds}})))
}

/// A Go-style relative duration: digits and one unit of s, m, h, d or w.
fn is_duration(text: &str) -> bool {
    let Some(unit) = text.chars().last() else { return false };
    let digits = &text[..text.len() - unit.len_utf8()];
    !digits.is_empty() && digits.len() <= 6 && digits.bytes().all(|b| b.is_ascii_digit()) && "smhdw".contains(unit)
}

/// The sort of a cursor walk: the store's field, then `_shard_doc`, the
/// tiebreak Elasticsearch provides for a point-in-time search. Newest first.
pub fn cursor_sort(sort_field: &str, unmapped_type: &str) -> Value {
    json!([
        {sort_field: {"order": "desc", "unmapped_type": unmapped_type}},
        {"_shard_doc": {"order": "asc"}}
    ])
}

#[derive(Serialize, Deserialize)]
struct Cursor {
    pit: String,
    sort: Vec<Value>,
    /// HMAC over the list's scope, the snapshot id and the sort values, under
    /// this process's key (see [`cursor_mac`]).
    #[serde(default)]
    mac: String,
}

/// What a cursor answers with when it was issued for another list, or not by
/// this process. The store handler maps it to 400.
pub const CURSOR_FOREIGN: &str = "after is not a cursor from this list";

/// The key cursors are signed with. Random per process: a cursor lives as long
/// as its two-minute snapshot, so a restart that invalidates it costs one
/// restarted walk.
static CURSOR_KEY: LazyLock<hmac::Key> = LazyLock::new(|| {
    hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new()).expect("system random source for the cursor key")
});

/// What a cursor is bound to: the indices the walk reads, and the sort and
/// `_source` filter of the list that opened it.
///
/// The snapshot id inside a cursor decides which indices the next page reads,
/// whatever route the cursor is sent to. Without this binding a cursor opened
/// on one store, sent to another store's route, read the first store's
/// documents without the first store's `_source` excludes (a canary record's
/// `auth_token` came back through `/store/auth-events`).
pub fn cursor_scope(indices: &[&str], body: &Value) -> String {
    format!("{}\n{}\n{}", indices.join(","), body["sort"], body["_source"])
}

/// The bytes a cursor's signature covers: its scope, snapshot id and sort values.
fn signed_input(scope: &str, pit: &str, sort: &[Value]) -> Vec<u8> {
    let sort = Value::Array(sort.to_vec()).to_string();
    [scope.as_bytes(), b"\0", pit.as_bytes(), b"\0", sort.as_bytes()].concat()
}

fn cursor_mac(scope: &str, pit: &str, sort: &[Value]) -> Vec<u8> {
    hmac::sign(&CURSOR_KEY, &signed_input(scope, pit, sort)).as_ref().to_vec()
}

/// The opaque cursor a page answers with: the snapshot id and the last hit's
/// sort values, signed for `scope`, base64url over JSON.
pub fn encode_cursor(pit: &str, sort: &Value, scope: &str) -> Option<String> {
    let values = sort.as_array()?.clone();
    let mac = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(cursor_mac(scope, pit, &values));
    let bytes = serde_json::to_vec(&Cursor { pit: pit.to_string(), sort: values, mac }).ok()?;
    Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

fn parse_cursor(text: &str) -> Result<Cursor, String> {
    let refused = || CURSOR_FOREIGN.to_string();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text.as_bytes()).map_err(|_| refused())?;
    let cursor: Cursor = serde_json::from_slice(&bytes).map_err(|_| refused())?;
    if cursor.pit.is_empty() || cursor.sort.is_empty() || cursor.mac.is_empty() {
        return Err(refused());
    }
    Ok(cursor)
}

/// Whether `text` has the shape of a cursor, for refusing a malformed one
/// before any search runs. The signature is checked by [`decode_cursor`].
pub fn check_cursor_shape(text: &str) -> Result<(), String> {
    parse_cursor(text).map(|_| ())
}

/// The snapshot id and sort values a cursor carries, when this process issued
/// it for `scope`. Any other value is refused with [`CURSOR_FOREIGN`].
pub fn decode_cursor(text: &str, scope: &str) -> Result<(String, Value), String> {
    let cursor = parse_cursor(text)?;
    let mac = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(cursor.mac.as_bytes())
        .map_err(|_| CURSOR_FOREIGN.to_string())?;
    hmac::verify(&CURSOR_KEY, &signed_input(scope, &cursor.pit, &cursor.sort), &mac).map_err(|_| CURSOR_FOREIGN.to_string())?;
    Ok((cursor.pit, Value::Array(cursor.sort)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIELD: &str = "MtimeUTC";

    #[test]
    fn no_window_is_no_clause() {
        assert_eq!(window_clause(FIELD, None, None, None), Ok(None));
        assert_eq!(window_clause(FIELD, Some("all"), None, None), Ok(None));
        assert_eq!(window_clause(FIELD, Some(""), Some(""), Some("")), Ok(None));
    }

    #[test]
    fn a_duration_is_relative_to_now() {
        let clause = window_clause(FIELD, Some("24h"), None, None).unwrap().unwrap();
        assert_eq!(clause, json!({"range": {FIELD: {"gte": "now-24h"}}}));
        assert!(window_clause(FIELD, Some("7d"), None, None).unwrap().is_some());
    }

    #[test]
    fn absolute_bounds_replace_since_and_are_utc() {
        let clause = window_clause(FIELD, Some("24h"), Some("2026-11-01T00:00:00+01:00"), Some("2026-11-02T00:00:00Z")).unwrap().unwrap();
        assert_eq!(clause, json!({"range": {FIELD: {"gte": "2026-10-31T23:00:00+00:00", "lte": "2026-11-02T00:00:00+00:00"}}}));
        let one_sided = window_clause(FIELD, None, Some("2026-11-01T00:00:00Z"), None).unwrap().unwrap();
        assert_eq!(one_sided, json!({"range": {FIELD: {"gte": "2026-11-01T00:00:00+00:00"}}}));
    }

    #[test]
    fn a_malformed_or_inverted_window_is_refused() {
        assert!(window_clause(FIELD, None, Some("yesterday"), None).is_err());
        assert!(window_clause(FIELD, None, Some("2026-11-02T00:00:00Z"), Some("2026-11-01T00:00:00Z")).is_err());
        assert!(window_clause(FIELD, Some("now-24h; drop"), None, None).is_err());
        assert!(window_clause(FIELD, Some("24hours"), None, None).is_err());
        assert!(window_clause(FIELD, Some("9999999h"), None, None).is_err());
        // since is checked even when from/to replace it.
        assert!(window_clause(FIELD, Some("soon"), Some("2026-11-01T00:00:00Z"), None).is_err());
    }

    #[test]
    fn a_cursor_round_trips_and_a_foreign_one_is_refused() {
        let sort = json!(["2026-10-18T18:36:58.882Z", 42]);
        let scope = "dashboard-payload-inventory-v1\n[]\nnull";
        let cursor = encode_cursor("pit-id-abc", &sort, scope).expect("a sort array encodes");
        let (pit, decoded) = decode_cursor(&cursor, scope).expect("its own cursor decodes");
        assert_eq!(pit, "pit-id-abc");
        assert_eq!(decoded, sort);
        assert!(check_cursor_shape(&cursor).is_ok());
        assert!(decode_cursor("not a cursor!", scope).is_err());
        assert!(check_cursor_shape("not a cursor!").is_err());
        assert!(decode_cursor(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"{\"pit\":\"\",\"sort\":[1]}"), scope).is_err());
    }

    /// A cursor opened on one store must not read through another store's
    /// route: its snapshot names the first store's indices, and the second
    /// route's `_source` excludes do not apply to them.
    #[test]
    fn a_cursor_from_another_list_is_refused() {
        let canary = json!({"sort": cursor_sort("created_at", "date"), "_source": {"excludes": ["auth_token"]}});
        let auth = json!({"sort": cursor_sort("@timestamp", "date")});
        let canary_scope = cursor_scope(&["dashboard-canarytokens-v1"], &canary);
        let auth_scope = cursor_scope(&["auth-failure-events"], &auth);
        let cursor = encode_cursor("pit-on-canary", &json!(["2026-11-30T00:00:00Z", 7]), &canary_scope).unwrap();
        assert!(decode_cursor(&cursor, &canary_scope).is_ok());
        assert_eq!(decode_cursor(&cursor, &auth_scope).unwrap_err(), CURSOR_FOREIGN);
        // Same indices, different `_source` filter: also another list.
        let unfiltered = cursor_scope(&["dashboard-canarytokens-v1"], &json!({"sort": canary["sort"]}));
        assert!(decode_cursor(&cursor, &unfiltered).is_err());
    }

    /// A client cannot swap the snapshot id or the position inside a cursor it
    /// was given: the signature covers both.
    #[test]
    fn a_tampered_cursor_is_refused() {
        let scope = cursor_scope(&["auth-failure-events"], &json!({"sort": cursor_sort("@timestamp", "date")}));
        let cursor = encode_cursor("pit-a", &json!(["2026-11-30T00:00:00Z", 7]), &scope).unwrap();
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(cursor.as_bytes()).unwrap();
        let mut value: Value = serde_json::from_slice(&raw).unwrap();
        value["pit"] = json!("pit-on-another-index");
        let swapped = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&value).unwrap());
        assert!(decode_cursor(&swapped, &scope).is_err());
        value["pit"] = json!("pit-a");
        value["sort"] = json!(["2026-11-30T00:00:00Z", 8]);
        let moved = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&value).unwrap());
        assert!(decode_cursor(&moved, &scope).is_err());
        value.as_object_mut().unwrap().remove("mac");
        let unsigned = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&value).unwrap());
        assert!(check_cursor_shape(&unsigned).is_err());
    }

    #[test]
    fn a_walk_sorts_newest_first_with_a_snapshot_tiebreak() {
        let sort = cursor_sort(FIELD, "date");
        assert_eq!(sort[0][FIELD]["order"], "desc");
        assert_eq!(sort[0][FIELD]["unmapped_type"], "date");
        assert_eq!(sort[1]["_shard_doc"]["order"], "asc");
    }
}
