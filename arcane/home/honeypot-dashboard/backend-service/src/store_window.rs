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
use serde_json::{json, Map, Value};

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
}

/// The opaque cursor a page answers with: the snapshot id and the last hit's
/// sort values, base64url over JSON.
pub fn encode_cursor(pit: &str, sort: &Value) -> Option<String> {
    let values = sort.as_array()?.clone();
    let bytes = serde_json::to_vec(&Cursor { pit: pit.to_string(), sort: values }).ok()?;
    Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

/// The snapshot id and sort values a cursor carries. A value this module did
/// not issue is refused.
pub fn decode_cursor(text: &str) -> Result<(String, Value), String> {
    let refused = || "after is not a cursor from this list".to_string();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text.as_bytes()).map_err(|_| refused())?;
    let cursor: Cursor = serde_json::from_slice(&bytes).map_err(|_| refused())?;
    if cursor.pit.is_empty() || cursor.sort.is_empty() {
        return Err(refused());
    }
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
        let cursor = encode_cursor("pit-id-abc", &sort).expect("a sort array encodes");
        let (pit, decoded) = decode_cursor(&cursor).expect("its own cursor decodes");
        assert_eq!(pit, "pit-id-abc");
        assert_eq!(decoded, sort);
        assert!(decode_cursor("not a cursor!").is_err());
        assert!(decode_cursor(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"{\"pit\":\"\",\"sort\":[1]}")).is_err());
    }

    #[test]
    fn a_walk_sorts_newest_first_with_a_snapshot_tiebreak() {
        let sort = cursor_sort(FIELD, "date");
        assert_eq!(sort[0][FIELD]["order"], "desc");
        assert_eq!(sort[0][FIELD]["unmapped_type"], "date");
        assert_eq!(sort[1]["_shard_doc"]["order"], "asc");
    }
}
