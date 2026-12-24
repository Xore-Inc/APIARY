//! Manual IP blocking (#914), ported from ip_block.go: block state in
//! dashboard-ip-block-v1 keyed by the IP itself, optional per-block
//! expiry (computed fresh on read, no background sweep), and the plain
//! text export the VPS firewall puller consumes every 5 minutes
//! (portbridge-manual-blackhole-refresh.sh). An ES outage on the export
//! is a 5xx — never an empty 200 the puller would read as "operator
//! cleared every block" (#1342).

use axum::{
    extract::{Path, State},
    http::{header, StatusCode},
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::IpAddr;

use crate::AppState;

const INDEX: &str = "dashboard-ip-block-v1";

/// The `ExpiresAt` a request asks for (#3525). A block must name its
/// duration: `expires_days` absent is refused, `0` is the one way to ask for
/// a permanent block (`null`). An unblock carries no expiry.
fn expiry_for(
    blocked: bool,
    expires_days: Option<u32>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Value, (StatusCode, String)> {
    if !blocked {
        return Ok(Value::Null);
    }
    match expires_days {
        None => Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "expires_days is required when blocked is true; 0 means permanent".into(),
        )),
        // null, not "" -- the index maps ExpiresAt as date and rejects an
        // empty string outright (confirmed live).
        Some(0) => Ok(Value::Null),
        Some(days) => Ok(json!((now + chrono::Duration::days(i64::from(days))).to_rfc3339())),
    }
}

fn active(record: &Value) -> bool {
    if !record["Blocked"].as_bool().unwrap_or(false) {
        return false;
    }
    match record["ExpiresAt"].as_str().filter(|value| !value.is_empty() && !value.starts_with("0001-")) {
        None => true,
        Some(expires) => chrono::DateTime::parse_from_rfc3339(expires)
            .map(|at| chrono::Utc::now() < at.with_timezone(&chrono::Utc))
            .unwrap_or(true),
    }
}

#[derive(Deserialize)]
pub struct BlockBody {
    pub ip: String,
    pub blocked: bool,
    /// Required when `blocked` is true (#3525): the number of days the
    /// block lasts, `0` meaning permanent. Absent on a block is a 422.
    /// Ignored on an unblock.
    #[serde(default)]
    pub expires_days: Option<u32>,
    #[serde(default)]
    pub actor: String,
}

#[utoipa::path(
    post,
    path = "/api/v1/ip-block",
    summary = "Block or unblock an address.",
    request_body(content = inline(serde_json::Value), description = "Deserialized by the handler into `BlockBody`: `{ip, blocked, expires_days?, actor?}`. `expires_days` (days, integer >= 0) is required when `blocked` is true and `0` means a permanent block; omitting it on a block is a 422. It is ignored on an unblock. `actor` is bound to the verified actor. The shape is left open here on purpose -- see the module doc."),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
        (status = 415, description = "The `Content-Type` is not `application/json`; the extractor refused the body before the handler ran.", body = String, content_type = "text/plain"),
        (status = 422, description = "Well-formed but unprocessable: the Json<T> extractor refused the body before the handler ran, or `blocked` is true and `expires_days` is absent (send `0` for a permanent block).", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn set_block(
    State(state): State<AppState>,
    binding: crate::trust::ActorBinding,
    Json(mut body): Json<BlockBody>,
) -> Result<Json<Value>, (StatusCode, String)> {
    body.actor = binding.bind("actor", crate::trust::ActorField::Username, &body.actor)?;
    if body.ip.parse::<IpAddr>().is_err() {
        return Err((StatusCode::BAD_REQUEST, "invalid IP address".into()));
    }
    let now = chrono::Utc::now();
    let expires_at = expiry_for(body.blocked, body.expires_days, now)?;
    let record = json!({
        "IP": body.ip,
        "Blocked": body.blocked,
        "BlockedBy": body.actor,
        "BlockedAt": now.to_rfc3339(),
        "ExpiresAt": expires_at,
    });
    state
        .es
        .index_doc(INDEX, &body.ip, record.clone())
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    Ok(Json(record))
}

#[utoipa::path(
    get,
    path = "/api/v1/ip-block/{ip}",
    summary = "One address's block state.",
    params(
        ("ip" = inline(String), Path, description = "Address whose block state is wanted."),
    ),
    responses(
        (status = 200, description = "Success.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn get_block(
    State(state): State<AppState>,
    Path(ip): Path<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    if ip.parse::<IpAddr>().is_err() {
        return Err((StatusCode::BAD_REQUEST, "invalid IP address".into()));
    }
    let record = state
        .es
        .get_doc(INDEX, &ip)
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?
        .unwrap_or_else(|| json!({"IP": ip, "Blocked": false}));
    let is_active = active(&record);
    let mut out = record;
    out["Active"] = json!(is_active);
    Ok(Json(out))
}

#[utoipa::path(
    get,
    path = "/api/v1/ip-block-export",
    summary = "The whole block list, for backup or review.",
    responses(
        (status = 200, description = "The blocked addresses, one per line.", body = inline(serde_json::Value), content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
/// Plain text list of actively blocked IPs, sorted, one per line, after a
/// comment line with their number (`# apiary manual blackhole: 0 active` when
/// there are none).
pub async fn export(State(state): State<AppState>) -> Result<impl IntoResponse, (StatusCode, String)> {
    let result = state
        .es
        .search_index(&[INDEX], json!({"size": 10000, "query": {"term": {"Blocked": true}}}))
        .await
        .map_err(|error| {
            (StatusCode::BAD_GATEWAY, format!("manual blackhole export unavailable: {error}"))
        })?;
    let body = export_body(&result).map_err(|error| {
        (StatusCode::BAD_GATEWAY, format!("manual blackhole export unavailable: {error}"))
    })?;
    Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], body))
}

/// The list with a comment line in front that gives its length, so that a
/// reader can tell "no block is active" from a broken fetch (#4930). The
/// firewall clears its list on that answer, so only a complete search may give
/// it: a partial one is an error, and without an index the body stays empty,
/// which the firewall's pull refuses.
fn export_body(result: &Value) -> Result<String, &'static str> {
    let shards = &result["_shards"];
    if result["timed_out"] != false || shards["failed"] != 0 {
        return Err("the search was not complete");
    }
    if shards["total"] == 0 {
        return Ok(String::new());
    }
    let hits = result["hits"]["hits"].as_array().ok_or("the search answer has no hits")?;
    let mut ips: Vec<&str> = hits
        .iter()
        .filter(|hit| active(&hit["_source"]))
        .filter_map(|hit| hit["_source"]["IP"].as_str())
        .collect();
    ips.sort_unstable();
    let mut body = format!("# apiary manual blackhole: {} active\n", ips.len());
    for ip in ips {
        body.push_str(ip);
        body.push('\n');
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn search(failed: u64, total: u64, hits: Value) -> Value {
        json!({"timed_out": false, "_shards": {"total": total, "failed": failed}, "hits": {"hits": hits}})
    }

    #[test]
    fn export_says_how_many_blocks_are_active_and_goes_from_one_to_none() {
        let hits = json!([
            {"_source": {"IP": "198.51.100.7", "Blocked": true, "ExpiresAt": null}},
            {"_source": {"IP": "192.0.2.10", "Blocked": true, "ExpiresAt": null}},
            {"_source": {"IP": "192.0.2.11", "Blocked": true, "ExpiresAt": "2020-01-01T00:00:00Z"}},
        ]);
        assert_eq!(
            export_body(&search(0, 1, hits)).unwrap(),
            "# apiary manual blackhole: 2 active\n192.0.2.10\n198.51.100.7\n"
        );
        assert_eq!(export_body(&search(0, 1, json!([]))).unwrap(), "# apiary manual blackhole: 0 active\n");
    }

    #[test]
    fn export_never_reports_none_from_an_incomplete_search() {
        assert!(export_body(&search(1, 1, json!([]))).is_err());
        let mut late = search(0, 1, json!([]));
        late["timed_out"] = json!(true);
        assert!(export_body(&late).is_err());
        assert!(export_body(&json!({})).is_err());
        assert_eq!(export_body(&search(0, 0, json!([]))).unwrap(), "");
    }

    #[test]
    fn block_without_expires_days_is_422() {
        let (status, message) = expiry_for(true, None, chrono::Utc::now()).unwrap_err();
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(message.contains("expires_days") && message.contains("0 means permanent"));
    }

    #[test]
    fn zero_days_is_permanent() {
        assert_eq!(expiry_for(true, Some(0), chrono::Utc::now()).unwrap(), Value::Null);
    }

    #[test]
    fn seven_days_expires_in_a_week() {
        let now = chrono::Utc::now();
        let at = expiry_for(true, Some(7), now).unwrap();
        let at = chrono::DateTime::parse_from_rfc3339(at.as_str().unwrap()).unwrap();
        assert_eq!(at.with_timezone(&chrono::Utc), now + chrono::Duration::days(7));
    }

    #[test]
    fn unblock_needs_no_expires_days() {
        assert_eq!(expiry_for(false, None, chrono::Utc::now()).unwrap(), Value::Null);
        assert_eq!(expiry_for(false, Some(7), chrono::Utc::now()).unwrap(), Value::Null);
    }

    #[test]
    fn body_distinguishes_absent_from_zero() {
        let absent: BlockBody = serde_json::from_str(r#"{"ip":"192.0.2.1","blocked":true}"#).unwrap();
        let zero: BlockBody = serde_json::from_str(r#"{"ip":"192.0.2.1","blocked":true,"expires_days":0}"#).unwrap();
        assert_eq!(absent.expires_days, None);
        assert_eq!(zero.expires_days, Some(0));
    }
}
