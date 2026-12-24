//! `GET /api/v1/payloads/signers/{fingerprint}` (#4668): the payloads that
//! carry an embedded Authenticode signature by exactly this certificate.
//!
//! The lookup is by the SHA-256 of the signer's certificate, never by its
//! name: anyone can put any name into a certificate, and two certificates
//! with one name are two signers. A match says who signed, not that the
//! signer is trusted.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde_json::{json, Value};

use crate::{contract, AppState};

/// Payloads answered at most; `total` counts all of them.
const MAX_PAYLOADS: usize = 200;
const SIGNATURES: &str = "ghidra.lief.authenticode.signatures";

/// One document per payload (its id is the SHA-256), so hits are distinct.
fn query(fingerprint: &str) -> Value {
    json!({
        "size": MAX_PAYLOADS,
        "track_total_hits": true,
        "_source": ["file.hash.sha256", SIGNATURES],
        "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
        "query": {"term": {format!("{SIGNATURES}.signer.sha256"): fingerprint}}
    })
}

fn answer(fingerprint: &str, result: &Value) -> Value {
    let hits = result["hits"]["hits"].as_array().cloned().unwrap_or_default();
    let payloads: Vec<Value> = hits
        .iter()
        .map(|hit| {
            let src = &hit["_source"];
            let signature = src["ghidra"]["lief"]["authenticode"]["signatures"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|s| s["signer"]["sha256"] == fingerprint)
                .cloned()
                .unwrap_or_default();
            json!({
                "sha256": src["file"]["hash"]["sha256"],
                "integrity": signature["integrity"],
                "claimed_signing_time": signature["claimed_signing_time"],
                "subject": signature["signer"]["subject"],
            })
        })
        .collect();
    let total = result["hits"]["total"]["value"].as_u64().unwrap_or(payloads.len() as u64);
    json!({"fingerprint": fingerprint, "total": total, "truncated": total > payloads.len() as u64, "payloads": payloads})
}

#[utoipa::path(
    get,
    path = "/api/v1/payloads/signers/{fingerprint}",
    summary = "Payloads signed with one certificate, by its exact SHA-256 fingerprint (#4668).",
    params(("fingerprint" = inline(contract::CertificateFingerprint), Path, description = "SHA-256 of the signer's certificate, 64 hex characters.")),
    responses(
        (status = 200, description = "Success: `{fingerprint, total, truncated, payloads: [{sha256, integrity, claimed_signing_time, subject}]}`, newest analysis first, at most 200. No match is an empty list.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 502, description = "Elasticsearch (or a sibling it proxies) refused or failed the query.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn by_signer(State(state): State<AppState>, Path(fingerprint): Path<String>) -> Result<Json<Value>, (StatusCode, String)> {
    let fingerprint = fingerprint.to_ascii_lowercase();
    if fingerprint.len() != 64 || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err((StatusCode::BAD_REQUEST, "a certificate fingerprint is 64 hex characters".into()));
    }
    let result = state.es.search_index(&["ghidra-analysis-v1"], query(&fingerprint)).await.map_err(|error| {
        tracing::warn!(error = %error, "payload signers: search failed");
        (StatusCode::BAD_GATEWAY, "the signatures could not be read".to_string())
    })?;
    Ok(Json(answer(&fingerprint, &result)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_shared_by_two_certificates_does_not_mix_them() {
        let (ours, other) = ("a".repeat(64), "b".repeat(64));
        let signature = |cert: &str, integrity: &str| json!({"integrity": integrity, "signer": {"sha256": cert, "subject": "CN=Same Name"}});
        let result = json!({"hits": {"total": {"value": 1}, "hits": [{"_source": {
            "file": {"hash": {"sha256": "c".repeat(64)}},
            "ghidra": {"lief": {"authenticode": {"signatures": [signature(&other, "intact"), signature(&ours, "digest_mismatch")]}}}
        }}]}});
        let answer = answer(&ours, &result);
        assert_eq!(answer["payloads"][0]["integrity"], "digest_mismatch");
        assert_eq!(answer["truncated"], false);
        let query = query(&ours).to_string();
        assert!(query.contains(&format!("\"ghidra.lief.authenticode.signatures.signer.sha256\":\"{ours}\"")));
    }

    #[test]
    fn more_matches_than_shown_are_counted() {
        let result = json!({"hits": {"total": {"value": 900}, "hits": []}});
        assert_eq!(answer("a", &result)["truncated"], true);
        assert_eq!(answer("a", &json!({}))["total"], 0);
    }
}
