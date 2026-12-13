//! apiary-dashboard#578 (PR 9): pages whose server function used to make
//! several backend requests and count over their answers in the dashboard.
//! Each endpoint here is one page's whole read: it runs the reads the page
//! needs side by side, through the same handlers that serve them one by one
//! (so visibility, scrubbing and shapes are theirs), and does the counting
//! the dashboard did. The dashboard calls one endpoint and maps the answer.
//!
//! A part that fails fails the page with that part's status, as one failed
//! read failed the dashboard's page: a panel of defaults (a settings
//! document at revision 0, an empty list) would read as real data. A part
//! that answers 404 (nothing there) is `null`.

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    Extension, Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::trust::{ActorBinding, Role, VerifiedActor};
use crate::AppState;

type Answer = Result<Json<Value>, (StatusCode, String)>;

/// The largest body a composed part may have. The parts are pages and
/// documents the dashboard already reads whole; this only bounds a bug.
const PART_LIMIT: usize = 64 * 1024 * 1024;

type Part = Result<Value, (StatusCode, String)>;

/// One part's JSON body: `null` for a 404 (nothing there), the part's own
/// status and text for any other failure.
async fn part(name: &str, response: impl IntoResponse) -> Part {
    let response = response.into_response();
    let status = response.status();
    if status == StatusCode::NOT_FOUND {
        return Ok(Value::Null);
    }
    let bytes = axum::body::to_bytes(response.into_body(), PART_LIMIT)
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, format!("{name}: {error}")))?;
    if !status.is_success() {
        let text = String::from_utf8_lossy(&bytes[..bytes.len().min(500)]).into_owned();
        return Err((status, format!("{name}: {text}")));
    }
    Ok(serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// Whether the request carries a verified administrator: the same test the
/// admin-only reads pass (`trust::admin_read_refusal`). An admin-only part
/// is left out (`null`) for anyone else.
fn is_admin(actor: &Option<Extension<VerifiedActor>>) -> bool {
    actor
        .as_ref()
        .is_some_and(|Extension(actor)| actor.role == Role::Admin)
}

/// A query struct built from fixed values, for calling a handler directly.
fn query<T: serde::de::DeserializeOwned>(value: Value) -> Query<T> {
    Query(serde_json::from_value(value).expect("a fixed handler query deserializes"))
}

/// `[{key, count}]` from a terms aggregation.
fn buckets(aggregations: &Value, name: &str) -> Value {
    Value::Array(
        aggregations[name]["buckets"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|bucket| {
                let key = match &bucket["key"] {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                };
                json!({"key": key, "count": bucket["doc_count"].as_u64().unwrap_or(0)})
            })
            .collect(),
    )
}

/// The last 24 hours of one store index: the exact total and the top values
/// of each `(name, field, size, missing)` as `[{key, count}]`, counted by
/// Elasticsearch over the whole window (the dashboard counted the first 500
/// rows). `missing` counts documents without the field under that key.
async fn day_counts(
    state: &AppState,
    index: &str,
    terms: &[(&str, &str, u64, Option<&str>)],
) -> Part {
    let mut aggs = serde_json::Map::new();
    for (name, field, size, missing) in terms {
        let mut agg = json!({"field": field, "size": size});
        if let Some(missing) = missing {
            agg["missing"] = json!(missing);
        }
        aggs.insert((*name).to_string(), json!({"terms": agg}));
    }
    let body = json!({
        "size": 0,
        "track_total_hits": true,
        "query": {"range": {"@timestamp": {"gte": "now-24h", "lte": "now"}}},
        "aggs": aggs,
    });
    match state.es.search_index(&[index], body).await {
        Ok(result) => {
            let mut out = json!({"total": result["hits"]["total"]["value"].as_u64().unwrap_or(0)});
            for (name, ..) in terms {
                out[*name] = buckets(&result["aggregations"], name);
            }
            Ok(out)
        }
        Err(error) => Err((
            StatusCode::BAD_GATEWAY,
            format!("{index} 24-hour counts: {error}"),
        )),
    }
}

// ---- Settings --------------------------------------------------------------

#[derive(Deserialize)]
pub struct SettingsPageQuery {
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub role: String,
}

#[utoipa::path(
    get,
    path = "/api/v1/settings/page",
    summary = "The settings dialog in one read (apiary-dashboard#578).",
    params(
        ("subject" = inline(Option<String>), Query, description = "OIDC subject of the signed-in operator, for their stored preferences. Empty: no preferences part."),
        ("username" = inline(Option<String>), Query, description = "Operator name, as GET /api/v1/preferences takes it."),
        ("role" = inline(Option<String>), Query, description = "Operator role, as GET /api/v1/preferences takes it."),
    ),
    responses(
        (status = 200, description = "{config, users, history (administrators only, else null), audit (newest 100), services, reporter, storage, templates, preferences ({preferences, revision}, or null without a subject)}: the bodies of GET /api/v1/config, /users, /config/history, /audit, /services, /reporter-stats, /settings/storage, /reports/templates and /preferences.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the request was understood but its input is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "The subject names an actor the request's assertion does not.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn settings_page(
    State(state): State<AppState>,
    actor: Option<Extension<VerifiedActor>>,
    binding: ActorBinding,
    Query(q): Query<SettingsPageQuery>,
) -> Answer {
    let admin = is_admin(&actor);
    let preferences = async {
        if q.subject.trim().is_empty() {
            return Ok(Value::Null);
        }
        let query = query(json!({"subject": q.subject, "username": q.username, "role": q.role}));
        part(
            "preferences",
            crate::preferences::get(State(state.clone()), binding.clone(), query).await,
        )
        .await
    };
    let (config, users, history, audit, services, reporter, storage, templates, preferences) = tokio::join!(
        async {
            part(
                "config",
                crate::config::get_config(State(state.clone())).await,
            )
            .await
        },
        async { part("users", crate::config::users(State(state.clone())).await).await },
        async {
            if admin {
                part(
                    "config history",
                    crate::config::history(State(state.clone())).await,
                )
                .await
            } else {
                Ok(Value::Null)
            }
        },
        async {
            part(
                "audit",
                crate::audit::list(State(state.clone()), query(json!({"limit": 100}))).await,
            )
            .await
        },
        async {
            part(
                "services",
                crate::services_control::list(State(state.clone())).await,
            )
            .await
        },
        async {
            part(
                "reporter",
                crate::reporter_stats::stats(State(state.clone())).await,
            )
            .await
        },
        async {
            part(
                "storage",
                crate::health::storage(State(state.clone())).await,
            )
            .await
        },
        async { part("templates", crate::reports_api::templates().await).await },
        preferences,
    );
    Ok(Json(json!({
        "config": config?,
        "users": users?,
        "history": history?,
        "audit": audit?,
        "services": services?,
        "reporter": reporter?,
        "storage": storage?,
        "templates": templates?,
        "preferences": preferences?,
    })))
}

// ---- Network campaigns -----------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/campaigns/page",
    summary = "The campaigns page in one read (apiary-dashboard#578).",
    responses(
        (status = 200, description = "{campaigns: the first 100 of GET /api/v1/campaigns, cred_reuse: GET /api/v1/cred-reuse (administrators only, else null)}.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn campaigns_page(
    State(state): State<AppState>,
    actor: Option<Extension<VerifiedActor>>,
) -> Answer {
    let admin = is_admin(&actor);
    let (campaigns, cred_reuse) = tokio::join!(
        async {
            part(
                "campaigns",
                crate::stores::campaigns(
                    State(state.clone()),
                    query(json!({"offset": 0, "size": 100})),
                )
                .await,
            )
            .await
        },
        async {
            if admin {
                part(
                    "cred-reuse",
                    crate::correlations::cred_reuse(State(state.clone())).await,
                )
                .await
            } else {
                Ok(Value::Null)
            }
        },
    );
    Ok(Json(
        json!({"campaigns": campaigns?, "cred_reuse": cred_reuse?}),
    ))
}

// ---- Auth events -----------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/auth-events/page",
    summary = "The identity-provider failures page in one read (apiary-dashboard#578).",
    responses(
        (status = 200, description = "{page: the newest 100 of GET /api/v1/store/auth-events, day: {total, by_client: [{key, count}] (top 10, a missing client as \"\"), top_sources: [{key, count}] (top 10)} over the last 24 hours, counted over the whole window}.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn auth_events_page(State(state): State<AppState>) -> Answer {
    let (page, day) = tokio::join!(
        async {
            part(
                "auth-events",
                crate::stores::generic(
                    State(state.clone()),
                    Path("auth-events".to_string()),
                    query(json!({"offset": 0, "size": 100})),
                )
                .await,
            )
            .await
        },
        day_counts(
            &state,
            "auth-failure-events",
            &[
                ("by_client", "client_id", 10, Some("")),
                ("top_sources", "ip_address", 10, None)
            ]
        ),
    );
    Ok(Json(json!({"page": page?, "day": day?})))
}

// ---- One ML anomaly --------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/ml-anomalies/{id}/page",
    summary = "One ML anomaly's page in one read (apiary-dashboard#578).",
    params(("id" = inline(String), Path, description = "The ml-anomalies document id.")),
    responses(
        (status = 200, description = "{row: the ml-anomalies document with its `_doc_id`, acks: GET /api/v1/ml-anomalies/acks, event: GET /api/v1/event/{source_event_id} (null without one)}.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such anomaly.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch failed.", body = String, content_type = "text/plain"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn ml_anomaly_page(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, String)> {
    let (status, Json(mut row)) = crate::entity_details::store_detail(
        State(state.clone()),
        Path(("ml-anomalies".to_string(), id.clone())),
    )
    .await?;
    if status == StatusCode::NOT_FOUND || row.is_null() {
        return Ok((StatusCode::NOT_FOUND, Json(Value::Null)));
    }
    row["_doc_id"] = json!(id);
    let source_event = row["source_event_id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .map(str::to_string);
    let (acks, event) = tokio::join!(
        async {
            part(
                "acks",
                crate::detail::ml_anomaly_acks(State(state.clone())).await,
            )
            .await
        },
        async {
            match source_event {
                Some(event) => {
                    part(
                        "event",
                        crate::event_page::get(State(state.clone()), Path(event)).await,
                    )
                    .await
                }
                None => Ok(Value::Null),
            }
        },
    );
    Ok((
        StatusCode::OK,
        Json(json!({"row": row, "acks": acks?, "event": event?})),
    ))
}

// ---- One recording ---------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/recordings/{shasum}/page",
    summary = "One recording's replay page in one read (apiary-dashboard#578).",
    params(("shasum" = inline(String), Path, description = "The recording's SHA-256.")),
    responses(
        (status = 200, description = "{replay: GET /api/v1/recordings/{shasum} (null when there is none), sessions: the rows of the newest 100 recordings that carry this shasum (one recording is shared by every session that produced the same bytes)}.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn recording_page(State(state): State<AppState>, Path(shasum): Path<String>) -> Answer {
    let (replay, page) = tokio::join!(
        async {
            part(
                "replay",
                crate::replay::replay(State(state.clone()), Path(shasum.clone())).await,
            )
            .await
        },
        async {
            part(
                "recordings",
                crate::stores::recordings(
                    State(state.clone()),
                    query(json!({"offset": 0, "size": 100})),
                )
                .await,
            )
            .await
        },
    );
    Ok(Json(
        json!({"replay": replay?, "sessions": sessions_of(&page?, &shasum)}),
    ))
}

/// The recordings page rows that carry `shasum`.
fn sessions_of(page: &Value, shasum: &str) -> Value {
    Value::Array(
        page["rows"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|row| row["shasum"].as_str() == Some(shasum))
            .cloned()
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_are_key_and_count() {
        let aggs = json!({"by_client": {"buckets": [{"key": "web", "doc_count": 3}, {"key": "", "doc_count": 1}]}, "ips": {"buckets": [{"key": "198.51.100.7", "doc_count": 2}]}});
        assert_eq!(
            buckets(&aggs, "by_client"),
            json!([{"key": "web", "count": 3}, {"key": "", "count": 1}])
        );
        assert_eq!(
            buckets(&aggs, "ips"),
            json!([{"key": "198.51.100.7", "count": 2}])
        );
        assert_eq!(buckets(&aggs, "absent"), json!([]));
    }

    #[test]
    fn a_recording_page_keeps_only_its_own_sessions() {
        let page = json!({"rows": [{"shasum": "a", "session": "s1"}, {"shasum": "b", "session": "s2"}, {"shasum": "a", "session": "s3"}]});
        assert_eq!(
            sessions_of(&page, "a"),
            json!([{"shasum": "a", "session": "s1"}, {"shasum": "a", "session": "s3"}])
        );
        assert_eq!(sessions_of(&Value::Null, "a"), json!([]));
    }

    #[test]
    fn only_a_verified_administrator_is_admin() {
        let actor = |role| {
            Some(Extension(VerifiedActor {
                subject: "s".into(),
                username: "u".into(),
                role,
            }))
        };
        assert!(is_admin(&actor(Role::Admin)));
        assert!(!is_admin(&actor(Role::Viewer)));
        assert!(!is_admin(&None));
    }

    #[tokio::test]
    async fn a_404_part_is_null_and_any_other_failure_fails_the_page() {
        assert_eq!(
            part("x", (StatusCode::NOT_FOUND, Json(Value::Null))).await,
            Ok(Value::Null)
        );
        assert_eq!(
            part("x", (StatusCode::OK, Json(json!({"a": 1})))).await,
            Ok(json!({"a": 1}))
        );
        let failed = part("users", (StatusCode::BAD_GATEWAY, "es down".to_string())).await;
        assert_eq!(
            failed,
            Err((StatusCode::BAD_GATEWAY, "users: es down".to_string()))
        );
        let busy = part(
            "services",
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"available": false})),
            ),
        )
        .await;
        assert_eq!(busy.unwrap_err().0, StatusCode::SERVICE_UNAVAILABLE);
    }
}
