//! Sandbox activity and imported evidence have independent lifetimes. Filter
//! named jobs before sorting, leaving capture jobs without a run id shared.
use crate::workbench_es::{self, RunScope};
use crate::workbench_orchestrator::named_run_id;
use crate::AppState;
use anyhow::{ensure, Context};
use serde_json::{json, Value};

fn hits(result: &Value) -> anyhow::Result<&Vec<Value>> {
    ensure!(
        result["timed_out"] != true
            && result["terminated_early"] != true
            && result["_shards"]["failed"].as_u64().unwrap_or_default() == 0,
        "partial sandbox search"
    );
    result["hits"]["hits"]
        .as_array()
        .context("missing sandbox hits")
}

#[derive(Default)]
struct Visible {
    ids: Vec<String>,
    // Timestamp, run and analyzer break ties independently of shard order.
    activity: Option<(i64, String, String, String)>,
}

fn timestamp(value: &Value) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(value.as_str()?)
        .ok()
        .map(|t| t.timestamp_millis())
}

async fn visible(
    state: &AppState,
    hash: &str,
    scope: Option<RunScope<'_>>,
) -> anyhow::Result<Visible> {
    let mut visible = Visible::default();
    let Some(scope) = scope else {
        return Ok(visible);
    };
    let mut filter = workbench_es::runs_filter(scope, hash, None, workbench_es::Archived::Include);
    filter.push(json!({"terms":{"children.analyzer_id":crate::payload_runs::SANDBOX_ANALYZERS}}));
    let result = state.es.search_index(&[workbench_es::RUNS_INDEX],json!({
        "size":crate::workbench_domain::MAX_RUNS, "track_total_hits":true,
        "_source":["id","owner","payload_sha256","created_at","children.analyzer_id","children.state","children.updated_at"],
        "query":{"bool":{"filter":filter}}
    })).await?;
    let rows = hits(&result)?;
    ensure!(
        result["hits"]["total"]["value"] == rows.len(),
        "incomplete sandbox run list"
    );
    for hit in rows {
        let run = &hit["_source"];
        let id = run["id"].as_str().context("missing run id")?;
        ensure!(
            crate::workbench_domain::valid_run_id(id)
                && run["payload_sha256"] == hash
                && scope.includes(run["owner"].as_str().context("missing owner")?),
            "invalid sandbox run"
        );
        visible.ids.push(id.to_owned());
        for child in run["children"].as_array().context("missing children")? {
            let analyzer = child["analyzer_id"].as_str().unwrap_or_default();
            if analyzer == "cape" || !crate::payload_runs::SANDBOX_ANALYZERS.contains(&analyzer) {
                continue;
            }
            let time = timestamp(&child["updated_at"])
                .or_else(|| timestamp(&run["created_at"]))
                .context("missing sandbox time")?;
            let next = (
                time,
                id.to_owned(),
                analyzer.to_owned(),
                child["state"].as_str().context("missing state")?.to_owned(),
            );
            visible.activity = visible.activity.take().max(Some(next));
        }
    }
    Ok(visible)
}

async fn report(
    state: &AppState,
    hash: &str,
    ids: &[String],
    full: bool,
    completed: bool,
) -> anyhow::Result<Option<Value>> {
    let mut filter = vec![
        json!({"bool":{"should":[{"term":{"file.hash.sha256":hash}},{"term":{"sandbox.sha256":hash}}],"minimum_should_match":1}}),
    ];
    let mut allowed = ids.to_vec();
    allowed.push(String::new());
    for field in [
        "sandbox.run_id",
        "sandbox.run_options.requested.run_id",
        "sandbox.run_options.run_id",
    ] {
        filter.push(json!({"bool":{"should":[{"bool":{"must_not":{"exists":{"field":field}}}},{"terms":{(field):allowed}}],"minimum_should_match":1}}));
    }
    if completed {
        filter.push(json!({"bool":{"should":[{"bool":{"must_not":{"exists":{"field":"sandbox.run_status"}}}},{"terms":{"sandbox.run_status":["completed",""]}}],"minimum_should_match":1}}));
    }
    let mut body = json!({"size":1,"query":{"bool":{"filter":filter}},
        "sort":[{"@timestamp":{"order":"desc","unmapped_type":"date"}},{"sandbox.job":{"order":"asc","unmapped_type":"keyword"}}]});
    if !full {
        body["_source"] = json!([
            "@timestamp",
            "sandbox.job",
            "sandbox.run_id",
            "sandbox.run_options.requested.run_id",
            "sandbox.run_options.run_id",
            "sandbox.run_status",
            "sandbox.risk_score",
            "sandbox.risk_level"
        ]);
    }
    let result = state
        .es
        .search_index(&["sandbox-analysis-v1"], body)
        .await?;
    let Some(hit) = hits(&result)?.first() else {
        return Ok(None);
    };
    let mut doc = hit["_source"].clone();
    ensure!(
        doc["sandbox"].is_object()
            && named_run_id(&doc["sandbox"]).is_none_or(|id| ids.iter().any(|v| v == id)),
        "invalid sandbox result"
    );
    doc["_doc_id"] = hit["_id"].clone();
    Ok(Some(doc))
}

pub(crate) async fn newest(
    state: &AppState,
    hash: &str,
    scope: Option<RunScope<'_>>,
) -> anyhow::Result<Option<Value>> {
    let visible = visible(state, hash, scope).await?;
    report(state, hash, &visible.ids, true, false).await
}

fn status(sandbox: &Value) -> &str {
    sandbox["run_status"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or("completed")
}

fn evidence(sandbox: &Value) -> Value {
    let assessment = crate::run_viewer::sandbox_assessment(sandbox);
    let level = assessment.map(|(_, level)| if level == "clean" { "benign" } else { level });
    let display = match (assessment, level) {
        (Some((score, _)), Some(label)) => format!("{label}, risk {score}"),
        _ => status(sandbox).replace('_', " "),
    };
    json!({"job":sandbox["job"],"run_status":status(sandbox),"risk_score":assessment.map(|a| a.0),"risk_level":level,"display":display})
}

fn summary(visible: Visible, latest: Option<&Value>, completed: Option<&Value>) -> Option<Value> {
    let mut card = latest.map(|doc| evidence(&doc["sandbox"]));
    let mut target = latest.and_then(|doc| named_run_id(&doc["sandbox"]));
    let mut previous = completed;
    if let Some((time, id, _, state)) = &visible.activity {
        if latest.is_none_or(|doc| {
            timestamp(&doc["@timestamp"]).is_some_and(|stamp| stamp < *time) && target != Some(id)
        }) {
            if latest.is_some_and(|doc| status(&doc["sandbox"]) == "completed") {
                previous = latest;
            }
            target = Some(id);
            card = Some(json!({"run_status":state,"display":state.replace('_'," ")}));
        }
    }
    let mut card = card?;
    if let Some(doc) = previous {
        let last = evidence(&doc["sandbox"]);
        card["display"] = json!(format!(
            "{} · last completed: {}",
            card["display"].as_str()?,
            last["display"].as_str()?
        ));
        card["last_completed"] = last;
    }
    card["tab"] =
        json!(target.map_or_else(|| "sandbox".to_owned(), |id| format!("sandbox?run={id}")));
    Some(card)
}

pub(crate) async fn overview(
    state: &AppState,
    hash: &str,
    scope: Option<RunScope<'_>>,
) -> anyhow::Result<Option<Value>> {
    let visible = visible(state, hash, scope).await?;
    let latest = report(state, hash, &visible.ids, false, false).await?;
    let completed = if latest
        .as_ref()
        .is_some_and(|doc| status(&doc["sandbox"]) != "completed")
    {
        report(state, hash, &visible.ids, false, true).await?
    } else {
        None
    };
    Ok(summary(visible, latest.as_ref(), completed.as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_run_and_partial_results_are_distinct() {
        assert!(summary(Visible::default(), None, None).is_none());
        assert!(hits(&json!({"hits":{"hits":[]}})).unwrap().is_empty());
        assert!(hits(&json!({"timed_out":true,"hits":{"hits":[]}})).is_err());
        assert!(hits(&json!({"_shards":{"failed":1},"hits":{"hits":[]}})).is_err());
        assert!(hits(&json!({})).is_err());
    }

    #[test]
    fn a_newer_retry_links_to_its_workspace_and_keeps_the_older_score_separate() {
        let doc = json!({"@timestamp":"2026-01-01T00:00:00Z","sandbox":{"job":"old","run_id":"old_id","risk_score":60,"secret":"omit"}});
        let visible = Visible {
            activity: Some((
                timestamp(&doc["@timestamp"]).unwrap() + 1,
                "retry".into(),
                "linux-sandbox".into(),
                "running".into(),
            )),
            ..Default::default()
        };
        let card = summary(visible, Some(&doc), None).unwrap();
        assert_eq!(card["tab"], "sandbox?run=retry");
        assert_eq!(
            card["display"],
            "running · last completed: suspicious, risk 60"
        );
        assert_eq!(card["last_completed"]["job"], "old");
        assert!(card["risk_score"].is_null());
        assert!(!card.to_string().contains("omit"));
    }

    #[test]
    fn the_imported_verdict_survives_later_reconciliation_of_its_own_run() {
        let doc = json!({"@timestamp":"2026-01-01T00:00:00Z","sandbox":{"job":"linux-1","run_options":{"requested":{"run_id":"own"}},"risk_score":0}});
        let visible = Visible {
            activity: Some((
                i64::MAX,
                "own".into(),
                "linux-sandbox".into(),
                "completed".into(),
            )),
            ..Default::default()
        };
        let card = summary(visible, Some(&doc), None).unwrap();
        assert_eq!(card["tab"], "sandbox?run=own");
        assert_eq!(card["display"], "benign, risk 0");
        assert!(card["last_completed"].is_null());
    }

    #[test]
    fn a_failed_job_never_inherits_a_score() {
        let failed = json!({"sandbox":{"job":"failed","risk_score":0,"run_status":"failed"}});
        let completed = json!({"sandbox":{"job":"old","risk_score":85}});
        let card = summary(Visible::default(), Some(&failed), Some(&completed)).unwrap();
        assert_eq!(
            card["display"],
            "failed · last completed: malicious, risk 85"
        );
        assert!(card["risk_score"].is_null());
        assert_eq!(card["tab"], "sandbox");
    }
}
