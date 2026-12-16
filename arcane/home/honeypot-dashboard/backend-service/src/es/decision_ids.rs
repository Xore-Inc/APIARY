//! Read a stable set of sidecar IDs without transferring the full ledger.
//! Only the first response includes the visible page's annotations.
use super::Es;
use anyhow::{ensure, Context, Result};
use reqwest::Method;
use serde::Deserialize;
use serde_json::{json, Value};

const FIELDS: &str =
    "_scroll_id,timed_out,terminated_early,_shards,hits.total,hits.hits._id,aggregations";

#[derive(Deserialize)]
struct Hit {
    #[serde(rename = "_id")]
    id: String,
}

#[derive(Deserialize)]
struct Hits {
    total: Value,
    // filter_path omits an empty array of IDs. The exact total below
    // distinguishes this from a truncated response.
    #[serde(default)]
    hits: Vec<Hit>,
}

#[derive(Deserialize)]
struct Page {
    #[serde(rename = "_scroll_id")]
    scroll: String,
    #[serde(flatten)]
    status: serde_json::Map<String, Value>,
    hits: Hits,
    #[serde(default)]
    aggregations: Value,
}

pub(crate) fn exact_total(status: &Value, total: &Value) -> Result<u64> {
    let shards = &status["_shards"];
    ensure!(
        status["timed_out"] == false
            && status["terminated_early"] != true
            && shards["failed"] == 0
            && shards["total"].is_u64()
            && shards["successful"] == shards["total"]
            && total["relation"] == "eq",
        "incomplete anomaly decision search"
    );
    total["value"].as_u64().context("missing exact hit count")
}

impl Es {
    pub(crate) async fn decision_ids(
        &self,
        index: &str,
        body: Value,
    ) -> Result<(Vec<String>, Value)> {
        let mut page = self
            .send(
                Method::POST,
                &[index, "_search"],
                &[
                    ("ignore_unavailable", "true"),
                    ("allow_partial_search_results", "false"),
                    ("scroll", "1m"),
                    ("filter_path", FIELDS),
                ],
                Some(&body),
            )
            .await?
            .error_for_status()?
            .json::<Page>()
            .await?;
        let mut scroll = page.scroll.clone();
        let result = async {
            let status = Value::Object(page.status);
            let expected = exact_total(&status, &page.hits.total)?;
            if body.get("aggs").is_some() && status["_shards"]["total"] != 0 {
                ensure!(
                    page.aggregations.is_object(),
                    "missing decision aggregations"
                );
            }
            // Bound memory and the outgoing ID filter. Fail closed if over
            // budget rather than subtracting a partial set of decisions.
            ensure!(
                expected <= 100_000,
                "acknowledgment set exceeds the exact count budget"
            );
            let mut ids = Vec::with_capacity(expected as usize);
            let aggs = page.aggregations;
            loop {
                let empty = page.hits.hits.is_empty();
                ids.extend(page.hits.hits.into_iter().map(|h| h.id));
                if ids.len() as u64 == expected {
                    return Ok((ids, aggs));
                }
                ensure!(
                    !empty && (ids.len() as u64) < expected,
                    "inconsistent acknowledgment page"
                );
                page = self
                    .send(
                        Method::POST,
                        &["_search", "scroll"],
                        &[("filter_path", FIELDS)],
                        Some(&json!({"scroll":"1m","scroll_id":scroll})),
                    )
                    .await?
                    .error_for_status()?
                    .json::<Page>()
                    .await?;
                scroll = page.scroll.clone();
                ensure!(
                    exact_total(&Value::Object(page.status), &page.hits.total)? == expected,
                    "acknowledgment count changed"
                );
            }
        }
        .await;
        let _ = self
            .send(
                Method::DELETE,
                &["_search", "scroll"],
                &[],
                Some(&json!({"scroll_id":scroll})),
            )
            .await;
        result
    }
}
