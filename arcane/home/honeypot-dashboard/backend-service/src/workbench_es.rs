//! Payload Workbench recipe/run persistence, ported from dashboard/
//! workbench_es.go. A run's own document id IS its idempotency key
//! (workbench_domain::idempotency_key), so `es.index_doc_create` gives
//! atomic, cross-instance create-or-conflict for free — a losing race is a
//! genuine "someone already submitted this," not a retry case. Recipes get
//! the analogous treatment: each revision is its own document
//! (`{id}:{revision}`), also written via create, so two racing saves can't
//! both claim the same revision number.

use crate::es::{Es, WriteError};
use crate::workbench_domain::{WorkbenchRecipe, WorkbenchRun};

pub const RUNS_INDEX: &str = "dashboard-workbench-runs-v1";
pub const RECIPES_INDEX: &str = "dashboard-workbench-recipes-v1";
const UPDATE_RETRIES: u32 = 5;

pub fn recipe_doc_id(id: &str, revision: i64) -> String {
    format!("{id}:{revision}")
}

pub async fn list_recipes(es: &Es, owner: &str) -> anyhow::Result<Vec<WorkbenchRecipe>> {
    let result = es
        .search_index(&[RECIPES_INDEX], serde_json::json!({"size": 10000}))
        .await?;
    let mut visible: Vec<WorkbenchRecipe> = result["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|hit| serde_json::from_value::<WorkbenchRecipe>(hit["_source"].clone()).ok())
        .filter(|recipe| {
            recipe.schema_version == crate::workbench_domain::SCHEMA_VERSION
                && crate::workbench_domain::valid_id(&recipe.id, "recipe_")
                && recipe.revision > 0
                && !recipe.owner.is_empty()
        })
        .filter(|recipe| recipe.scope == "shared" || recipe.owner == owner)
        .collect();
    visible.sort_by(|a, b| match b.created_at.cmp(&a.created_at) {
        std::cmp::Ordering::Equal => b.revision.cmp(&a.revision),
        other => other,
    });
    Ok(visible)
}

pub async fn recipe(es: &Es, id: &str, revision: i64, owner: &str) -> Option<WorkbenchRecipe> {
    let doc = es
        .get_doc(RECIPES_INDEX, &recipe_doc_id(id, revision))
        .await
        .ok()
        .flatten()?;
    let recipe: WorkbenchRecipe = serde_json::from_value(doc).ok()?;
    if recipe.scope != "shared" && recipe.owner != owner {
        return None;
    }
    Some(recipe)
}

pub enum SaveRecipeError {
    Validation(String),
    Conflict,
    NotFound,
    Storage(anyhow::Error),
}

/// input.id == "" creates a new recipe (revision 1); otherwise saves a new
/// revision of an existing one owned by `owner`, gated on `base_revision`
/// matching the current latest (a stale base is Conflict, mirroring the
/// old file-backed store's optimistic-concurrency contract).
pub async fn save_recipe(
    es: &Es,
    mut input: WorkbenchRecipe,
    owner: &str,
    base_revision: i64,
) -> Result<WorkbenchRecipe, SaveRecipeError> {
    input.name = input.name.trim().to_string();
    input.description = input.description.trim().to_string();
    if input.name.len() < 2 || input.name.len() > 80 || input.description.len() > 400 {
        return Err(SaveRecipeError::Validation(
            "recipe name or description is outside the allowed length".into(),
        ));
    }
    if input.scope != "private" && input.scope != "shared" {
        return Err(SaveRecipeError::Validation(
            "recipe scope must be private or shared".into(),
        ));
    }
    input.analyzers = crate::workbench_domain::validate_selections(input.analyzers)
        .map_err(SaveRecipeError::Validation)?;

    let result = es
        .search_index(&[RECIPES_INDEX], serde_json::json!({"size": 10000}))
        .await
        .map_err(SaveRecipeError::Storage)?;
    let hits: Vec<WorkbenchRecipe> = result["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|hit| serde_json::from_value::<WorkbenchRecipe>(hit["_source"].clone()).ok())
        .collect();

    if input.id.is_empty() {
        let distinct: std::collections::HashSet<&str> =
            hits.iter().map(|r| r.id.as_str()).collect();
        if distinct.len() >= crate::workbench_domain::MAX_RECIPES {
            return Err(SaveRecipeError::Validation("recipe limit reached".into()));
        }
        input.id = crate::workbench_domain::random_id("recipe");
        input.revision = 1;
    } else {
        if !crate::workbench_domain::valid_id(&input.id, "recipe_") {
            return Err(SaveRecipeError::Validation("invalid recipe id".into()));
        }
        let mut latest = 0;
        for existing in &hits {
            if existing.id != input.id {
                continue;
            }
            if existing.owner != owner {
                return Err(SaveRecipeError::NotFound);
            }
            latest = latest.max(existing.revision);
        }
        if latest == 0 {
            return Err(SaveRecipeError::NotFound);
        }
        if base_revision != latest {
            return Err(SaveRecipeError::Conflict);
        }
        input.revision = latest + 1;
    }
    input.schema_version = crate::workbench_domain::SCHEMA_VERSION;
    input.owner = owner.to_string();
    input.created_at = chrono::Utc::now().to_rfc3339();

    let doc =
        serde_json::to_value(&input).map_err(|error| SaveRecipeError::Storage(error.into()))?;
    match es
        .index_doc_create(
            RECIPES_INDEX,
            &recipe_doc_id(&input.id, input.revision),
            doc,
        )
        .await
    {
        Ok(()) => Ok(input),
        Err(WriteError::Conflict) => Err(SaveRecipeError::Conflict),
        Err(WriteError::Other(error)) => Err(SaveRecipeError::Storage(error)),
    }
}

/// Whether another run still has a live child on the same host-side request
/// (#3984, 947900711). Requests are keyed by payload hash and analyzer, so two
/// runs over one payload share one `<hash>.request` marker. Removing it for
/// one run's cancel would strand the other run's queued child.
///
/// Conservative by design: the match is per field, so it can name a run that
/// is not really sharing the request, and that only refuses a cancel. A
/// failed query is an error, and the caller refuses the cancel too.
pub async fn request_shared_with_other_run(
    es: &Es,
    run_id: &str,
    target_hash: &str,
    analyzer_id: &str,
) -> anyhow::Result<bool> {
    let body = serde_json::json!({
        "size": 1,
        "track_total_hits": false,
        "_source": false,
        "query": {"bool": {
            "filter": [
                {"term": {"children.analyzer_id": analyzer_id}},
                {"term": {"children.target_hash": target_hash}},
                {"terms": {"children.state": ["queued", "claimed", "running", "unknown"]}}
            ],
            "must_not": [{"ids": {"values": [run_id]}}]
        }}
    });
    let result = es.search_index(&[RUNS_INDEX], body).await?;
    Ok(result["hits"]["hits"].as_array().is_some_and(|hits| !hits.is_empty()))
}

pub async fn find_run(es: &Es, id: &str, owner: &str) -> Option<WorkbenchRun> {
    if !crate::workbench_domain::valid_run_id(id) {
        return None;
    }
    let doc = es.get_doc(RUNS_INDEX, id).await.ok().flatten()?;
    let run: WorkbenchRun = serde_json::from_value(doc).ok()?;
    if run.id != id || run.owner != owner {
        return None;
    }
    Some(run)
}

/// Which accounts' runs a listing reads (#426). `Owner` is the scope every
/// caller gets unless the handler has verified an administrator; `AllAccounts`
/// is chosen only there, so the widening is one decision in one place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunScope<'a> {
    Owner(&'a str),
    AllAccounts,
}

impl RunScope<'_> {
    /// Whether a run owned by `owner` is in this scope.
    pub fn includes(self, owner: &str) -> bool {
        match self {
            RunScope::Owner(own) => own == owner,
            RunScope::AllAccounts => true,
        }
    }
}

/// One run for a read, when its owner is in `scope` (#426). Read only: an
/// administrator who opens another account's run leaves its document as it is.
pub async fn view_run_in_scope(
    es: &Es,
    id: &str,
    scope: RunScope<'_>,
) -> anyhow::Result<Option<WorkbenchRun>> {
    if !crate::workbench_domain::valid_run_id(id) {
        return Ok(None);
    }
    let Some(doc) = es.get_doc(RUNS_INDEX, id).await? else {
        return Ok(None);
    };
    let run: WorkbenchRun = serde_json::from_value(doc)?;
    Ok((run.id == id && scope.includes(&run.owner)).then_some(run))
}

/// Which runs a listing shows by their archived flag (apiary-dashboard#607):
/// the active ones unless the caller asks for the archived ones too, or only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Archived {
    #[default]
    Exclude,
    Include,
    Only,
}

impl Archived {
    /// The `archived` query parameter: `exclude` (also when absent), `include` or `only`.
    pub fn parse(word: Option<&str>) -> Result<Self, String> {
        match word.map(str::trim).unwrap_or("") {
            "" | "exclude" => Ok(Archived::Exclude),
            "include" => Ok(Archived::Include),
            "only" => Ok(Archived::Only),
            other => Err(format!("unknown archived filter {other}; use exclude, include or only")),
        }
    }

    /// The clause that narrows a run query, if any. A run written before the
    /// flag existed has no `archived` field and counts as active.
    pub fn clause(self) -> Option<serde_json::Value> {
        match self {
            Archived::Exclude => Some(serde_json::json!({"bool": {"must_not": [{"term": {"archived": true}}]}})),
            Archived::Include => None,
            Archived::Only => Some(serde_json::json!({"term": {"archived": true}})),
        }
    }
}

/// The bool filter for a runs listing. Pure, so the scope is testable without
/// Elasticsearch: only `Owner` adds a `term` on `owner`.
pub fn runs_filter(
    scope: RunScope<'_>,
    hash: &str,
    window: Option<serde_json::Value>,
    archived: Archived,
) -> Vec<serde_json::Value> {
    let mut filter = vec![
        serde_json::json!({"term": {"schema_version": crate::workbench_domain::SCHEMA_VERSION}}),
    ];
    if let Some(clause) = archived.clause() {
        filter.push(clause);
    }
    if let RunScope::Owner(owner) = scope {
        filter.push(serde_json::json!({"term": {"owner": owner}}));
    }
    if !hash.is_empty() {
        filter.push(serde_json::json!({"term": {"payload_sha256": hash}}));
    }
    if let Some(clause) = window {
        filter.push(clause);
    }
    filter
}

pub async fn list_runs_in_scope(
    es: &Es,
    scope: RunScope<'_>,
    hash: &str,
    limit: usize,
    window: Option<serde_json::Value>,
    archived: Archived,
) -> anyhow::Result<Vec<WorkbenchRun>> {
    let limit = if limit == 0 || limit > crate::workbench_domain::MAX_RUNS {
        crate::workbench_domain::MAX_RUNS
    } else {
        limit
    };
    // The scope, the payload and the schema are the query, and the window
    // bounds created_at: the newest `limit` runs that match. This used to pull
    // the whole index (10,000 documents) and filter it in memory.
    let filter = runs_filter(scope, hash, window, archived);
    let result = es
        .search_index(
            &[RUNS_INDEX],
            serde_json::json!({
                "size": limit,
                "query": {"bool": {"filter": filter}},
                "sort": [{"created_at": {"order": "desc", "unmapped_type": "date"}}]
            }),
        )
        .await?;
    Ok(result["hits"]["hits"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|hit| serde_json::from_value::<WorkbenchRun>(hit["_source"].clone()).ok())
        .filter(|run| {
            run.schema_version == crate::workbench_domain::SCHEMA_VERSION
                && crate::workbench_domain::valid_run_id(&run.id)
        })
        .collect())
}

/// One page of the run list (apiary-dashboard#554): the runs, the full match
/// count, and the cursor of the next page (None once the list has ended).
#[derive(Debug)]
pub struct RunPage {
    pub runs: Vec<WorkbenchRun>,
    pub total: u64,
    pub next: Option<String>,
}

/// The most runs one cursor page answers.
pub const RUN_PAGE_MAX: usize = 100;

/// What one run-list walk reads besides its scope: the payload, the window,
/// the archived filter and the order (apiary-dashboard#607: oldest first, to
/// pick the runs to archive).
#[derive(Debug, Clone, Default)]
pub struct RunListFilter {
    pub hash: String,
    pub window: Option<serde_json::Value>,
    pub archived: Archived,
    pub oldest_first: bool,
}

/// The query and sort of every page of a run-list walk: the scope (an
/// operator's own runs, or all for a verified administrator) and the filter,
/// newest first (or oldest first) with the snapshot's tiebreak.
fn runs_page_body(scope: RunScope<'_>, list: &RunListFilter) -> serde_json::Value {
    let sort = if list.oldest_first {
        serde_json::json!([
            {"created_at": {"order": "asc", "unmapped_type": "date"}},
            {"_shard_doc": {"order": "asc"}}
        ])
    } else {
        crate::store_window::cursor_sort("created_at", "date")
    };
    serde_json::json!({
        "query": {"bool": {"filter": runs_filter(scope, &list.hash, list.window.clone(), list.archived)}},
        "sort": sort,
        "track_total_hits": true,
    })
}

/// [`list_runs_in_scope`] as a cursor walk (`paging=cursor`, store_window.rs):
/// newest first on one point-in-time snapshot, so every run in the scope is
/// reachable however many there are, and a page never repeats or skips one
/// written meanwhile. The scope and window are the query of every page.
pub async fn list_runs_page(
    es: &Es,
    scope: RunScope<'_>,
    list: &RunListFilter,
    size: usize,
    after: Option<&str>,
) -> anyhow::Result<RunPage> {
    let size = size.clamp(1, RUN_PAGE_MAX);
    let body = runs_page_body(scope, list);
    let page = es.search_cursor(&[RUNS_INDEX], body, size as u64, after).await?;
    let runs = page
        .hits
        .iter()
        .filter_map(|hit| serde_json::from_value::<WorkbenchRun>(hit["_source"].clone()).ok())
        .filter(|run| run.schema_version == crate::workbench_domain::SCHEMA_VERSION && crate::workbench_domain::valid_run_id(&run.id))
        .collect();
    Ok(RunPage { runs, total: page.total, next: page.next })
}

#[cfg(test)]
mod scope_tests {
    use super::*;

    #[test]
    fn date_storage_preserves_each_share_decision_and_the_wire_contract() {
        use crate::run_shares::share_is_live;
        use serde_json::json;
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-17T00:00:00Z").unwrap().to_utc();
        let mut run = WorkbenchRun::default();
        for revoked in [None, Some(json!(null)), Some(json!("")), Some(json!("invalid")),
            Some(json!(" ")), Some(json!("2026-12-16T00:00:00Z"))] {
            let mut share = json!({"created_at":"2026-12-15T00:00:00Z","expires_at":"2026-12-18T00:00:00Z"});
            if let Some(value) = revoked {
                share["revoked_at"] = value;
            }
            run.shares.push(serde_json::from_value(share).unwrap());
        }
        run.shares.push(serde_json::from_value(json!({"expires_at":"2026-12-16T00:00:00Z"})).unwrap());
        run.shares.push(serde_json::from_value(json!({"expires_at":null})).unwrap());
        let doc = run_document(&run).unwrap();
        assert!(doc.get("expires_at").is_none());
        for i in 0..3 {
            assert!(doc["shares"][i].get("revoked_at").is_none());
        }
        assert_eq!(doc["shares"][3]["revoked_at"], "invalid");
        assert_eq!(doc["shares"][4]["revoked_at"], " ");
        assert_eq!(doc["shares"][5]["revoked_at"], "2026-12-16T00:00:00Z");
        let stored: WorkbenchRun = serde_json::from_value(doc).unwrap();
        assert_eq!(run.shares, stored.shares);
        for (i, share) in stored.shares.iter().enumerate() {
            assert_eq!(share_is_live(share, now), i < 3);
        }
        assert_eq!(json!(stored)["shares"][0]["revoked_at"], "");
    }

    #[test]
    fn a_run_page_keeps_the_scope_on_every_page_and_sorts_newest_first() {
        let own = runs_page_body(RunScope::Owner("vera"), &RunListFilter::default());
        assert!(has_owner_term(own["query"]["bool"]["filter"].as_array().unwrap()), "a viewer's page is scoped to the viewer");
        let all = runs_page_body(RunScope::AllAccounts, &RunListFilter::default());
        assert!(!has_owner_term(all["query"]["bool"]["filter"].as_array().unwrap()));
        assert_eq!(all["sort"], crate::store_window::cursor_sort("created_at", "date"));
        assert_eq!(all["track_total_hits"], true);
        assert!(all.get("size").is_none() && all.get("from").is_none(), "search_cursor sets the size and position");
    }

    #[test]
    fn archived_runs_are_left_out_unless_asked_for() {
        let has_must_not = |filter: &[serde_json::Value]| filter.iter().any(|c| c["bool"]["must_not"][0]["term"]["archived"] == true);
        let has_only = |filter: &[serde_json::Value]| filter.iter().any(|c| c["term"]["archived"] == true);
        let default = runs_filter(RunScope::Owner("vera"), "", None, Archived::default());
        assert!(has_must_not(&default) && !has_only(&default));
        let include = runs_filter(RunScope::Owner("vera"), "", None, Archived::Include);
        assert!(!has_must_not(&include) && !has_only(&include));
        let only = runs_filter(RunScope::Owner("vera"), "", None, Archived::Only);
        assert!(has_only(&only) && !has_must_not(&only));
        assert_eq!(Archived::parse(None), Ok(Archived::Exclude));
        assert_eq!(Archived::parse(Some("only")), Ok(Archived::Only));
        assert!(Archived::parse(Some("deleted")).is_err());
    }

    #[test]
    fn the_retained_count_includes_archived_runs() {
        let body = owner_count_body("vera", Archived::Include);
        let filter = body["query"]["bool"]["filter"].as_array().unwrap();
        assert!(has_owner_term(filter));
        assert_eq!(filter.len(), 1);
    }

    #[test]
    fn the_owner_count_skips_archived_runs() {
        let body = owner_count_body("vera", Archived::Exclude);
        let filter = body["query"]["bool"]["filter"].as_array().unwrap();
        assert!(has_owner_term(filter));
        assert!(filter.iter().any(|c| c["bool"]["must_not"][0]["term"]["archived"] == true));
        assert_eq!(body["size"], 0);
        assert_eq!(body["track_total_hits"], true);
    }

    #[test]
    fn oldest_first_sorts_ascending() {
        let body = runs_page_body(RunScope::Owner("vera"), &RunListFilter { oldest_first: true, ..Default::default() });
        assert_eq!(body["sort"][0]["created_at"]["order"], "asc");
    }

    fn has_owner_term(filter: &[serde_json::Value]) -> bool {
        filter
            .iter()
            .any(|clause| clause.get("term").and_then(|t| t.get("owner")).is_some())
    }

    #[test]
    fn owner_scope_pins_the_listing_to_that_account() {
        let filter = runs_filter(RunScope::Owner("alice"), "", None, Archived::Include);
        assert!(has_owner_term(&filter));
        assert!(filter.iter().any(|c| c["term"]["owner"] == "alice"));
    }

    #[test]
    fn all_accounts_scope_has_no_owner_term() {
        let filter = runs_filter(RunScope::AllAccounts, "", None, Archived::Include);
        assert!(
            !has_owner_term(&filter),
            "an administrator listing must not name an owner"
        );
        // The schema stays pinned: other accounts' runs are still this schema.
        assert!(filter
            .iter()
            .any(|c| c["term"]["schema_version"].is_number()));
    }

    #[test]
    fn owner_scope_includes_only_its_own_runs() {
        assert!(RunScope::Owner("alice").includes("alice"));
        assert!(!RunScope::Owner("alice").includes("bob"));
    }

    #[test]
    fn all_accounts_scope_includes_every_owner() {
        assert!(RunScope::AllAccounts.includes("alice"));
        assert!(RunScope::AllAccounts.includes("bob"));
    }

    #[test]
    fn hash_and_window_narrow_either_scope() {
        let window = serde_json::json!({"range": {"created_at": {"gte": "2026-11-01T00:00:00Z"}}});
        for scope in [RunScope::Owner("alice"), RunScope::AllAccounts] {
            let filter = runs_filter(scope, &"a".repeat(64), Some(window.clone()), Archived::Include);
            assert!(filter
                .iter()
                .any(|c| c["term"]["payload_sha256"].is_string()));
            assert!(filter.contains(&window));
        }
    }
}

/// The owner's runs that count toward `MAX_RUNS_PER_OWNER`: every run but
/// the archived ones (apiary-dashboard#607).
pub async fn count_runs_for_owner(es: &Es, owner: &str) -> anyhow::Result<usize> {
    count_owned(es, owner, Archived::Exclude).await
}

/// Every stored run of the owner, archived ones included: what counts toward
/// `MAX_RETAINED_PER_OWNER`.
pub async fn count_retained_runs_for_owner(es: &Es, owner: &str) -> anyhow::Result<usize> {
    count_owned(es, owner, Archived::Include).await
}

async fn count_owned(es: &Es, owner: &str, archived: Archived) -> anyhow::Result<usize> {
    let result = es.search_index(&[RUNS_INDEX], owner_count_body(owner, archived)).await?;
    Ok(result.pointer("/hits/total/value").and_then(serde_json::Value::as_u64).unwrap_or(0) as usize)
}

fn owner_count_body(owner: &str, archived: Archived) -> serde_json::Value {
    let mut filter = vec![serde_json::json!({"term": {"owner": owner}})];
    filter.extend(archived.clause());
    serde_json::json!({"size": 0, "track_total_hits": true, "query": {"bool": {"filter": filter}}})
}

pub async fn count_runs(es: &Es) -> anyhow::Result<usize> {
    let result = es
        .search_index(&[RUNS_INDEX], serde_json::json!({"size": 10000}))
        .await?;
    Ok(result["hits"]["hits"]
        .as_array()
        .map(|hits| hits.len())
        .unwrap_or(0))
}

/// Keep the dashboard's string fields on the wire. In Elasticsearch an
/// unset date is absent, including when rewriting a pre-migration run.
fn run_document(run: &WorkbenchRun) -> serde_json::Result<serde_json::Value> {
    let mut doc = serde_json::to_value(run)?;
    if let Some(fields) = doc.as_object_mut() {
        if run.expires_at.is_empty() {
            fields.remove("expires_at");
        }
        if let Some(shares) = fields.get_mut("shares").and_then(|v| v.as_array_mut()) {
            for share in shares {
                if let Some(fields) = share.as_object_mut() {
                    fields.retain(|key, value| {
                        !matches!(key.as_str(), "created_at" | "expires_at" | "revoked_at") || value != ""
                    });
                }
            }
        }
    }
    Ok(doc)
}

/// Atomic create-or-reuse: run.id is already the idempotency key, so
/// op_type=create either wins (genuinely new) or collides with an
/// identical prior submission — in which case the existing run is fetched
/// and returned as reused=true.
pub async fn create_or_reuse_run(
    es: &Es,
    run: WorkbenchRun,
) -> anyhow::Result<(WorkbenchRun, bool)> {
    let doc = run_document(&run)?;
    match es.index_doc_create(RUNS_INDEX, &run.id, doc).await {
        Ok(()) => Ok((run, false)),
        Err(WriteError::Conflict) => {
            let existing = es.get_doc(RUNS_INDEX, &run.id).await?.ok_or_else(|| {
                anyhow::anyhow!("workbench run creation conflict could not be resolved")
            })?;
            let existing: WorkbenchRun = serde_json::from_value(existing)?;
            Ok((existing, true))
        }
        Err(WriteError::Other(error)) => Err(error),
    }
}

/// Debug rather than Display: these reach a log line, never a user. The
/// HTTP layer maps each variant to a status and its own message.
#[derive(Debug)]
pub enum UpdateRunError {
    NotFound,
    Mutate(String),
    Storage(anyhow::Error),
}

/// Read-modify-write primitive every in-place run mutation goes through:
/// fetch, let `mutate` decide the new state and whether anything actually
/// changed, persist only if so. A lost compare-and-swap race retries
/// against a fresh read, same shape as the alert notifier's own retry loop.
pub async fn update_run<F>(
    es: &Es,
    id: &str,
    owner: &str,
    mutate: F,
) -> Result<WorkbenchRun, UpdateRunError>
where
    F: FnMut(&mut WorkbenchRun) -> Result<bool, String>,
{
    update_run_in_scope(es, id, RunScope::Owner(owner), mutate).await
}

/// `update_run` for a run whose owner is in `scope` (dash#557). Only the
/// share-link routes pass `RunScope::AllAccounts`, and only for a verified
/// administrator (`workbench_api::run_list_scope`); a run outside the scope
/// answers `NotFound`, exactly like a run that does not exist.
pub async fn update_run_in_scope<F>(
    es: &Es,
    id: &str,
    scope: RunScope<'_>,
    mut mutate: F,
) -> Result<WorkbenchRun, UpdateRunError>
where
    F: FnMut(&mut WorkbenchRun) -> Result<bool, String>,
{
    if !crate::workbench_domain::valid_run_id(id) {
        return Err(UpdateRunError::NotFound);
    }
    for _ in 0..UPDATE_RETRIES {
        let Some((doc, seq_no, primary_term)) = es
            .get_doc_meta(RUNS_INDEX, id)
            .await
            .map_err(UpdateRunError::Storage)?
        else {
            return Err(UpdateRunError::NotFound);
        };
        let mut run: WorkbenchRun =
            serde_json::from_value(doc).map_err(|error| UpdateRunError::Storage(error.into()))?;
        if run.id != id || !scope.includes(&run.owner) {
            return Err(UpdateRunError::NotFound);
        }
        let changed = mutate(&mut run).map_err(UpdateRunError::Mutate)?;
        if !changed {
            return Ok(run);
        }
        let body =
            run_document(&run).map_err(|error| UpdateRunError::Storage(error.into()))?;
        match es
            .index_doc_cas(RUNS_INDEX, id, body, seq_no, primary_term)
            .await
        {
            Ok(()) => return Ok(run),
            Err(WriteError::Conflict) => continue,
            Err(WriteError::Other(error)) => return Err(UpdateRunError::Storage(error)),
        }
    }
    Err(UpdateRunError::Storage(anyhow::anyhow!(
        "workbench run update conflict; retry"
    )))
}
