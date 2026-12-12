//! `GET /api/v1/workbench/runs/{id}/viewer/{analyzer_id}/pages` and
//! `.../behaviours` (apiary-dashboard#612, step 5): the run viewer's Browser
//! data and Actions tabs.
//!
//! Browser data: the pages a URL run's browser opened, from the run's
//! web-page analysis (`<job>.webpages.jsonl`, sandbox/windows/orchestrate/
//! webpage.py): title, URL (text only, never a link), when it was first seen
//! from payload start, the verdict, the page's counts, its first server-made
//! screenshot and the link into the full web-page analysis. The domain's
//! registration facts come from the backend's RDAP cache only (no lookup is
//! started here); until the enrichment has them they read "Not yet
//! enriched".
//!
//! Actions: the behaviours detected during the run with their priority. A URL
//! run has the web-page analysis's detections; a file run's per-process
//! detections are not captured yet (dash#612 capture need 6), which the
//! answer says.

use axum::extract::{Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use serde_json::{json, Value};

use crate::display::count;
use crate::display_regions::{Column, Fact, Pager};
use crate::run_records::encode;
use crate::run_viewer::{error, list, offset_text, payload_start, text, Failure};
use crate::run_viewer_network::{paged_region, Line, NetworkQuery};
use crate::run_viewer_records::epoch_iso;
use crate::trust::VerifiedActor;
use crate::AppState;

/// Pages a page of the Browser data tab shows.
const PAGE_SIZE: usize = 20;
/// Largest web-page analysis file read (bodies live in a separate file).
const WEBPAGES_CAP: u64 = 32 * 1024 * 1024;
const NOT_ENRICHED: &str = "Not yet enriched";

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/pages",
    summary = "The run viewer's Browser data tab (apiary-dashboard#612, step 5): the pages a URL run opened, each with title, URL (text), first seen from payload start, verdict, counts, the domain's registration facts from the RDAP cache (\"Not yet enriched\" until known), its first screenshot and the link into the web-page analysis; filtered and paged.",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox analyzer of the run."),
        ("q" = inline(Option<String>), Query, description = "Keeps the pages whose title, URL or domain contains it (any case)."),
        ("important" = inline(Option<bool>), Query, description = "`true`: only pages with a verdict other than \"no threats\" or with detections."),
        ("page" = inline(Option<usize>), Query, description = "Page number, from 1; 20 pages a page."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{count, count_text, empty, source, pages: [{id, title, url, first_seen, verdict: {label, tone}, facts, detections_text, screenshot: {href, alt} | null, screenshots_text, analysis_href}], pager}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the query string is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope, or no sandbox analyzer of that id in it.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read, or the web-page analysis file could not be read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn pages(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id)): Path<(String, String)>,
    Query(q): Query<NetworkQuery>,
) -> Result<Json<Value>, Failure> {
    let verified = verified.as_ref().map(|Extension(v)| v);
    let (run, child, record) = crate::run_viewer::load(&state, &headers, verified, &id, &analyzer_id).await?;
    let webpages = read_webpages(&child).await?;
    let empty = Value::Null;
    let sandbox = record.as_ref().unwrap_or(&empty);
    let mut registration = Vec::new();
    for page in webpages.as_ref().map(|w| list(w, "pages")).unwrap_or(&[]) {
        let host = text(&page["url_parts"], "fqdn");
        let host = if host.is_empty() { text(&page["url_parts"], "domain") } else { host };
        registration.push(crate::domain_intel::known(host).await);
    }
    Ok(Json(pages_answer(&run.id, &analyzer_id, sandbox, webpages.as_ref(), &registration, &q, &child.job)))
}

#[utoipa::path(
    get,
    path = "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/behaviours",
    summary = "The run viewer's Actions tab (apiary-dashboard#612, step 5): the behaviours detected during the run with their priority (high, medium, low), group, detail and where they were seen, written out as a display region, filtered and paged. A file run's per-process detections are not captured yet, which the answer says.",
    params(
        ("id" = inline(String), Path, description = "Workbench run id."),
        ("analyzer_id" = inline(String), Path, description = "The sandbox analyzer of the run."),
        ("q" = inline(Option<String>), Query, description = "Keeps the rows that contain it in any cell (any case)."),
        ("important" = inline(Option<bool>), Query, description = "`true`: only high and medium priority."),
        ("page" = inline(Option<usize>), Query, description = "Page number, from 1; 100 rows a page."),
        ("X-Actor-Username" = inline(String), Header, description = "Operator identity the BFF forwards."),
    ),
    responses(
        (status = 200, description = "Success: `{count, count_text, region: {id, title, description, empty, tables: [{id, columns, rows, empty}], pager}}`.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 400, description = "Rejected: the query string is not acceptable.", body = String, content_type = "text/plain"),
        (status = 401, description = "No actor identity.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 404, description = "No such run in the caller's scope, or no sandbox analyzer of that id in it.", body = inline(serde_json::Value), content_type = "application/json"),
        (status = 502, description = "Elasticsearch refused or failed the read, or the web-page analysis file could not be read.", body = inline(serde_json::Value), content_type = "application/json"),
    ),
    security(("serviceToken" = [])),
)]
pub async fn behaviours(
    State(state): State<AppState>,
    headers: HeaderMap,
    verified: Option<Extension<VerifiedActor>>,
    Path((id, analyzer_id)): Path<(String, String)>,
    Query(q): Query<NetworkQuery>,
) -> Result<Json<Value>, Failure> {
    let verified = verified.as_ref().map(|Extension(v)| v);
    let (_run, child, record) = crate::run_viewer::load(&state, &headers, verified, &id, &analyzer_id).await?;
    let webpages = read_webpages(&child).await?;
    let empty = Value::Null;
    Ok(Json(behaviours_answer(record.as_ref().unwrap_or(&empty), webpages.as_ref(), &q)))
}

pub(crate) async fn read_webpages(child: &crate::workbench_domain::WorkbenchChild) -> Result<Option<Value>, Failure> {
    let bytes = crate::live_view::read_artifact(child, "webpages", WEBPAGES_CAP)
        .await
        .map_err(|err| error(axum::http::StatusCode::BAD_GATEWAY, err))?;
    Ok(bytes.and_then(|bytes| {
        // One JSON document; older runs wrote one object per line, the last complete.
        serde_json::from_slice::<Value>(&bytes)
            .ok()
            .or_else(|| String::from_utf8_lossy(&bytes).lines().rev().find_map(|line| serde_json::from_str(line).ok()))
    }))
}

fn verdict(page: &Value) -> (&'static str, &'static str) {
    match text(page, "verdict") {
        "malicious" => ("Malicious activity", "danger"),
        "suspicious" => ("Suspicious activity", "warning"),
        _ => ("No threats detected", "success"),
    }
}

fn important(page: &Value) -> bool {
    !matches!(text(page, "verdict"), "" | "no-threats") || !list(page, "detections").is_empty()
}

fn number(value: &Value) -> String {
    value.as_u64().map(count).unwrap_or_default()
}

fn age_text(days: i64) -> String {
    match days {
        d if d < 1 => "Less than a day".into(),
        d if d < 60 => format!("{d} days"),
        d if d < 730 => format!("{} months", (d as f64 / 30.4).round() as i64),
        d => format!("{} years", d * 100 / 36525),
    }
}

fn registration_facts(known: Option<&Value>) -> Vec<Fact> {
    let fact = |label: &str, value: String| Fact { label: label.into(), value, code: false };
    let Some(r) = known else {
        return vec![fact("Domain age", NOT_ENRICHED.into()), fact("Registrar", NOT_ENRICHED.into()), fact("Registrant", NOT_ENRICHED.into())];
    };
    let or_dash = |v: &str| if v.is_empty() { "—".to_string() } else { v.to_string() };
    vec![
        fact("Domain age", r["age_days"].as_i64().map(age_text).unwrap_or_else(|| "—".into())),
        fact("Created", or_dash(&text(r, "created").chars().take(10).collect::<String>())),
        fact("Registrar", or_dash(text(r, "registrar"))),
        fact("Registrant", or_dash(text(r, "registrant"))),
    ]
}

fn pages_answer(
    run_id: &str,
    analyzer: &str,
    sandbox: &Value,
    webpages: Option<&Value>,
    registration: &[Option<Value>],
    q: &NetworkQuery,
    job: &str,
) -> Value {
    let all = webpages.map(|w| list(w, "pages")).unwrap_or(&[]);
    let empty = if job.is_empty() {
        "This analyzer has not started a sandbox job yet."
    } else if webpages.is_none() {
        "This run kept no web-page analysis: only URL runs open pages in the browser, and the analysis is written when the run ends."
    } else {
        "The browser opened no page."
    };
    let needle = q.q.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_lowercase);
    let only_important = q.important.unwrap_or(false);
    let kept: Vec<(usize, &Value)> = all
        .iter()
        .enumerate()
        .filter(|(_, page)| !only_important || important(page))
        .filter(|(_, page)| {
            needle.as_ref().is_none_or(|n| {
                [text(page, "title"), text(page, "url"), text(&page["url_parts"], "fqdn")].iter().any(|v| v.to_lowercase().contains(n))
            })
        })
        .collect();
    let total = kept.len();
    let pages = total.div_ceil(PAGE_SIZE).max(1);
    let page_no = q.page.unwrap_or(1).clamp(1, pages);
    let t0 = payload_start(sandbox);
    let run = encode(run_id);
    let analyzer_enc = encode(analyzer);
    let shown: Vec<Value> = kept
        .iter()
        .skip((page_no - 1) * PAGE_SIZE)
        .take(PAGE_SIZE)
        .map(|(index, page)| {
            let (label, tone) = verdict(page);
            let stats = &page["stats"];
            let first_seen = page["first_seen"].as_f64().map(|s| offset_text(t0, &epoch_iso(s))).unwrap_or_default();
            let server = [text(page, "server_ip"), text(page, "server_country")].iter().filter(|v| !v.is_empty()).copied().collect::<Vec<_>>().join(" · ");
            let mut facts = vec![
                Fact { label: "First seen".into(), value: first_seen.clone(), code: false },
                Fact { label: "HTTP status".into(), value: page["status"].as_u64().map(|s| s.to_string()).unwrap_or_default(), code: false },
                Fact { label: "Server".into(), value: server, code: true },
                Fact { label: "Requests".into(), value: number(&stats["requests"]), code: false },
                Fact { label: "Domains".into(), value: number(&stats["unique_domains"]), code: false },
                Fact { label: "Scripts".into(), value: number(&stats["scripts"]), code: false },
                Fact { label: "Forms".into(), value: number(&stats["forms"]), code: false },
                Fact { label: "Downloads".into(), value: count(list(page, "downloads").len() as u64), code: false },
            ];
            facts.extend(registration_facts(registration.get(*index).and_then(Option::as_ref)));
            facts.retain(|fact| !fact.value.is_empty());
            let shots = list(page, "screenshots");
            let screenshot = shots.first().map(|shot| {
                let n = shot["index"].as_u64().unwrap_or(0);
                json!({
                    "href": format!("/api/run-artifact/{run}/{analyzer_enc}/shot-{n:02}"),
                    "alt": format!("The page's first screenshot, {}", text(shot, "at")),
                })
            });
            let detections = list(page, "detections").len();
            let id = text(page, "id");
            json!({
                "id": id,
                "title": if text(page, "title").is_empty() { "(no title)" } else { text(page, "title") },
                "url": text(page, "url"),
                "first_seen": first_seen,
                "verdict": {"label": label, "tone": tone},
                "important": important(page),
                "facts": facts,
                "detections_text": match detections { 0 => "No detections".to_string(), 1 => "1 detection".to_string(), n => format!("{} detections", count(n as u64)) },
                "screenshot": screenshot,
                "screenshots_text": match shots.len() { 0 => "No screenshot".to_string(), 1 => "1 screenshot".to_string(), n => format!("{} screenshots", count(n as u64)) },
                "analysis_href": format!("/analysis/web/{run}/{}", encode(id)),
            })
        })
        .collect();
    let first = (page_no - 1) * PAGE_SIZE + 1;
    let range_text = if total == 0 { String::new() } else { format!("{first}–{} of {} pages", first + shown.len() - 1, count(total as u64)) };
    let filtering = needle.is_some() || only_important;
    json!({
        "count": all.len(),
        "count_text": count(all.len() as u64),
        "empty": if filtering && !all.is_empty() { "No page matches the filter." } else { empty },
        "source": "The run's web-page analysis (the browser's pages, the gateway's flows and the DOM snapshots); domain registration from the backend's RDAP cache.",
        "pages": shown,
        "pager": Pager { param: "page", page: page_no, pages, size: PAGE_SIZE, total, range_text },
    })
}

fn priority(severity: &str) -> (u8, &'static str) {
    match severity {
        "high" => (0, "High"),
        "medium" => (1, "Medium"),
        "low" => (2, "Low"),
        _ => (3, "Info"),
    }
}

/// The Actions tab's rows, highest priority first: the web-page analysis's
/// detections, the behaviours of the payload's processes (from their own
/// records, `run_viewer_process_detail`) and the ATT&CK techniques the run
/// named. The shell's Actions count is their number (`behaviour_count`).
fn behaviour_lines(sandbox: &Value, webpages: Option<&Value>) -> Vec<Line> {
    let mut found: Vec<(u8, Line)> = Vec::new();
    for page in webpages.map(|w| list(w, "pages")).unwrap_or(&[]) {
        let seen = if text(page, "title").is_empty() { text(&page["url_parts"], "fqdn") } else { text(page, "title") };
        for d in list(page, "detections") {
            let (rank, label) = priority(text(d, "severity"));
            found.push((
                rank,
                Line {
                    cells: vec![
                        ("priority", label.to_string()),
                        ("behaviour", text(d, "name").to_string()),
                        ("group", text(d, "group").to_string()),
                        ("detail", text(d, "detail").to_string()),
                        ("seen", seen.to_string()),
                    ],
                    important: rank <= 1,
                },
            ));
        }
    }
    for (severity, b, seen) in crate::run_viewer_process_detail::run_behaviours(sandbox) {
        let (rank, label) = severity.priority();
        let group = match b.technique {
            Some((id, _)) => format!("{} · {id}", b.category),
            None => b.category.to_string(),
        };
        let detail = match b.events.first() {
            Some(event) if event.source == "process" => event.value.clone(),
            _ => if b.events.len() == 1 { "1 event".to_string() } else { format!("{} events", count(b.events.len() as u64)) },
        };
        found.push((rank, Line { cells: vec![("priority", label.to_string()), ("behaviour", b.title), ("group", group), ("detail", detail), ("seen", seen)], important: rank <= 1 }));
    }
    for id in crate::run_viewer::techniques(sandbox) {
        found.push((
            3,
            Line {
                cells: vec![
                    ("priority", "Info".into()),
                    ("behaviour", format!("ATT&CK {id}")),
                    ("group", "ATT&CK technique".into()),
                    ("detail", "Named by the run's analysis.".into()),
                    ("seen", "Run".into()),
                ],
                important: false,
            },
        ));
    }
    found.sort_by_key(|(rank, _)| *rank);
    found.into_iter().map(|(_, line)| line).collect()
}

/// How many rows the Actions tab lists, for the shell's tab count.
pub(crate) fn behaviour_count(sandbox: &Value, webpages: Option<&Value>) -> usize {
    behaviour_lines(sandbox, webpages).len()
}

fn behaviours_answer(sandbox: &Value, webpages: Option<&Value>, q: &NetworkQuery) -> Value {
    let lines = behaviour_lines(sandbox, webpages);
    let n = lines.len();
    let has_pages = webpages.is_some();
    let empty = if has_pages {
        "The web-page analysis detected no behaviour on the pages."
    } else {
        "No behaviour found: the payload's processes match no rule of the backend's, and the capture records no per-process detections yet (dash#612 capture need 6)."
    };
    let description = if has_pages {
        "The behaviours the web-page analysis detected on the pages the browser opened, highest priority first."
    } else {
        "The behaviours of the payload's processes, from their own records (how they were started, the files and registry values their images changed), and the ATT&CK techniques the run named, highest priority first."
    };
    let columns = vec![
        Column::narrow("priority", "Priority"),
        Column::text("behaviour", "Behaviour"),
        Column::text("group", "Group"),
        Column::text("detail", "Detail"),
        Column::text("seen", "Seen on"),
    ];
    let notice = if sandbox.is_null() && !has_pages { "The sandbox has not stored this job's record yet: it is written when the job ends." } else { "" };
    let region = paged_region("behaviours", "behaviours", "Actions", description.into(), columns, lines, empty, q, notice);
    json!({"count": n, "count_text": count(n as u64), "region": region})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(text: Option<&str>, important: Option<bool>) -> NetworkQuery {
        NetworkQuery { q: text.map(str::to_string), important, page: None }
    }

    fn webpages() -> Value {
        json!({
            "job": "w-1",
            "pages": [
                {
                    "id": "1", "url": "https://login.example.test/a?token=x", "title": "Sign in",
                    "first_seen": 1796508152.5, "verdict": "suspicious", "status": 200,
                    "server_ip": "198.51.100.7", "server_country": "US",
                    "url_parts": {"fqdn": "login.example.test", "domain": "example.test"},
                    "stats": {"requests": 34, "unique_domains": 7, "scripts": 12, "forms": 1},
                    "detections": [
                        {"group": "Credentials", "name": "Password field on the page", "severity": "low", "detail": "a password input"},
                        {"group": "Phishing", "name": "Brand impersonation", "severity": "high", "detail": "logo match"}
                    ],
                    "screenshots": [{"index": 3, "at": "2026-12-05T22:00:41Z"}],
                    "downloads": []
                },
                {"id": "2", "url": "https://cdn.example.test/", "title": "", "verdict": "no-threats", "url_parts": {"fqdn": "cdn.example.test"}, "stats": {}, "detections": [], "screenshots": []}
            ]
        })
    }

    fn sandbox() -> Value {
        json!({"started_at": "2026-12-05T22:02:00Z", "process_tree": [{"pid": 1, "origin": "sample", "started_at": "2026-12-05T22:02:30.000Z"}]})
    }

    #[test]
    fn pages_carry_verdict_counts_screenshot_and_the_not_yet_enriched_domain() {
        let a = pages_answer("run 1", "windows-sandbox", &sandbox(), Some(&webpages()), &[None, None], &q(None, None), "w-1");
        assert_eq!(a["count"], 2);
        let p = &a["pages"][0];
        assert_eq!(p["verdict"]["tone"], "warning");
        assert_eq!(p["url"], "https://login.example.test/a?token=x");
        assert_eq!(p["first_seen"], "+2,500 ms");
        assert_eq!(p["screenshot"]["href"], "/api/run-artifact/run%201/windows-sandbox/shot-03");
        assert_eq!(p["analysis_href"], "/analysis/web/run%201/1");
        assert_eq!(p["detections_text"], "2 detections");
        let facts: Vec<(&str, &str)> = p["facts"].as_array().unwrap().iter().map(|f| (f["label"].as_str().unwrap(), f["value"].as_str().unwrap())).collect();
        assert!(facts.contains(&("Requests", "34")));
        assert!(facts.contains(&("Domain age", "Not yet enriched")));
        assert_eq!(a["pages"][1]["title"], "(no title)");
        assert_eq!(a["pages"][1]["screenshot"], Value::Null);
        let important = pages_answer("run 1", "windows-sandbox", &sandbox(), Some(&webpages()), &[None, None], &q(None, Some(true)), "w-1");
        assert_eq!(important["pager"]["total"], 1);
        let found = pages_answer("run 1", "windows-sandbox", &sandbox(), Some(&webpages()), &[None, None], &q(Some("CDN"), None), "w-1");
        assert_eq!(found["pages"][0]["id"], "2");
    }

    #[test]
    fn known_registration_facts_replace_the_placeholder() {
        let known = json!({"age_days": 12, "created": "2026-11-23T10:00:00Z", "registrar": "Example Registrar", "registrant": ""});
        let a = pages_answer("r", "windows-sandbox", &sandbox(), Some(&webpages()), &[Some(known), None], &q(None, None), "w-1");
        let facts = a["pages"][0]["facts"].as_array().unwrap();
        let get = |label: &str| facts.iter().find(|f| f["label"] == label).map(|f| f["value"].as_str().unwrap().to_string());
        assert_eq!(get("Domain age").as_deref(), Some("12 days"));
        assert_eq!(get("Created").as_deref(), Some("2026-11-23"));
        assert_eq!(get("Registrant").as_deref(), Some("—"));
    }

    #[test]
    fn a_file_run_has_no_pages_and_says_why() {
        let a = pages_answer("r", "windows-sandbox", &sandbox(), None, &[], &q(None, None), "w-1");
        assert_eq!(a["count"], 0);
        assert!(a["empty"].as_str().unwrap().starts_with("This run kept no web-page analysis"));
        let b = behaviours_answer(&sandbox(), None, &q(None, None));
        assert_eq!(b["count"], 0);
        let mut named = sandbox();
        named["techniques"] = json!(["T1059.001"]);
        let t = behaviours_answer(&named, None, &q(None, None));
        assert_eq!(t["region"]["tables"][0]["rows"][0]["cells"]["behaviour"], "ATT&CK T1059.001");
        assert!(b["region"]["tables"][0]["empty"].as_str().unwrap().contains("capture need 6"));
    }

    #[test]
    fn behaviours_come_highest_priority_first() {
        let a = behaviours_answer(&sandbox(), Some(&webpages()), &q(None, None));
        let rows = a["region"]["tables"][0]["rows"].as_array().unwrap();
        assert_eq!(rows[0]["cells"]["priority"], "High");
        assert_eq!(rows[1]["cells"]["priority"], "Low");
        assert_eq!(rows[0]["cells"]["seen"], "Sign in");
        let important = behaviours_answer(&sandbox(), Some(&webpages()), &q(None, Some(true)));
        assert_eq!(important["region"]["pager"]["total"], 1);
    }
}
