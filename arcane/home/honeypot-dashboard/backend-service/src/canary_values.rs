//! A viewer reads nothing that names a canarytoken: not its id, and not a name
//! under the zone that exists only for DNS tokens. The firing's own document is
//! handled in `credential_view`; this module covers every other source an id or
//! address can reach the indices through (the reverse proxy's log, the network
//! sensors, DNS, command lines, payload text, recordings).
//!
//! The values come from the backend's own records: the minted tokens and the
//! tokens that have fired. Two rules use them:
//!
//! - on the way out, [`Hidden::blank_value`] and [`Hidden::blank_bytes`]
//!   replace them in a viewer's answer (`credential_view::redact_response`);
//! - in a search, [`guard`] stands around every part of a viewer's text that
//!   matches less than a whole value (wildcard, prefix, regular expression,
//!   fuzzy word, range). Such a part is true only in documents that name no
//!   token, whatever was typed. A search written later that takes a viewer's
//!   pattern goes through it too.
//!
//! A value the request itself carries is left as it is: whether the answer
//! blanks it would otherwise say whether it is a token's id.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use anyhow::{ensure, Context};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use regex::bytes::Regex;
use serde_json::{json, Value};

use crate::credential_view::CANARY_ID_MIN_LEN;
use crate::secrets_boundary::REDACT_MARKER;
use crate::AppState;

/// How long the ids read from the firings are used before they are read again.
/// The minted tokens are read for every request.
const FRESH: Duration = Duration::from_secs(60);

/// The most records one read takes. More of either kind is an error, so none
/// is left out without saying so.
const MOST_RECORDS: usize = 10_000;

/// How much of an id a search looks for. A document that holds the whole id
/// holds its start, and six letters and digits stand by chance in none.
const START: usize = 6;

/// How much of an id an answer is searched for, so that what a cut left of one
/// is blanked too.
const CUT_START: usize = 8;

/// The longest regular expression one clause carries (Elasticsearch takes
/// 1000 bytes).
const EXPRESSION: usize = 900;

/// What a viewer's answers leave out.
#[derive(Default)]
pub struct Hidden {
    /// Token ids, lower case.
    ids: BTreeSet<String>,
    /// Zones of the DNS tokens, lower case.
    zones: BTreeSet<String>,
    /// The start of every id and every zone, in any case.
    pattern: Option<Regex>,
    /// True in the documents that name a token.
    naming: Option<Value>,
}

/// One place in a text that names a token.
struct Named {
    start: usize,
    end: usize,
    /// The id (whole, though the text may hold only its start), or nothing for
    /// a name under a zone.
    id: Option<String>,
}

fn label(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

impl Hidden {
    pub fn new(ids: BTreeSet<String>, zones: BTreeSet<String>) -> Hidden {
        let mut hidden = Hidden { ids, zones, pattern: None, naming: None };
        let parts: Vec<String> = hidden.starts(CUT_START).iter().map(|value| regex::escape(value)).collect();
        hidden.pattern = (!parts.is_empty()).then(|| {
            regex::bytes::RegexBuilder::new(&parts.join("|"))
                .case_insensitive(true)
                .unicode(false)
                .size_limit(64 << 20)
                .build()
                .expect("a pattern of escaped names")
        });
        hidden.naming = naming(&hidden.words());
        hidden
    }

    /// Texts of which at least one stands in everything that names a token.
    fn words(&self) -> BTreeSet<String> {
        self.starts(START)
    }

    /// The first `length` letters of every id, and every zone.
    fn starts(&self, length: usize) -> BTreeSet<String> {
        self.ids.iter().map(|id| id.chars().take(length).collect()).chain(self.zones.iter().cloned()).collect()
    }

    /// The id that `text` begins with the start of, and how far it does.
    fn id_at(&self, start: &str, text: &[u8]) -> Option<(&String, usize)> {
        let shared = |id: &&String| id.bytes().zip(text).take_while(|(a, b)| *a == b.to_ascii_lowercase()).count();
        self.ids.range(start.to_string()..).take_while(|id| id.starts_with(start)).map(|id| (id, shared(&id))).max_by_key(|(_, length)| *length)
    }

    /// Where `text` names a token: an id, or what a cut left of one, with the
    /// labels around it (a whole host name goes), or a zone with the labels in
    /// front of it. The labels are walked by hand, so the time grows with the
    /// text and not with its square.
    fn named(&self, text: &[u8]) -> Vec<Named> {
        let mut out: Vec<Named> = Vec::new();
        let Some(pattern) = self.pattern.as_ref() else { return out };
        for found in pattern.find_iter(text) {
            let floor = out.last().map_or(0, |named| named.end);
            let (mut start, mut end) = (found.start(), found.end());
            if start < floor {
                continue;
            }
            let core = String::from_utf8_lossy(found.as_bytes()).to_ascii_lowercase();
            let id = self.id_at(&core, &text[start..]).map(|(id, length)| {
                end = start + length;
                id.clone()
            });
            while start >= floor + 2 && text[start - 1] == b'.' && label(text[start - 2]) {
                start -= 1;
                while start > floor && label(text[start - 1]) {
                    start -= 1;
                }
            }
            if id.is_some() {
                while text.get(end) == Some(&b'.') && text.get(end + 1).copied().is_some_and(label) {
                    end += 1;
                    while text.get(end).copied().is_some_and(label) {
                        end += 1;
                    }
                }
            } else if start == found.start() || text.get(end).is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_') {
                // The zone alone, or the start of a longer name.
                continue;
            }
            out.push(Named { start, end, id });
        }
        out
    }

    /// Whether `text` names a token.
    pub fn mentioned(&self, text: &str) -> bool {
        !self.named(text.as_bytes()).is_empty()
    }

    /// What of `text` is to be blanked: all that names a token, except what the
    /// request itself brought (`asked` is lower case).
    fn unasked(&self, text: &[u8], asked: &str) -> Vec<Named> {
        let mut out = self.named(text);
        out.retain(|named| match &named.id {
            Some(id) => !asked.contains(id.as_str()),
            None => !asked.contains(&String::from_utf8_lossy(&text[named.start..named.end]).to_ascii_lowercase()),
        });
        out
    }

    fn blank_text(&self, text: &str, asked: &str) -> Option<String> {
        let mut out = String::new();
        let mut from = 0;
        for named in self.unasked(text.as_bytes(), asked) {
            // A match is ASCII, so both ends are character boundaries.
            out.push_str(&text[from..named.start]);
            out.push_str(REDACT_MARKER);
            from = named.end;
        }
        (from > 0).then(|| out + &text[from..])
    }

    /// Blanks every string and key below `value`, and what a base64 field
    /// holds.
    pub fn blank_value(&self, value: &mut Value, asked: &str) {
        match value {
            Value::String(text) => {
                if let Some(clean) = self.blank_text(text, asked) {
                    *text = clean;
                }
            }
            Value::Array(items) => items.iter_mut().for_each(|item| self.blank_value(item, asked)),
            Value::Object(map) => {
                let named: Vec<String> = map.keys().filter(|key| self.mentioned(key)).cloned().collect();
                // Two keys may be the same once blanked: the second and later
                // ones are numbered, so no count is lost.
                let mut taken: HashMap<String, usize> = HashMap::new();
                for key in named {
                    let Some(clean) = self.blank_text(&key, asked) else { continue };
                    let Some(inner) = map.remove(&key) else { continue };
                    let mut number = *taken.get(&clean).unwrap_or(&1);
                    let mut name = clean.clone();
                    while map.contains_key(&name) {
                        number += 1;
                        name = format!("{clean} #{number}");
                    }
                    taken.insert(clean, number);
                    map.insert(name, inner);
                }
                for (key, inner) in map.iter_mut() {
                    if key.ends_with("_b64") || key.ends_with("_base64") {
                        self.blank_base64(inner, asked);
                    }
                    self.blank_value(inner, asked);
                }
            }
            _ => {}
        }
    }

    /// A text that cannot be decoded cannot be checked, so it goes.
    fn blank_base64(&self, value: &mut Value, asked: &str) {
        let Value::String(text) = value else { return };
        if self.pattern.is_none() {
            return;
        }
        match BASE64.decode(text.as_bytes()) {
            Ok(mut bytes) => {
                if self.blank_bytes(&mut bytes, asked) {
                    *text = BASE64.encode(bytes);
                }
            }
            Err(_) => *text = REDACT_MARKER.to_string(),
        }
    }

    /// Overwrites matches in a body that is not JSON (a download, a CSV)
    /// without changing its length, so offsets and line structure stay. Says
    /// whether it found any.
    pub fn blank_bytes(&self, body: &mut [u8], asked: &str) -> bool {
        let found = self.unasked(body, asked);
        for named in &found {
            body[named.start..named.end].fill(b'x');
        }
        !found.is_empty()
    }
}

/// A clause true in every document that holds one of `words`, in any case.
fn naming(words: &BTreeSet<String>) -> Option<Value> {
    let mut chunks: Vec<String> = Vec::new();
    for word in words {
        let any_case: String = word
            .chars()
            .map(|c| match c {
                _ if c.is_ascii_alphabetic() => format!("[{}{}]", c.to_ascii_lowercase(), c.to_ascii_uppercase()),
                _ if c.is_ascii_digit() => c.to_string(),
                _ => format!("\\{c}"),
            })
            .collect();
        match chunks.last_mut() {
            Some(chunk) if chunk.len() + any_case.len() < EXPRESSION => {
                chunk.push('|');
                chunk.push_str(&any_case);
            }
            _ => chunks.push(any_case),
        }
    }
    if chunks.is_empty() {
        return None;
    }
    let text: Vec<String> = chunks.iter().map(|chunk| format!("/.*({chunk}).*/")).collect();
    // No field list: every field, the `flattened` records included.
    Some(json!({"query_string": {"query": text.join(" "), "lenient": true}}))
}

/// A token's zone is the host name of its DNS form without the id. The zone the
/// web tokens are served from holds the fleet's other names too and is not one.
fn zones(records: &[Value]) -> BTreeSet<String> {
    let host_of = |url: &str| url.split_once("://").map_or("", |(_, rest)| rest.split(['/', ':', '?']).next().unwrap_or("")).to_ascii_lowercase();
    let served: BTreeSet<String> = records.iter().filter_map(|record| record["token_url"].as_str()).map(host_of).collect();
    records
        .iter()
        .filter_map(|record| {
            let host = record["hostname"].as_str()?.trim_end_matches('.').to_ascii_lowercase();
            let id = record["id"].as_str()?.to_ascii_lowercase();
            let zone = host.strip_prefix(&id)?.strip_prefix('.')?;
            // Two labels are a registered domain of its own, shared or not.
            (zone.split('.').count() > 2 && !served.contains(zone)).then(|| zone.to_string())
        })
        .collect()
}

/// The ids among `values`: letters and digits, long enough that blanking them
/// blanks no other text.
fn ids<'a>(values: impl Iterator<Item = &'a Value> + 'a) -> impl Iterator<Item = String> + 'a {
    values
        .filter_map(Value::as_str)
        .filter(|id| id.len() >= CANARY_ID_MIN_LEN && id.chars().all(|c| c.is_ascii_alphanumeric()))
        .map(str::to_ascii_lowercase)
}

/// A search whose answer is whole: no missing index, no failed or slow shard.
async fn complete(state: &AppState, indices: &[&str], body: Value) -> anyhow::Result<Value> {
    let answer = state.es.search_complete(indices, body).await?;
    ensure!(answer["timed_out"] != json!(true) && answer["_shards"]["failed"].as_u64().unwrap_or(0) == 0, "the answer is not complete");
    ensure!(answer["hits"].is_object(), "the answer has no hits");
    Ok(answer)
}

/// What is known of one cluster's tokens. Values are only ever added: a record
/// that is gone does not make its id readable again.
#[derive(Default)]
struct Known {
    ids: BTreeSet<String>,
    zones: BTreeSet<String>,
    hidden: Option<Arc<Hidden>>,
    /// When the newest read began, whether or not it succeeded.
    read_from: Option<Instant>,
    /// When the ids of the firings were last read.
    fired_at: Option<Instant>,
}

impl Known {
    async fn read(&mut self, state: &AppState) -> anyhow::Result<()> {
        let minted = complete(state, &[crate::canarytokens::CANARY_INDEX], json!({"size": MOST_RECORDS, "track_total_hits": true, "_source": ["id", "hostname", "token_url"]}))
            .await
            .context("the minted tokens")?;
        let hits = minted["hits"]["hits"].as_array().context("the minted tokens have no list")?;
        ensure!(minted["hits"]["total"]["value"].as_u64().unwrap_or(0) <= hits.len() as u64, "more minted tokens than one read takes");
        let records: Vec<Value> = hits.iter().map(|hit| hit["_source"].clone()).collect();
        let mut ids_now: BTreeSet<String> = ids(records.iter().map(|record| &record["id"])).collect();
        let mut fired_at = self.fired_at;
        if fired_at.is_none_or(|read| read.elapsed() >= FRESH) {
            let started = Instant::now();
            let fired = complete(
                state,
                &["honeypot-v2-*", crate::canarytokens::SELF_TEST_INDEX_PATTERN],
                json!({"size": 0, "query": {"exists": {"field": "honeypot.token_type"}},
                    "aggs": {"tokens": {"terms": {"field": "honeypot.token", "size": MOST_RECORDS}}}}),
            )
            .await
            .context("the fired tokens");
            match fired.and_then(|fired| {
                let tokens = &fired["aggregations"]["tokens"];
                ensure!(tokens["sum_other_doc_count"].as_u64().unwrap_or(0) == 0, "more fired tokens than one read takes");
                Ok(ids(tokens["buckets"].as_array().into_iter().flatten().map(|bucket| &bucket["key"])).collect::<Vec<_>>())
            }) {
                Ok(fired) => {
                    ids_now.extend(fired);
                    fired_at = Some(started);
                }
                // Read before: those ids are still known, and the minted ones
                // just read are added.
                Err(error) if fired_at.is_some() => tracing::warn!(%error, "canary values not read again; the known ones are used"),
                Err(error) => return Err(error),
            }
        }
        let zones_now = zones(&records);
        let more = !ids_now.is_subset(&self.ids) || !zones_now.is_subset(&self.zones);
        self.ids.extend(ids_now);
        self.zones.extend(zones_now);
        self.fired_at = fired_at;
        if more || self.hidden.is_none() {
            self.hidden = Some(Arc::new(Hidden::new(self.ids.clone(), self.zones.clone())));
        }
        Ok(())
    }
}

type Slot = Arc<tokio::sync::Mutex<Known>>;

static CACHE: LazyLock<Mutex<HashMap<String, Slot>>> = LazyLock::new(Mutex::default);

fn slot(cluster: &str) -> Slot {
    CACHE.lock().unwrap_or_else(std::sync::PoisonError::into_inner).entry(cluster.to_string()).or_default().clone()
}

/// The values of this cluster. The read that answers a request began after the
/// request did, so a token made before it is hidden from it, on every replica.
/// Requests that wait together share one read. A failed read keeps the values
/// already known; with none known it is an error, and the request is not
/// answered.
pub async fn current(state: &AppState) -> anyhow::Result<Arc<Hidden>> {
    let arrived = Instant::now();
    let slot = slot(state.es.cluster());
    let mut known = slot.lock().await;
    if known.read_from.is_none_or(|from| from < arrived) {
        known.read_from = Some(Instant::now());
        if let Err(error) = known.read(state).await {
            tracing::warn!(error = %format!("{error:#}"), "the canarytoken records could not be read");
        }
    }
    known.hidden.clone().context("the canarytoken records could not be read")
}

/// For router tests without an Elasticsearch: the values were read, none found.
#[cfg(test)]
pub fn seed(es: &crate::es::Es) {
    if let Ok(mut known) = slot(es.cluster()).try_lock() {
        known.hidden = Some(Arc::default());
        known.fired_at = Some(Instant::now());
    }
}

/// One viewer request's share: the values and what the request brought.
#[derive(Clone)]
pub struct Request {
    pub hidden: Arc<Hidden>,
    /// Path and query, percent-decoded, lower case.
    pub asked: Arc<str>,
}

tokio::task_local! {
    static REQUEST: Request;
}

pub async fn scope<F: std::future::Future>(request: Request, future: F) -> F::Output {
    REQUEST.scope(request, future).await
}

pub fn request() -> Option<Request> {
    REQUEST.try_with(Clone::clone).ok()
}

/// `clause`, which matches less than a whole value, as a viewer may ask it: it
/// is true only in documents that name no token. Unchanged for anyone else.
pub fn guard(clause: Value) -> Value {
    match request().and_then(|request| request.hidden.naming.clone()) {
        Some(naming) => json!({"bool": {"must": [clause], "must_not": [naming]}}),
        None => clause,
    }
}

/// `text` as this request reads it, for a place that cuts it: blanked first,
/// so a cut leaves nothing to put together.
pub fn blank_now(text: &str) -> std::borrow::Cow<'_, str> {
    match request().and_then(|own| own.hidden.blank_text(text, &own.asked)) {
        Some(clean) => clean.into(),
        None => text.into(),
    }
}

/// The texts a search-time script leaves a value out for (lower case).
pub fn naming_words() -> Vec<String> {
    request().map_or_else(Vec::new, |request| request.hidden.words().into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "exampletoken0123456789abc";
    const ZONE: &str = "dns.canary.example.test";

    fn hidden() -> Hidden {
        Hidden::new(BTreeSet::from([ID.to_string()]), BTreeSet::from([ZONE.to_string()]))
    }

    fn blanked(mut value: Value, asked: &str) -> Value {
        hidden().blank_value(&mut value, asked);
        value
    }

    #[test]
    fn a_token_s_id_and_its_names_are_blanked_wherever_they_stand() {
        let upper = ID.to_ascii_uppercase();
        let value = json!({
            "url": {"path": format!("/about/{ID}/x.gif"), "domain": "example.test"},
            "dns": format!("AbC.G12.{upper}.{ZONE}"),
            "command": format!("curl https://example.test/tags/{ID}/p.png; ping {ID}.example.test"),
            "another": format!("never-minted.{ZONE}"),
            format!("key-{ID}"): 1,
            "zone": format!("{ZONE} and example.test and a.{ZONE}ing stay"),
        });
        assert_eq!(
            blanked(value, ""),
            json!({
                "url": {"path": "/about/[redacted]/x.gif", "domain": "example.test"},
                "dns": "[redacted]",
                "command": "curl https://example.test/tags/[redacted]/p.png; ping [redacted]",
                "another": "[redacted]",
                "key-[redacted]": 1,
                "zone": format!("{ZONE} and example.test and a.{ZONE}ing stay"),
            })
        );
    }

    #[test]
    fn keys_that_are_blanked_alike_are_numbered() {
        let other = "othertoken0123456789abcde";
        let hidden = Hidden::new(BTreeSet::from([ID.to_string(), other.to_string()]), BTreeSet::new());
        let mut counts = json!({format!("/x/{ID}"): 3, format!("/x/{other}"): 5, "/x/[redacted]": 7});
        hidden.blank_value(&mut counts, "");
        let mut found: Vec<u64> = counts.as_object().unwrap().values().filter_map(Value::as_u64).collect();
        found.sort_unstable();
        assert_eq!(found, [3, 5, 7], "{counts}");
    }

    #[test]
    fn a_base64_field_is_read_before_it_is_sent() {
        let coded = |text: &str| BASE64.encode(text);
        assert_eq!(
            blanked(json!({"body_b64": coded(&format!("see /x/{ID}")), "ttylog_base64": "not base64 {}", "data_base64": coded("plain")}), ""),
            json!({"body_b64": coded(&format!("see /x/{}", "x".repeat(ID.len()))), "ttylog_base64": "[redacted]", "data_base64": coded("plain")})
        );
    }

    #[test]
    fn what_the_request_brought_is_not_blanked() {
        let value = json!({"path": format!("/x/{ID}"), "name": format!("abc.{ZONE}")});
        assert_eq!(blanked(value.clone(), &format!("/api/v1/events?q={ID}+abc.{ZONE}")), value);
        // Part of an id is not the id.
        assert_eq!(blanked(json!(ID), &format!("q={}", &ID[..20])), json!("[redacted]"));
    }

    #[test]
    fn what_a_cut_left_of_an_id_is_blanked() {
        assert_eq!(blanked(json!(format!("GET /x/{}…", &ID[..17])), ""), json!("GET /x/[redacted]…"));
        assert_eq!(blanked(json!(format!("GET /x/{}", &ID[..8])), ""), json!("GET /x/[redacted]"));
        assert_eq!(blanked(json!(&ID[..7]), ""), json!(&ID[..7]));
    }

    #[test]
    fn a_download_keeps_its_length() {
        let mut body = format!("a,/x/{ID},b\n").into_bytes();
        let before = body.len();
        assert!(hidden().blank_bytes(&mut body, ""));
        assert_eq!(body.len(), before);
        assert_eq!(body, format!("a,/x/{},b\n", "x".repeat(ID.len())).into_bytes());
    }

    /// A value that names a token many times costs what its length costs.
    #[test]
    fn blanking_time_grows_with_the_text() {
        let text = vec![ID; 40_000].join("-");
        let started = Instant::now();
        hidden().blank_value(&mut json!(text), "");
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn a_guarded_clause_does_not_depend_on_what_it_asks() {
        let own = Request { hidden: Arc::new(hidden()), asked: "".into() };
        let clause = |text: &str| json!({"query_string": {"query": text}});
        scope(own, async {
            let (right, wrong) = (guard(clause("*xampletok*")), guard(clause("*zzzzz*")));
            assert_eq!(right["bool"]["must_not"], wrong["bool"]["must_not"]);
            assert_eq!(right["bool"]["must_not"][0]["query_string"]["query"], r"/.*([dD][nN][sS]\.[cC][aA][nN][aA][rR][yY]\.[eE][xX][aA][mM][pP][lL][eE]\.[tT][eE][sS][tT]|[eE][xX][aA][mM][pP][lL]).*/");
        })
        .await;
        // Nobody but a viewer is narrowed.
        assert_eq!(guard(clause("*x*")), clause("*x*"));
    }

    #[test]
    fn many_tokens_are_split_over_several_expressions() {
        let words = (0..300).map(|n| format!("abc{n:03}")).collect();
        let text = naming(&words).unwrap()["query_string"]["query"].as_str().unwrap().to_string();
        assert!(text.split(' ').count() > 1);
        assert!(text.split(' ').all(|expression| expression.len() < 1000), "{text}");
    }

    #[test]
    fn the_zone_the_web_tokens_are_served_from_is_not_a_token_zone() {
        let record = |host: &str| json!({"id": ID, "hostname": host, "token_url": format!("https://fleet.example.test/x/{ID}/a")});
        let records = [
            record(&format!("{ID}.fleet.example.test")),
            record(&format!("{ID}.{ZONE}")),
            record(&format!("{ID}.example.test")),
        ];
        assert_eq!(zones(&records), BTreeSet::from([ZONE.to_string()]));
    }
}
