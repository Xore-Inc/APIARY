//! A viewer reads nothing that names a canarytoken: not its id, and not a name
//! under the zone that exists only for DNS tokens. The firing's own document is
//! handled in `credential_view`; this module covers every other source an id or
//! address can reach the indices through (the reverse proxy's log, the network
//! sensors, DNS, command lines, payload text).
//!
//! The values come from the backend's own records: the minted tokens and the
//! tokens that have fired. Two places use them, both once for every route:
//!
//! - on the way out, [`Hidden::blank_value`] and [`Hidden::blank_bytes`]
//!   replace them in a viewer's answer (`credential_view::redact_response`);
//! - on the way to Elasticsearch, [`narrow`] keeps a viewer's pattern search
//!   (wildcard, prefix, regular expression, range of text) from matching a
//!   document that names a token whose letters the pattern fits.
//!
//! A value the request itself carries is left as it is: whether the answer
//! blanks it would otherwise say whether it is a token's id.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, LazyLock, RwLock};
use std::time::{Duration, Instant};

use regex::bytes::Regex;
use serde_json::{json, Value};

use crate::credential_view::CANARY_ID_MIN_LEN;
use crate::secrets_boundary::REDACT_MARKER;
use crate::AppState;

/// How long the values are used before they are read again.
const FRESH: Duration = Duration::from_secs(60);

/// The most tokens one search leaves out. Each is a few wildcard clauses over
/// every field, and Elasticsearch starts to drop shards some way past this
/// (measured on the live indices). A search that fits more is answered with
/// nothing, and a viewer's own text is refused before that ([`too_broad`]).
const MOST_LEFT_OUT: usize = 16;

/// Fields that hold names and addresses, where an id is found in any case.
/// Elsewhere it is found as minted and in capitals.
const ADDRESS_FIELDS: &[&str] = &["url.path", "url.domain", "dns.question.name"];

/// What a viewer's answers leave out.
#[derive(Default)]
pub struct Hidden {
    /// Token ids, lower case.
    ids: Vec<String>,
    pattern: Option<Regex>,
}

impl Hidden {
    pub fn new(ids: BTreeSet<String>, zones: BTreeSet<String>) -> Hidden {
        let ids: Vec<String> = ids.into_iter().collect();
        let zones: Vec<String> = zones.into_iter().collect();
        let any = |values: &[String]| values.iter().map(|value| regex::escape(value)).collect::<Vec<_>>().join("|");
        let mut parts = Vec::new();
        if !ids.is_empty() {
            // The id with the labels around it: a whole host name goes.
            parts.push(format!(r"(?:[a-z0-9_-]+\.)*(?:{})(?:\.[a-z0-9_-]+)*", any(&ids)));
        }
        if !zones.is_empty() {
            parts.push(format!(r"(?:[a-z0-9_-]+\.)+(?:{})\b", any(&zones)));
        }
        let pattern = (!parts.is_empty()).then(|| {
            regex::bytes::RegexBuilder::new(&parts.join("|"))
                .case_insensitive(true)
                .unicode(false)
                .size_limit(64 << 20)
                .build()
                .expect("a pattern of escaped names")
        });
        Hidden { ids, pattern }
    }

    /// Whether `text` names a token.
    pub fn mentioned(&self, text: &str) -> bool {
        self.pattern.as_ref().is_some_and(|pattern| pattern.is_match(text.as_bytes()))
    }

    /// Whether the request brought the match itself (`asked` is lower case).
    fn was_asked(&self, found: &[u8], asked: &str) -> bool {
        let found = String::from_utf8_lossy(found).to_ascii_lowercase();
        match self.ids.iter().find(|id| found.contains(id.as_str())) {
            Some(id) => asked.contains(id.as_str()),
            None => asked.contains(&found),
        }
    }

    fn blank_text(&self, text: &str, asked: &str) -> Option<String> {
        let pattern = self.pattern.as_ref()?;
        let mut out = String::new();
        let mut from = 0;
        for found in pattern.find_iter(text.as_bytes()) {
            if self.was_asked(found.as_bytes(), asked) {
                continue;
            }
            // A match is ASCII, so both ends are character boundaries.
            out.push_str(&text[from..found.start()]);
            out.push_str(REDACT_MARKER);
            from = found.end();
        }
        (from > 0).then(|| out + &text[from..])
    }

    /// Blanks every string and key below `value`.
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
                for key in named {
                    if let Some(clean) = self.blank_text(&key, asked) {
                        if let Some(inner) = map.remove(&key) {
                            map.insert(clean, inner);
                        }
                    }
                }
                map.values_mut().for_each(|inner| self.blank_value(inner, asked));
            }
            _ => {}
        }
    }

    /// Overwrites matches in a body that is not JSON (a download, a CSV)
    /// without changing its length, so offsets and line structure stay.
    pub fn blank_bytes(&self, body: &mut [u8], asked: &str) {
        let Some(pattern) = self.pattern.as_ref() else { return };
        let found: Vec<(usize, usize)> = pattern.find_iter(body).filter(|found| !self.was_asked(found.as_bytes(), asked)).map(|found| (found.start(), found.end())).collect();
        for (start, end) in found {
            body[start..end].fill(b'x');
        }
    }

    /// The ids that the letters of a viewer's pattern search could match
    /// inside: empty when the body holds no such search.
    fn probed(&self, body: &Value, asked: &str) -> Vec<&str> {
        let mut patterns = Patterns::default();
        patterns.collect(&body["query"]);
        patterns.collect(&body["aggs"]);
        let fits: Vec<Run> = patterns
            .words
            .iter()
            // One letter alone says nothing.
            .filter(|word| word.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '?').count() > 1)
            .flat_map(|word| runs(word))
            // The backend's own patterns are not the viewer's.
            .filter(|run| asked.contains(run.letters))
            .collect();
        self.ids.iter().filter(|id| patterns.any_shape || fits.iter().any(|run| run.fits(id))).map(String::as_str).collect()
    }
}

/// A run of letters and digits in a pattern, and whether an id that holds it
/// has to start or end where it does.
struct Run<'a> {
    letters: &'a str,
    starts: bool,
    ends: bool,
}

impl Run<'_> {
    fn fits(&self, id: &str) -> bool {
        match (self.starts, self.ends) {
            (true, true) => id == self.letters,
            (true, false) => id.starts_with(self.letters),
            (false, true) => id.ends_with(self.letters),
            (false, false) => id.contains(self.letters),
        }
    }
}

/// An id is letters and digits, so punctuation beside a run (or the end of
/// the pattern) is where an id would have to start or end; a wildcard is not.
fn runs(word: &str) -> impl Iterator<Item = Run<'_>> {
    let bytes = word.as_bytes();
    let open = |at: Option<usize>| at.and_then(|at| bytes.get(at)).is_some_and(|byte| matches!(byte, b'*' | b'?'));
    word.split(|c: char| !c.is_ascii_alphanumeric()).filter(|letters| !letters.is_empty()).map(move |letters| {
        let from = letters.as_ptr() as usize - word.as_ptr() as usize;
        Run { letters, starts: !open(from.checked_sub(1)), ends: !open(Some(from + letters.len())) }
    })
}

/// The parts of a query body that match less than a whole value.
#[derive(Default)]
struct Patterns {
    /// Words with a wildcard, and prefix or wildcard clause values.
    words: Vec<String>,
    /// There is a regular expression or a range of text: what it matches
    /// cannot be told from its letters.
    any_shape: bool,
}

impl Patterns {
    fn collect(&mut self, node: &Value) {
        match node {
            Value::Array(items) => items.iter().for_each(|item| self.collect(item)),
            Value::Object(map) => {
                for (key, value) in map {
                    match key.as_str() {
                        "wildcard" => self.clause_values(value, ""),
                        "prefix" => self.clause_values(value, "*"),
                        "regexp" => self.any_shape = true,
                        "query_string" => {
                            if let Some(text) = value["query"].as_str() {
                                self.text(&text.to_ascii_lowercase());
                            }
                        }
                        _ => self.collect(value),
                    }
                }
            }
            _ => {}
        }
    }

    /// `{field: value}` or `{field: {"value": value, ...}}`.
    fn clause_values(&mut self, clause: &Value, open_end: &str) {
        for value in clause.as_object().into_iter().flatten().map(|(_, value)| value) {
            if let Some(text) = value.as_str().or_else(|| value["value"].as_str()) {
                self.words.push(text.to_ascii_lowercase() + open_end);
            }
        }
    }

    /// A `query_string` text, already lower case.
    fn text(&mut self, text: &str) {
        static SHAPED: LazyLock<regex::Regex> = LazyLock::new(|| {
            // `/re/`, `[a to b]`, `{a to b}`, `>a`, `<=a`. Ranges of numbers
            // and dates hold no letters of an id.
            regex::Regex::new(r"(^|[\s:(+!-])/.*/|[\[{][^\]}]*[a-z][^\]}]*\s+to\s|\s+to\s+[^\]}]*[a-z][^\]}]*[\]}]|[<>]=?\s*[^0-9\s=]").expect("a fixed pattern")
        });
        self.any_shape |= SHAPED.is_match(text);
        for word in text.split_whitespace() {
            if word.contains(['*', '?']) && !word.starts_with("_exists_") {
                // Not the field's name in front of it.
                self.words.push(word.split_once(':').map_or(word, |(_, rest)| rest).to_string());
            }
        }
    }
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

async fn load(state: &AppState) -> anyhow::Result<Hidden> {
    let minted = state
        .es
        .search_index(&[crate::canarytokens::CANARY_INDEX], json!({"size": 10000, "_source": ["id", "hostname", "token_url"]}))
        .await?;
    let fired = state
        .es
        .search_index(
            &["honeypot-v2-*", crate::canarytokens::SELF_TEST_INDEX_PATTERN],
            json!({"size": 0, "query": {"exists": {"field": "honeypot.token_type"}},
                "aggs": {"tokens": {"terms": {"field": "honeypot.token", "size": 10000}}}}),
        )
        .await?;
    let records: Vec<Value> = minted["hits"]["hits"].as_array().into_iter().flatten().map(|hit| hit["_source"].clone()).collect();
    let ids = records
        .iter()
        .map(|record| &record["id"])
        .chain(fired["aggregations"]["tokens"]["buckets"].as_array().into_iter().flatten().map(|bucket| &bucket["key"]))
        .filter_map(Value::as_str)
        // An id is letters and digits; a shorter word would blank other text.
        .filter(|id| id.len() >= CANARY_ID_MIN_LEN && id.chars().all(|c| c.is_ascii_alphanumeric()))
        .map(str::to_ascii_lowercase)
        .collect();
    Ok(Hidden::new(ids, zones(&records)))
}

type Cache = RwLock<HashMap<String, (Instant, Arc<Hidden>)>>;

static CACHE: LazyLock<Cache> = LazyLock::new(Cache::default);

/// The values of this cluster, read again once they are older than [`FRESH`].
/// A failed read keeps the ones already known; with none known it is an error,
/// and the request is not answered.
pub async fn current(state: &AppState) -> anyhow::Result<Arc<Hidden>> {
    let cluster = state.es.cluster().to_string();
    let known = CACHE.read().ok().and_then(|cache| cache.get(&cluster).cloned());
    if let Some((read, hidden)) = &known {
        if read.elapsed() < FRESH {
            return Ok(hidden.clone());
        }
    }
    match load(state).await {
        Ok(hidden) => {
            let hidden = Arc::new(hidden);
            if let Ok(mut cache) = CACHE.write() {
                cache.insert(cluster, (Instant::now(), hidden.clone()));
            }
            Ok(hidden)
        }
        Err(error) => match known {
            Some((_, hidden)) => {
                tracing::warn!(%error, "canary values not read again; the known ones are used");
                Ok(hidden)
            }
            None => Err(error),
        },
    }
}

/// For router tests without an Elasticsearch: the values were read, none found.
#[cfg(test)]
pub fn seed(es: &crate::es::Es) {
    if let Ok(mut cache) = CACHE.write() {
        cache.insert(es.cluster().to_string(), (Instant::now(), Arc::default()));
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

/// Whether a viewer's search text is a pattern that too many ids fit to be
/// answered (a regular expression, a range of text, single letters between
/// wildcards).
pub fn too_broad(clause: &Value) -> bool {
    request().is_some_and(|request| request.hidden.probed(&json!({"query": clause}), &request.asked).len() > MOST_LEFT_OUT)
}

/// Keeps the documents that name a token out of a viewer's pattern search, for
/// the tokens whose letters the pattern fits. Called for every search body.
pub fn narrow(body: &mut Value) {
    let Some(request) = request() else { return };
    let probed = request.hidden.probed(body, &request.asked);
    if probed.is_empty() {
        return;
    }
    if probed.len() > MOST_LEFT_OUT {
        body["query"] = json!({"match_none": {}});
        return;
    }
    let words: Vec<String> = probed.iter().flat_map(|id| [format!("*{id}*"), format!("*{}*", id.to_ascii_uppercase())]).collect();
    // No field list: every field, the `flattened` records included.
    let mut naming = vec![json!({"query_string": {"query": words.join(" "), "lenient": true}})];
    for field in ADDRESS_FIELDS {
        naming.extend(probed.iter().map(|id| json!({"wildcard": {*field: {"value": format!("*{id}*"), "case_insensitive": true}}})));
    }
    let query = body.get("query").cloned().unwrap_or_else(|| json!({"match_all": {}}));
    body["query"] = json!({"bool": {"must": [query], "must_not": naming}});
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
            "zone": format!("{ZONE} and example.test stay"),
        });
        assert_eq!(
            blanked(value, ""),
            json!({
                "url": {"path": "/about/[redacted]/x.gif", "domain": "example.test"},
                "dns": "[redacted]",
                "command": "curl https://example.test/tags/[redacted]/p.png; ping [redacted]",
                "another": "[redacted]",
                "key-[redacted]": 1,
                "zone": format!("{ZONE} and example.test stay"),
            })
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
    fn a_download_keeps_its_length() {
        let mut body = format!("a,/x/{ID},b\n").into_bytes();
        let before = body.len();
        hidden().blank_bytes(&mut body, "");
        assert_eq!(body.len(), before);
        assert_eq!(body, format!("a,/x/{},b\n", "x".repeat(ID.len())).into_bytes());
    }

    #[test]
    fn only_a_pattern_that_fits_an_id_is_narrowed() {
        let hidden = hidden();
        let probed = |body: Value, asked: &str| hidden.probed(&body, asked).len();
        let text = |query: &str| json!({"query": {"query_string": {"query": query}}});
        let plain = [
            // Whole words match whole values only, and one letter says nothing.
            "exampletoken wget", "*e*", "*wget*", "_exists_:x*",
            // Punctuation beside the letters: an id would have to start or end there.
            "192.0.2.*", "url.path:*xample/*", "a.tok*ple.php",
            // Ranges of numbers, escaped slashes.
            "destination.port:[1 to 1024]", "honeypot.path:\\/admin\\/", "bytes:>100",
        ];
        for plain in plain {
            assert_eq!(probed(text(plain), &format!("q={plain}")), 0, "{plain}");
        }
        for fits in ["*token0123*", "url.path:*token0123*", "x/exam*", "*9abc", "*/exa?????", "ex?mple*", "*?xample*", "/exa.*/", "url.path:[abc to abd]", "url.path:>=abc"] {
            assert_eq!(probed(text(fits), &format!("q={fits}")), 1, "{fits}");
        }
        let omnibox = json!({"aggs": {"paths": {"filter": {"wildcard": {"url.path": {"value": "*mpletok*"}}}}}});
        assert_eq!(probed(omnibox, "q=mpletok"), 1);
        assert_eq!(probed(json!({"query": {"prefix": {"url.path": "examp"}}}), "q=examp"), 1);
        // The backend's own patterns are not the viewer's.
        assert_eq!(probed(json!({"query": {"prefix": {"source.ip": "exa"}}}), "q=other"), 0);
    }

    #[tokio::test]
    async fn a_pattern_that_too_many_ids_fit_matches_nothing() {
        let ids = (0..=MOST_LEFT_OUT).map(|n| format!("{ID}{n}")).collect();
        let own = Request { hidden: Arc::new(Hidden::new(ids, BTreeSet::new())), asked: "q=*xampletok*".into() };
        scope(own, async {
            let clause = json!({"query_string": {"query": "*xampletok*"}});
            assert!(too_broad(&clause));
            let mut body = json!({"query": clause});
            narrow(&mut body);
            assert_eq!(body["query"], json!({"match_none": {}}));
        })
        .await;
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
