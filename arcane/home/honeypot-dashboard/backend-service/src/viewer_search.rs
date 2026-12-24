//! What a search text reads, by role.
//!
//! An administrator's text goes to Elasticsearch as it was typed. A viewer's
//! text runs over what a viewer is shown (`credential_view`): the same query
//! language, over the same fields and values the viewer's answers carry.
//!
//! The text is parsed here ([`parse`], the grammar of Elasticsearch's
//! `query_string`) and put together again as a `bool` of its parts. A part is
//! handed to Elasticsearch as its own small `query_string`, so analysis,
//! ranges and phrases stay Elasticsearch's; what changes is the list of fields
//! it runs over:
//!
//! - A part that matches less than a whole word or value (a wildcard, a
//!   regular expression, a fuzzy word, a comparison of texts, a pattern for
//!   field names) is refused (403). Numbers, dates and addresses can be
//!   compared. [`settle`] holds every search of a viewer to this, whoever
//!   built it.
//! - A part that names a field a viewer is not shown is refused (403).
//! - A part without a field runs over the mapped fields a viewer is shown,
//!   and over the `flattened` records (`honeypot`, `zeek`, ...). Those are one
//!   field each to Elasticsearch, whatever the key inside, so a match there
//!   counts when the document holds nothing but shown values ([`plain`]), when
//!   a key that is always shown matches ([`SHOWN_KEYS`]), or when one of the
//!   document's shown values matches ([`SHOWN_VALUES`], read from its source).
//! - A value that is shown changed (a pair without its second half, a login
//!   message, a firing's text without its token's id) matches on what is left
//!   of it, in a clause that does not read the stored form. A request body
//!   with a replaced part does not match by its text.
//!
//! The rule behind all of them: whether a document matches depends on nothing
//! but what the viewer reads of it. A new clause here has to keep that, also
//! for counts.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::{Arc, LazyLock, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use serde_json::{json, Value};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit};

use crate::credential_view::{accounts_only, is_secret_key, CANARY_ID_MIN_LEN, FIRING_KEYS, PAIR_LIST_KEYS, SECRET_KINDS};
use crate::secrets_boundary::{BODY_FIELDS, CREDENTIAL_SENSORS, ENVELOPE_FIELDS, REDACT_KEYS, REDACT_MARKER, SECRET_HEADERS};
use crate::AppState;

type Refusal = (StatusCode, String);

/// How a route has always sent its text to `query_string`.
#[derive(Clone, Copy)]
pub struct Language {
    /// Words side by side must all match (`default_operator: AND`).
    pub all_words: bool,
    /// A text that cannot be read matches nothing instead of failing.
    pub lenient: bool,
}

/// The explorer, its facets and its exports.
pub const EVENTS: Language = Language { all_words: false, lenient: true };
/// The store lists.
pub const STORES: Language = Language { all_words: true, lenient: false };

/// The clause for an operator's search text over `indices`, by the role of the
/// request being answered.
pub async fn text_clause(state: &AppState, indices: &[&str], text: &str, language: Language) -> Result<Value, Refusal> {
    if !accounts_only() {
        return Ok(as_typed(text, language));
    }
    let fields = shown_fields(state, indices).await?;
    viewer_clause(text, language, &fields)
}

/// The text as `query_string` reads it, over every field.
pub fn as_typed(text: &str, language: Language) -> Value {
    let mut query = json!({"query": text});
    if language.all_words {
        query["default_operator"] = json!("AND");
    }
    if language.lenient {
        query["lenient"] = json!(true);
    }
    json!({"query_string": query})
}

fn viewer_clause(text: &str, language: Language, fields: &Fields) -> Result<Value, Refusal> {
    match parse(text, language.all_words) {
        Ok(node) if fields.holds_nothing_hidden() && !node.matches_in_part() => Ok(as_typed(text, language)),
        Ok(node) if fields.events => {
            let of = |kind| Build { language, fields, of: Some(kind) }.node(&node);
            let (plain_ones, firings, others) = (of(Documents::Plain)?, of(Documents::Firings)?, of(Documents::Others)?);
            // What a document is does not depend on the text, and finding out
            // is dear: it is asked once and not beside every part.
            Ok(if plain_ones == firings && plain_ones == others {
                others
            } else {
                any(vec![
                    json!({"bool": {"filter": [plain(), plain_ones], "must_not": [firing()]}}),
                    json!({"bool": {"filter": [firing(), firings]}}),
                    json!({"bool": {"filter": [others], "must_not": [firing(), plain()]}}),
                ])
            })
        }
        Ok(node) => Build { language, fields, of: None }.node(&node),
        // `us*r:x` is no search text at all, but what is meant is a part.
        Err(_) if text.contains(['*', '?']) => Err(part_refused()),
        Err(_) if language.lenient => Ok(json!({"match_none": {}})),
        Err(reason) => Err((StatusCode::BAD_REQUEST, format!("the search text cannot be read: {reason}"))),
    }
}

/// What a viewer is told who searches for a part of a word.
pub const WHOLE_WORDS: &str = "searching for parts of words needs administrator rights; type whole words or whole values, without * or ?";

fn part_refused() -> Refusal {
    (StatusCode::FORBIDDEN, WHOLE_WORDS.to_string())
}

/// The text of a list's own search field, which looks for it inside the stored
/// values, as a viewer may ask it: for whole words and values.
pub fn whole_words(text: &str) -> Result<&str, Refusal> {
    if text.contains('*') { Err(part_refused()) } else { Ok(text) }
}

// ---------------------------------------------------------------------------
// The check of every search a viewer's request sends
// ---------------------------------------------------------------------------

/// Stands around a clause that matches in part and decides nothing about a
/// text: a fixed pattern of the backend's own, a comparison of numbers, or a
/// first pass whose matches are all checked again as a whole. Elasticsearch
/// does not know it; [`settle`] takes it off.
const DECIDES_NOTHING: &str = "decides_nothing_about_a_text";

pub fn decides_nothing(clause: Value) -> Value {
    json!({DECIDES_NOTHING: clause})
}

/// Clauses that match a part of a value.
const PARTIAL: &[&str] = &[
    "wildcard", "prefix", "regexp", "fuzzy", "fuzziness", "match_phrase_prefix", "match_bool_prefix", "more_like_this", "intervals", "span_multi",
    "simple_query_string", "percolate", "suggest", "highlight",
];

/// How many searches with a viewer's text run at once, each on this many
/// shards at a time; an administrator's do not count. A text can be as dear as
/// its writer likes (each match in a record is checked on the document's
/// source), so what bounds the load on Elasticsearch is these numbers and
/// [`TIME_FOR_A_TEXT`], not the text.
const TEXTS_AT_ONCE: usize = 2;
const SHARDS_AT_ONCE: &str = "2";
const TIME_FOR_A_TEXT: Duration = Duration::from_secs(10);
const TIME_FOR_A_PLACE: Duration = Duration::from_secs(5);
const TOO_LONG: &str = "this search takes too long; use fewer words or a shorter time window";
const TOO_MANY: &str = "too many searches are running; try again in a moment";

/// The places for dear work of viewers: their searches with a text (one
/// Elasticsearch has [`TEXTS_AT_ONCE`]), and reading long answers
/// (`canary_values::aside`). An account takes one of them at a time, so that it
/// does not keep the others waiting.
pub struct Places {
    all: Semaphore,
    of_accounts: Mutex<HashMap<Arc<str>, Arc<Semaphore>>>,
}

impl Default for Places {
    fn default() -> Self {
        Places::new(TEXTS_AT_ONCE)
    }
}

/// Free again when dropped.
pub type Place<'a> = (OwnedSemaphorePermit, SemaphorePermit<'a>);

/// One search's place among those that run; it is free again when dropped.
#[derive(Default)]
pub struct Turn<'a>(Option<Place<'a>>);

impl Turn<'_> {
    /// What the address of the search says besides.
    pub fn params(&self) -> &'static [(&'static str, &'static str)] {
        if self.0.is_some() { &[("max_concurrent_shard_requests", SHARDS_AT_ONCE)] } else { &[] }
    }

    /// The answer to the search, in the time a viewer's text has. After that
    /// the connection is closed, which ends the search in Elasticsearch too:
    /// its own `timeout` counts for each shard anew.
    pub async fn answer<T>(&self, search: impl Future<Output = anyhow::Result<T>>) -> anyhow::Result<T> {
        if self.0.is_none() {
            return search.await;
        }
        tokio::time::timeout(TIME_FOR_A_TEXT, search).await.unwrap_or_else(|_| {
            crate::canary_values::explain(TOO_LONG);
            anyhow::bail!(TOO_LONG)
        })
    }
}

impl Places {
    pub fn new(at_once: usize) -> Places {
        Places { all: Semaphore::new(at_once), of_accounts: Mutex::default() }
    }

    /// Waits for a place for `account`.
    pub async fn place(&self, account: Arc<str>) -> anyhow::Result<Place<'_>> {
        let own = self.of_accounts.lock().unwrap_or_else(PoisonError::into_inner).entry(account).or_insert_with(|| Arc::new(Semaphore::new(1))).clone();
        Ok((own.acquire_owned().await?, self.all.acquire().await?))
    }

    /// The last step before a search is sent (`Es`), for every route and role:
    /// [`settle`], the search-time fields, and a viewer's place.
    pub async fn ready(&self, body: &mut Value) -> anyhow::Result<Turn<'_>> {
        settle(body)?;
        define(body);
        if !accounts_only() || !holds_a_text(body) {
            return Ok(Turn::default());
        }
        let account = crate::canary_values::request().map(|own| own.account).unwrap_or_default();
        match tokio::time::timeout(TIME_FOR_A_PLACE, self.place(account)).await {
            Ok(Ok(place)) => Ok(Turn(Some(place))),
            _ => {
                crate::canary_values::explain(TOO_MANY);
                anyhow::bail!(TOO_MANY)
            }
        }
    }
}

/// Whether a typed text is in the search: all of them end in a `query_string`.
fn holds_a_text(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, inner)| key == "query_string" || holds_a_text(inner)),
        Value::Array(items) => items.iter().any(holds_a_text),
        _ => false,
    }
}

/// Before a search is sent, for every role: takes [`decides_nothing`] off. A search that answers a viewer is refused when
/// anything else in it matches a part of a value, so a route that forgets the
/// rule answers nothing rather than too much.
fn settle(body: &mut Value) -> anyhow::Result<()> {
    settled(body, accounts_only()).map_err(|part| {
        tracing::error!(part, "a viewer's search matches parts of values; not sent");
        anyhow::anyhow!("a viewer's search matches parts of values ({part}); not sent")
    })
}

fn settled(value: &mut Value, viewer: bool) -> Result<(), String> {
    match value {
        Value::Object(map) => {
            if let Some(mut inner) = map.remove(DECIDES_NOTHING) {
                settled(&mut inner, false)?;
                *value = inner;
                return Ok(());
            }
            if viewer {
                for (key, inner) in map.iter() {
                    let partial = match key.as_str() {
                        "query_string" => !inner["query"].as_str().is_some_and(|text| parse(text, false).is_ok_and(|node| !node.matches_in_part())),
                        "include" | "exclude" => inner.is_string(),
                        // The aggregation of that name has fixed borders between numbers.
                        "range" if inner["ranges"].is_array() => false,
                        "range" => inner.as_object().is_some_and(|fields| fields.values().any(|bounds| !compares_numbers(bounds))),
                        key => PARTIAL.contains(&key),
                    };
                    if partial {
                        return Err(key.clone());
                    }
                }
            }
            map.values_mut().try_for_each(|inner| settled(inner, viewer))
        }
        Value::Array(items) => items.iter_mut().try_for_each(|item| settled(item, viewer)),
        _ => Ok(()),
    }
}

/// Whether every bound of a `range` is a number, a time or an address.
fn compares_numbers(bounds: &Value) -> bool {
    let is_time = |text: &str| {
        text.starts_with("now") || chrono::DateTime::parse_from_rfc3339(text).is_ok() || chrono::NaiveDate::parse_from_str(text.get(..10).unwrap_or(""), "%Y-%m-%d").is_ok()
    };
    bounds.as_object().is_some_and(|bounds| {
        ["gte", "gt", "lte", "lt", "from", "to"].iter().filter_map(|side| bounds.get(*side)).all(|bound| match bound {
            Value::String(text) => is_time(text) || text.parse::<std::net::IpAddr>().is_ok(),
            other => other.is_number() || other.is_null(),
        })
    })
}

fn refused(field: &str) -> Refusal {
    (StatusCode::FORBIDDEN, format!("administrator role required to search in {field}"))
}

/// Whether a field's content is kept from a viewer: one of the names in its
/// path is a password's.
fn is_hidden(path: &str) -> bool {
    path.split('.').any(is_secret_key)
}

// ---------------------------------------------------------------------------
// The fields of an index family
// ---------------------------------------------------------------------------

/// The searchable fields of an index family, as a viewer's text uses them.
#[derive(Debug, Default, PartialEq)]
struct Fields {
    /// Field patterns that together cover every mapped field a viewer is
    /// shown as it is stored, and nothing else.
    shown: Vec<String>,
    /// Those of them a canarytoken firing repeats its token's id in.
    repeating: Vec<String>,
    /// Fields whose values are numbers, dates or addresses in every index.
    ordered: Vec<String>,
    /// `flattened` fields: one field to Elasticsearch, any keys inside.
    flattened: Vec<String>,
    /// Lists of `account / password` pairs, shown as the account.
    pairs: Vec<String>,
    hidden: bool,
    /// The sensors' events (as opposed to a store's documents).
    events: bool,
}

/// Mapped fields the ingest pipeline copies a request's address, host or
/// client text into. A canarytoken's address holds its id.
const REPEATING_FIELDS: &[&str] = &["url", "http", "dns", "user_agent", "host", "process", "destination.domain", "tls", "message", "event.original"];

fn below(path: &str, parents: &[&str]) -> bool {
    parents.iter().any(|parent| path == *parent || path.strip_prefix(parent).is_some_and(|rest| rest.starts_with('.')))
}

/// Types whose values can be compared without saying anything about a text.
pub(crate) const ORDERED_TYPES: &[&str] = &[
    "long", "integer", "short", "byte", "unsigned_long", "double", "float", "half_float", "scaled_float", "date", "date_nanos", "ip", "boolean",
];

impl Fields {
    /// From `(name, type)` of every searchable field.
    fn new(mapped: &BTreeMap<String, String>, events: bool) -> Fields {
        let mut fields = Fields { events, ..Fields::default() };
        let (mut left_out, mut kept) = (Vec::new(), Vec::new());
        for (name, kind) in mapped {
            let base = name.strip_suffix(".keyword").unwrap_or(name);
            let last = base.rsplit('.').next().unwrap_or(base).to_ascii_lowercase();
            if is_hidden(name) {
                fields.hidden = true;
            } else if kind == "flattened" {
                fields.flattened.push(name.clone());
            } else if PAIR_LIST_KEYS.contains(&last.as_str()) && matches!(kind.as_str(), "text" | "keyword" | "wildcard") {
                if name == base {
                    fields.pairs.push(name.clone());
                }
            } else {
                kept.push(name.as_str());
                if ORDERED_TYPES.contains(&kind.as_str()) {
                    fields.ordered.push(name.clone());
                }
                continue;
            }
            left_out.push(name.as_str());
        }
        let names = |repeating: bool| -> Vec<&str> {
            kept.iter().copied().filter(|name| (events && below(name, REPEATING_FIELDS)) == repeating).collect()
        };
        let (shown, repeating) = (names(false), names(true));
        let without = |others: &[&'_ str]| -> Vec<String> { others.iter().chain(&left_out).map(|name| name.to_string()).collect() };
        fields.repeating = patterns(&repeating, &without(&shown));
        fields.shown = patterns(&shown, &without(&repeating));
        fields
    }

    fn holds_nothing_hidden(&self) -> bool {
        !self.hidden && self.flattened.is_empty() && self.pairs.is_empty()
    }

    fn root_of(&self, path: &str) -> Option<&str> {
        self.flattened.iter().map(String::as_str).find(|root| below(path, &[root]))
    }
}

/// `names` as few patterns that match none of `others`: a whole subtree is
/// `prefix.*`, a subtree with one of `others` in it is written out.
fn patterns(names: &[&str], others: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in names {
        let cut = name.match_indices('.').map(|(at, _)| &name[..=at]).find(|prefix| !others.iter().any(|other| other.starts_with(prefix)));
        let pattern = cut.map_or_else(|| name.to_string(), |prefix| format!("{prefix}*"));
        if !out.contains(&pattern) {
            out.push(pattern);
        }
    }
    out
}

/// How long a family's field list is used before it is read again. A mapped
/// field newer than that is not searched by a viewer yet.
const FIELDS_TTL: Duration = Duration::from_secs(300);

type FieldCache = RwLock<HashMap<String, (Instant, Arc<Fields>)>>;
static FIELD_CACHE: LazyLock<FieldCache> = LazyLock::new(Default::default);

async fn shown_fields(state: &AppState, indices: &[&str]) -> Result<Arc<Fields>, Refusal> {
    // The address is part of the key for the tests, which run several stubs.
    let key = format!("{} {}", state.es.base_url(), indices.join(","));
    if let Some((read, fields)) = FIELD_CACHE.read().ok().and_then(|cache| cache.get(&key).cloned()) {
        if read.elapsed() < FIELDS_TTL {
            return Ok(fields);
        }
    }
    let mapped = state.es.searchable_fields(indices).await.map_err(|error| {
        tracing::error!(%error, "the field list for a search could not be read");
        (StatusCode::BAD_GATEWAY, "search unavailable".to_string())
    })?;
    let fields = Arc::new(Fields::new(&mapped, indices == crate::es::EVENT_INDICES));
    if let Ok(mut cache) = FIELD_CACHE.write() {
        cache.insert(key, (Instant::now(), fields.clone()));
    }
    Ok(fields)
}

// ---------------------------------------------------------------------------
// From the parsed text to clauses
// ---------------------------------------------------------------------------

/// Every event is one of these, and a part of a text is looked for in each of
/// them in its own way.
#[derive(Clone, Copy, PartialEq)]
enum Documents {
    /// Every value is shown as it is stored ([`plain`]).
    Plain,
    /// Of a canarytoken ([`firing`]).
    Firings,
    /// A match in a record is checked on the document's source.
    Others,
}

struct Build<'a> {
    language: Language,
    fields: &'a Fields,
    /// The events the clause is for; none for a store's documents.
    of: Option<Documents>,
}

fn nothing() -> Value {
    json!({"match_none": {}})
}

fn any(mut clauses: Vec<Value>) -> Value {
    match clauses.len() {
        0 => nothing(),
        1 => clauses.remove(0),
        _ => json!({"bool": {"should": clauses, "minimum_should_match": 1}}),
    }
}

fn all(mut clauses: Vec<Value>) -> Value {
    if clauses.len() == 1 { clauses.remove(0) } else { json!({"bool": {"filter": clauses}}) }
}

/// The documents of canarytoken firings (`credential_view::is_canary_fire`).
fn firing() -> Value {
    json!({"bool": {"should": [
        {"terms": {"event.sensor": ["canarytokens"]}}, {"term": {"honeypot.sensor": "canarytokens"}}, {"exists": {"field": "honeypot.token_type"}}
    ], "minimum_should_match": 1}})
}

impl Build<'_> {
    fn node(&self, node: &Node) -> Result<Value, Refusal> {
        match node {
            Node::Leaf(leaf) if leaf.matches_in_part() => self.compared(leaf),
            Node::Leaf(leaf) => self.leaf(leaf),
            Node::Group(parts) => {
                let (mut must, mut should, mut must_not) = (Vec::new(), Vec::new(), Vec::new());
                for (occur, part) in parts {
                    match occur {
                        Occur::Must => must.push(self.node(part)?),
                        Occur::Should => should.push(self.node(part)?),
                        Occur::Not => must_not.push(self.node(part)?),
                    }
                }
                if must_not.is_empty() && should.is_empty() {
                    return Ok(all(must));
                }
                if must_not.is_empty() && must.is_empty() {
                    return Ok(any(should));
                }
                let least = usize::from(must.is_empty() && !should.is_empty());
                Ok(json!({"bool": {"filter": must, "should": should, "must_not": must_not, "minimum_should_match": least}}))
            }
        }
    }

    /// The part as its own `query_string` over `fields`.
    fn over<S: AsRef<str>>(&self, raw: &str, fields: &[S], lenient: bool) -> Value {
        let fields: Vec<&str> = fields.iter().map(AsRef::as_ref).collect();
        let operator = if self.language.all_words { "AND" } else { "OR" };
        if let ([field], true) = (&fields[..], compares(&without_escapes(raw))) {
            // Elasticsearch reads the sign only behind a field that stands in
            // the text. In brackets, or a second word would leave the field.
            let name: String = field.chars().flat_map(|c| (!c.is_alphanumeric() && !"._@".contains(c)).then_some('\\').into_iter().chain([c])).collect();
            return json!({"query_string": {"query": format!("{name}:({raw})"), "default_operator": operator, "lenient": lenient}});
        }
        json!({"query_string": {"query": raw, "fields": fields, "default_operator": operator, "lenient": lenient}})
    }

    /// A part that matches less than a whole value: a comparison of numbers,
    /// dates or addresses, or nothing a viewer may ask.
    fn compared(&self, leaf: &Leaf) -> Result<Value, Refusal> {
        let name = leaf.field.as_deref().unwrap_or("*");
        if is_hidden(name) {
            return Err(refused(name));
        }
        if without_escapes(&leaf.raw).starts_with(['[', '{', '>', '<']) && self.fields.ordered.iter().any(|ordered| ordered == name) {
            return Ok(decides_nothing(self.leaf(leaf)?));
        }
        Err(part_refused())
    }

    fn leaf(&self, leaf: &Leaf) -> Result<Value, Refusal> {
        let Some(name) = leaf.field.as_deref() else {
            return Ok(self.without_field(leaf));
        };
        if name == "_exists_" {
            let asked = leaf.literal();
            if is_hidden(&asked) {
                return Err(refused(&asked));
            }
            let clause = json!({"query_string": {"query": format!("_exists_:{}", leaf.raw)}});
            // What a firing's record holds beside its time and source is not
            // shown, and neither is that it is there.
            let of_a_firing = below(&asked, REPEATING_FIELDS) || asked.strip_prefix("honeypot.").is_some_and(|key| !FIRING_KEYS.contains(&key));
            return Ok(if of_a_firing && self.of == Some(Documents::Firings) { nothing() } else { clause });
        }
        if name == "*" {
            return Ok(self.without_field(leaf));
        }
        if is_hidden(name) {
            return Err(refused(name));
        }
        if self.fields.flattened.iter().any(|root| root == name) {
            return Ok(self.records(leaf, &[name.to_string()]));
        }
        if let Some(root) = self.fields.root_of(name) {
            return Ok(self.key_of_record(leaf, name, root));
        }
        let base = name.strip_suffix(".keyword").unwrap_or(name);
        if self.fields.pairs.iter().any(|pair| pair == base) {
            return Ok(self.account_clause(leaf, base));
        }
        let clause = self.over(&leaf.raw, &[name], self.language.lenient);
        Ok(if below(name, REPEATING_FIELDS) && self.of == Some(Documents::Firings) { nothing() } else { clause })
    }

    fn without_field(&self, leaf: &Leaf) -> Value {
        if leaf.raw == "*" {
            return json!({"match_all": {}});
        }
        let mut clauses = Vec::new();
        if !self.fields.shown.is_empty() {
            clauses.push(self.over(&leaf.raw, &self.fields.shown, true));
        }
        if !self.fields.repeating.is_empty() && self.of != Some(Documents::Firings) {
            clauses.push(self.over(&leaf.raw, &self.fields.repeating, true));
        }
        if !self.fields.flattened.is_empty() {
            clauses.push(self.records(leaf, &self.fields.flattened));
        }
        clauses.extend(self.fields.pairs.iter().map(|pair| self.account_clause(leaf, pair)));
        any(clauses)
    }

    /// A match on any value of the flattened records `roots`.
    fn records(&self, leaf: &Leaf, roots: &[String]) -> Value {
        let matched = self.over(&leaf.raw, roots, true);
        let checked = || self.over(&leaf.raw, &[value_field(Holds::AsStored, roots, None, &leaf.needle())], true);
        let honeypot = roots.iter().any(|root| root == "honeypot");
        let mut clauses = match self.of {
            Some(Documents::Plain) => vec![matched],
            Some(Documents::Others) if honeypot => {
                let keys: Vec<String> = SHOWN_KEYS.iter().map(|key| format!("honeypot.{key}")).collect();
                vec![all(vec![matched, any(vec![self.over(&leaf.raw, &keys, true), checked()])])]
            }
            _ => vec![all(vec![matched, checked()])],
        };
        if honeypot {
            clauses.extend(self.replaced(leaf, None));
        }
        any(clauses)
    }

    /// A match on one key of a flattened record (`honeypot.path:x`).
    fn key_of_record(&self, leaf: &Leaf, path: &str, root: &str) -> Value {
        let keyed = self.over(&leaf.raw, &[path], self.language.lenient);
        let checked = || self.over(&leaf.raw, &[value_field(Holds::AsStored, &[root.to_string()], Some(path), &leaf.needle())], true);
        let Some(of) = self.of else {
            return all(vec![keyed, checked()]);
        };
        if root != "honeypot" {
            return keyed;
        }
        let as_stored = SHOWN_KEYS.iter().any(|key| path.strip_prefix("honeypot.") == Some(*key));
        let mut clauses = match of {
            Documents::Firings => Vec::new(),
            Documents::Others if !as_stored => vec![all(vec![keyed, checked()])],
            _ => vec![keyed],
        };
        clauses.extend(self.replaced(leaf, Some(path)));
        any(clauses)
    }

    /// Texts of the sensors' record that a viewer reads changed: those of a
    /// firing without its token's id, and the login message with the account
    /// and the outcome. `path` is the one key the part names.
    fn replaced(&self, leaf: &Leaf, path: Option<&str>) -> Option<Value> {
        match self.of? {
            Documents::Firings => Some(self.over(&leaf.raw, &[value_field(Holds::Firing, &["honeypot".to_string()], path, &leaf.needle())], true)),
            _ if path.is_none_or(|path| path == "honeypot.message") && leaf.may_be_login_message() => Some(self.login_clause(leaf)),
            _ => None,
        }
    }

    /// The login message as a viewer reads it: the account and the outcome.
    fn login_clause(&self, leaf: &Leaf) -> Value {
        json!({"bool": {"filter": [{"terms": {"honeypot.eventid": LOGIN_EVENTS}}, self.over(&leaf.raw, &[LOGIN_FIELD], true)]}})
    }

    /// A pair list matches on its accounts, word by word. The first clause
    /// only keeps the check of the accounts to few documents; it is wide
    /// enough to be true wherever the second one is, so that what stands
    /// beside an account decides nothing.
    fn account_clause(&self, leaf: &Leaf, pair: &str) -> Value {
        let words = leaf.words();
        if words.is_empty() {
            return nothing();
        }
        let top = pair.split('.').next().unwrap_or(pair);
        let clauses: Vec<Value> = words
            .iter()
            .map(|word| {
                let mut clauses: Vec<Value> = word
                    .split(|c: char| !c.is_alphanumeric())
                    .filter(|run| !run.is_empty())
                    .map(|run| decides_nothing(json!({"wildcard": {pair: {"value": format!("*{run}*"), "case_insensitive": true}}})))
                    .collect();
                let accounts = value_field(Holds::Accounts, &[top.to_string()], Some(pair), &start(word));
                clauses.push(json!({"term": {accounts: word}}));
                all(clauses)
            })
            .collect();
        if self.language.all_words { all(clauses) } else { any(clauses) }
    }
}

// ---------------------------------------------------------------------------
// Documents that are shown as they are stored
// ---------------------------------------------------------------------------

/// Sensors whose record has a fixed set of keys, none of them chosen by the
/// visitor (a header, form or SIP parameter name). Another sensor's documents
/// are not wrong without it, only slower: each match is checked on its source.
/// A sensor is listed only when every password key it writes is one of
/// [`TELLING_KEYS`].
const FIXED_KEY_SENSORS: &[&str] = &[
    "conpot", "conpot-guardian", "conpot-iec104", "conpot-kamstrup", "conpot-s7-1200", "conpot-s7-1500", "cowrie", "dicompot", "dionaea", "dnp3",
    "dns-honeypot", "endlessh", "hellpot", "huginn", "multipot", "portbridge", "rdp-honeypot", "sentrypeer", "suricata", "zeek", "zeek-proxy",
];

/// Keys that say a document holds something a viewer is not shown as it is.
const TELLING_KEYS: &[&str] = &[
    "honeypot.password", "honeypot.canonical_pass", "honeypot.pass", "honeypot.passwd", "honeypot.data.password", "honeypot.credentials.password",
    "honeypot.pwd", "honeypot.user_password", "honeypot.data.pass", "honeypot.data.passwd", "honeypot.credentials.pass", "honeypot.credential_status",
    "honeypot.token", "honeypot.token_type", "zeek.password", "zeek.passwd", "portbridge.password", "huginn.password",
    // dionaea's SIP calls: their parameter names are the caller's.
    "honeypot.data.call_id", "honeypot.data.method", "honeypot.data.from.uri.host", "honeypot.data.to.uri.host", "honeypot.data.contact.uri.host",
];

/// Documents whose every value a viewer reads as it is stored.
fn plain() -> Value {
    let telling: Vec<Value> = TELLING_KEYS.iter().map(|key| json!({"exists": {"field": key}})).collect();
    json!({"bool": {"filter": [{"terms": {"event.sensor": FIXED_KEY_SENSORS}}], "must_not": telling}})
}

/// Keys of the sensors' record that are shown as they are stored in every
/// document (a canarytoken firing excepted). Only a shortcut: a match on
/// another key is checked on the document's source.
const SHOWN_KEYS: &[&str] = &[
    "asset_id", "canonical_command", "canonical_fingerprint", "canonical_user", "command", "dst_ip", "dst_port", "event", "eventid", "host", "method",
    "name", "organization", "origin", "path", "persona_id", "port", "proto", "protocol", "sensor", "site_id", "src_ip", "status", "user_agent", "username",
];

const LOGIN_EVENTS: &[&str] = &["cowrie.login.failed", "cowrie.login.success"];
const LOGIN_OPEN: &str = "login attempt [";

// ---------------------------------------------------------------------------
// Fields computed at search time
// ---------------------------------------------------------------------------

/// A search-time field's name starts with this. What follows is its
/// definition, so a clause is complete by itself: [`define`] reads the
/// definitions out of the finished request and gives the fields short names.
const VALUE_FIELD: &str = "shown_values.";
const LOGIN_FIELD: &str = "shown_login_message";

/// Which of a document's values a search-time field holds.
#[derive(Clone, Copy)]
enum Holds {
    /// Those shown exactly as they are stored.
    AsStored,
    /// Those of a canarytoken firing, its token's id replaced.
    Firing,
    /// The accounts of a list of pairs, and their words.
    Accounts,
}

/// The name of the field that holds a document's shown values: those under
/// `roots`, or those of the one key `path`. `needle` leaves out values that
/// cannot match, since such a field holds at most 100.
fn value_field(holds: Holds, roots: &[String], path: Option<&str>, needle: &str) -> String {
    let holds = match holds {
        Holds::AsStored => "as stored",
        Holds::Firing => "firing",
        Holds::Accounts => "accounts",
    };
    let hex = |text: &str| text.bytes().map(|byte| format!("{byte:02x}")).collect::<String>();
    format!("{VALUE_FIELD}{}.{}", hex(&json!({"holds": holds, "roots": roots, "path": path.unwrap_or("")}).to_string()), hex(needle))
}

/// The definition and the needle a [`value_field`]'s name carries.
fn definition(name: &str) -> Option<(Value, String)> {
    let text = |hex: &str| {
        let bytes: Option<Vec<u8>> = hex.as_bytes().chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()).collect();
        String::from_utf8(bytes?).ok()
    };
    let (holds, needle) = name.strip_prefix(VALUE_FIELD)?.split_once('.')?;
    Some((serde_json::from_str(&text(holds)?).ok()?, text(needle)?))
}

/// The search-time fields of one request.
#[derive(Default)]
struct Used {
    /// Each definition once, with the needles of all parts that use it.
    values: Vec<(Value, Vec<String>)>,
    login: bool,
}

/// Adds the definition of every search-time field a request's clauses use.
/// The parts of a text share a field, whose name is then a short one: a text
/// of many parts would otherwise define, compile and run one for each.
fn define(body: &mut Value) {
    let mut used = Used::default();
    for part in ["query", "post_filter", "aggs"] {
        if let Some(clauses) = body.get_mut(part) {
            used.collect(clauses);
        }
    }
    if used.login {
        body["runtime_mappings"][LOGIN_FIELD] = json!({"type": "keyword", "script": {"source": LOGIN_MESSAGE}});
    }
    for (n, (mut params, needles)) in used.values.into_iter().enumerate() {
        params["needles"] = if needles.iter().any(String::is_empty) { json!([]) } else { json!(needles) };
        params["hidden_kinds"] = json!(SECRET_KINDS);
        params["pair_lists"] = json!(PAIR_LIST_KEYS);
        params["token_length"] = json!(CANARY_ID_MIN_LEN);
        params["decoys"] = json!(CREDENTIAL_SENSORS);
        params["envelope"] = json!(ENVELOPE_FIELDS);
        params["replaced"] = json!(REDACT_KEYS);
        params["headers"] = json!(SECRET_HEADERS);
        params["bodies"] = json!(BODY_FIELDS);
        params["marker"] = json!(REDACT_MARKER);
        params["login"] = json!(LOGIN_OPEN);
        params["firing_keys"] = json!(FIRING_KEYS);
        body["runtime_mappings"][format!("{VALUE_FIELD}{n}")] = json!({"type": "keyword", "script": {"source": SHOWN_VALUES, "params": params}});
    }
}

impl Used {
    fn collect(&mut self, value: &mut Value) {
        match value {
            Value::Object(map) => {
                if let Some(fields) = map.get_mut("query_string").and_then(|query| query.get_mut("fields")).and_then(Value::as_array_mut) {
                    for field in fields {
                        match field.as_str() {
                            Some(LOGIN_FIELD) => self.login = true,
                            Some(name) => {
                                if let Some(short) = self.short(name) {
                                    *field = json!(short);
                                }
                            }
                            None => {}
                        }
                    }
                }
                if let Some(term) = map.get_mut("term").and_then(Value::as_object_mut) {
                    let named: Vec<(String, String)> = term.keys().filter_map(|name| Some((name.clone(), self.short(name)?))).collect();
                    for (name, short) in named {
                        let wanted = term.remove(&name).unwrap_or_default();
                        term.insert(short, wanted);
                    }
                }
                map.values_mut().for_each(|child| self.collect(child));
            }
            Value::Array(items) => items.iter_mut().for_each(|child| self.collect(child)),
            _ => {}
        }
    }

    /// The name the field has in this request.
    fn short(&mut self, name: &str) -> Option<String> {
        let (wanted, needle) = definition(name)?;
        let at = self.values.iter().position(|(known, _)| *known == wanted).unwrap_or_else(|| {
            self.values.push((wanted, Vec::new()));
            self.values.len() - 1
        });
        let needles = &mut self.values[at].1;
        if !needles.contains(&needle) {
            needles.push(needle);
        }
        Some(format!("{VALUE_FIELD}{at}"))
    }
}

/// cowrie's login message with the password replaced, from the account and the
/// outcome (`credential_view::redact_login_message`). Reads no password.
const LOGIN_MESSAGE: &str = r#"
def id = doc['honeypot.eventid']; if (id.size() == 0) { return; }
def account = doc['honeypot.username'];
String user = account.size() == 0 ? '' : account.value;
int slash = user.indexOf('/'); if (slash >= 0) { user = user.substring(0, slash); }
emit('login attempt [' + user + '/[redacted]] ' + (id.value == 'cowrie.login.success' ? 'succeeded' : 'failed'));
"#;

/// The values of a document a viewer reads exactly as they are stored:
/// `credential_view::strip_secrets` and, for the decoys that keep requests,
/// `secrets_boundary::scrub_in_place`, turned from "what is taken out" into
/// "what stays". A value that would be changed is left out whole. For a list of
/// pairs: the accounts and their words. In doubt a value is left out.
const SHOWN_VALUES: &str = r#"
boolean secretKey(String k) {
  return k == 'pass' || k == 'passwd' || k == 'pwd' || k.endsWith('password') || k.endsWith('passwords') || k.endsWith('_pass') || k.endsWith('_pwd') || k.endsWith('_passwd');
}
boolean holds(List words, String k) { for (def w : words) { if (k.contains(w)) { return true; } } return false; }
int hex(char c) { if (c >= (char)'0' && c <= (char)'9') { return c - (char)'0'; } if (c >= (char)'a' && c <= (char)'f') { return c - (char)'a' + 10; } if (c >= (char)'A' && c <= (char)'F') { return c - (char)'A' + 10; } return -1; }
boolean blank(char c) { return c == (char)' ' || c == (char)9; }
boolean asciiWord(char c) { return (c >= (char)'a' && c <= (char)'z') || (c >= (char)'A' && c <= (char)'Z') || (c >= (char)'0' && c <= (char)'9'); }
boolean nameChar(char c) { return asciiWord(c) || c == (char)'_' || c == (char)'-' || c == (char)'.'; }
boolean emptyLine(String t, int k) {
  int n = t.length();
  if (k + 1 < n && t.charAt(k) == (char)10 && t.charAt(k + 1) == (char)10) { return true; }
  return k + 3 < n && t.charAt(k) == (char)13 && t.charAt(k + 1) == (char)10 && t.charAt(k + 2) == (char)13 && t.charAt(k + 3) == (char)10;
}
int quoteAt(String t, int k) {
  int n = t.length(); if (k >= n) { return 0; }
  char c = t.charAt(k); if (c == (char)'"' || c == (char)'\'') { return 1; }
  return c == (char)'\\' && k + 1 < n && t.charAt(k + 1) == (char)'"' ? 2 : 0;
}
boolean separatorAt(String t, int k) { if (k >= t.length()) { return false; } char c = t.charAt(k); return c == (char)'=' || c == (char)':' || c == (char)'>'; }
int blanks(String t, int k) { while (k < t.length() && blank(t.charAt(k))) { k++; } return k; }
boolean unchanged(String raw, Map p) {
  StringBuilder low = new StringBuilder(); StringBuilder mark = new StringBuilder(); StringBuilder coded = new StringBuilder(); StringBuilder word = new StringBuilder(); int r = 0;
  while (r < raw.length()) {
    char c = raw.charAt(r); boolean code = c == (char)'%' && r + 2 < raw.length() && hex(raw.charAt(r + 1)) >= 0 && hex(raw.charAt(r + 2)) >= 0;
    if (code) { c = (char)(hex(raw.charAt(r + 1)) * 16 + hex(raw.charAt(r + 2))); r += 3; } else { r++; }
    mark.append(code || (c >= (char)'A' && c <= (char)'Z') ? '1' : '0'); low.append(Character.toLowerCase(c));
    coded.append(code ? '1' : '0'); word.append(asciiWord(c) ? '1' : '0');
  }
  String t = low.toString(); int n = t.length();
  if (t.indexOf('\\u') >= 0) { return false; }
  for (def name : p.replaced) {
    for (int at = t.indexOf(name); at >= 0; at = t.indexOf(name, at + 1)) {
      boolean escaped = false;
      if (at >= 2 && t.charAt(at - 2) == (char)'\\') { char e = t.charAt(at - 1); escaped = e == (char)'n' || e == (char)'r' || e == (char)'t' || e == (char)'b' || e == (char)'f'; }
      if (at > 0 && word.charAt(at - 1) == (char)'1' && mark.charAt(at) == (char)'0' && !escaped) { continue; }
      int k = at + name.length(); while (k < n && nameChar(t.charAt(k))) { k++; }
      int q = quoteAt(t, k);
      if (q > 0) { int after = blanks(t, k + q); if (separatorAt(t, after) || quoteAt(t, after) > 0 || emptyLine(t, after)) { k += q; } }
      k = blanks(t, k);
      if (emptyLine(t, k)) { return false; }
      if (!separatorAt(t, k) && quoteAt(t, k) == 0) { continue; }
      if (separatorAt(t, k)) { k = blanks(t, k + 1); }
      q = quoteAt(t, k); if (q > 0 && coded.charAt(k) == (char)'1') { return false; }
      char open = q == 1 ? t.charAt(k) : (char)0; k += q;
      if (!t.startsWith(p.marker, k)) { return false; }
      k += p.marker.length();
      if (q == 1 && k < n && t.charAt(k) != open) { return false; }
      if (q == 2 && k < n && t.charAt(k) != (char)10) { return false; }
    }
  }
  return true;
}
boolean wanted(String v, List needles) { if (needles.size() == 0) { return true; } for (def needle : needles) { if (v.contains(needle)) { return true; } } return false; }
void account(String v, List needles, Set out) { if (out.size() < 100 && wanted(v, needles)) { out.add(v); } }
void accounts(String s, List needles, Set out) {
  int cut = s.indexOf(' / '); String user = (cut < 0 ? s : s.substring(0, cut)).toLowerCase();
  account(user, needles, out);
  StringBuilder word = new StringBuilder();
  for (int i = 0; i <= user.length(); i++) {
    if (i < user.length() && Character.isLetterOrDigit(user.charAt(i))) { word.append(user.charAt(i)); }
    else if (word.length() > 0) { account(word.toString(), needles, out); word.setLength(0); }
  }
}
void leaf(String v, String path, String key, boolean pairs, Map s, Map p, Set out) {
  if (p.path != '' && path != p.path) { return; }
  if (v.length() > 32000) { return; }
  if (s.pairMode) {
    accounts(v, p.needles, out); return;
  }
  if (out.size() >= 100) { return; }
  if (pairs && v.contains(' / ')) { return; }
  int login = v.indexOf(p.login); if (login >= 0 && v.indexOf('/', login) >= 0) { return; }
  if (s.ids.size() > 0) {
    String low = v.toLowerCase();
    for (def id : s.ids) {
      if (!low.contains(id)) { continue; }
      if (p.holds != 'firing' || low.length() != v.length()) { return; }
      StringBuilder b = new StringBuilder(); int from = 0; int at = low.indexOf(id);
      while (at >= 0) { b.append(v, from, at).append(p.marker); from = at + id.length(); at = low.indexOf(id, from); }
      v = b.append(v, from, v.length()).toString(); low = v.toLowerCase();
    }
  }
  if (!wanted(v, p.needles)) { return; }
  if (s.decoy && p.bodies.contains(key)) {
    if (key == 'body_b64') { String text; try { text = v.decodeBase64(); } catch (Exception e) { return; } if (!unchanged(text, p)) { return; } }
    else if (!unchanged(v, p)) { return; }
  }
  out.add(v);
}
void walk(def node, String path, String key, int depth, boolean pairs, boolean headers, Map s, Map p, Set out) {
  if (node == null) { return; }
  if (node instanceof Map) {
    for (def item : ['kind', 'type']) { def kind = node.get(item); if (kind instanceof String && p.hidden_kinds.contains(kind.toLowerCase())) { return; } }
    for (def e : node.entrySet()) {
      String name = e.getKey(); String low = name.toLowerCase(); def child = e.getValue(); boolean plain = false;
      if (secretKey(low)) { continue; }
      if (p.hidden_kinds.contains(low) && (child instanceof Map || child instanceof List)) { continue; }
      if (s.token && depth == 0 && !p.firing_keys.contains(name)) { continue; }
      if (s.ids.size() > 0) { boolean named = false; for (def id : s.ids) { if (low.contains(id)) { named = true; } } if (named && p.holds != 'firing') { continue; } }
      if (s.decoy) {
        plain = depth == 0 && p.envelope.contains(name);
        if (!plain && holds(p.replaced, low) && !p.marker.equals(child)) { continue; }
        if (headers && holds(p.headers, low) && !p.marker.equals(child)) { continue; }
      }
      Map inner = s; if (plain) { inner = new HashMap(s); inner.decoy = false; }
      walk(child, path == '' ? name : path + '.' + name, low, depth + 1, p.pair_lists.contains(low), depth == 0 && name == 'headers', inner, p, out);
    }
  } else if (node instanceof List) { for (def item : node) { walk(item, path, key, depth, pairs, false, s, p, out); } }
  else { leaf(node.toString(), path, key, pairs, s, p, out); }
}
Map src = params._source; Map p = params; Set out = new LinkedHashSet();
def hp = src.get('honeypot'); Map s = new HashMap(); s.decoy = false; s.token = false; s.pairMode = p.holds == 'accounts'; boolean firing = p.holds == 'firing'; s.ids = new ArrayList();
if (hp instanceof Map) {
  def event = src.get('event'); def one = event instanceof Map ? event.get('sensor') : null; def two = hp.get('sensor');
  s.decoy = hp.get('credential_status') != null || p.decoys.contains(one) || p.decoys.contains(two);
  s.token = two == 'canarytokens' || one == 'canarytokens' || hp.get('token_type') != null;
  if (s.token) { for (def k : ['token', 'tokenId']) { def id = hp.get(k); if (id instanceof String && id.length() >= p.token_length) { s.ids.add(id.toLowerCase()); } } }
}
if (firing && !s.token) { return; }
for (def root : p.roots) {
  def node = src.get(root); if (node == null || (s.token && !firing && root == 'honeypot')) { continue; }
  boolean record = root == 'honeypot'; Map scope = s;
  if (!record) { scope = new HashMap(s); scope.decoy = false; scope.token = false; }
  walk(node, root, root, 0, false, false, scope, p, out);
}
int count = 0; for (def v : out) { if (count++ < 100) { emit(v); } }
"#;

// ---------------------------------------------------------------------------
// The query language
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
enum Occur {
    Must,
    Should,
    Not,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    /// One word, or words side by side without an operator between them.
    Words,
    Quoted,
    /// `*` or `?` in it.
    Pattern,
    /// Regular expression, `~`, a range or a comparison.
    Other,
}

/// One part of the text, as typed (without its field), and the field it names.
#[derive(Debug, PartialEq)]
struct Leaf {
    field: Option<String>,
    raw: String,
    kind: Kind,
}

#[derive(Debug, PartialEq)]
enum Node {
    Leaf(Leaf),
    Group(Vec<(Occur, Node)>),
}

impl Node {
    fn matches_in_part(&self) -> bool {
        match self {
            Node::Leaf(leaf) => leaf.matches_in_part(),
            Node::Group(parts) => parts.iter().any(|(_, part)| part.matches_in_part()),
        }
    }
}

/// The longest part of a text a value has to contain, in bytes.
const NEEDLE_MAX: usize = 64;

impl Leaf {
    /// Whether the part can match less than a whole value, so that what it
    /// matches depends on the letters of the value (or of a field's name): a
    /// wildcard, a prefix, a regular expression, a fuzzy word, a range or a
    /// comparison. `*` alone asks only whether there is a value. Decided on the
    /// text without its escapes, as Elasticsearch does.
    fn matches_in_part(&self) -> bool {
        // The name asked for may be a pattern, also in quotation marks.
        if self.field.as_deref() == Some("_exists_") && self.raw != "*" && without_escapes(&self.raw).contains('*') {
            return true;
        }
        if self.field.as_deref().is_some_and(|field| field != "*" && field.contains('*')) {
            return true;
        }
        match self.kind {
            Kind::Pattern => self.raw != "*",
            Kind::Other => true,
            Kind::Words => without_escapes(&self.raw).split_whitespace().any(compares),
            Kind::Quoted => false,
        }
    }

    /// What the part says, without its quotation marks and escapes.
    fn literal(&self) -> String {
        let text = if self.kind == Kind::Quoted {
            let end = self.raw.rfind('"').unwrap_or(self.raw.len());
            &self.raw[1.min(end)..end]
        } else {
            self.raw.split('^').next().unwrap_or("")
        };
        without_escapes(text)
    }

    /// A text every matching value contains. Empty when that cannot be said.
    fn needle(&self) -> String {
        let after_phrase = self.raw.rsplit('"').next().unwrap_or("");
        if self.kind == Kind::Other || self.raw == "*" || (self.kind == Kind::Quoted && after_phrase.contains('~')) {
            return String::new();
        }
        start(&self.literal())
    }

    /// Whether the part could match a login message, so that those are read.
    fn may_be_login_message(&self) -> bool {
        self.kind != Kind::Other && self.literal().starts_with(LOGIN_OPEN)
    }

    /// The words to look for among the accounts of a pair list, in lower case.
    /// A phrase is one, and so is a word like `a-b`. A comparison has none.
    fn words(&self) -> Vec<String> {
        let text = self.literal().to_lowercase();
        let words: Vec<&str> = match self.kind {
            Kind::Other | Kind::Pattern => Vec::new(),
            Kind::Quoted => vec![text.trim()],
            Kind::Words => text.split_whitespace().collect(),
        };
        words.into_iter().filter(|word| word.chars().any(char::is_alphanumeric)).map(str::to_string).collect()
    }
}

/// `text`, cut to [`NEEDLE_MAX`].
fn start(text: &str) -> String {
    let mut end = text.len().min(NEEDLE_MAX);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

const DEPTH_MAX: usize = 32;
const PARTS_MAX: usize = 100;

#[derive(Clone, Debug, PartialEq)]
enum Token {
    And,
    Or,
    Not,
    Plus,
    Minus,
    /// An operator sign followed by a blank: a word, not an operator.
    Sign(char),
    Open,
    Close,
    Colon,
    Boost(String),
    Fuzzy(String),
    Quoted(String),
    Term(String),
    Pattern(String),
    Regex(String),
    Range(String),
}

/// The text's nodes, or why it cannot be read. The grammar and the way
/// operators bind are those of the Lucene parser behind `query_string`.
fn parse(text: &str, all_words: bool) -> Result<Node, String> {
    let mut parser = Parser { tokens: tokens(text)?, at: 0, all_words, parts: 0 };
    let node = parser.query(None, 0)?;
    if parser.at < parser.tokens.len() {
        return Err("a closing bracket without an opening one".into());
    }
    Ok(node)
}

fn is_blank(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{3000}')
}

fn starts_term(c: char) -> bool {
    !is_blank(c) && !"+-!():^[]\"{}~*?\\/".contains(c)
}

fn tokens(text: &str) -> Result<Vec<Token>, String> {
    let chars: Vec<char> = text.chars().collect();
    let slice = |from: usize, to: usize| chars[from..to].iter().collect::<String>();
    let digits = |mut at: usize| {
        let from = at;
        while chars.get(at).is_some_and(char::is_ascii_digit) {
            at += 1;
        }
        if at > from && chars.get(at) == Some(&'.') && chars.get(at + 1).is_some_and(char::is_ascii_digit) {
            at += 1;
            while chars.get(at).is_some_and(char::is_ascii_digit) {
                at += 1;
            }
        }
        at
    };
    let mut out = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        let c = chars[at];
        let blank_follows = chars.get(at + 1).copied().is_some_and(is_blank);
        let single = match c {
            _ if is_blank(c) => {
                at += 1;
                continue;
            }
            '+' | '-' | '!' if blank_follows => Some(Token::Sign(c)),
            '+' => Some(Token::Plus),
            '-' => Some(Token::Minus),
            '!' => Some(Token::Not),
            '(' => Some(Token::Open),
            ')' => Some(Token::Close),
            ':' => Some(Token::Colon),
            _ => None,
        };
        if let Some(token) = single {
            out.push(token);
            at += 1;
            continue;
        }
        match c {
            '^' => {
                let end = digits(at + 1);
                if end == at + 1 {
                    return Err("^ needs a number".into());
                }
                out.push(Token::Boost(slice(at, end)));
                at = end;
            }
            '~' => {
                let end = digits(at + 1);
                out.push(Token::Fuzzy(slice(at, end)));
                at = end;
            }
            '"' => {
                let mut end = at + 1;
                while chars.get(end).ok_or("a quotation mark is not closed")? != &'"' {
                    end += if chars[end] == '\\' { 2 } else { 1 };
                }
                out.push(Token::Quoted(slice(at, end + 1)));
                at = end + 1;
            }
            '/' => {
                let mut end = at + 1;
                while chars.get(end).ok_or("a regular expression is not closed")? != &'/' {
                    end += if chars[end] == '\\' && chars.get(end + 1) == Some(&'/') { 2 } else { 1 };
                }
                out.push(Token::Regex(slice(at, end + 1)));
                at = end + 1;
            }
            '[' | '{' => {
                let end = range_end(&chars, at)?;
                out.push(Token::Range(slice(at, end)));
                at = end;
            }
            ']' | '}' => return Err("a range is closed that was not opened".into()),
            _ => {
                let (mut end, mut wild) = (at, false);
                while let Some(&next) = chars.get(end) {
                    match next {
                        '\\' if chars.get(end + 1).is_none() => return Err("a \\ at the end".into()),
                        '\\' => end += 2,
                        '*' | '?' => {
                            wild = true;
                            end += 1;
                        }
                        '+' | '-' if end > at => end += 1,
                        _ if starts_term(next) => end += 1,
                        _ => break,
                    }
                }
                let word = slice(at, end);
                out.push(match word.as_str() {
                    "AND" | "&&" => Token::And,
                    "OR" | "||" => Token::Or,
                    "NOT" => Token::Not,
                    _ if wild => Token::Pattern(word),
                    _ => Token::Term(word),
                });
                at = end;
            }
        }
    }
    Ok(out)
}

/// The end of `[a TO b]` that opens at `at`: two bounds, each a quoted text or
/// a run up to a blank or a closing bracket.
fn range_end(chars: &[char], at: usize) -> Result<usize, String> {
    let unclosed = || "a range is not closed".to_string();
    let mut end = at + 1;
    let mut bounds = 0;
    loop {
        while chars.get(end).copied().is_some_and(is_blank) {
            end += 1;
        }
        match *chars.get(end).ok_or_else(unclosed)? {
            ']' | '}' if bounds == 2 => return Ok(end + 1),
            ']' | '}' => return Err("a range needs two bounds".into()),
            '"' => {
                end += 1;
                while *chars.get(end).ok_or_else(unclosed)? != '"' {
                    end += if chars[end] == '\\' && chars.get(end + 1) == Some(&'"') { 2 } else { 1 };
                }
                end += 1;
                bounds += 1;
            }
            _ => {
                let from = end;
                while chars.get(end).is_some_and(|c| !matches!(c, ' ' | ']' | '}')) {
                    end += 1;
                }
                let word: String = chars[from..end].iter().collect();
                if bounds != 1 || word != "TO" {
                    bounds += 1;
                }
            }
        }
        if bounds > 2 {
            return Err("a range has two bounds".into());
        }
    }
}

/// What Elasticsearch reads: `\x` is `x`, and `\u003e` is the letter of that
/// number. It takes the escapes off once and then looks at the text again, for
/// a comparison sign and for the name of a field.
fn without_escapes(raw: &str) -> String {
    let mut out = String::new();
    let mut rest = raw;
    while let Some((before, after)) = rest.split_once('\\') {
        out.push_str(before);
        let numbered = after.strip_prefix('u').and_then(|digits| digits.get(..4)).filter(|digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()));
        if let Some(letter) = numbered.and_then(|digits| u32::from_str_radix(digits, 16).ok()) {
            out.push(char::from_u32(letter).unwrap_or(char::REPLACEMENT_CHARACTER));
            rest = &after[5..];
        } else {
            let mut chars = after.chars();
            out.extend(chars.next());
            rest = chars.as_str();
        }
    }
    out + rest
}

/// Whether Elasticsearch takes a word, without its escapes, for a comparison.
fn compares(word: &str) -> bool {
    word.starts_with(['>', '<'])
}

struct Parser {
    tokens: Vec<Token>,
    at: usize,
    all_words: bool,
    parts: usize,
}

impl Parser {
    fn peek(&self, ahead: usize) -> Option<&Token> {
        self.tokens.get(self.at + ahead)
    }

    /// Whether the next word is one of several side by side: nothing follows
    /// it that belongs to this word alone.
    fn joins(&self) -> bool {
        matches!(self.peek(0), Some(Token::Term(_)))
            && !matches!(self.peek(1), Some(Token::Colon | Token::Fuzzy(_) | Token::Boost(_) | Token::And | Token::Or))
            && self.peek(1) != Some(&Token::Pattern("*".into()))
    }

    fn query(&mut self, field: Option<&str>, depth: usize) -> Result<Node, String> {
        if depth > DEPTH_MAX {
            return Err("too many brackets inside each other".into());
        }
        let mut parts: Vec<(Occur, Node)> = Vec::new();
        while !matches!(self.peek(0), None | Some(Token::Close)) {
            let conjunction = match self.peek(0) {
                Some(Token::And) if !parts.is_empty() => Some(true),
                Some(Token::Or) if !parts.is_empty() => Some(false),
                _ => None,
            };
            self.at += usize::from(conjunction.is_some());
            let modifier = match self.peek(0) {
                Some(Token::Plus) => Some(Occur::Must),
                Some(Token::Minus | Token::Not) => Some(Occur::Not),
                _ => None,
            };
            self.at += usize::from(modifier.is_some());
            let node = self.clause(field, depth, conjunction.is_none() && modifier.is_none())?;
            // How an operator binds: AND makes the part before it required,
            // OR makes it optional where parts are required by default.
            if let Some((before, _)) = parts.last_mut().filter(|(occur, _)| *occur != Occur::Not) {
                match conjunction {
                    Some(true) => *before = Occur::Must,
                    Some(false) if self.all_words => *before = Occur::Should,
                    _ => {}
                }
            }
            let occur = match modifier {
                Some(Occur::Not) => Occur::Not,
                Some(Occur::Must) if !self.all_words => Occur::Must,
                _ if self.all_words => if conjunction == Some(false) { Occur::Should } else { Occur::Must },
                _ => if conjunction == Some(true) { Occur::Must } else { Occur::Should },
            };
            parts.push((occur, node));
        }
        match parts.len() {
            0 => Err("a part is empty".into()),
            1 if parts[0].0 != Occur::Not => Ok(parts.remove(0).1),
            _ => Ok(Node::Group(parts)),
        }
    }

    fn clause(&mut self, field: Option<&str>, depth: usize, may_join: bool) -> Result<Node, String> {
        self.parts += 1;
        if self.parts > PARTS_MAX {
            return Err(format!("more than {PARTS_MAX} parts"));
        }
        if may_join && self.joins() {
            let mut words = Vec::new();
            let from = self.at;
            while self.joins() {
                if let Some(Token::Term(word)) = self.peek(0) {
                    words.push(word.clone());
                }
                self.at += 1;
            }
            if words.len() > 1 {
                return Ok(Node::Leaf(Leaf { field: field.map(String::from), raw: words.join(" "), kind: Kind::Words }));
            }
            self.at = from;
        }
        let mut named = field.map(String::from);
        if self.peek(1) == Some(&Token::Colon) {
            let name = match self.peek(0) {
                Some(Token::Term(name)) => Some(without_escapes(name)),
                Some(Token::Pattern(name)) if name == "*" => Some("*".to_string()),
                _ => None,
            };
            if let Some(name) = name {
                named = Some(name);
                self.at += 2;
            }
        }
        if self.peek(0) == Some(&Token::Open) {
            self.at += 1;
            let node = self.query(named.as_deref(), depth + 1)?;
            if self.peek(0) != Some(&Token::Close) {
                return Err("a bracket is not closed".into());
            }
            self.at += 1;
            if matches!(self.peek(0), Some(Token::Boost(_))) {
                self.at += 1;
            }
            // The brackets hold a query of their own: its parts do not take
            // part in how the outer operators bind.
            return Ok(if let Node::Leaf(_) = node { node } else { Node::Group(vec![(Occur::Must, node)]) });
        }
        let token = self.peek(0).cloned().ok_or("the text ends after an operator")?;
        self.at += 1;
        let (mut raw, mut kind) = match token {
            Token::Term(word) if compares(&without_escapes(&word)) => (word, Kind::Other),
            Token::Term(word) => (word, Kind::Words),
            Token::Sign(sign) => (format!("\\{sign}"), Kind::Words),
            Token::Pattern(word) => (word, Kind::Pattern),
            Token::Quoted(phrase) => (phrase, Kind::Quoted),
            Token::Regex(expression) => (expression, Kind::Other),
            Token::Range(range) => (range, Kind::Other),
            _ => return Err("an operator stands where a word is expected".into()),
        };
        for _ in 0..2 {
            match self.peek(0) {
                Some(Token::Fuzzy(sign)) => {
                    raw.push_str(sign);
                    if kind != Kind::Quoted {
                        kind = Kind::Other;
                    }
                }
                Some(Token::Boost(sign)) => raw.push_str(sign),
                _ => break,
            }
            self.at += 1;
        }
        Ok(Node::Leaf(Leaf { field: named, raw, kind }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential_view::CANARY_ID_KEYS;

    fn mapped() -> BTreeMap<String, String> {
        [
            ("@timestamp", "date"), ("event.sensor", "keyword"), ("source.ip", "ip"), ("source.geo.country_iso_code", "keyword"), ("url.path", "keyword"),
            ("user.name", "keyword"), ("user.password", "keyword"), ("honeypot", "flattened"), ("zeek", "flattened"),
        ]
        .into_iter()
        .map(|(name, kind)| (name.to_string(), kind.to_string()))
        .collect()
    }

    fn events() -> Fields {
        Fields::new(&mapped(), true)
    }

    fn store(fields: &[(&str, &str)]) -> Fields {
        Fields::new(&fields.iter().map(|(name, kind)| (name.to_string(), kind.to_string())).collect(), false)
    }

    /// Every `query_string` in a clause as (text, fields).
    fn searches(clause: &Value) -> Vec<(String, Vec<String>)> {
        let mut out = Vec::new();
        fn walk(value: &Value, out: &mut Vec<(String, Vec<String>)>) {
            match value {
                Value::Object(map) => {
                    if let Some(query) = map.get("query_string") {
                        let fields = query["fields"].as_array().into_iter().flatten().filter_map(Value::as_str).map(String::from).collect();
                        out.push((query["query"].as_str().unwrap().to_string(), fields));
                    }
                    map.values().for_each(|child| walk(child, out));
                }
                Value::Array(items) => items.iter().for_each(|child| walk(child, out)),
                _ => {}
            }
        }
        walk(clause, &mut out);
        out
    }

    /// A tree in one line: `+` required, `-` excluded, nothing optional.
    fn shape(text: &str, all_words: bool) -> String {
        fn line(node: &Node) -> String {
            match node {
                Node::Leaf(leaf) => leaf.field.as_ref().map_or_else(|| leaf.raw.clone(), |field| format!("{field}={}", leaf.raw)),
                Node::Group(parts) => {
                    let parts: Vec<String> = parts
                        .iter()
                        .map(|(occur, part)| format!("{}{}", match occur { Occur::Must => "+", Occur::Not => "-", Occur::Should => "" }, line(part)))
                        .collect();
                    format!("({})", parts.join(" "))
                }
            }
        }
        parse(text, all_words).map_or_else(|reason| format!("! {reason}"), |node| line(&node))
    }

    #[test]
    fn operators_bind_as_in_query_string() {
        for (text, optional, required) in [
            ("root", "root", "root"),
            ("root admin", "root admin", "root admin"),
            ("root AND admin", "(+root +admin)", "(+root +admin)"),
            ("a OR b", "(a b)", "(a b)"),
            ("a b AND c", "(a +b +c)", "(+a +b +c)"),
            ("a AND b OR c", "(+a +b c)", "(+a b c)"),
            ("+cowrie -root", "(+cowrie -root)", "(+cowrie -root)"),
            ("NOT root", "(-root)", "(-root)"),
            ("a && !b", "(+a -b)", "(+a -b)"),
            ("k:(a OR b) c", "((+(k=a k=b)) c)", "(+(+(k=a k=b)) +c)"),
            ("k:\"a b\"~2^3 [1 TO 5} /r+/ fo*~", "(k=\"a b\"~2^3 [1 TO 5} /r+/ fo*~)", "(+k=\"a b\"~2^3 +[1 TO 5} +/r+/ +fo*~)"),
            ("k\\:x:>=5", "k:x=>=5", "k:x=>=5"),
        ] {
            assert_eq!((shape(text, false), shape(text, true)), (optional.to_string(), required.to_string()), "{text}");
        }
        // A sign with a blank after it is a word, not an operator.
        assert!(shape("a - b", false).contains("\\-"));
    }

    #[test]
    fn a_text_that_cannot_be_read_is_an_error_and_never_wider() {
        for text in [")(", "(a", "a)", "\"open", "/open", "[a TO", "[a]", "a AND", "k:", "\\", "a^", "()"] {
            assert!(parse(text, false).is_err(), "{text}");
            assert_eq!(viewer_clause(text, EVENTS, &events()).unwrap(), json!({"match_none": {}}), "{text}");
            let refusal = viewer_clause(text, STORES, &events()).unwrap_err();
            assert_eq!(refusal.0, StatusCode::BAD_REQUEST, "{text}");
        }
        assert!(parse(&vec!["a"; PARTS_MAX + 1].join(" OR "), false).is_err());
        assert!(parse(&format!("{}a{}", "(".repeat(DEPTH_MAX + 2), ")".repeat(DEPTH_MAX + 2)), false).is_err());
    }

    #[test]
    fn a_field_a_viewer_is_not_shown_is_refused_however_it_is_reached() {
        for text in [
            "user.password:x", "honeypot.password:x", "honeypot.canonical_pass:x*", "root AND (honeypot.data.from.uri.password:[a TO b])",
            "NOT zeek.password:x", "honeypot.\\password:x", "honeypot.form.PASSWD:x", "_exists_:honeypot.password", "honeypot.password.x:1",
        ] {
            let refusal = viewer_clause(text, EVENTS, &events()).unwrap_err();
            assert_eq!(refusal.0, StatusCode::FORBIDDEN, "{text}");
            assert!(refusal.1.starts_with("administrator role required"), "{}", refusal.1);
        }
    }

    #[test]
    fn a_part_of_a_word_is_refused_and_says_why() {
        let stores = [events(), store(&[("name", "keyword"), ("score", "long")]), store(&[("ip", "keyword"), ("credentials", "text")])];
        for fields in &stores {
            for part in [
                "x*", "*x", "x?", "?", "**", "/x.*/", "x~", "x~1", "[a TO b]", "{a TO *}", ">a", ">=5", "[1 TO 5]", "x*^2", "a >b", "\"a\" b*", "NOT x*", "-(a (b OR c*))", "us*r:x", "us\\*r:x",
                "\\*pass\\*:x", "_exists_:us*", "_exists_:?", "name:x*", "name:/x/", "name:x~", "name:[a TO b]", "name:>a", "credentials:r*", "url.path:/x*", "honeypot.path:*x",
                "honeypot.dst_port:[1 TO 5]", "honeypot:x*", "+x -y*",
                // Elasticsearch takes the escapes off before it looks for the sign.
                "name:\\>=a", "name:\\>a", "name:\\<a", "name:\\<\\=a", "name:>\\=a", "name:\\u003e=a", "name:\\u003E=a", "name:\\u003ca", "name:(\\>=a)", "name:(x OR \\>=a)",
                "name:(\\>=a x)", "name:(x \\u003ca)", "name:\\>=a^2", "(name:((\\>=a)))", "+name:\\>=a", "NOT name:\\>=a", "n\\u0061me:\\>=a", "\\>=a", "\\u003e=a", "x \\<a",
                "name:[\\a TO b]", "na\\u002a:x", "n\\*:x", "_exists_:na\\*", "_exists_:na\\u002a", "_exists_:\"na*\"", "_exists\\u005f:na\\*",
            ] {
                for language in [EVENTS, STORES] {
                    assert_eq!(viewer_clause(part, language, fields), Err((StatusCode::FORBIDDEN, WHOLE_WORDS.to_string())), "{part}");
                }
            }
        }
        // Escaped, they are letters.
        for text in ["x\\*", "x\\u002a", "\"x*\"", "\"a?b\"", "a-b", "\"a b\"~2", "url.path:\">=a\"", "url.path:\"\\>=a\"", "url.path:\\\\>=a", "url.path:a\\>b", "url.path:a>=b"] {
            assert!(viewer_clause(text, EVENTS, &events()).is_ok(), "{text}");
        }
        assert_eq!(whole_words("a?b=1"), Ok("a?b=1"));
        assert!(whole_words("a*").is_err());
    }

    #[test]
    fn escapes_are_read_as_elasticsearch_reads_them() {
        for (typed, read) in [
            ("a", "a"), ("\\>=a", ">=a"), ("\\\\>=a", "\\>=a"), ("\\u003e\\u003D7", ">=7"), ("\\\\u003e", "\\u003e"), ("\\u00e9\\é", "éé"), ("\\u3e", "u3e"), ("\\U003e", "U003e"), ("\\uD83D", "\u{fffd}"), ("a\\", "a"),
        ] {
            assert_eq!(without_escapes(typed), read, "{typed}");
        }
        // Whatever a hidden field's name is written with, it is that field.
        for text in ["user.pass\\u0077ord:x", "_exists_:user.pass\\u0077ord", "_exists_:\"user.pass\\u0077ord\"", "honeypot.p\\u0061ssword:x"] {
            assert!(viewer_clause(text, EVENTS, &events()).unwrap_err().1.starts_with("administrator role required"), "{text}");
        }
    }

    #[test]
    fn numbers_dates_and_addresses_can_be_compared() {
        for text in ["score:\\>=5", "score:\\u003e=5"] {
            assert!(viewer_clause(text, STORES, &store(&[("name", "keyword"), ("score", "long")])).is_ok(), "{text}");
        }
        let campaigns = store(&[("name", "keyword"), ("score", "long"), ("seen", "date")]);
        for (fields, text) in [
            (&events(), "@timestamp:[2026-01-01 TO now]"), (&events(), "source.ip:[192.0.2.0 TO 192.0.2.9]"), (&events(), "root AND NOT @timestamp:>=2026-01-01"),
            (&campaigns, "score:>5"), (&campaigns, "score:[1 TO 5} seen:<2026-01-01"),
        ] {
            let mut clause = viewer_clause(text, EVENTS, fields).unwrap_or_else(|refusal| panic!("{text}: {refusal:?}"));
            assert_eq!(settled(&mut clause, true), Ok(()), "{text}");
            assert!(!clause.to_string().contains(DECIDES_NOTHING), "{clause}");
        }
    }

    /// Elasticsearch reads `>` and `<` only behind a field in the text, and
    /// every word of the part stays in that field.
    #[test]
    fn a_comparison_goes_out_with_its_field() {
        let runs = store(&[("name", "keyword"), ("password", "keyword"), ("score", "long"), ("a b-c", "long")]);
        for (fields, text, sent) in [
            (&runs, "score:>=5", "score:(>=5)"), (&runs, "score:<5^2", "score:(<5^2)"), (&runs, "score:\\>=5", "score:(\\>=5)"), (&runs, "score:\\u003c5", "score:(\\u003c5)"),
            (&runs, "score:(>=5 hunter2)", "score:(>=5 hunter2)"), (&runs, "a\\ b\\-c:>5", "a\\ b\\-c:(>5)"), (&events(), "source.ip:>=192.0.2.3", "source.ip:(>=192.0.2.3)"),
            (&events(), "@timestamp:>=2026\\-01\\-01", "@timestamp:(>=2026\\-01\\-01)"),
        ] {
            for language in [EVENTS, STORES] {
                let clause = viewer_clause(text, language, fields).unwrap_or_else(|refusal| panic!("{text}: {refusal:?}"));
                assert!(clause.to_string().contains(&json!(sent).to_string()), "{text}: {clause}");
                assert!(searches(&clause).iter().all(|(query, _)| query == sent), "{text}: {clause}");
            }
        }
    }

    #[test]
    fn what_a_firing_holds_is_not_told_by_asking_whether_it_is_there() {
        for (text, narrowed) in [("honeypot.memo", true), ("honeypot.token_type", true), ("url.path", true), ("honeypot.src_ip", false), ("source.ip", false), ("honeypot", false)] {
            let clause = viewer_clause(&format!("_exists_:{text}"), EVENTS, &events()).unwrap();
            let of_firings = json!({"bool": {"filter": [firing(), nothing()]}});
            assert_eq!(clause["bool"]["should"][1] == of_firings, narrowed, "{text}: {clause}");
            assert_eq!(clause["query_string"].is_object(), !narrowed, "{text}: {clause}");
        }
    }

    /// Whatever builds it, a search that answers a viewer is not sent with a
    /// clause that matches a part of a value.
    #[test]
    fn a_search_that_matches_in_part_is_not_sent_for_a_viewer() {
        let anywhere = |clause: &Value| {
            vec![
                json!({"query": clause}),
                json!({"query": {"bool": {"must_not": [{"bool": {"should": [clause]}}]}}}),
                json!({"size": 0, "aggs": {"a": {"filter": clause, "aggs": {}}}}),
                json!({"post_filter": clause}),
                json!({"knn": {"filter": [clause]}}),
            ]
        };
        for clause in [
            json!({"wildcard": {"a": "x*"}}), json!({"prefix": {"a": "x"}}), json!({"regexp": {"a": "x.*"}}), json!({"fuzzy": {"a": "x"}}), json!({"match": {"a": {"query": "x", "fuzziness": 1}}}),
            json!({"match_phrase_prefix": {"a": "x"}}), json!({"query_string": {"query": "a:x*"}}), json!({"query_string": {"query": "(("}}), json!({"query_string": {"query": "x", "fields": ["a"]}, "prefix": {"a": "x"}}),
            json!({"simple_query_string": {"query": "x*"}}), json!({"range": {"a": {"gte": "m"}}}), json!({"range": {"a": {"lt": "5f"}}}), json!({"terms": {"field": "a", "include": "x.*"}}),
        ] {
            for mut body in anywhere(&clause) {
                assert!(settled(&mut body.clone(), true).is_err(), "{body}");
                let before = body.clone();
                assert_eq!(settled(&mut body, false), Ok(()));
                assert_eq!(body, before, "an administrator's search is sent as it is");
            }
            for mut body in anywhere(&decides_nothing(clause.clone())) {
                assert_eq!(settled(&mut body, true), Ok(()), "{body}");
                assert!(anywhere(&clause).contains(&body), "{body}");
            }
        }
        for clause in [
            json!({"term": {"a": "x*"}}), json!({"match_phrase": {"a": "x"}}), json!({"query_string": {"query": "a:x \"y z\""}}), json!({"exists": {"field": "a"}}),
            json!({"range": {"@timestamp": {"gte": "now-7d", "lt": "2026-12-01T10:00:00.000Z"}}}), json!({"range": {"n": {"gte": 1, "lte": null}}}), json!({"range": {"ip": {"gte": "192.0.2.1"}}}),
            json!({"range": {"@timestamp": {"gte": "2026-12-01"}}}), json!({"terms": {"field": "a", "include": ["x"]}}),
        ] {
            for mut body in anywhere(&clause) {
                assert_eq!(settled(&mut body, true), Ok(()), "{body}");
            }
        }
    }

    #[test]
    fn a_text_without_a_field_never_runs_over_a_record_alone() {
        for text in ["x", "\"x y\"", "x-y", "*:x", "honeypot:x"] {
            let clause = viewer_clause(text, EVENTS, &events()).unwrap();
            for (_, fields) in searches(&clause) {
                assert!(!fields.is_empty(), "{text}: every search names its fields");
                assert!(!fields.iter().any(|field| field.ends_with('*') && "user.password".starts_with(field.trim_end_matches('*'))), "{text}: {fields:?}");
                assert!(!fields.iter().any(|field| is_hidden(field)), "{text}: {fields:?}");
            }
            // A search over the records is for the events that are shown as
            // they are stored, or stands beside the check.
            let kinds = clause["bool"]["should"].as_array().unwrap();
            assert_eq!((&kinds[0]["bool"]["filter"][0], &kinds[0]["bool"]["must_not"]), (&plain(), &json!([firing()])), "{text}");
            assert_eq!((&kinds[1]["bool"]["filter"][0], &kinds[2]["bool"]["must_not"]), (&firing(), &json!([firing(), plain()])), "{text}");
            fn unchecked(value: &Value) -> usize {
                let over = |part: &Value, start: &str| searches(part).iter().any(|(_, fields)| fields.iter().any(|field| field.starts_with(start)));
                match value {
                    Value::Object(map) => {
                        let parts = map.get("filter").and_then(Value::as_array);
                        if parts.is_some_and(|parts| parts.iter().any(|part| part["query_string"].is_object()) && parts.iter().any(|part| over(part, VALUE_FIELD))) {
                            return 0;
                        }
                        let own = map.get("query_string").is_some_and(|query| query["fields"].as_array().unwrap().iter().any(|field| field == "honeypot"));
                        usize::from(own) + map.values().map(unchecked).sum::<usize>()
                    }
                    Value::Array(items) => items.iter().map(unchecked).sum(),
                    _ => 0,
                }
            }
            assert_eq!(kinds.iter().map(unchecked).collect::<Vec<_>>(), [1, 0, 0], "{text}: {clause}");
        }
        assert_eq!(viewer_clause("*", EVENTS, &events()).unwrap(), json!({"match_all": {}}));
        assert_eq!(viewer_clause("*:*", EVENTS, &events()).unwrap(), json!({"match_all": {}}));
    }

    #[test]
    fn shown_fields_are_asked_for_as_they_are_mapped() {
        let clause = viewer_clause("source.geo.country_iso_code:DE", EVENTS, &events()).unwrap();
        assert_eq!(clause, json!({"query_string": {"query": "DE", "fields": ["source.geo.country_iso_code"], "default_operator": "OR", "lenient": true}}));
        assert_eq!(events().shown, ["@timestamp", "event.*", "source.*", "user.name"], "user.* would cover the password");
        assert_eq!(events().repeating, ["url.*"]);
        // A store without anything withheld takes the text as it is.
        let campaigns = store(&[("name", "keyword"), ("score", "long")]);
        assert_eq!(viewer_clause("a AND (b OR c)", STORES, &campaigns).unwrap(), as_typed("a AND (b OR c)", STORES));
    }

    #[test]
    fn a_pair_list_is_searched_by_its_accounts() {
        let attackers = store(&[("ip", "keyword"), ("credentials", "text"), ("credentials.keyword", "keyword")]);
        assert_eq!((attackers.pairs.as_slice(), attackers.shown.as_slice()), (&["credentials".to_string()][..], &["ip".to_string()][..]));
        for text in ["root", "credentials:root", "credentials.keyword:root", "credentials:\"a b\"", "credentials:a-b"] {
            let clause = viewer_clause(text, STORES, &attackers).unwrap();
            for (_, fields) in searches(&clause) {
                assert!(fields.iter().all(|field| field == "ip" || field.starts_with(VALUE_FIELD)), "{text}: {fields:?}");
            }
        }
    }

    #[test]
    fn a_needle_is_part_of_every_match() {
        let needle = |text: &str| match parse(text, false).unwrap() {
            Node::Leaf(leaf) => leaf.needle(),
            other => panic!("{other:?}"),
        };
        for (text, wanted) in [
            ("root", "root"), ("\"a b\"", "a b"), ("a\\*b", "a*b"), ("root^2", "root"), ("*", ""),
            ("root~1", ""), ("\"a b\"~2", ""), ("/ab+/", ""), ("[a TO b]", ""), (">5", ""),
        ] {
            assert_eq!(needle(text), wanted, "{text}");
        }
        assert!(needle(&"ü".repeat(90)).len() <= NEEDLE_MAX);
    }

    #[test]
    fn a_search_carries_the_definition_of_every_field_it_uses() {
        let clause = viewer_clause("root \"login attempt [x\"", EVENTS, &events()).unwrap();
        let mut body = json!({"query": {"match_all": {}}, "aggs": {"a": {"filter": clause}}, "runtime_mappings": {"mine": {"type": "keyword"}}});
        define(&mut body);
        let used: Vec<String> = searches(&body["aggs"]).into_iter().flat_map(|(_, fields)| fields).filter(|field| field.starts_with("shown_")).collect();
        assert!(used.iter().any(|name| name == LOGIN_FIELD) && used.iter().any(|name| name.starts_with(VALUE_FIELD)), "{used:?}");
        for name in &used {
            assert_eq!(body["runtime_mappings"][name]["type"], "keyword", "{name}");
        }
        assert_eq!(body["runtime_mappings"]["mine"]["type"], "keyword");
        // Nothing is added to any other search.
        let mut plain_body = json!({"query": as_typed("root", EVENTS), "size": 1});
        let before = plain_body.clone();
        define(&mut plain_body);
        assert_eq!(plain_body, before);
    }

    #[test]
    fn the_parts_of_a_text_share_their_fields() {
        let text = (0..100).map(|n| format!("word{n}")).collect::<Vec<_>>().join(" OR ");
        let mut body = json!({"query": viewer_clause(&text, EVENTS, &events()).unwrap()});
        define(&mut body);
        let fields = body["runtime_mappings"].as_object().unwrap();
        assert_eq!(fields.len(), 2, "{:?}", fields.keys());
        assert_eq!(fields["shown_values.0"]["script"]["params"]["needles"].as_array().unwrap().len(), 100);
        assert!(body.to_string().len() < 500_000, "{}", body.to_string().len());
    }

    #[test]
    fn the_shortcut_keys_are_never_changed_for_a_viewer() {
        for key in SHOWN_KEYS {
            assert!(!is_secret_key(key) && !PAIR_LIST_KEYS.contains(key) && !BODY_FIELDS.contains(key) && !CANARY_ID_KEYS.contains(key), "{key}");
            assert!(ENVELOPE_FIELDS.contains(key) || !REDACT_KEYS.iter().any(|word| key.contains(word)), "{key}");
        }
    }

    // --- The rehearsal ------------------------------------------------------

    fn leaves(value: &Value, path: &str, out: &mut Vec<(String, String)>) {
        match value {
            Value::Object(map) => map.iter().for_each(|(key, child)| leaves(child, &if path.is_empty() { key.clone() } else { format!("{path}.{key}") }, out)),
            Value::Array(items) => items.iter().for_each(|child| leaves(child, path, out)),
            Value::Null => {}
            Value::String(text) => out.push((path.to_string(), text.clone())),
            other => out.push((path.to_string(), other.to_string())),
        }
    }

    /// Documents with a withheld value in every place one can stand. The
    /// values that are withheld contain `hush`.
    fn planted() -> Vec<Value> {
        let id = "abcdefghij0123456789klmno";
        let record = |sensor: &str, honeypot: Value| {
            let mut doc = json!({"@timestamp": "2026-01-01T00:00:00Z", "event": {"sensor": sensor}, "honeypot": honeypot});
            doc["honeypot"]["sensor"] = json!(sensor);
            doc
        };
        let mut docs = vec![
            record("cowrie", json!({"eventid": "cowrie.login.failed", "username": "amber", "password": "hush1", "canonical_pass": "hush1", "message": "login attempt [amber/hush1] failed"})),
            record("cowrie", json!({"eventid": "cowrie.login.success", "username": "a/b", "password": "x] hush2", "message": "login attempt [a/b/x] hush2] succeeded"})),
            record("cowrie", json!({"eventid": "cowrie.command.input", "command": "cat birch", "message": "CMD: cat birch"})),
            record("dionaea", json!({"credentials": {"username": "cedar", "password": "hush3"}, "data": {"from": {"uri": {"password": "hush4", "user": "dahlia"}}}})),
            record("beelzebub", json!({"event": {"User": "elder", "Password": "hush5", "Headers": {"X-Any": ["fern"], "Password": ["hush6"]}}})),
            record("tanner", json!({"post_data": {"login": "gorse", "password": "hush7", "user_pwd": "hush8"}})),
            record("another", json!({"creds": ["hazel / hush9"], "nested": [{"kind": "password", "value": "hush10"}, {"kind": "ip", "value": "iris"}],
                "kinds": {"credential": ["hush11"], "domain": ["juniper"]}, "note": "seen login attempt [kale/hush12] failed"})),
            record("canarytokens", json!({"token": id, "token_type": "web", "manage_url": format!("https://c.test/manage?token={id}&auth=hush13"),
                "memo": "larch", "path": format!("/maple/{id}/i.gif"), "headers": {"Host": format!("{}.c.test", id.to_uppercase())}})),
            record("http-honeypot", json!({"username": "nettle", "password": "hush14", "path": "/oak", "headers": {"Cookie": "hush15", "Accept": "poplar"},
                "form": {"session_id": "hush16", "comment": "quince"}, "body": "user=nettle&password=hush17"})),
        ];
        for body in [
            "user=rowan&password=[redacted]&next=%2F", "user=rowan&%70assword=hush18", "csrf_token\"[redacted]&:hush19", "%70asswordspin \"hush20\"", "compass=sorrel",
            "{\"p\\u0061ssword\":\"hush27\"}", "x\\npassword=hush28", "user\\u003dbob\\u0026password\\u003dhush29",
            "pass\r\n\r\nhush21", "{\"token\":\"hush22\"}", "spin> [redacted]thyme", "%26compass=umber", "token\\\"[redacted]\nviolet", "password%3D%22hush23",
        ] {
            docs.push(record("http-honeypot", json!({"credential_status": "extracted", "auth_type": "form", "body": body})));
        }
        let mut other = record("zeek", json!({"uid": "willow"}));
        other["zeek"] = json!({"password": "hush24", "uri": "/yarrow"});
        other["user"] = json!({"password": "hush25", "name": "yew"});
        docs.push(other);
        let many: serde_json::Map<String, Value> = (0..150).map(|n| (format!("k{n}"), json!(format!("value{n:03}")))).collect();
        docs.push(record("another", json!({"many": many, "password": "hush26"})));
        docs
    }

    /// Runs over a real Elasticsearch: every value of every planted document
    /// is searched as a viewer, and is found exactly where the code that
    /// answers a viewer shows it. Needs an empty cluster of its own:
    /// `docs/BACKEND-TRUST-BOUNDARY.md` has the two commands.
    #[tokio::test]
    #[ignore = "needs a disposable Elasticsearch in VIEWER_SEARCH_TEST_ES"]
    async fn a_value_is_found_exactly_where_a_viewer_reads_it() {
        const INDEX: &str = "honeypot-v2-rehearsal";
        let base = std::env::var("VIEWER_SEARCH_TEST_ES").expect("VIEWER_SEARCH_TEST_ES");
        let http = reqwest::Client::new();
        let send = |method: reqwest::Method, path: String, body: Value| {
            let request = http.request(method, format!("{base}{path}"));
            let request = if body.is_null() { request } else { request.json(&body) };
            async move { request.send().await.unwrap().json::<Value>().await.unwrap() }
        };
        send(reqwest::Method::DELETE, format!("/{INDEX}"), Value::Null).await;
        let mut properties = json!({});
        for (name, kind) in mapped() {
            let path = format!("/{}", name.replace('.', "/properties/"));
            let mut at = &mut properties;
            for part in path.split('/').skip(1) {
                at = &mut at[part];
            }
            *at = json!({"type": kind});
        }
        let created = send(reqwest::Method::PUT, format!("/{INDEX}"), json!({"mappings": {"dynamic": false, "properties": properties}})).await;
        assert_eq!(created["acknowledged"], true, "{created}");
        let docs = planted();
        for (n, doc) in docs.iter().enumerate() {
            let stored = send(reqwest::Method::PUT, format!("/{INDEX}/_doc/{n}?refresh=true"), doc.clone()).await;
            assert_eq!(stored["result"], "created", "{stored}");
        }

        let fields = events();
        let in_record = |path: &str| fields.root_of(path).is_some();
        let quoted = |text: &str| format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""));
        let mut wrong = Vec::new();
        let (mut found, mut withheld) = (0, 0);
        for (n, doc) in docs.iter().enumerate() {
            let sensor = doc["event"]["sensor"].as_str().unwrap();
            let mut seen = crate::secrets_boundary::scrub_source(sensor, doc).unwrap_or_else(|| doc.clone());
            crate::credential_view::strip_secrets(&mut seen);
            assert!(!seen.to_string().contains("hush"), "the planted values are withheld: {seen}");
            let (mut stored, mut shown) = (Vec::new(), Vec::new());
            leaves(doc, "", &mut stored);
            leaves(&seen, "", &mut shown);
            for (path, value) in stored.iter().filter(|(path, _)| in_record(path)) {
                let kept = shown.iter().any(|item| item.1 == *value && stored.contains(item));
                let mut texts = vec![(quoted(value), kept), (format!("honeypot:{}", quoted(value)), kept && path.starts_with("honeypot"))];
                if !is_hidden(path) && !path.contains('-') {
                    texts.push((format!("{path}:{}", quoted(value)), shown.contains(&(path.clone(), value.clone()))));
                }
                if let Some(at) = value.find("hush") {
                    let hidden: String = value[at..].chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
                    for form in ["X", "\"X\"", "\"X\"~2", "X^2"] {
                        let text = form.replace('X', &hidden);
                        for field in ["", "honeypot:", "honeypot.command:", "honeypot.username:", "honeypot.message:", "zeek.uri:", "honeypot.absent:"] {
                            texts.push((format!("{field}{text}"), false));
                        }
                    }
                }
                for (text, wanted) in texts {
                    let clause = match viewer_clause(&text, EVENTS, &fields) {
                        Ok(clause) => clause,
                        Err(refusal) => panic!("{text}: {refusal:?}"),
                    };
                    let mut body = json!({"size": 0, "query": {"bool": {"filter": [{"ids": {"values": [n.to_string()]}}, clause]}}});
                    settle(&mut body).unwrap();
                    define(&mut body);
                    let answer = send(reqwest::Method::POST, format!("/{INDEX}/_search"), body).await;
                    let got = answer["hits"]["total"]["value"].as_u64().unwrap_or_else(|| panic!("{text}: {answer}")) == 1;
                    if got { found += 1 } else { withheld += 1 }
                    if got != wanted {
                        wrong.push(format!("{sensor} {text}: found {got}, shown {wanted}"));
                    }
                }
            }
        }
        // Changed values are found by what is left of them.
        // Of a canarytoken firing nothing but its time and source is read.
        for (text, wanted) in [("\"login attempt [amber/[redacted]] failed\"", 1), ("honeypot.command:\"cat birch\"", 1), ("zeek.uri:\"/yarrow\"", 1), ("honeypot.username:amber", 1),
            ("honeypot.many.k149:value149", 1), ("honeypot.many.k148:value149", 0), ("value149", 1), ("larch", 0), ("_exists_:honeypot.memo", 0), ("_exists_:honeypot.command", 1),
            ("@timestamp:[2026-01-01 TO 2026-01-02]", docs.len()), ("@timestamp:>2026-01-02", 0)] {
            let mut body = json!({"query": viewer_clause(text, EVENTS, &fields).unwrap()});
            settle(&mut body).unwrap();
            define(&mut body);
            let answer = send(reqwest::Method::POST, format!("/{INDEX}/_search"), body).await;
            if answer["hits"]["total"]["value"] != wanted {
                wrong.push(format!("{text}: {} instead of {wanted}", answer["hits"]["total"]["value"]));
            }
        }
        assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
        assert!(found > 150 && withheld > 60, "found {found}, withheld {withheld}");
    }
}
