//! A viewer reads nothing that names a canarytoken: not its id, and not a name
//! under the zone that exists only for DNS tokens. The firing's own document is
//! handled in `credential_view`; this module covers every other source an id or
//! address can reach the indices through (the reverse proxy's log, the network
//! sensors, DNS, command lines, payload text, recordings).
//!
//! The values come from the backend's own records: the minted tokens and the
//! tokens that have fired. They are used on the way out, where
//! [`Hidden::blank_value`] and [`Hidden::blank_bytes`] replace them in a
//! viewer's answer (`credential_view::redact_response`). A search does not
//! need them: a viewer's matches whole words and values only
//! (`viewer_search`), so what it finds says nothing about a part of a name.
//!
//! An id is recognised by any [`SHARED`] of its letters in a row, and the whole
//! run of letters and digits around them goes, so neither a cut nor letters
//! written next to it leave a part of it to read.
//!
//! A run the request itself carries is left as it is: whether the answer
//! blanks it would otherwise say whether it is a token's id.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::Range;
use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{ensure, Context};
use regex::bytes::Regex;
use serde_json::{json, Map, Value};

use crate::credential_view::CANARY_ID_MIN_LEN;
use crate::secrets_boundary::REDACT_MARKER;
use crate::viewer_search::Places;
use crate::AppState;

/// How long the ids read from the firings are used before they are read again.
/// The minted tokens are read for every request.
const FRESH: Duration = Duration::from_secs(60);

/// The most records one read takes. More of either kind is an error, so none
/// is left out without saying so.
const MOST_RECORDS: usize = 10_000;

/// How many letters and digits in a row a text has to share with an id to name
/// it. Nobody meets twelve by chance or by trying.
const SHARED: usize = 12;

/// The shortest run of base64 or hexadecimal digits that can hold [`SHARED`]
/// bytes of an id.
const CODED: usize = 16;

/// The bytes a dump of a sample shows at most: one of that length is cut.
pub const DUMPED: usize = 512;

/// The longest that the start of an id, too short to be recognised, gets when
/// it is written in two codes.
const STARTED: usize = 96;

/// How long the records are waited for before the known values are used.
const PATIENCE: Duration = Duration::from_secs(3);

/// What a viewer's answers leave out.
#[derive(Default)]
pub struct Hidden {
    /// Every [`SHARED`] letters in a row of every id, as numbers ([`digit`]).
    shared: HashSet<u64>,
    /// The zones of the DNS tokens, in any case.
    zones: Option<Regex>,
}

/// A letter or digit, in any case, as a digit of base 36.
fn digit(byte: u8) -> Option<u64> {
    match byte {
        b'0'..=b'9' => Some(u64::from(byte - b'0')),
        b'a'..=b'z' => Some(u64::from(byte - b'a') + 10),
        b'A'..=b'Z' => Some(u64::from(byte - b'A') + 10),
        _ => None,
    }
}

/// The numbers of every [`SHARED`] letters in a row of `run`. One of them fits
/// (36^12 < 2^64).
fn windows(run: &[u8]) -> impl Iterator<Item = u64> + '_ {
    const TOP: u64 = 36u64.pow(SHARED as u32 - 1);
    let mut number = 0;
    run.iter().enumerate().filter_map(move |(at, byte)| {
        number = number % TOP * 36 + digit(*byte).unwrap_or(0);
        (at + 1 >= SHARED).then_some(number)
    })
}

/// The runs of bytes that `member` is true of, at least `least` long.
fn runs(text: &[u8], least: usize, member: impl Fn(u8) -> bool) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut from = 0;
    while from < text.len() {
        let length = text[from..].iter().take_while(|byte| member(**byte)).count();
        if length >= least {
            out.push(from..from + length);
        }
        from += length + 1;
    }
    out
}

fn label(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

fn is_coded(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'-' | b'_')
}

fn is_line_end(byte: u8) -> bool {
    matches!(byte, b'\r' | b'\n')
}

/// `run` without the line ends around it, and its bytes without any.
fn without_line_ends(text: &[u8], run: Range<usize>) -> (Range<usize>, Vec<u8>) {
    let all = &text[run.clone()];
    let around = |bytes: &mut dyn Iterator<Item = &u8>| bytes.take_while(|byte| is_line_end(**byte)).count();
    let (before, after) = (around(&mut all.iter()), around(&mut all.iter().rev()));
    let digits: Vec<u8> = all.iter().copied().filter(|byte| !is_line_end(*byte)).collect();
    if digits.is_empty() { (run.start..run.start, digits) } else { (run.start + before..run.end - after, digits) }
}

/// `run`, digits of base64, as the bytes it holds when read from its first
/// digit on. What does not fill a byte at the end is left out.
fn from_base64(run: &[u8]) -> Vec<u8> {
    let value = |byte: u8| match byte {
        b'A'..=b'Z' => u32::from(byte - b'A'),
        b'a'..=b'z' => u32::from(byte - b'a') + 26,
        b'0'..=b'9' => u32::from(byte - b'0') + 52,
        b'+' | b'-' => 62,
        _ => 63,
    };
    let mut out = Vec::with_capacity(run.len() * 3 / 4);
    for four in run.chunks(4) {
        let bits = four.iter().fold(0, |bits, byte| bits << 6 | value(*byte)) << (6 * (4 - four.len()));
        out.extend_from_slice(&bits.to_be_bytes()[1..four.len().max(1)]);
    }
    out
}

fn from_hex(run: &[u8]) -> Vec<u8> {
    run.as_chunks::<2>().0.iter().map(|two| (digit(two[0]).unwrap_or(0) * 16 + digit(two[1]).unwrap_or(0)) as u8).collect()
}

impl Hidden {
    pub fn new(ids: BTreeSet<String>, zones: BTreeSet<String>) -> Hidden {
        let parts: Vec<String> = zones.iter().map(|zone| regex::escape(zone)).collect();
        let zones = (!parts.is_empty()).then(|| {
            regex::bytes::RegexBuilder::new(&parts.join("|"))
                .case_insensitive(true)
                .unicode(false)
                .size_limit(64 << 20)
                .build()
                .expect("a pattern of escaped names")
        });
        Hidden { shared: ids.iter().flat_map(|id| windows(id.as_bytes()).collect::<Vec<_>>()).collect(), zones }
    }

    fn holds_nothing(&self) -> bool {
        self.shared.is_empty() && self.zones.is_none()
    }

    /// Where `text` names a token: the run of letters and digits an id stands
    /// in with the labels around it (a whole host name goes), a zone with the
    /// labels in front of it, and a run of base64 or hexadecimal digits that
    /// holds either. `depth` is how many codes are looked through. In order,
    /// none inside another.
    fn named(&self, text: &[u8], depth: usize) -> Vec<Range<usize>> {
        if self.holds_nothing() {
            return Vec::new();
        }
        let mut found = if text.contains(&0) { self.spaced(text) } else { self.written(text) };
        if depth > 0 {
            // A long coded text is often broken into lines.
            for run in runs(text, CODED, |byte| is_coded(byte) || is_line_end(byte)) {
                let (run, digits) = without_line_ends(text, run);
                if (0..4).any(|skipped| !self.named(&from_base64(&digits[skipped..]), depth - 1).is_empty()) {
                    found.push(run);
                }
            }
            for run in runs(text, 2 * SHARED, |byte| byte.is_ascii_hexdigit() || is_line_end(byte)) {
                let (run, digits) = without_line_ends(text, run);
                if (0..2).any(|skipped| !self.named(&from_hex(&digits[skipped..]), depth - 1).is_empty()) {
                    found.push(run);
                }
            }
        }
        found.sort_by_key(|range| range.start);
        let mut out: Vec<Range<usize>> = Vec::new();
        for range in found {
            match out.last_mut() {
                Some(last) if range.start < last.end => last.end = last.end.max(range.end),
                _ => out.push(range),
            }
        }
        out
    }

    /// [`Hidden::written`] for a text with zero bytes in it: letters of two
    /// bytes each (UTF-16) are read as the letters they are.
    fn spaced(&self, text: &[u8]) -> Vec<Range<usize>> {
        let kept: Vec<usize> = (0..text.len()).filter(|at| text[*at] != 0).collect();
        let letters: Vec<u8> = kept.iter().map(|at| text[*at]).collect();
        self.written(&letters).into_iter().map(|range| kept[range.start]..kept[range.end - 1] + 1).collect()
    }

    fn written(&self, text: &[u8]) -> Vec<Range<usize>> {
        let mut out: Vec<Range<usize>> = Vec::new();
        for run in runs(text, SHARED, |byte| byte.is_ascii_alphanumeric()) {
            let floor = out.last().map_or(0, |range| range.end);
            if run.start < floor || !self.is_shared(&text[run.clone()]) {
                continue;
            }
            let start = labels_before(text, run.start, floor);
            let mut end = run.end;
            while text.get(end) == Some(&b'.') && text.get(end + 1).copied().is_some_and(label) {
                end += 1;
                while text.get(end).copied().is_some_and(label) {
                    end += 1;
                }
            }
            out.push(start..end);
        }
        let mut floor = 0;
        for zone in self.zones.iter().flat_map(|zones| zones.find_iter(text)) {
            let start = labels_before(text, zone.start(), floor);
            floor = zone.end();
            // Not the zone alone, and not the start of a longer name.
            if start < zone.start() && !text.get(zone.end()).is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_') {
                out.push(start..zone.end());
            }
        }
        out
    }

    fn is_shared(&self, run: &[u8]) -> bool {
        windows(run).any(|window| self.shared.contains(&window))
    }

    /// Whether `text` names a token.
    pub fn mentioned(&self, text: &str) -> bool {
        !self.named(text.as_bytes(), 2).is_empty()
    }

    /// What of `text` is to be blanked: all that names a token, except what the
    /// request itself brought.
    fn unasked(&self, text: &[u8], asked: &Asked) -> Vec<Range<usize>> {
        let mut out = self.named(text, 2);
        out.retain(|range| {
            let name = &text[range.clone()];
            let mut ids = runs(name, SHARED, |byte| byte.is_ascii_alphanumeric()).into_iter().map(|run| &name[run]).filter(|run| self.is_shared(run)).peekable();
            let brought = asked.has(name) || (ids.peek().is_some() && ids.all(|id| asked.has(id)));
            !brought
        });
        out
    }

    fn blank_text(&self, text: &str, asked: &Asked) -> Option<String> {
        let mut out = String::new();
        let mut from = 0;
        for range in self.unasked(text.as_bytes(), asked) {
            // A match begins and ends with ASCII, so both ends are character
            // boundaries.
            out.push_str(&text[from..range.start]);
            out.push_str(REDACT_MARKER);
            from = range.end;
        }
        (from > 0).then(|| out + &text[from..])
    }

    /// The first bytes of a sample, for a place that writes them as digits:
    /// what they name is blanked, and where the sample may go on (`cut`) the
    /// last run of letters too, whatever it is. It may be the start of a name,
    /// and that cannot be told from the start alone.
    fn blank_head(&self, bytes: &mut [u8], cut: bool, asked: &Asked) {
        self.blank_bytes(bytes, asked);
        let mut last = usize::from(cut) * bytes.len();
        for at in (bytes.len().saturating_sub(STARTED)..last).rev() {
            let byte = bytes[at];
            // One zero alone stands between the letters of UTF-16.
            if !(is_coded(byte) || is_line_end(byte) || (byte == 0 && bytes.get(at + 1) != Some(&0))) {
                break;
            }
            last = at;
        }
        if cut {
            bytes[last..].iter_mut().filter(|byte| **byte != 0 && !is_line_end(**byte)).for_each(|byte| *byte = b'x');
        }
    }

    /// A stored dump (`00000000  71 6b ..  |qk..|`), read as the bytes it
    /// shows and changed in both columns. Nothing when `text` is not one.
    fn blank_dump(&self, text: &str, asked: &Asked) -> Option<String> {
        if !text.is_ascii() || !text.starts_with("00000000  ") {
            return None;
        }
        // Each byte with the places of its two digits and of its letter.
        let (mut bytes, mut places, mut start) = (Vec::new(), Vec::new(), 0);
        for line in text.split_inclusive('\n') {
            let letters = line.find('|')? + 1;
            let mut at = 8;
            while at < letters - 1 {
                if line.as_bytes()[at] == b' ' {
                    at += 1;
                    continue;
                }
                bytes.push(u8::from_str_radix(line.get(at..at + 2)?, 16).ok()?);
                places.push((start + at, start + letters + (places.len() % 16)));
                at += 2;
            }
            start += line.len();
        }
        let before = bytes.clone();
        self.blank_head(&mut bytes, before.len() >= DUMPED, asked);
        let mut out = text.as_bytes().to_vec();
        for ((byte, _), (digits, letter)) in bytes.iter().zip(&before).zip(places).filter(|((byte, before), _)| byte != before) {
            out.get_mut(digits..digits + 2)?.copy_from_slice(format!("{byte:02x}").as_bytes());
            *out.get_mut(letter)? = *byte;
        }
        String::from_utf8(out).ok()
    }

    /// Ghidra's first bytes of a memory block: `hexdump_preview` is
    /// `{hex, ascii}`, `size` the length of the block.
    fn blank_block(&self, block: &mut Map<String, Value>, asked: &Asked) {
        let size = block.get("size").and_then(Value::as_u64);
        let Some(dump) = block.get_mut("hexdump_preview") else { return };
        let Some(hex) = dump["hex"].as_str().filter(|hex| hex.len() % 2 == 0 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())) else { return };
        let mut bytes = from_hex(hex.as_bytes());
        let cut = size != Some(bytes.len() as u64);
        self.blank_head(&mut bytes, cut, asked);
        dump["hex"] = bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>().into();
        dump["ascii"] = bytes.iter().map(|byte| if (32..127).contains(byte) { *byte as char } else { '.' }).collect::<String>().into();
    }

    /// Blanks every string and key below `value`.
    pub fn blank_value(&self, value: &mut Value, asked: &Asked) {
        match value {
            Value::String(text) => {
                if let Some(clean) = self.blank_dump(text, asked) {
                    *text = clean;
                }
                if let Some(clean) = self.blank_text(text, asked) {
                    *text = clean;
                }
            }
            Value::Array(items) => items.iter_mut().for_each(|item| self.blank_value(item, asked)),
            Value::Object(map) => {
                self.blank_block(map, asked);
                let named: Vec<(String, String)> = map.keys().filter_map(|key| Some((key.clone(), self.blank_text(key, asked)?))).collect();
                // Two keys may be the same once blanked: the second and later
                // ones are numbered, so no count is lost.
                let mut taken: HashMap<String, usize> = HashMap::new();
                for (key, clean) in named {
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
                map.values_mut().for_each(|inner| self.blank_value(inner, asked));
            }
            _ => {}
        }
    }

    /// Overwrites matches in a body that is not JSON (a download, a CSV)
    /// without changing its length, so offsets and line structure stay. Says
    /// whether it found any.
    pub fn blank_bytes(&self, body: &mut [u8], asked: &Asked) -> bool {
        let found = self.unasked(body, asked);
        for range in &found {
            body[range.clone()].iter_mut().filter(|byte| **byte != 0 && !is_line_end(**byte)).for_each(|byte| *byte = b'x');
        }
        !found.is_empty()
    }
}

/// Where the labels that lead up to `start` begin, not before `floor`.
fn labels_before(text: &[u8], mut start: usize, floor: usize) -> usize {
    while start >= floor + 2 && text[start - 1] == b'.' && label(text[start - 2]) {
        start -= 1;
        while start > floor && label(text[start - 1]) {
            start -= 1;
        }
    }
    start
}

/// The names a request carries: its path and query, percent-decoded, cut into
/// host names, words and coded runs, in lower case.
#[derive(Debug, Default)]
pub struct Asked(HashSet<Vec<u8>>);

impl Asked {
    pub fn new(request: &str) -> Asked {
        let text = request.to_ascii_lowercase().into_bytes();
        let mut names = HashSet::new();
        let kinds: [fn(u8) -> bool; 3] =
            [|byte| byte.is_ascii_alphanumeric(), |byte| label(byte) || byte == b'.', is_coded];
        for kind in kinds {
            names.extend(runs(&text, 1, kind).into_iter().map(|run| text[run].to_vec()));
        }
        Asked(names)
    }

    /// Whether `name`, whole, came with the request.
    fn has(&self, name: &[u8]) -> bool {
        self.0.contains(&name.to_ascii_lowercase())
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
    /// When the newest read ended, if it failed.
    failed_at: Option<Instant>,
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
/// answered. No request waits longer than [`PATIENCE`]: the wait for a read
/// under way counts, and one that failed is not tried again for those who
/// waited for it.
pub async fn current(state: &AppState) -> anyhow::Result<Arc<Hidden>> {
    let arrived = Instant::now();
    let slot = slot(state.es.cluster());
    let mut known = slot.lock().await;
    if known.read_from.is_none_or(|from| from < arrived) && known.failed_at.is_none_or(|at| at < arrived) {
        known.read_from = Some(Instant::now());
        let failed = match tokio::time::timeout(PATIENCE.saturating_sub(arrived.elapsed()), known.read(state)).await {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(format!("{error:#}")),
            Err(_) => Some("not read in time".to_string()),
        };
        known.failed_at = failed.as_ref().map(|_| Instant::now());
        if let Some(error) = failed {
            tracing::warn!(error, "the canarytoken records could not be read");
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
    pub asked: Arc<Asked>,
    /// Whose request it is; empty for a machine's.
    pub account: Arc<str>,
    /// Why a search of this request was not answered, in words for its reader.
    pub reason: Arc<OnceLock<&'static str>>,
}

/// Says why a search of this request is not answered (`credential_view`
/// sends it instead of the general text).
pub fn explain(reason: &'static str) {
    if let Some(own) = request() {
        own.reason.get_or_init(|| reason);
    }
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

/// A text up to this many bytes is read where the request is answered: a few
/// milliseconds at most.
const READ_AT_ONCE: usize = 32 << 10;

static READERS: LazyLock<Places> = LazyLock::new(|| Places::new(2));

/// The most bytes of long answers an account has in this process at a time,
/// waiting or being read; one answer is taken whatever its length.
const HELD_MOST: usize = 32 << 20;
const TOO_MANY: &str = "too many long answers are being prepared; try again in a moment";

static HELD: LazyLock<Mutex<HashMap<Arc<str>, usize>>> = LazyLock::new(Default::default);

/// Bytes an account has in this process until this is dropped.
struct Held(Arc<str>, usize);

impl Held {
    fn take(account: &Arc<str>, bytes: usize) -> Option<Held> {
        let mut held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
        let before = held.get(account).copied().unwrap_or(0);
        if before > 0 && before + bytes > HELD_MOST {
            return None;
        }
        held.insert(account.clone(), before + bytes);
        Some(Held(account.clone(), bytes))
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(bytes) = held.get_mut(&self.0) {
            *bytes -= self.1;
        }
    }
}

/// Runs `work`, which reads `bytes` of an answer to a viewer. Coded text takes
/// a second for 8 MB, so a long answer is read outside the threads that answer
/// requests, two at once in a process and one for each account. The others wait,
/// or are refused when their account has too much waiting ([`HELD_MOST`]).
pub async fn aside<T: Send + 'static>(own: Option<&Request>, bytes: usize, work: impl FnOnce() -> T + Send + 'static) -> anyhow::Result<T> {
    if bytes <= READ_AT_ONCE {
        return Ok(work());
    }
    let account = own.map(|own| own.account.clone()).unwrap_or_default();
    let Some(held) = Held::take(&account, bytes) else {
        explain(TOO_MANY);
        anyhow::bail!(TOO_MANY)
    };
    let place = READERS.place(account).await?;
    let read = move || {
        // Kept until the work is done, also when nobody waits for it any more.
        let _kept = (place, held);
        work()
    };
    Ok(tokio::task::spawn_blocking(read).await?)
}

/// The first bytes of a sample as this request reads them, for a place that
/// writes them as digits.
pub fn head_now(bytes: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    let Some(own) = request() else { return bytes.into() };
    let mut clean = bytes.to_vec();
    own.hidden.blank_head(&mut clean, bytes.len() >= DUMPED, &own.asked);
    clean.into()
}

/// `text` as this request reads it, for a place that cuts it: blanked first,
/// so a cut leaves nothing to put together.
pub fn blank_now(text: &str) -> std::borrow::Cow<'_, str> {
    match request().and_then(|own| own.hidden.blank_text(text, &own.asked)) {
        Some(clean) => clean.into(),
        None => text.into(),
    }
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
        hidden().blank_value(&mut value, &Asked::new(asked));
        value
    }

    fn nothing() -> Asked {
        Asked::default()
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
        hidden.blank_value(&mut counts, &nothing());
        let mut found: Vec<u64> = counts.as_object().unwrap().values().filter_map(Value::as_u64).collect();
        found.sort_unstable();
        assert_eq!(found, [3, 5, 7], "{counts}");
    }

    /// Nothing but whole runs goes or stays: letters written next to an id, or
    /// next to a part of one, are no way to read the rest of it.
    #[test]
    fn the_whole_run_around_an_id_goes_however_much_of_it_stands_there() {
        for part in [ID, &ID[..12], &ID[13..], &ID[5..17]] {
            for (before, after) in [("", ""), ("abcde", ""), ("", "f0"), ("a", "b")] {
                assert_eq!(blanked(json!(format!("GET /x/{before}{part}{after}?a=1")), ""), json!("GET /x/[redacted]?a=1"), "{before} {part} {after}");
            }
        }
        // Fewer letters than that say nothing, and nobody meets twelve.
        for text in [&ID[..11], "exampletaken01234567", "e.x.a.m.p.l.e"] {
            assert_eq!(blanked(json!(text), ""), json!(text));
        }
    }

    #[test]
    fn an_id_is_read_through_the_codes_it_is_written_in() {
        use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
        use base64::Engine as _;
        let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let wide = |text: &str| text.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        for lead in ["", "a", "ab", "abc"] {
            let line = format!("{lead} curl https://example.test/x/{ID}/a.gif");
            for coded in [
                STANDARD.encode(&line), STANDARD_NO_PAD.encode(&line), URL_SAFE_NO_PAD.encode(&line), STANDARD.encode(wide(&line)), hex(line.as_bytes()),
                hex(line.as_bytes()).to_uppercase(), STANDARD.encode(STANDARD.encode(&line)), STANDARD.encode(format!("{lead} ping abc.{ZONE}")),
            ] {
                let sign = if coded.ends_with('=') { coded.trim_start_matches(|c| c != '=') } else { "" };
                assert_eq!(blanked(json!({"input": format!("echo {coded} | sh")}), ""), json!({"input": format!("echo [redacted]{sign} | sh")}), "{coded}");
                let broken = coded.as_bytes().chunks(20).map(|line| String::from_utf8_lossy(line)).collect::<Vec<_>>().join("\r\n");
                assert!(hidden().mentioned(&broken), "{broken}");
            }
            let spaced: String = line.chars().flat_map(|c| [c, '\0']).collect();
            assert!(blanked(json!(spaced.clone()), "").as_str().unwrap().replace('\0', "").ends_with("/x/[redacted]/a.gif"), "{spaced:?}");
        }
        // Any other coded text stays.
        for text in [STANDARD.encode("a plain sentence, long enough"), hex(b"a plain sentence, long enough"), "not base64 {}".into()] {
            assert_eq!(blanked(json!({"body_b64": text}), ""), json!({"body_b64": text}));
        }
    }

    /// A place that cuts a text reads it before the cut: what is left of an id
    /// after one could no longer be recognised.
    #[tokio::test]
    async fn a_text_is_read_before_it_is_cut() {
        let payload = |lead: usize| {
            let value = format!("{}/x/{ID}/a.gif {}", "#".repeat(lead), "#".repeat(1200));
            json!([{"_source": {"event": {"sensor": "tanner"}, "honeypot": {"method": "GET", "path": "/", "response_msg": {"response": {"message": {"detection": {"payload": {"value": value}}}}}}}}])
        };
        let own = Request { hidden: std::sync::Arc::new(hidden()), asked: std::sync::Arc::new(nothing()), account: "viewer".into(), reason: Default::default() };
        scope(own, async {
            for lead in 960..1000 {
                let shown = crate::sensors::tanner_payloads(payload(lead).as_array().unwrap());
                let kept = shown[0].strip_suffix("(...)").and_then(|text| text.trim_start_matches('#').strip_prefix("/x/")).unwrap_or("");
                assert!(shown[0].len() == 1005 && "[redacted]/a.gif ".starts_with(kept.trim_end_matches('#')), "{lead}: {kept}");
            }
            let cuts: [&dyn Fn(&str) -> String; 3] = [
                &crate::payload_static::shown_string, &crate::attacker_identity::truncate_revdeck_answer,
                &|text| crate::detail::cape_config_map(&json!([{"family": {"url": text}}])).to_string(),
            ];
            for (which, cut) in cuts.iter().enumerate() {
                for lead in (0..520).step_by(3) {
                    let shown = cut(&format!("{}/x/{ID}/a.gif {}", "#".repeat(lead), "#".repeat(600)));
                    let kept = shown.split_once("/x/").map_or("", |(_, kept)| kept);
                    assert!(!kept.starts_with(&ID[..1]), "{which} {lead}: {kept}");
                }
            }
        })
        .await;
    }

    /// Two samples that differ in an id only are the same dump to a viewer,
    /// wherever the id stands, whatever it is written in and wherever the
    /// sample is cut.
    #[test]
    fn a_dump_does_not_tell_an_id() {
        use base64::Engine as _;
        const OTHER: &str = "zq81wmx73vkd05tyhb29cgfne";
        let own = Hidden::new([ID.to_string(), OTHER.to_string()].into(), [ZONE.to_string()].into());
        let base64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes).into_bytes();
        let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        type Code<'a> = &'a dyn Fn(&[u8]) -> Vec<u8>;
        let codes: [Code; 6] = [
            &|text| text.to_vec(), &|text| base64(text), &|text| hex(text).into_bytes(), &|text| text.iter().flat_map(|byte| [*byte, 0]).collect(), &|text| base64(&base64(text)), &|text| hex(hex(text).as_bytes()).into_bytes(),
        ];
        for (code, lead) in codes.iter().flat_map(|code| (0..=DUMPED).map(move |lead| (code, lead))) {
            let shown = |id: &str| {
                let mut sample = vec![b'#'; lead];
                sample.extend(code(format!("wget http://fleet.test/x/{id}/a.gif").as_bytes()));
                sample.extend([b'#'; DUMPED]);
                let head = &sample[..DUMPED];
                let mut lists = json!({"Preview": crate::payload_inventory::hex_dump(head), "lines": crate::payload_detail::hexdump(head).join("\n"),
                    "memory": [{"size": 9000, "hexdump_preview": {"hex": hex(head), "ascii": String::from_utf8_lossy(head)}}]});
                own.blank_value(&mut lists, &nothing());
                let mut bytes = head.to_vec();
                own.blank_head(&mut bytes, true, &nothing());
                assert_eq!(lists["Preview"], json!(crate::payload_inventory::hex_dump(&bytes)));
                assert_eq!(lists["memory"][0]["hexdump_preview"]["hex"], json!(hex(&bytes)));
                (lists, bytes)
            };
            assert_eq!(shown(ID), shown(OTHER), "{lead}");
        }
    }

    #[test]
    fn a_dump_that_names_nothing_stays() {
        let whole = crate::payload_inventory::hex_dump(b"#!/bin/sh\necho plain | sh\n\x00\xff|");
        let cut = [&b"\x7fELF"[..], &[b' '; 500], b"  end 12"].concat();
        let block = json!({"size": 4, "hexdump_preview": {"hex": "7f454c46", "ascii": ".ELF"}});
        for value in [json!({"Preview": whole}), block, json!("00000000  not a dump"), json!("00000000  7g  |.|"), json!("00000000  71 6b"), json!("00000000  71 6b |q")] {
            assert_eq!(blanked(value.clone(), ""), value);
        }
        // Only the last run of one that goes on is left out.
        let shown = blanked(json!(crate::payload_inventory::hex_dump(&cut)), "");
        assert_eq!(shown, json!(crate::payload_inventory::hex_dump(&[&cut[..510], b"xx"].concat())));
    }

    #[test]
    fn what_the_request_brought_is_not_blanked() {
        let value = json!({"path": format!("/x/{ID}"), "host": format!("{ID}.example.test"), "name": format!("abc.{ZONE}")});
        assert_eq!(blanked(value.clone(), &format!("/api/v1/events?q={ID} abc.{ZONE}")), value);
        // A part of an id is not the id: it stays as it was sent, and the
        // whole one goes.
        for part in [&ID[..20], &ID[..12], &ID[3..20]] {
            let answer = blanked(json!({"query": part, "url": format!("/history?q={part}"), "path": format!("/x/{ID}")}), &format!("/api/v1/search?q={part}"));
            assert_eq!(answer, json!({"query": part, "url": format!("/history?q={part}"), "path": "/x/[redacted]"}));
        }
        // Nor is the zone a name under it.
        assert_eq!(blanked(json!(format!("abc.{ZONE}")), &format!("q={ZONE}")), json!("[redacted]"));
    }

    #[test]
    fn a_download_keeps_its_length_and_its_lines() {
        let mut body = format!("a,/x/{ID},b\n").into_bytes();
        let before = body.len();
        assert!(hidden().blank_bytes(&mut body, &nothing()));
        assert_eq!(body.len(), before);
        assert_eq!(body, format!("a,/x/{},b\n", "x".repeat(ID.len())).into_bytes());
    }

    /// Texts that name a token many times, or nearly do, cost what their length
    /// costs.
    #[test]
    fn blanking_time_grows_with_the_text() {
        for text in [vec![ID; 40_000].join("-"), vec![ID; 40_000].join("."), vec![ZONE; 40_000].join("."), "a.".repeat(500_000), "A1b/".repeat(250_000)] {
            let started = Instant::now();
            hidden().blank_value(&mut json!(text), &nothing());
            assert!(started.elapsed() < Duration::from_secs(10), "{}: {:?}", &text[..30], started.elapsed());
        }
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

    /// On one thread: whoever waits for a long answer to be read does not keep
    /// the thread, and an account reads one long answer at a time.
    #[tokio::test]
    async fn long_answers_are_read_aside() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let (running, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let read = |account: &str| {
            let own = Request { hidden: hidden().into(), asked: Default::default(), account: account.into(), reason: Default::default() };
            let (running, most) = (running.clone(), most.clone());
            async move {
                let work = move || {
                    most.fetch_max(running.fetch_add(1, SeqCst) + 1, SeqCst);
                    std::thread::sleep(Duration::from_millis(200));
                    running.fetch_sub(1, SeqCst);
                    std::thread::current().id()
                };
                aside(Some(&own), READ_AT_ONCE + 1, work).await.expect("read")
            }
        };
        let ticks = async {
            let mut longest = Duration::ZERO;
            for _ in 0..40 {
                let began = Instant::now();
                tokio::time::sleep(Duration::from_millis(5)).await;
                longest = longest.max(began.elapsed());
            }
            longest
        };
        let (threads, longest) = tokio::join!(futures::future::join_all(["one", "one", "one"].map(read)), ticks);
        assert!(threads.iter().all(|thread| *thread != std::thread::current().id()));
        assert!(longest < Duration::from_millis(150), "the thread was kept for {longest:?}");
        assert_eq!(most.load(SeqCst), 1);
        // What waits is bounded for each account, and free again afterwards.
        let long = |account: &str, bytes: usize| {
            let own = Request { hidden: hidden().into(), asked: Default::default(), account: account.into(), reason: Default::default() };
            async move { aside(Some(&own), bytes, || std::thread::sleep(Duration::from_millis(50))).await.is_ok() }
        };
        let both = tokio::join!(long("two", HELD_MOST + 1), long("two", READ_AT_ONCE + 1), long("three", HELD_MOST / 2), long("three", HELD_MOST / 2), long("three", READ_AT_ONCE + 1));
        assert_eq!(both, (true, false, true, true, false));
        assert!(long("two", READ_AT_ONCE + 1).await && long("three", HELD_MOST).await);
        assert_eq!(aside(None, 10, || std::thread::current().id()).await.expect("read"), std::thread::current().id());
    }
}
