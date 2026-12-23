//! The API's side of #3213's secret-handling rule.
//!
//! The two decoys this issue is about -- http-honeypot and
//! cisco-asa-honeypot -- now decide a request's credential status in the
//! sensor and never store the secret, and each carries its own tests
//! proving it. This module is the SECOND half of the same boundary, and it
//! exists for a reason the sensor-side tests cannot cover: Elasticsearch
//! keeps everything it was ever given.
//!
//! A fleet that has been running these decoys has documents in the index
//! from before the sensor fix, with the password in `password` and in an
//! unredacted `body`/`data`. Redacting at the sensor fixes tomorrow's
//! events; it does nothing at all for the events already stored, and those
//! are exactly the ones an analyst opens the event page for. So the read
//! path scrubs, and the sensor's own redaction is the first line rather
//! than the only one.
//!
//! ## Why one choke point
//!
//! The alternative is threading a guard through every read of
//! `honeypot.password` -- and there are a dozen of them across
//! event_detail.rs, session.rs, exports.rs, events.rs and event_page.rs,
//! plus the raw `record` passthrough that returns a whole `_source` and
//! would need its own argument. Each one added is a place the next
//! contributor does not think about. So the rule is applied to the document
//! once, on the way in, at the top of the function that is already deciding
//! what to render. A read site that forgets to think about this cannot leak,
//! because by the time it runs the field is gone.
//!
//! ## What is deliberately NOT scrubbed
//!
//! Only the two decoys. cowrie, tanner, multipot, beelzebub, mailoney,
//! wordpot and the rest still return their passwords, exactly as before,
//! and this is the remaining exposure #3213's PR body declares rather than
//! hides. Those sensors were out of scope for the issue, and quietly
//! changing ten sensors' API responses inside a fix for two would be a
//! much larger breaking change than the one this PR already documents.
//! `is_credential_bearing` is the single place that scoping lives, so
//! widening it later is a one-line change with a test already waiting.
//!
//! What IS preserved for those sensors, and for these two, is the account
//! identifier: a username is the analytic value (a spray is a spray of
//! accounts) and it is not a secret. Only the secret half is removed.
//!
//! One aggregate is named here rather than left for a reader to trip over,
//! because it is the obvious next question: attacker identity's `Entity`
//! persists a `"{user} / {pass}"` signal per IP into `attackers-v1`, and the
//! attackers page renders it. That signal is built from every sensor at once
//! and stored as one merged string, so there is no way to tell which sensor
//! contributed a given pair -- dropping the two decoys from it would mean
//! either deleting the feature's central output for all twenty-odd sensors or
//! inventing a join the data does not have. It is left alone for the same
//! reason cowrie is. What this change does do is stop feeding it: the two
//! decoys no longer write `password`, so `canonical_pass` is never promoted
//! for them again and the residual is historical documents only.

use serde_json::{Map, Value};

/// The sensors whose events carry credentials under the #3213 schema.
///
/// Matched on the sensor name as the ingest pipeline recorded it, which is
/// also what covers documents indexed before the schema existed -- the
/// historical ones carry a `password` field this fleet's own UI used to
/// read and render, and the sensor name is the only thing they have in
/// common with the fixed events.
pub const CREDENTIAL_SENSORS: &[&str] = &["http-honeypot", "cisco-asa-honeypot"];

/// The fields a scrubbed document's free-text bodies can live in.
///
/// `data` is the ASA's field (its posted logon form) and `body` is the
/// HTTP decoy's; `query` and `post_data` are the other two channels either
/// sensor can be reached on. They are all strings of attacker-controlled
/// bytes that may hold a credential, so they all get the same pass.
pub(crate) const BODY_FIELDS: &[&str] = &["body", "body_b64", "data", "query", "post_data"];

/// Header names whose entire value is a credential or a session token.
/// Matched case-insensitively as substrings, so X-Api-Key and
/// Proxy-Authorization are covered by the same list -- the same list the
/// sensors use, kept in step deliberately.
pub(crate) const SECRET_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "api-key",
    "apikey",
    "auth-token",
];

/// What replaces a credential-shaped value. The same literal the sensors
/// use, so a reader looking at a scrubbed body and a reader looking at a
/// freshly-captured one recognise the same marker.
pub const REDACT_MARKER: &str = "[redacted]";

/// Envelope fields the scrubber must leave alone, whatever their name
/// matches.
///
/// Every one of these is #3213 metadata whose NAME contains a substring the
/// redaction key list matches -- "credential" and "auth" both do -- so
/// without this list the scrubber overwrites the values of the very fields
/// that describe the redaction: "extracted" becomes "[redacted]", "simulated"
/// becomes "[redacted]", and the API's answer to "was there a credential, and
/// was the auth real" becomes silence. `username` is here for the other
/// reason: the account half is deliberately kept.
///
/// Honoured on the ENVELOPE ONLY, never inside attacker-controlled data, and
/// that restriction is the security property rather than a detail. Matching
/// the list at any depth would hand anyone a bypass: POST a form field called
/// `auth_type` and its value would walk straight through the pass. The depth
/// is therefore carried down the recursion rather than inferred.
pub(crate) const ENVELOPE_FIELDS: &[&str] = &[
    "credential_status",
    "credential_present",
    "credential_indicator_match",
    "credential_indicator",
    "auth_type",
    "auth_outcome",
    "decoy_session_present",
    "username",
];

/// Field names the scrubber replaces values under. Wider than the set that
/// sets `credential_status` on purpose: a false redaction costs one
/// scanner's junk parameter, while a missed one is the failure this whole
/// boundary exists to prevent. `csrf` and `cookie` are in it because they
/// are session secrets an attacker will replay, even though neither is a
/// login credential.
pub(crate) const REDACT_KEYS: &[&str] = &[
    "pass",
    "pwd",
    "secret",
    "token",
    "jwt",
    "auth",
    "credential",
    "session",
    "csrf",
    "xsrf",
    "otp",
    "pin",
    "cookie",
    "sig",
    "signature",
    "nonce",
    "api_key",
    "apikey",
    "api-key",
    "access_key",
    "secret_key",
    "private_key",
];

/// Reports whether a document is one of the decoys this boundary covers.
///
/// Two ways in, and both are needed. A document that declares
/// `credential_status` is on the new schema whatever its sensor field
/// says -- that catches a sensor added to the fleet later, and a document
/// whose sensor label has been rewritten in between. The sensor-name list
/// catches everything else, and specifically the historical documents from
/// before the field existed, which is the entire reason this module is not
/// redundant with the sensors' own redaction.
pub fn is_credential_bearing(sensor: &str, doc: &Value) -> bool {
    doc.get("credential_status").is_some()
        || CREDENTIAL_SENSORS.contains(&sensor)
        || doc["sensor"].as_str().is_some_and(|name| CREDENTIAL_SENSORS.contains(&name))
}

/// Whether a full document names a covered sensor in either of its sensor
/// fields (#3975, 947900809). The caller's sensor argument is read from
/// `event.sensor`; a document that only carries `honeypot.sensor` used to
/// fall through unscrubbed.
fn names_boundary_sensor(src: &Value) -> bool {
    [&src["event"]["sensor"], &src["honeypot"]["sensor"]]
        .into_iter()
        .any(|name| name.as_str().is_some_and(|n| CREDENTIAL_SENSORS.contains(&n)))
}

/// Returns a scrubbed copy of one `honeypot.*` document, or `None` when
/// the sensor is out of scope.
///
/// `None` rather than an unchanged copy is deliberate: an out-of-scope
/// sensor's events are by far the common case in this service, and
/// cloning every one of them to hand back the same bytes would be a
/// measurable cost on the hottest read paths for no benefit. Callers write
/// `let hp = scrub_event(sensor, hp).as_ref().unwrap_or(hp);` and get the
/// borrow checker to do the rest.
pub fn scrub_event(sensor: &str, doc: &Value) -> Option<Value> {
    let viewer = crate::credential_view::accounts_only();
    if !is_credential_bearing(sensor, doc) {
        if !viewer {
            return None;
        }
        // #3976: a viewer gets no sensor's passwords, only the account.
        let mut out = doc.clone();
        crate::credential_view::strip_secrets(&mut out);
        return Some(out);
    }
    let mut out = doc.clone();
    scrub_in_place(&mut out);
    if viewer {
        crate::credential_view::strip_secrets(&mut out);
    }
    Some(out)
}

/// Removes every secret from a document that has already been accepted as
/// credential-bearing, in place.
///
/// The `password` field goes rather than being blanked: an always-empty
/// field is still a field a consumer can be told to read, and #3213's
/// acceptance criteria are about what the API returns, not about what it
/// declines to fill in. Everything else is redacted rather than dropped,
/// because a body with the credential values replaced is still a payload an
/// analyst can classify, and a body removed is a blind spot.
fn scrub_in_place(doc: &mut Value) {
    let Some(map) = doc.as_object_mut() else {
        return;
    };
    map.remove("password");

    if let Some(Value::Object(headers)) = map.get_mut("headers") {
        for (name, value) in headers.iter_mut() {
            // Only the headers that ARE a credential, and only by value.
            // The name survives so "did this request attempt to
            // authenticate at all" stays answerable, and every other
            // header survives untouched -- blanking the whole map would
            // be a far larger regression than the leak it prevents.
            if !is_secret_header(name) {
                continue;
            }
            if let Value::String(text) = value {
                *text = REDACT_MARKER.to_string();
            }
        }
    }
    // Body-bearing fields are handled by the walk, at any depth: the ASA's
    // posted form and the HTTP decoy's body are also reachable through a
    // nested object in some historical documents, so the same pass runs
    // over anything nested under one of them rather than assuming a flat
    // string. Depth 0 is the envelope.
    scrub_nested(map, 0);
}

/// Scrubs one free-text body value: plain text through `redact_values`, and
/// the base64 evidence head (`body_b64`, #3975) by decoding, redacting and
/// re-encoding. A value that does not decode is replaced whole, because a
/// head that cannot be read cannot be shown to be clean.
fn scrub_body_text(key: &str, text: &str) -> String {
    if !key.eq_ignore_ascii_case("body_b64") {
        return redact_values(text);
    }
    use base64::Engine as _;
    let engine = base64::engine::general_purpose::STANDARD;
    let Ok(decoded) = engine.decode(text) else {
        return REDACT_MARKER.to_string();
    };
    let plain = String::from_utf8_lossy(&decoded);
    let redacted = redact_values(&plain);
    if redacted == plain {
        // Nothing to remove: keep the stored encoding byte-for-byte, so the
        // evidence hash and the head stay what the sensor wrote.
        return text.to_string();
    }
    engine.encode(redacted.as_bytes())
}

/// Whether a header's entire value is a credential or a session token.
/// Substring match, so X-Api-Key and Proxy-Authorization are covered by
/// the same list.
fn is_secret_header(name: &str) -> bool {
    let lower = name.to_lowercase();
    SECRET_HEADERS.iter().any(|s| lower.contains(s))
}

/// Recurses through a document replacing credential-shaped values and
/// scrubbing body-bearing fields, for documents whose body is not a flat
/// string.
///
/// `depth` is 0 on the event envelope and grows with the recursion, and it
/// is the only thing standing between `ENVELOPE_FIELDS` and being a bypass --
/// see that constant's note.
///
/// A sensitive key replaces its whole value, whatever the value's type
/// (#3975: an object or a number under `credentials` or `pin` was returned
/// as it was). Null is left alone: it carries no value to remove.
fn scrub_nested(node: &mut Map<String, Value>, depth: usize) {
    for (key, child) in node.iter_mut() {
        if depth == 0 && ENVELOPE_FIELDS.contains(&key.as_str()) {
            continue;
        }
        if REDACT_KEYS.iter().any(|k| key.to_lowercase().contains(k)) {
            if !child.is_null() {
                *child = Value::String(REDACT_MARKER.to_string());
            }
            continue;
        }
        if let Value::String(text) = child {
            if BODY_FIELDS.iter().any(|f| key.eq_ignore_ascii_case(f)) {
                *text = scrub_body_text(key, text);
            }
            continue;
        }
        scrub_children(child, depth + 1);
    }
}

fn scrub_children(value: &mut Value, depth: usize) {
    match value {
        Value::Object(obj) => scrub_nested(obj, depth),
        Value::Array(items) => {
            for item in items.iter_mut() {
                scrub_children(item, depth);
            }
        }
        _ => {}
    }
}

/// Replaces the value of every credential-shaped field in a free-text
/// body, query string, or data payload.
///
/// A value scrubber rather than a parser, and the same shape as the Go
/// sensors' `redactOpaque`: find a field name, look at the separator that
/// follows it, and replace the value that belongs to that separator's own
/// structural delimiter. Stopping at the first space would leave the tail
/// of "correct horse battery staple" behind, and a password is exactly
/// where someone puts a space.
///
/// It over-redacts on purpose. A field called "monkey" loses its value; a
/// prose body that mentions "password" may lose the rest of its line.
///
/// Offset rule (#3975): every index in this function is a byte offset into
/// `raw` itself. Nothing is measured on a lowercased copy, because a case
/// fold can change byte length (U+0130 lowercases to two chars) and the
/// shifted offsets then slice in the middle of a character. Each cursor move
/// lands on a char boundary, either past an ASCII byte or by a whole char.
pub fn redact_values(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;

    while i < len {
        let Some(name_len) = match_field_name(raw, i) else {
            let Some(ch) = raw.get(i..).and_then(|s| s.chars().next()) else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
            continue;
        };
        // The field name, through the end of its token. "password" matched
        // the key "pass" with the cursor on "word", so the matched prefix
        // alone is not the name: the whole token is written out.
        let name_end = name_token_end(raw, i + name_len);
        push_raw(&mut out, raw, i, name_end);
        i = name_end;

        // A quoted field name closes before its separator (a JSON key, or
        // the escaped form `\"key\"` inside a JSON string held in a field).
        // Consumed only when a separator follows, so `password"x"` is still
        // read as a name followed by its own value.
        if let Some(qlen) = quote_token_at(bytes, i) {
            let after = skip_blanks(bytes, i + qlen);
            if separator_len(bytes, after).is_some() || blank_line_end(bytes, after).is_some() {
                push_raw(&mut out, raw, i, i + qlen);
                i += qlen;
            }
        }
        i = copy_blanks(raw, i, &mut out);

        // Multipart form-data: the value is the first line after the blank
        // line that ends the part's headers.
        if let Some(body_start) = blank_line_end(bytes, i) {
            push_raw(&mut out, raw, i, body_start);
            let end = scan_to(bytes, body_start, b"\r\n");
            if end > body_start {
                out.push_str(REDACT_MARKER);
            }
            i = end;
            continue;
        }

        let Some(sep_len) = separator_len(bytes, i) else {
            continue;
        };
        let sep = decoded_byte(bytes, i);
        if quote_token_at(bytes, i).is_some() {
            // A quote right after the name is the value's opening quote
            // (`password"x"`); the value stage below handles it.
        } else {
            push_raw(&mut out, raw, i, i + sep_len);
            i += sep_len;
        }
        i = copy_blanks(raw, i, &mut out);

        // A quoted value ends at its own closing quote, whichever separator
        // introduced it. The ':' rule below would otherwise run past the
        // closing quote and write the secret back into the response.
        if let Some(qlen) = quote_token_at(bytes, i) {
            if qlen == 1 && quoted_end(bytes, i, 1).is_some_and(|end| bytes.get(skip_blanks(bytes, end)) == Some(&b':')) {
                // A quoted run followed by ':' is a key, not a value:
                // `token "password":"x"` must still read `password` as the
                // name it is. Leave it to the main loop.
                push_raw(&mut out, raw, i, i + 1);
                i += 1;
                continue;
            }
            push_raw(&mut out, raw, i, i + qlen);
            out.push_str(REDACT_MARKER);
            if qlen == 2 {
                // An escaped quote opens a string nested inside another
                // string, and `\"` cannot tell the nested closing quote
                // from the outer one. Rather than guess, the value runs to
                // the end of its line: over-redaction, never a leak.
                i = scan_value(raw, i + qlen, b"\n");
                continue;
            }
            match quoted_end(bytes, i, qlen) {
                Some(end) => {
                    push_raw(&mut out, raw, end - qlen, end);
                    i = end;
                }
                None => i = len,
            }
            continue;
        }
        // A JSON object or array as the value: the whole balanced structure
        // is the secret, including its commas, not just up to the first one.
        if matches!(bytes.get(i), Some(b'{') | Some(b'[')) {
            let end = balanced_end(bytes, i);
            out.push_str(REDACT_MARKER);
            i = end;
            continue;
        }
        out.push_str(REDACT_MARKER);
        i = value_end(raw, i, sep);
    }
    out
}

/// Scrubs a full `_source` document -- the shape `event_page.rs` returns as
/// its raw `record` and `events.rs::row_from_source` hands to the explorer.
///
/// The whole point of this function is that these two show an analyst the
/// document as stored. Returning it unscrubbed is how a stored password
/// reaches a browser, so the record is scrubbed in the same place and the
/// same way as every derived field, rather than being trusted to a per-field
/// guard that a new field would not know about.
///
/// `None` for an out-of-scope sensor, for the same reason as `scrub_event`:
/// this runs once per row of the explorer and once per event page, and the
/// overwhelming majority of documents belong to sensors this issue does not
/// cover. Callers write `.unwrap_or(src)` and the borrow checker holds the
/// rest.
pub fn scrub_source(sensor: &str, src: &Value) -> Option<Value> {
    let viewer = crate::credential_view::accounts_only();
    let boundary = is_credential_bearing(sensor, &src["honeypot"]) || names_boundary_sensor(src);
    if !boundary && !viewer {
        return None;
    }
    let mut out = src.clone();
    if boundary {
        if let Some(hp) = out.get_mut("honeypot") {
            scrub_in_place(hp);
        }
    }
    if viewer {
        // #3976: the whole document, ECS `user.password` included.
        crate::credential_view::strip_secrets(&mut out);
    }
    Some(out)
}

/// The decoys' rule on a stored event, in place: its `honeypot` record without
/// credentials when one of its sensor names, or the record itself, says that it
/// can hold some. Any other event is left as it is.
pub(crate) fn scrub_record(event: &mut Map<String, Value>) {
    let named = event.get("event").and_then(|event| event["sensor"].as_str()).unwrap_or("").to_string();
    let Some(record) = event.get_mut("honeypot").filter(|record| record.is_object()) else {
        return;
    };
    if !is_credential_bearing(&named, record) {
        return;
    }
    let had_password = record.get("password").is_some_and(|password| !password.is_null());
    scrub_in_place(record);
    if had_password {
        record["password"] = Value::String(REDACT_MARKER.to_string());
    }
}

/// Appends `raw[from..to]`. Both bounds are char boundaries by construction
/// (see `redact_values`); a bad bound writes nothing rather than panicking,
/// which can drop text but never prints a secret that was already removed.
fn push_raw(out: &mut String, raw: &str, from: usize, to: usize) {
    if let Some(part) = raw.get(from..to) {
        out.push_str(part);
    }
}

/// Appends the run of spaces and tabs at `i` and returns the index after it.
fn copy_blanks(raw: &str, i: usize, out: &mut String) -> usize {
    let end = skip_blanks(raw.as_bytes(), i);
    push_raw(out, raw, i, end);
    end
}

/// The index past the run of spaces and tabs starting at `i`.
fn skip_blanks(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    i
}

/// The length of a quote token at `i`: one ASCII quote, or the two-byte
/// escaped form `\"` used when a JSON document is held inside a string.
fn quote_token_at(bytes: &[u8], i: usize) -> Option<usize> {
    match bytes.get(i)? {
        b'"' | b'\'' => Some(1),
        b'\\' if bytes.get(i + 1) == Some(&b'"') => Some(2),
        _ => None,
    }
}

/// The index just past the closing quote of the quoted run that opens at
/// `start` with a token of `qlen` bytes, or `None` when it never closes.
///
/// Backslash escapes are honoured (#3975: `"a\"b"` is one value). The skip
/// steps over an escaped ASCII byte only, so the scan never stops inside a
/// multi-byte character.
fn quoted_end(bytes: &[u8], start: usize, qlen: usize) -> Option<usize> {
    let closing = &bytes[start..start + qlen];
    let mut j = start + qlen;
    while j < bytes.len() {
        if bytes[j..].starts_with(closing) {
            return Some(j + qlen);
        }
        if bytes[j] == b'\\' {
            j += if bytes.get(j + 1).is_some_and(|b| b.is_ascii()) { 2 } else { 1 };
            continue;
        }
        j += 1;
    }
    None
}

/// The index just past the JSON object or array that opens at `from`,
/// honouring nested brackets and quoted strings. The end of the input when
/// it never closes, so an unterminated structure is redacted whole.
fn balanced_end(bytes: &[u8], from: usize) -> usize {
    let mut depth = 0usize;
    let mut j = from;
    while j < bytes.len() {
        match bytes[j] {
            b'"' | b'\'' => match quoted_end(bytes, j, 1) {
                Some(end) => {
                    j = end;
                    continue;
                }
                None => return bytes.len(),
            },
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return j + 1;
                }
            }
            _ => {}
        }
        j += 1;
    }
    bytes.len()
}

/// The byte a separator stands for: the byte itself, or the decoded value
/// of a percent escape (`%3D` is `=`).
fn decoded_byte(bytes: &[u8], i: usize) -> u8 {
    if bytes[i] == b'%' {
        return decode_percent(bytes, i).unwrap_or(b'%');
    }
    match decode_unicode_escape(bytes, i) {
        Some((ch, _)) if ch.is_ascii() => ch as u8,
        _ => bytes[i],
    }
}

/// The length of the separator at `i`, if one starts there: a raw
/// `= : > " '`, or a percent escape that decodes to one of them.
fn separator_len(bytes: &[u8], i: usize) -> Option<usize> {
    if let Some(qlen) = quote_token_at(bytes, i) {
        return Some(qlen);
    }
    let b = *bytes.get(i)?;
    let escaped = |decoded: u8| matches!(decoded, b'=' | b':' | b'>' | b'"' | b'\'');
    if b == b'\\' {
        let (ch, len) = decode_unicode_escape(bytes, i)?;
        return (ch.is_ascii() && escaped(ch as u8)).then_some(len);
    }
    if b != b'%' {
        return matches!(b, b'=' | b':' | b'>').then_some(1);
    }
    escaped(decode_percent(bytes, i)?).then_some(3)
}

/// The blank line that ends a multipart part's headers, as the index where
/// its body starts.
fn blank_line_end(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i..)?.starts_with(b"\r\n\r\n") {
        Some(i + 4)
    } else if bytes.get(i..)?.starts_with(b"\n\n") {
        Some(i + 2)
    } else {
        None
    }
}

/// The index where the value introduced by `sep` ends, for the unquoted,
/// unbracketed case. `from` is the first byte of the value.
fn value_end(raw: &str, from: usize, sep: u8) -> usize {
    let bytes = raw.as_bytes();
    match sep {
        // A form value runs to the next field separator, the line end, or
        // the encoded separator `%26`. An encoded quote (`%22`) takes the
        // same rule: the value is bounded by the field, not by a quote the
        // scanner would have to decode first.
        b'=' | b'"' | b'\'' => {
            let mut j = from;
            while j < bytes.len() {
                match bytes[j] {
                    b'&' | b'\n' => return j,
                    b'%' if decode_percent(bytes, j) == Some(b'&') => return j,
                    // A field that starts inside the value (a multipart
                    // header, say) is its own field, so it is not swallowed.
                    _ if j > from && key_followed_by_separator(raw, j) => return j,
                    _ => {}
                }
                j += 1;
            }
            bytes.len()
        }
        b':' => scan_value(raw, from, b",}]\n"),
        b'>' => scan_value(raw, from, b"<\n"),
        _ => from,
    }
}

/// The end of an unquoted value that starts at `from`: the first byte in
/// `stops`, or the start of a key that is followed by its separator. The key
/// stop keeps a field that sits inside a value (a nested or multipart header)
/// from being swallowed with it.
fn scan_value(raw: &str, from: usize, stops: &[u8]) -> usize {
    let bytes = raw.as_bytes();
    let mut j = from;
    while j < bytes.len() {
        if stops.contains(&bytes[j]) {
            return j;
        }
        if j > from && key_followed_by_separator(raw, j) {
            return j;
        }
        j += 1;
    }
    bytes.len()
}

fn scan_to(bytes: &[u8], from: usize, stops: &[u8]) -> usize {
    for (j, b) in bytes.iter().enumerate().skip(from) {
        if stops.contains(b) {
            return j;
        }
    }
    bytes.len()
}

/// Whether a credential key starts at `j` and is then followed by its
/// separator, a closing quote and separator, or a multipart blank line. A key
/// followed only by words is not a field, so prose does not end a value.
fn key_followed_by_separator(raw: &str, j: usize) -> bool {
    let bytes = raw.as_bytes();
    if !starts_field_name(bytes, j) {
        return false;
    }
    let Some(key_len) = match_field_name(raw, j) else {
        return false;
    };
    let end = name_token_end(raw, j + key_len);
    let after = match quote_token_at(bytes, end) {
        Some(qlen) => end + qlen,
        None => end,
    };
    let after = skip_blanks(bytes, after);
    separator_len(bytes, after).is_some() || blank_line_end(bytes, after).is_some()
}

/// Decodes the percent escape at `i` (`%HH`) to its byte, if one is there.
fn decode_percent(bytes: &[u8], i: usize) -> Option<u8> {
    if bytes.get(i) != Some(&b'%') {
        return None;
    }
    let hi = hex_value(*bytes.get(i + 1)?)?;
    let lo = hex_value(*bytes.get(i + 2)?)?;
    Some(hi * 16 + lo)
}

/// The JSON escape at `i` (`\uXXXX`, with one backslash or the several of a
/// text held inside another string): its character and the raw bytes it takes.
fn decode_unicode_escape(bytes: &[u8], i: usize) -> Option<(char, usize)> {
    let slashes = bytes.get(i..)?.iter().take_while(|&&b| b == b'\\').count();
    let u = i + slashes;
    if slashes == 0 || bytes.get(u) != Some(&b'u') {
        return None;
    }
    let mut code = 0u32;
    for at in u + 1..u + 5 {
        code = code * 16 + u32::from(hex_value(*bytes.get(at)?)?);
    }
    Some((char::from_u32(code)?, slashes + 5))
}

/// Whether what ends just before `i` is an escape that stands for something
/// between two words: `\n` and its like, or a `\uXXXX` that is no letter or
/// digit.
fn follows_escaped_break(bytes: &[u8], i: usize) -> bool {
    if i >= 2 && bytes[i - 2] == b'\\' && matches!(bytes[i - 1], b'n' | b'r' | b't' | b'b' | b'f') {
        return true;
    }
    i >= 6
        && decode_unicode_escape(bytes, i - 6)
            .is_some_and(|(ch, len)| len == 6 && ch.is_ascii() && !ch.is_ascii_alphanumeric())
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// The longest credential field name starting at `i`, as the number of raw
/// bytes its matched prefix covers. A name only counts at the start of a
/// token, or at a camelCase boundary (see `starts_field_name`).
fn match_field_name(raw: &str, i: usize) -> Option<usize> {
    if !starts_field_name(raw.as_bytes(), i) {
        return None;
    }
    REDACT_KEYS.iter().filter_map(|key| folded_prefix_len(raw, i, key)).max()
}

/// Whether a key may begin at `i`. A key starts a token when the byte before
/// it is not a letter or digit (space, punctuation, `.`, `-`, `_`, or the
/// start of a non-ASCII run), when it is an uppercase camelCase boundary, or
/// when it follows a percent escape that decodes to a separator (`a%20pass`).
/// "compass" and "bypassed" stay unmatched because their `pass` sits inside
/// a lowercase word.
fn starts_field_name(bytes: &[u8], i: usize) -> bool {
    if i == 0 {
        return true;
    }
    let cur = bytes[i];
    if !bytes[i - 1].is_ascii_alphanumeric() {
        return true;
    }
    if cur.is_ascii_uppercase() || cur == b'%' || follows_escaped_break(bytes, i) {
        return true;
    }
    if decode_unicode_escape(bytes, i).is_some_and(|(ch, _)| ch.is_ascii_uppercase()) {
        return true;
    }
    i >= 3
        && decode_percent(bytes, i - 3).is_some_and(|d| d.is_ascii() && !d.is_ascii_alphanumeric())
}

/// Matches `key` (ASCII, lowercase) against the name starting at `i`, folding
/// case and percent escapes unit by unit. Returns the raw bytes it covered.
///
/// Folding is per character: a non-ASCII character counts only when its
/// lowercase form is one ASCII name byte (KELVIN SIGN folds to `k`). A
/// character whose fold is longer, like U+0130, never matches, and nothing
/// here indexes a folded copy of the input.
fn folded_prefix_len(raw: &str, i: usize, key: &str) -> Option<usize> {
    let mut want = key.bytes().peekable();
    let mut j = i;
    while want.peek().is_some() {
        let (unit, unit_len) = name_unit_at(raw, j)?;
        if want.next() != Some(unit) {
            return None;
        }
        j += unit_len;
    }
    Some(j - i)
}

/// The index just past the field name token that continues at `i`.
fn name_token_end(raw: &str, mut i: usize) -> usize {
    while let Some((_, unit_len)) = name_unit_at(raw, i) {
        i += unit_len;
    }
    i
}

/// One unit of a field name at `i`: its lowercase ASCII byte and the raw
/// bytes it occupies. A unit is an ASCII name byte, a percent or `\uXXXX`
/// escape that decodes to one, or a non-ASCII character that folds to one. `None` ends
/// the name. `i` must be a char boundary; `raw.get` makes a bad one a
/// `None` rather than a panic.
fn name_unit_at(raw: &str, i: usize) -> Option<(u8, usize)> {
    let bytes = raw.as_bytes();
    let b = *bytes.get(i)?;
    if b == b'%' {
        let decoded = decode_percent(bytes, i)?;
        return is_name_byte(decoded).then(|| (decoded.to_ascii_lowercase(), 3));
    }
    let (ch, len) = if b == b'\\' {
        decode_unicode_escape(bytes, i)?
    } else if b.is_ascii() {
        return is_name_byte(b).then(|| (b.to_ascii_lowercase(), 1));
    } else {
        let ch = raw.get(i..)?.chars().next()?;
        (ch, ch.len_utf8())
    };
    let mut folded = ch.to_lowercase();
    let first = folded.next()?;
    if folded.next().is_some() || !first.is_ascii() || !is_name_byte(first as u8) {
        return None;
    }
    Some(((first as u8).to_ascii_lowercase(), len))
}

/// Whether a byte can continue a field name. Narrower than the set that may
/// START one, and narrower than alphanumeric: a value that ran on without a
/// separator is not a name, and treating it as one would swallow the rest
/// of the payload looking for an `=` that never comes.
fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.'
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SECRET: &str = "correct-horse-battery-staple-9f2c";

    fn scrubbed(sensor: &str, doc: &Value) -> Value {
        scrub_event(sensor, doc).expect("a boundary sensor must always be scrubbed")
    }

    /// JSON's own escapes: a field name, its separator or the boundary before
    /// it written as `\uXXXX`, also in a text held inside another string.
    #[test]
    fn names_written_with_json_escapes_are_read_as_names() {
        for body in [
            r#"{"p\u0061ssword":"hunter2"}"#,
            r#"{"\u0070\u0061\u0073\u0073":"hunter2"}"#,
            r#"{"user\u0050assword":"hunter2"}"#,
            r#"{\"p\\u0061ssword\":\"hunter2\"}"#,
            r#"user\u003dbob\u0026password\u003dhunter2"#,
            r#"password\u003a hunter2"#,
            r#"first line\npassword=hunter2"#,
            r#"{"a":""password":"hunter2""}"#,
        ] {
            let redacted = redact_values(body);
            assert!(!redacted.contains("hunter2"), "{body} -> {redacted}");
        }
        // What is not a credential name stays as it was sent.
        for body in [r#"{"com\u0070ass":"north"}"#, r#"{"caf\u00e9":"north"}"#, r#"C:\users\new\u12"#] {
            assert_eq!(redact_values(body), body);
        }
    }

    #[test]
    fn out_of_scope_sensors_are_returned_unchanged_and_uncloned() {
        // None, not a clone: this is the common case on the hot read paths
        // and must not cost an allocation per event.
        assert!(scrub_event("cowrie", &json!({"password": SECRET})).is_none());
        assert!(scrub_event("tanner", &json!({"password": SECRET})).is_none());
        assert!(scrub_event("suricata", &json!({"password": SECRET})).is_none());
    }

    #[test]
    fn the_password_field_is_removed_not_blanked() {
        let out = scrubbed("http-honeypot", &json!({"password": SECRET, "username": "root"}));
        assert!(out.get("password").is_none(), "an always-empty field is still a field a consumer can read");
        assert_eq!(out["username"], json!("root"), "the account identifier is the analytic value and survives");
    }

    #[test]
    fn a_form_body_loses_its_secret_and_keeps_its_shape() {
        let out = scrubbed(
            "http-honeypot",
            &json!({"body": format!("username=admin&password={SECRET}&next=%2Fwp-admin")}),
        );
        assert!(!out["body"].as_str().unwrap().contains(SECRET));
        assert!(out["body"].as_str().unwrap().contains(&format!("password={REDACT_MARKER}")));
        assert!(out["body"].as_str().unwrap().contains("next=%2Fwp-admin"));
    }

    #[test]
    fn the_asa_data_field_is_scrubbed_too() {
        // The ASA's posted WebVPN logon form arrives in `data`, not `body`.
        let out = scrubbed(
            "cisco-asa-honeypot",
            &json!({"data": format!("username=admin&password={SECRET}&otp={SECRET}&portal=remote")}),
        );
        let data = out["data"].as_str().unwrap();
        assert!(!data.contains(SECRET));
        assert!(data.contains("username=admin"));
        assert!(data.contains("portal=remote"));
    }

    #[test]
    fn a_secret_header_value_is_replaced_but_its_name_is_kept() {
        let out = scrubbed(
            "http-honeypot",
            &json!({"headers": {"Authorization": format!("Basic {SECRET}"), "User-Agent": "curl/8.5.0"}}),
        );
        assert_eq!(out["headers"]["Authorization"], json!(REDACT_MARKER));
        assert_eq!(out["headers"]["User-Agent"], json!("curl/8.5.0"));
    }

    #[test]
    fn the_axis_fields_survive_their_own_key_list() {
        // The bug this pair of tests exists for. "credential" and "auth" are
        // both in REDACT_KEYS, and every axis field's NAME contains one of
        // them, so the scrubber was replacing the values of the fields that
        // report the redaction. An API that answers "was there a credential"
        // with "[redacted]" has been silenced by its own safety check.
        let out = scrubbed(
            "http-honeypot",
            &json!({
                "credential_status": "extracted",
                "credential_present": true,
                "credential_indicator_match": true,
                "credential_indicator": "nexusai-ops/bait-operator",
                "auth_type": "form",
                "auth_outcome": "simulated",
                "decoy_session_present": true,
                "username": "admin"
            }),
        );
        assert_eq!(out["credential_status"], json!("extracted"));
        assert_eq!(out["credential_present"], json!(true));
        assert_eq!(out["credential_indicator_match"], json!(true));
        assert_eq!(out["credential_indicator"], json!("nexusai-ops/bait-operator"));
        assert_eq!(out["auth_type"], json!("form"));
        assert_eq!(out["auth_outcome"], json!("simulated"));
        assert_eq!(out["decoy_session_present"], json!(true));
        assert_eq!(out["username"], json!("admin"));
    }

    #[test]
    fn the_envelope_allowlist_is_not_a_bypass() {
        // The other half of the pair, and the more important one: the
        // allowlist is honoured at the envelope ONLY. If it matched at any
        // depth, an attacker would smuggle a secret past the whole boundary
        // by naming their form field `auth_type` -- and the value would come
        // back out of the API verbatim.
        let out = scrubbed(
            "http-honeypot",
            &json!({
                "auth_type": "form",
                "post_data": {
                    "auth_type": SECRET,
                    "credential_status": SECRET,
                    "username": "admin"
                }
            }),
        );
        assert_eq!(out["auth_type"], json!("form"), "the envelope's own axis field is preserved");
        assert_eq!(out["post_data"]["auth_type"], json!(REDACT_MARKER), "a nested field name is a bypass");
        assert_eq!(out["post_data"]["credential_status"], json!(REDACT_MARKER), "a nested field name is a bypass");
        assert_eq!(out["post_data"]["username"], json!("admin"), "the account still survives where it is data");
    }

    #[test]
    fn the_envelope_allowlist_does_not_extend_to_the_headers_map() {
        // `headers` is one level down from the envelope in spirit but is
        // keyed by attacker-chosen names, so nothing in it is exempt. A
        // header literally called `auth_type` is a header, not an axis.
        let out = scrubbed(
            "http-honeypot",
            &json!({"headers": {"auth_type": SECRET, "username": "admin"}}),
        );
        assert_eq!(out["headers"]["auth_type"], json!(REDACT_MARKER));
        assert_eq!(out["headers"]["username"], json!("admin"));
    }

    #[test]
    fn a_historical_document_with_no_credential_status_is_still_scrubbed() {
        // This is the whole reason the sensor-name list exists: documents
        // indexed before the sensor fix carry a password and no
        // credential_status, and they are the ones an analyst opens.
        let historical = json!({"password": SECRET, "body": format!("password={SECRET}")});
        assert!(historical.get("credential_status").is_none());
        let out = scrubbed("http-honeypot", &historical);
        assert!(out.get("password").is_none());
        assert!(!out["body"].as_str().unwrap().contains(SECRET));
    }

    #[test]
    fn a_document_declaring_credential_status_is_scrubbed_whatever_its_sensor() {
        // The forward-looking half: a sensor added to the fleet later, or a
        // sensor label rewritten in between, is covered by the schema
        // declaration rather than by a list someone has to remember to
        // extend.
        let out = scrubbed(
            "some-future-decoy",
            &json!({"credential_status": "extracted", "password": SECRET}),
        );
        assert!(out.get("password").is_none());
    }

    #[test]
    fn scrub_source_covers_the_raw_record_passthrough() {
        let src = json!({
            "@timestamp": "2026-09-27T00:00:00Z",
            "honeypot": {"sensor": "http-honeypot", "password": SECRET, "body": format!("password={SECRET}")},
            "suricata": {"eve": {"alert": {"signature": "x"}}},
        });
        let out = scrub_source("http-honeypot", &src).expect("a boundary sensor must always be scrubbed");
        assert!(out["honeypot"].get("password").is_none());
        assert!(!out["honeypot"]["body"].as_str().unwrap().contains(SECRET));
        assert_eq!(out["suricata"]["eve"]["alert"]["signature"], json!("x"), "unrelated branches must survive untouched");
        assert_eq!(out["@timestamp"], src["@timestamp"]);
    }

    #[test]
    fn a_document_naming_the_sensor_only_in_honeypot_is_scrubbed() {
        // #3975, 947900809: the caller's sensor came from event.sensor alone,
        // so a row carrying only honeypot.sensor skipped the boundary.
        let src = json!({"event": {}, "honeypot": {"sensor": "http-honeypot", "password": SECRET}});
        let out = scrub_source("", &src).expect("the document names a boundary sensor");
        assert!(out["honeypot"].get("password").is_none());
        let by_event = json!({"event": {"sensor": "http-honeypot"}, "honeypot": {"password": SECRET}});
        assert!(scrub_source("", &by_event).is_some());
    }

    #[test]
    fn scrub_source_leaves_an_out_of_scope_sensor_alone() {
        let src = json!({"honeypot": {"sensor": "cowrie", "password": "toor"}});
        // None, and therefore the original borrow at every call site -- the
        // explorer builds a row per hit and cloning every cowrie event to
        // hand back the same bytes is a cost this issue does not need to pay.
        assert!(scrub_source("cowrie", &src).is_none(), "cowrie is out of #3213's scope and must not change behaviour here");
    }

    #[test]
    fn a_secret_with_spaces_is_fully_redacted() {
        let out = redact_values("password=hunter2 with spaces inside\nnext=/admin");
        assert!(!out.contains("hunter2"), "the scrubber stopped at the first space: {out}");
        assert!(!out.contains("spaces inside"), "the scrubber left the tail of the secret: {out}");
        assert!(out.contains("next=/admin"), "the line after the credential was eaten: {out}");
    }

    #[test]
    fn a_field_name_inside_another_word_is_not_a_field_name() {
        // The false-positive guard. The scrubber over-redacts on purpose,
        // but if "compass" lost its value the scrubbed bodies would be
        // useless and the redaction would be quietly disabling the payload
        // signal the fleet depends on.
        let out = redact_values("compass=1&user=admin");
        assert!(out.contains("=1"), "'compass' lost its value to the 'pass' inside it: {out}");
        assert!(out.contains("user=admin"));
    }

    #[test]
    fn a_quoted_value_is_bounded_by_its_own_quote() {
        // The JSON case, and the one that leaked: the value after ':' is a
        // quoted string, and the ':' rule (scan to , } ]) runs straight
        // past the closing quote. A JSON body stored under these decoys
        // predates the sensors' own redaction, so the boundary is the only
        // thing standing between a stored secret and a browser.
        for body in [
            format!(r#"{{"password":"{SECRET}"}}"#),
            format!(r#"{{"user":"admin","password":"{SECRET}","next":"/wp-admin"}}"#),
            format!(r#"{{"loginPassword":"{SECRET}"}}"#),
            format!(r#"{{'password': '{SECRET}'}}"#),
            format!(r#"{{"credentials":{{"apiKey":"{SECRET}"}}}}"#),
        ] {
            let out = redact_values(&body);
            assert!(!out.contains(SECRET), "the secret survived redaction of {body:?}: {out:?}");
            assert!(out.contains(REDACT_MARKER), "nothing was redacted in {body:?}: {out:?}");
        }
    }

    #[test]
    fn a_camel_case_field_name_is_recognised() {
        // A match mid-word needs an uppercase letter to start it, which is
        // what separates a real camelCase field name from the "pass" inside
        // "compass". Both halves have to hold.
        for name in ["loginPassword", "userPassword", "apiKey", "APIKEY", "authToken", "sessionId"] {
            let out = redact_values(&format!("{name}={SECRET}"));
            assert!(!out.contains(SECRET), "a camelCase field name was missed: {out:?}");
            assert!(out.contains(&format!("{name}=")), "the field name was mangled: {out:?}");
        }
        for word in ["compass", "mypass", "bypassed", "bypasscode"] {
            let out = redact_values(&format!("{word}=1"));
            assert!(out.contains("=1"), "a word containing 'pass' lost its value: {out:?}");
        }
    }

    #[test]
    fn the_marker_is_recognisable_rather_than_guessed_at() {
        assert_eq!(redact_values("password=x"), format!("password={REDACT_MARKER}"));
    }


    /// #3975: the offset bypass. U+0130 lowercases to two characters, so a
    /// scrubber that matched on a lowercased copy and sliced the original
    /// by those offsets drifted and let the secret through.
    #[test]
    fn a_case_fold_that_changes_length_does_not_shift_the_redaction() {
        let out = redact_values("x\u{130}=y;password=zzzz");
        assert!(!out.contains("zzzz"), "the offset shift let the secret through: {out:?}");
        assert!(out.contains("password=[redacted]"), "{out:?}");
    }

    /// #3975 / 947900778: the panic. Slicing the original text at an offset
    /// taken from the lowered copy landed inside a multi-byte character.
    #[test]
    fn a_crafted_dotted_i_cannot_panic_the_renderer() {
        let out = redact_values("\u{130}\u{130}\u{130}\u{130}\u{130}\u{130}\u{130} pass=x");
        assert!(out.ends_with("pass=[redacted]"), "{out:?}");
        let out = redact_values("\u{130}pass=x\u{130}");
        assert!(!out.contains('x') || out.contains(REDACT_MARKER), "{out:?}");
    }

    #[test]
    fn multi_byte_text_survives_redaction_intact() {
        // The old scanner pushed raw bytes one at a time as `char`s, which
        // turned "é" into two Latin-1 characters.
        let out = redact_values("café 日本 password=hunter2\nünïcödé ✓");
        assert_eq!(out, format!("café 日本 password={REDACT_MARKER}\nünïcödé ✓"));
    }

    #[test]
    fn kelvin_sign_folds_to_k_in_a_field_name() {
        let out = redact_values("api\u{212a}ey=SECRETVALUE&next=/");
        assert!(!out.contains("SECRETVALUE"), "{out:?}");
        assert!(out.contains("next=/"));
    }

    #[test]
    fn an_escaped_quote_does_not_end_a_quoted_value() {
        let out = redact_values(r#"{"password":"a\"b c","next":"/"}"#);
        assert!(!out.contains("b c"), "the tail after an escaped quote leaked: {out}");
        assert!(out.contains(r#""next":"/""#), "{out}");
    }

    #[test]
    fn an_escaped_json_string_inside_a_field_is_redacted() {
        let out = redact_values(r#"data={\"password\":\"SECRETVALUE\"}"#);
        assert!(!out.contains("SECRETVALUE"), "{out}");
    }

    #[test]
    fn an_object_valued_sensitive_field_loses_all_of_its_members() {
        let out = scrubbed(
            "http-honeypot",
            &json!({"credentials": {"user": "admin", "pass": "SECRETVALUE", "realm": "x"}, "username": "admin"}),
        );
        let text = out.to_string();
        assert!(!text.contains("SECRETVALUE"), "{text}");
        assert_eq!(out["credentials"], json!(REDACT_MARKER));
        assert_eq!(out["username"], json!("admin"));
    }

    #[test]
    fn a_numeric_sensitive_field_is_redacted_too() {
        let out = scrubbed("http-honeypot", &json!({"otp": 482913, "pin": 1234, "session": null}));
        assert_eq!(out["otp"], json!(REDACT_MARKER));
        assert_eq!(out["pin"], json!(REDACT_MARKER));
        assert!(out["session"].is_null(), "a null carries no value to remove");
    }

    #[test]
    fn a_key_after_a_dot_dash_or_underscore_is_a_name() {
        for body in ["user.password=SECRETVALUE", "x-password=SECRETVALUE", "x_pass=SECRETVALUE"] {
            let out = redact_values(body);
            assert!(!out.contains("SECRETVALUE"), "{body:?} leaked: {out:?}");
        }
    }

    #[test]
    fn a_percent_encoded_name_or_separator_is_still_a_name() {
        for body in [
            "pass%77ord=SECRETVALUE",
            "p%61ssword=SECRETVALUE",
            "a%20password=SECRETVALUE",
            "username%3Dadmin%26password%3DSECRETVALUE%26next%3D%2F",
            "password%3ASECRETVALUE",
        ] {
            let out = redact_values(body);
            assert!(!out.contains("SECRETVALUE"), "{body:?} leaked: {out:?}");
        }
        let out = redact_values("username%3Dadmin%26password%3DSECRETVALUE%26next%3D%2F");
        assert!(out.contains("next%3D%2F"), "the field after the secret was eaten: {out}");
    }

    #[test]
    fn a_multipart_part_value_is_redacted() {
        let body = "--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nSECRETVALUE\r\n--b--";
        let out = redact_values(body);
        assert!(!out.contains("SECRETVALUE"), "{out:?}");
        assert!(out.contains("--b--"), "the multipart boundary was eaten: {out:?}");
    }

    #[test]
    fn body_b64_is_scrubbed_through_its_decoding() {
        use base64::Engine as _;
        let engine = base64::engine::general_purpose::STANDARD;
        let legacy = engine.encode("username=admin&password=SECRETVALUE&next=%2F");
        let out = scrubbed("http-honeypot", &json!({"body_b64": legacy}));
        let head = engine.decode(out["body_b64"].as_str().unwrap()).unwrap();
        let head = String::from_utf8(head).unwrap();
        assert!(!head.contains("SECRETVALUE"), "{head}");
        assert!(head.contains("next=%2F"), "{head}");

        let clean = engine.encode(format!("username=admin&password={REDACT_MARKER}&next=%2F"));
        let out = scrubbed("http-honeypot", &json!({"body_b64": clean.clone()}));
        assert_eq!(out["body_b64"], json!(clean), "an already-clean head must keep its bytes");

        let out = scrubbed("http-honeypot", &json!({"body_b64": "%%%not base64"}));
        assert_eq!(out["body_b64"], json!(REDACT_MARKER), "an unreadable head fails closed");
    }

    #[test]
    fn a_body_field_is_scrubbed_at_any_depth() {
        let out = scrubbed(
            "http-honeypot",
            &json!({"post_data": {"form": {"body": "password=SECRETVALUE&x=1"}}}),
        );
        assert!(!out.to_string().contains("SECRETVALUE"), "{out}");
    }

    /// Deterministic xorshift, so a failure names a reproducible input.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
            &items[(self.next() % items.len() as u64) as usize]
        }
    }

    /// Fuzz-style: random noise around every key form must never panic and
    /// must never let the secret through. The noise ends in a space, so the
    /// key always begins a token; it may contain anything else, including
    /// multi-byte text, lone quotes, escapes, unbalanced brackets and
    /// percent sequences.
    #[test]
    fn random_noise_around_a_secret_never_panics_or_leaks() {
        const NOISE: &[&str] = &[
            "a", "p", "s", "w", "o", "r", "d", "K", "k", "%", "%2", "%3D", "%22", "%7B", "=", ":", ">", "\"", "'",
            "\\", "\\\"", "&", "\n", "\r\n", "{", "}", "[", "]", ",", " ", "\t", ".", "-", "_", "<", "\u{130}",
            "\u{212a}", "é", "😀", "日", "\u{0}", "%70", "%61", "password", "pass", "token", "{\"", "\":\"",
        ];
        const KEYS: &[&str] = &[
            "password=", "PASSWORD:", "pass%3D", "p%61ssword%3D", "\"password\":\"", "'pwd': '",
            "\\\"password\\\":\\\"", "name=\"password\"\r\n\r\n", "api\u{212a}ey=", "token>", "authToken=",
        ];
        let secret = "SECRETVALUE9f2c";
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        for _ in 0..4000 {
            let mut noise = String::new();
            for _ in 0..(rng.next() % 12) {
                noise.push_str(rng.pick(NOISE));
            }
            noise.push(' ');
            let key = rng.pick(KEYS);
            let input = format!("{noise}{key}{secret} tail");
            let out = redact_values(&input);
            assert!(!out.contains(secret), "leaked from {input:?}: {out:?}");
        }
    }

    /// The same property over whole documents, through the event walker.
    #[test]
    fn random_documents_never_panic_the_scrubber() {
        let mut rng = Rng(0x2545_F491_4F6C_DD1D);
        let atoms = ["\u{130}", "%", "\\", "\"", "{", "}", "password", "=", ":", "é", "\u{212a}", " ", "x"];
        for _ in 0..2000 {
            let mut text = String::new();
            for _ in 0..(rng.next() % 16) {
                text.push_str(rng.pick(&atoms));
            }
            let doc = json!({"body": text, "data": {"k": text}, "headers": {"Cookie": text}, "password": text});
            let _ = scrub_event("http-honeypot", &doc);
        }
    }
}
