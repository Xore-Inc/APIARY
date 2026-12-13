//! apiary-dashboard#578 (PR 9): the folds the dashboard ran over a page of
//! event rows (the `EventRow` shape GET /api/v1/events and the correlation
//! records share), done here so the dashboard only maps them:
//!
//! - [`fold`]: a group of source addresses (a campaign's block): its
//!   members, its time span and its leaderboards.
//! - [`shared_signals`]: the credential pairs, client fingerprints, payload
//!   hashes and ASNs two or more member addresses share.
//! - [`session_summaries`] / [`session_buckets`]: the sessions among the rows,
//!   with the logins, commands and downloads the backend's own `kind` counts.
//! - [`source_counts`]: address → events, most first.
//!
//! These describe the rows they are given (at most the page the read
//! returned), as they did in the dashboard; a whole-index figure comes from an
//! Elasticsearch aggregation instead.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

use serde_json::{json, Value};

/// A text field of a row, `None` when absent or empty.
fn text<'a>(row: &'a Value, pointer: &str) -> Option<&'a str> {
    row.pointer(pointer)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
}

fn src_ip(row: &Value) -> &str {
    text(row, "/src_ip").unwrap_or("")
}

fn time(row: &Value) -> &str {
    text(row, "/time").unwrap_or("")
}

/// The destination port as the page prints it: the number, `0` when the row
/// has none.
fn port(row: &Value) -> String {
    let port = match &row["port"] {
        Value::Number(number) => number.as_f64().unwrap_or(0.0),
        Value::String(text) => text.trim().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    };
    if port.is_finite() && port != 0.0 {
        format!("{port}")
    } else {
        "0".into()
    }
}

/// The payload hash the sensor wrote on the row (`honeypot.shasum`).
fn shasum(row: &Value) -> String {
    match row.pointer("/record/honeypot/shasum") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
    }
}

/// Values → `[{id, label, count}]`, most frequent first, ties by label.
fn tally<'a>(values: impl IntoIterator<Item = &'a str>) -> Value {
    let mut counts: Vec<(&str, u64)> = Vec::new();
    let mut index: HashMap<&str, usize> = HashMap::new();
    for value in values {
        match index.get(value) {
            Some(&at) => counts[at].1 += 1,
            None => {
                index.insert(value, counts.len());
                counts.push((value, 1));
            }
        }
    }
    counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    Value::Array(
        counts
            .into_iter()
            .map(|(label, count)| json!({"id": label, "label": label, "count": count}))
            .collect(),
    )
}

/// The network an address is listed under: the /24 of an IPv4 address, the
/// /48 of an IPv6 one (the dashboard's `networkOf`). `None` for no address.
pub fn network_of(ip: &str) -> Option<String> {
    match ip.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            Some(format!("{a}.{b}.{c}.0/24"))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            Some(format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2]))
        }
    }
}

/// `[{id, label, count}]` of the networks ([`network_of`]) the given
/// addresses sit in, most addresses first (apiary-dashboard#634: the IOC
/// members' networks, which the dashboard used to tally itself).
pub fn networks<'a>(ips: impl IntoIterator<Item = &'a str>) -> Value {
    let networks: Vec<String> = ips.into_iter().filter_map(network_of).collect();
    tally(networks.iter().map(String::as_str))
}

/// Distinct values in the order first seen.
fn distinct<'a>(values: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    let mut seen = Vec::new();
    for value in values {
        if !seen.contains(&value) {
            seen.push(value);
        }
    }
    seen
}

/// A group of source addresses folded from its event rows: `members` (one
/// per address, in the order first seen: country, events, sessions, sensors,
/// first and last; `org` is "" and `logins` 0, as nothing upstream carries
/// them per address), `first`/`last` of the rows, and the `countries`,
/// `networks` (/24 or /48 of each member), `ports`, `credentials`,
/// `commands` and `payloads` leaderboards.
pub fn fold(rows: &[Value]) -> Value {
    let mut order: Vec<&str> = Vec::new();
    let mut by_ip: HashMap<&str, Vec<&Value>> = HashMap::new();
    for row in rows {
        let ip = src_ip(row);
        if ip.is_empty() {
            continue;
        }
        by_ip.entry(ip).or_insert_with(|| {
            order.push(ip);
            Vec::new()
        });
        by_ip.get_mut(ip).expect("just inserted").push(row);
    }
    let members: Vec<Value> = order
        .iter()
        .map(|ip| {
            let rows = &by_ip[ip];
            let times: BTreeSet<&str> = rows.iter().map(|row| time(row)).collect();
            json!({
                "ip": ip,
                "country": rows.iter().find_map(|row| text(row, "/country")).unwrap_or(""),
                "org": "",
                "events": rows.len(),
                "logins": 0,
                "sessions": rows.iter().filter_map(|row| text(row, "/session")).collect::<BTreeSet<_>>().len(),
                "sensors": distinct(rows.iter().filter_map(|row| text(row, "/sensor"))),
                "first": times.first().copied().unwrap_or(""),
                "last": times.last().copied().unwrap_or(""),
            })
        })
        .collect();
    let networks: Vec<String> = order.iter().filter_map(|ip| network_of(ip)).collect();
    let ports: Vec<String> = rows.iter().map(port).collect();
    let credentials: Vec<&str> = rows
        .iter()
        .map(|row| text(row, "/pivots/user").unwrap_or(""))
        .collect();
    let commands: Vec<&str> = rows
        .iter()
        .map(|row| text(row, "/pivots/command").unwrap_or(""))
        .collect();
    let payloads: Vec<String> = rows.iter().map(shasum).collect();
    let mut group = json!({
        "members": members,
        "countries": tally(rows.iter().filter_map(|row| text(row, "/country"))),
        "networks": tally(networks.iter().map(String::as_str)),
        "ports": tally(ports.iter().map(String::as_str)),
        "credentials": tally(credentials),
        "commands": tally(commands),
        "payloads": tally(payloads.iter().map(String::as_str)),
    });
    let times: BTreeSet<&str> = rows.iter().map(time).collect();
    if let Some(first) = times.first() {
        group["first"] = json!(first);
    }
    if let Some(last) = times.last() {
        group["last"] = json!(last);
    }
    group
}

/// Signals two or more member addresses share among the rows: a credential
/// pair (`user:pass`), a client fingerprint, a payload hash or an ASN.
/// `[{id: "<kind>:<value>", kind, value, members}]`, most shared first, ties
/// by id.
pub fn shared_signals(rows: &[Value]) -> Value {
    let mut order: Vec<String> = Vec::new();
    let mut signals: HashMap<String, (&'static str, String, Vec<String>)> = HashMap::new();
    let mut note = |kind: &'static str, value: Option<String>, ip: &str| {
        let Some(value) = value.filter(|value| !value.is_empty()) else {
            return;
        };
        if ip.is_empty() {
            return;
        }
        let id = format!("{kind}:{value}");
        let entry = signals.entry(id.clone()).or_insert_with(|| {
            order.push(id.clone());
            (kind, value, Vec::new())
        });
        if !entry.2.iter().any(|member| member == ip) {
            entry.2.push(ip.to_string());
        }
    };
    for row in rows {
        let ip = src_ip(row);
        let (user, pass) = (text(row, "/pivots/user"), text(row, "/pivots/pass"));
        if user.is_some() || pass.is_some() {
            note(
                "credential",
                Some(format!("{}:{}", user.unwrap_or(""), pass.unwrap_or(""))),
                ip,
            );
        }
        note(
            "fingerprint",
            text(row, "/pivots/fingerprint").map(str::to_string),
            ip,
        );
        note("payload", Some(shasum(row)), ip);
        note("asn", text(row, "/pivots/asn").map(str::to_string), ip);
    }
    let mut shared: Vec<(String, &'static str, String, Vec<String>)> = order
        .into_iter()
        .filter_map(|id| {
            let (kind, value, members) = signals.remove(&id)?;
            (members.len() >= 2).then_some((id, kind, value, members))
        })
        .collect();
    shared.sort_by(|a, b| b.3.len().cmp(&a.3.len()).then_with(|| a.0.cmp(&b.0)));
    Value::Array(shared.into_iter().map(|(id, kind, value, members)| json!({"id": id, "kind": kind, "value": value, "members": members})).collect())
}

/// The per-session counts of one session's rows, by the backend's own `kind`.
fn kind_counts(rows: &[&Value]) -> (usize, usize, usize) {
    let of = |kind: &str| {
        rows.iter()
            .filter(|row| row["kind"].as_str() == Some(kind))
            .count()
    };
    (of("login"), of("command"), of("download"))
}

/// The sessions among the rows: `[{id, srcIp, sensors, first, last, events,
/// logins, commands, downloads}]`, newest session first. Rows with no
/// session are not sessions.
pub fn session_summaries(rows: &[Value]) -> Value {
    Value::Array(
        summaries(rows)
            .into_iter()
            .map(|(_, summary)| summary)
            .collect(),
    )
}

fn summaries(rows: &[Value]) -> Vec<(String, Value)> {
    let mut order: Vec<&str> = Vec::new();
    let mut groups: HashMap<&str, Vec<&Value>> = HashMap::new();
    for row in rows {
        if let Some(session) = text(row, "/session") {
            groups.entry(session).or_insert_with(|| {
                order.push(session);
                Vec::new()
            });
            groups.get_mut(session).expect("just inserted").push(row);
        }
    }
    let mut out: Vec<(String, Value)> = order
        .into_iter()
        .map(|id| {
            let rows = &groups[id];
            let times: BTreeSet<&str> = rows.iter().map(|row| time(row)).collect();
            let (logins, commands, downloads) = kind_counts(rows);
            let summary = json!({
                "id": id,
                "srcIp": src_ip(rows[0]),
                "sensors": distinct(rows.iter().map(|row| text(row, "/sensor").unwrap_or(""))),
                "first": times.first().copied().unwrap_or(""),
                "last": times.last().copied().unwrap_or(""),
                "events": rows.len(),
                "logins": logins,
                "commands": commands,
                "downloads": downloads,
            });
            (id.to_string(), summary)
        })
        .collect();
    out.sort_by(|a, b| {
        b.1["last"]
            .as_str()
            .unwrap_or("")
            .cmp(a.1["last"].as_str().unwrap_or(""))
    });
    out
}

/// Session buckets (`{session, events, first, last}`, the aggregation's
/// complete answer) with each session's sensors and per-kind counts taken
/// from the rows, the counts only when the rows hold every one of its events.
pub fn session_buckets(buckets: &[Value], rows: &[Value]) -> Value {
    let derived: HashMap<String, Value> = summaries(rows).into_iter().collect();
    Value::Array(
        buckets
            .iter()
            .filter_map(|bucket| {
                let id = match &bucket["session"] {
                    Value::String(text) if !text.is_empty() => text.clone(),
                    Value::String(_) | Value::Null => return None,
                    other => other.to_string(),
                };
                let events = bucket["events"].as_u64().unwrap_or(0);
                let rows = derived.get(&id);
                let pick = |field: &str| {
                    bucket[field]
                        .as_str()
                        .map(str::to_string)
                        .or_else(|| rows.and_then(|row| row[field].as_str().map(str::to_string)))
                        .unwrap_or_default()
                };
                let mut out = json!({
                    "id": id,
                    "srcIp": rows.map_or(json!(""), |row| row["srcIp"].clone()),
                    "sensors": rows.map_or(json!([]), |row| row["sensors"].clone()),
                    "first": pick("first"),
                    "last": pick("last"),
                    "events": events,
                });
                if let Some(row) = rows.filter(|row| row["events"].as_u64() == Some(events)) {
                    for field in ["logins", "commands", "downloads"] {
                        out[field] = row[field].clone();
                    }
                }
                Some(out)
            })
            .collect(),
    )
}

/// Address → events among the rows, most first.
pub fn source_counts(rows: &[Value]) -> Value {
    let mut counts: Vec<(&str, u64)> = Vec::new();
    for row in rows {
        let ip = src_ip(row);
        match counts.iter_mut().find(|(key, _)| *key == ip) {
            Some(entry) => entry.1 += 1,
            None => counts.push((ip, 1)),
        }
    }
    counts.sort_by_key(|entry| std::cmp::Reverse(entry.1));
    Value::Array(
        counts
            .into_iter()
            .map(|(ip, count)| json!({"id": ip, "label": ip, "count": count}))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn networks_count_addresses_per_network_most_first() {
        let networks = networks(["192.0.2.7", "192.0.2.9", "2001:db8:1::5", "198.51.100.1", "not an address"]);
        assert_eq!(
            networks,
            json!([
                {"id": "192.0.2.0/24", "label": "192.0.2.0/24", "count": 2},
                {"id": "198.51.100.0/24", "label": "198.51.100.0/24", "count": 1},
                {"id": "2001:db8:1::/48", "label": "2001:db8:1::/48", "count": 1}
            ])
        );
    }

    use super::*;

    fn row(ip: &str, time: &str, extra: Value) -> Value {
        let mut row = json!({"src_ip": ip, "time": time, "sensor": "cowrie", "port": 22, "country": "NL", "session": "", "pivots": {}, "record": {"honeypot": {}}});
        for (key, value) in extra.as_object().into_iter().flatten() {
            row[key] = value.clone();
        }
        row
    }

    #[test]
    fn networks_are_the_slash_24_and_slash_48() {
        assert_eq!(
            network_of("198.51.100.7").as_deref(),
            Some("198.51.100.0/24")
        );
        assert_eq!(
            network_of("2001:db8:1:2::5").as_deref(),
            Some("2001:db8:1::/48")
        );
        assert_eq!(network_of("not an address"), None);
    }

    #[test]
    fn a_group_has_one_member_per_address_and_its_leaderboards() {
        let rows = vec![
            row(
                "198.51.100.7",
                "2026-12-13T02:00:00Z",
                json!({"session": "s1", "pivots": {"user": "root", "pass": "toor"}}),
            ),
            row(
                "198.51.100.7",
                "2026-12-13T01:00:00Z",
                json!({"session": "s1", "sensor": "dionaea", "port": 445}),
            ),
            row(
                "203.0.113.9",
                "2026-12-13T03:00:00Z",
                json!({"country": "", "pivots": {"user": "root", "pass": "toor"}, "record": {"honeypot": {"shasum": "ab"}}}),
            ),
        ];
        let group = fold(&rows);
        assert_eq!(
            group["members"][0],
            json!({"ip": "198.51.100.7", "country": "NL", "org": "", "events": 2, "logins": 0, "sessions": 1, "sensors": ["cowrie", "dionaea"], "first": "2026-12-13T01:00:00Z", "last": "2026-12-13T02:00:00Z"})
        );
        assert_eq!(group["members"][1]["country"], "");
        assert_eq!(group["first"], "2026-12-13T01:00:00Z");
        assert_eq!(group["last"], "2026-12-13T03:00:00Z");
        assert_eq!(
            group["networks"],
            json!([{"id": "198.51.100.0/24", "label": "198.51.100.0/24", "count": 1}, {"id": "203.0.113.0/24", "label": "203.0.113.0/24", "count": 1}])
        );
        assert_eq!(
            group["ports"],
            json!([{"id": "22", "label": "22", "count": 2}, {"id": "445", "label": "445", "count": 1}])
        );
        assert_eq!(
            group["credentials"],
            json!([{"id": "root", "label": "root", "count": 2}, {"id": "", "label": "", "count": 1}])
        );
        assert_eq!(
            group["countries"],
            json!([{"id": "NL", "label": "NL", "count": 2}])
        );
    }

    #[test]
    fn a_signal_is_shared_by_two_addresses_or_more() {
        let rows = vec![
            row(
                "198.51.100.7",
                "t1",
                json!({"pivots": {"user": "root", "pass": "toor", "asn": "AS1"}}),
            ),
            row(
                "203.0.113.9",
                "t2",
                json!({"pivots": {"user": "root", "pass": "toor", "asn": "AS2"}}),
            ),
            row(
                "203.0.113.9",
                "t3",
                json!({"pivots": {"user": "root", "pass": "toor"}}),
            ),
        ];
        assert_eq!(
            shared_signals(&rows),
            json!([{"id": "credential:root:toor", "kind": "credential", "value": "root:toor", "members": ["198.51.100.7", "203.0.113.9"]}])
        );
    }

    #[test]
    fn sessions_are_newest_first_with_counts_by_kind() {
        let rows = vec![
            row(
                "198.51.100.7",
                "2026-12-13T01:00:00Z",
                json!({"session": "old", "kind": "login"}),
            ),
            row(
                "198.51.100.7",
                "2026-12-13T02:00:00Z",
                json!({"session": "new", "kind": "command"}),
            ),
            row(
                "198.51.100.7",
                "2026-12-13T02:30:00Z",
                json!({"session": "new", "kind": "download"}),
            ),
            row("198.51.100.7", "2026-12-13T03:00:00Z", json!({})),
        ];
        let sessions = session_summaries(&rows);
        assert_eq!(sessions[0]["id"], "new");
        assert_eq!(sessions[0]["events"], 2);
        assert_eq!(
            (
                sessions[0]["commands"].clone(),
                sessions[0]["downloads"].clone(),
                sessions[0]["logins"].clone()
            ),
            (json!(1), json!(1), json!(0))
        );
        assert_eq!(sessions[1]["id"], "old");
        assert_eq!(sessions.as_array().unwrap().len(), 2);

        // A bucket the rows hold whole gets the counts; one they hold in part does not.
        let buckets = vec![
            json!({"session": "new", "events": 2, "first": "a", "last": "b"}),
            json!({"session": "old", "events": 5}),
            json!({"session": "", "events": 1}),
        ];
        let rows_of = session_buckets(&buckets, &rows);
        assert_eq!(rows_of[0]["commands"], 1);
        assert_eq!(rows_of[0]["first"], "a");
        assert!(rows_of[1].get("logins").is_none());
        assert_eq!(rows_of[1]["first"], "2026-12-13T01:00:00Z");
        assert_eq!(rows_of.as_array().unwrap().len(), 2);
    }

    #[test]
    fn sources_are_counted_most_first() {
        let rows = vec![
            row("a", "t", json!({})),
            row("b", "t", json!({})),
            row("b", "t", json!({})),
        ];
        assert_eq!(
            source_counts(&rows),
            json!([{"id": "b", "label": "b", "count": 2}, {"id": "a", "label": "a", "count": 1}])
        );
    }
}
