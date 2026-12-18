//! The few top-level fields the workbench reconcile reads from an analyzer
//! result, parsed without building the rest of the document (#4196).
//!
//! A result is mostly bulk the reconcile never looks at: a CAPE report's
//! `behavior.processes` call trace, Ghidra's function list, a sandbox run's
//! event timeline. `serde_json::from_slice::<Value>` builds all of it, at
//! five to twenty times the file size: measured on the live 87 MB CAPE
//! result, a parse of its first 32 MiB peaked at 173 MB and eight at once
//! at 1.37 GB. Here every field that is not asked for is skipped by the
//! parser (`IgnoredAny`), so the cost is the body that was read and a few
//! strings.
//!
//! Four shapes are asked for: a scalar (`Keep`, any array or object there
//! reads as null), the length of an array (`Count`, anything else is 0), a
//! nested object of which only some scalars are wanted (`Pick`), and a nested
//! object read with its own field list (`Nested`, for a value deeper down).

use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

/// How one top-level field is read.
#[derive(Clone, Copy)]
pub enum Field {
    /// A scalar as it is. An array or object here is skipped and reads as null.
    Keep,
    /// The number of elements of an array, as an integer; 0 for anything else.
    Count,
    /// Only these scalars of a nested object; null stays null, any other
    /// non-object reads as null.
    Pick(&'static [&'static str]),
    /// A nested object read with its own field list (any field shape,
    /// nesting allowed); anything that is not an object reads as null.
    Nested(&'static [(&'static str, Field)]),
}

/// Parses `body` as a JSON object and returns only the fields in `spec`.
/// `None` when the body is not a JSON object.
pub fn parse(body: &[u8], spec: &[(&str, Field)]) -> Option<Map<String, Value>> {
    let mut de = serde_json::Deserializer::from_slice(body);
    let map = Envelope { spec }.deserialize(&mut de).ok()?;
    de.end().ok()?;
    Some(map)
}

struct Envelope<'a> {
    spec: &'a [(&'a str, Field)],
}

impl<'de> DeserializeSeed<'de> for Envelope<'_> {
    type Value = Map<String, Value>;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Envelope<'_> {
    type Value = Map<String, Value>;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            match self.spec.iter().find(|(name, _)| *name == key).map(|(_, field)| *field) {
                Some(Field::Keep) => {
                    let value = map.next_value_seed(Scalar)?;
                    out.insert(key, value);
                }
                Some(Field::Count) => {
                    let count = map.next_value_seed(Count)?;
                    out.insert(key, Value::from(count));
                }
                Some(Field::Pick(names)) => {
                    let value = map.next_value_seed(Pick { names })?;
                    out.insert(key, value);
                }
                Some(Field::Nested(spec)) => {
                    let value = map.next_value_seed(Nested { spec })?;
                    out.insert(key, value);
                }
                None => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(out)
    }
}

/// A scalar value; an array or object is drained and reads as null.
struct Scalar;

impl<'de> DeserializeSeed<'de> for Scalar {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Scalar {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_string()))
    }
    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Value::Null)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(Value::Null)
    }
}

/// The length of an array without building its elements; 0 for anything else.
struct Count;

impl<'de> DeserializeSeed<'de> for Count {
    type Value = u64;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<u64, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Count {
    type Value = u64;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<u64, E> {
        Ok(0)
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<u64, E> {
        Ok(0)
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<u64, E> {
        Ok(0)
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<u64, E> {
        Ok(0)
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<u64, E> {
        Ok(0)
    }
    fn visit_unit<E: de::Error>(self) -> Result<u64, E> {
        Ok(0)
    }
    fn visit_none<E: de::Error>(self) -> Result<u64, E> {
        Ok(0)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<u64, A::Error> {
        let mut n = 0;
        while seq.next_element::<IgnoredAny>()?.is_some() {
            n += 1;
        }
        Ok(n)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<u64, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(0)
    }
}

/// Some scalars of a nested object.
struct Pick {
    names: &'static [&'static str],
}

impl<'de> DeserializeSeed<'de> for Pick {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Pick {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Value::Null)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if self.names.contains(&key.as_str()) {
                let value = map.next_value_seed(Scalar)?;
                out.insert(key, value);
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(Value::Object(out))
    }
}

/// A nested object read with its own field list; null for anything else.
struct Nested {
    spec: &'static [(&'static str, Field)],
}

impl<'de> DeserializeSeed<'de> for Nested {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Nested {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Value::Null)
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Value, A::Error> {
        Envelope { spec: self.spec }.visit_map(map).map(Value::Object)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SPEC: &[(&str, Field)] = &[
        ("exit_status", Field::Keep),
        ("error", Field::Keep),
        ("functions", Field::Count),
        ("revdeck", Field::Pick(&["workflow", "tool_calls"])),
    ];

    #[test]
    fn only_the_asked_fields_come_back() {
        let body = br#"{"exit_status":"ok","functions":[{"a":1},{"b":[1,2]},3],
            "report":{"behavior":{"processes":[{"calls":[1,2,3]}]}},
            "revdeck":{"workflow":"triage","tool_calls":4,"answer":"long text","steps":[1]}}"#;
        let map = parse(body, SPEC).expect("an object");
        assert_eq!(Value::Object(map), json!({"exit_status": "ok", "functions": 3, "revdeck": {"workflow": "triage", "tool_calls": 4}}));
    }

    #[test]
    fn wrong_shapes_read_as_null_or_zero() {
        let body = br#"{"exit_status":{"nested":true},"functions":"many","revdeck":null,"error":[1]}"#;
        let map = parse(body, SPEC).expect("an object");
        assert_eq!(Value::Object(map), json!({"exit_status": null, "error": null, "functions": 0, "revdeck": null}));
    }

    #[test]
    fn nested_fields_are_read_by_their_own_list() {
        const DEEP: &[(&str, Field)] =
            &[("run_options", Field::Nested(&[("requested", Field::Nested(&[("run_id", Field::Keep)]))]))];
        let body = br#"{"run_options":{"requested":{"run_id":"run_ab","network_mode":"mitm"},"applied":{"x":1}},"timeline":[1]}"#;
        let map = parse(body, DEEP).expect("an object");
        assert_eq!(Value::Object(map), json!({"run_options": {"requested": {"run_id": "run_ab"}}}));
        let map = parse(br#"{"run_options":null}"#, DEEP).expect("an object");
        assert_eq!(Value::Object(map), json!({"run_options": null}));
        let map = parse(br#"{"run_options":{"requested":"text"}}"#, DEEP).expect("an object");
        assert_eq!(Value::Object(map), json!({"run_options": {"requested": null}}));
    }

    #[test]
    fn a_body_that_is_not_one_object_is_none() {
        assert!(parse(b"[1,2]", SPEC).is_none());
        assert!(parse(b"not json", SPEC).is_none());
        assert!(parse(br#"{"exit_status":"ok""#, SPEC).is_none(), "truncated");
        assert!(parse(br#"{"exit_status":"ok"} {}"#, SPEC).is_none(), "trailing data");
    }
}
