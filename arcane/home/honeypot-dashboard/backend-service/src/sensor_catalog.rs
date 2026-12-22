//! What each sensor is and how to read its own fields (#4112).
//!
//! The rows come from the sensor add-on manifests: `scripts/apiary addon render`
//! writes `generated/sensor-catalog.json` from `addons/*/addon.yaml`, and CI
//! fails when the two differ. The dashboard used to keep the same list by hand
//! (`sensorSpecs.ts`), so a new sensor had to be described twice.

use std::collections::HashMap;
use std::sync::LazyLock;

use serde_json::{json, Value};

static CATALOG: LazyLock<HashMap<String, Value>> = LazyLock::new(|| {
    let doc: Value =
        serde_json::from_str(include_str!("generated/sensor-catalog.json")).expect("the generated catalog is valid JSON");
    let mut rows: HashMap<String, Value> = doc["sensors"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| Some((row["id"].as_str()?.to_string(), row.clone())))
        .collect();
    // Not a sensor add-on, but its events open on the same page.
    rows.insert(
        "suricata".into(),
        json!({
            "kind": "Suricata IDS",
            "what": "Network IDS on the edge: signature alerts over the traffic the portbridge forwards",
            "protocols": ["tcp", "udp"], "ports": [], "ingress": ["direct"],
            "columns": [
                {"header": "signature", "field": "alert.signature"},
                {"header": "category", "field": "alert.category", "badge": "warning"},
                {"header": "protocol", "field": "app_proto", "badge": "info"},
            ],
            "artefacts": [{"label": "Alert", "field": "alert"}],
        }),
    );
    rows
});

fn pick(sensor: &str, keys: &[&str]) -> Value {
    let row = CATALOG.get(sensor);
    keys.iter()
        .map(|key| {
            let empty = if matches!(*key, "kind" | "what") { json!("") } else { json!([]) };
            (key.to_string(), row.map_or(empty, |row| row[*key].clone()))
        })
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// What the sensor is: `{kind, what, protocols, ports, ingress}`, each empty
/// for a sensor no manifest describes.
pub fn about(sensor: &str) -> Value {
    pick(sensor, &["kind", "what", "protocols", "ports", "ingress"])
}

/// How to read its events: `{what, nameLabel?, columns, artefacts}`. A column's
/// `field` is a path under `honeypot`, or several names of which the first
/// present counts. `nameLabel` is there when the recorded name is not a login's.
pub fn reading(sensor: &str) -> Value {
    let mut reading = pick(sensor, &["what", "columns", "artefacts"]);
    if let Some(label) = CATALOG.get(sensor).and_then(|row| row.get("nameLabel")) {
        reading["nameLabel"] = label.clone();
    }
    reading
}

/// The document fields the event table needs: every column and the first
/// artefact, the one the table shows.
pub fn table_fields(sensor: &str) -> Vec<String> {
    let Some(row) = CATALOG.get(sensor) else { return Vec::new() };
    let columns = row["columns"].as_array().into_iter().flatten();
    let artefact = row["artefacts"].as_array().and_then(|all| all.first());
    columns
        .chain(artefact)
        .flat_map(|item| match &item["field"] {
            Value::Array(names) => names.clone(),
            name => vec![name.clone()],
        })
        .filter_map(|name| Some(format!("honeypot.{}", name.as_str()?)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_manifest_sensor_can_be_read() {
        assert!(CATALOG.len() > 25);
        for sensor in CATALOG.keys() {
            let reading = reading(sensor);
            assert_ne!(reading["what"], "", "{sensor}");
            assert!(!reading["columns"].as_array().unwrap().is_empty(), "{sensor}");
            assert_ne!(about(sensor)["kind"], "", "{sensor}");
        }
    }

    /// apiary-dashboard#573: the RDP sensor closes before any authentication,
    /// so nothing in its description may read as a login.
    #[test]
    fn rdp_speaks_of_a_claimed_name_not_of_credentials() {
        let rdp = reading("rdp-honeypot");
        assert_eq!(rdp["nameLabel"], "Claimed name");
        assert!(rdp["what"].as_str().unwrap().contains("claimed in its mstshash cookie"));
        let all = CATALOG["rdp-honeypot"].to_string().to_lowercase();
        for word in ["credential", "password", "login"] {
            assert!(!all.contains(word), "{word}");
        }
        let cowrie = reading("cowrie");
        assert!(cowrie["what"].as_str().unwrap().contains("credentials tried"));
        assert!(cowrie.get("nameLabel").is_none());
    }

    #[test]
    fn an_unknown_sensor_reads_as_empty() {
        assert_eq!(reading("new-sensor"), json!({"what": "", "columns": [], "artefacts": []}));
        assert_eq!(about("new-sensor")["ports"], json!([]));
        assert!(table_fields("new-sensor").is_empty());
    }

    #[test]
    fn the_table_asks_for_every_name_of_a_column_and_the_first_artefact() {
        let fields = table_fields("hellpot");
        for name in ["honeypot.path", "honeypot.URL", "honeypot.USERAGENT", "honeypot.message"] {
            assert!(fields.iter().any(|f| f == name), "{name}: {fields:?}");
        }
    }
}
