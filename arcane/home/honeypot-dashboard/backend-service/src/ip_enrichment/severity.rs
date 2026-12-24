//! How serious one sensor event is, from what happened in it (#3559).
//!
//! | rating   | evidence |
//! |----------|----------|
//! | critical | a file reached the sensor, or a control command to industrial equipment |
//! | high     | a login that worked, a command that ran, a device restart or configuration write |
//! | medium   | a login attempt, an exploit or a download tried in a request |
//! | low      | scanning, reading from an industrial device |
//!
//! No evidence, no rating: an event without a technique stays unrated instead
//! of getting a made-up "low". The ingest pipeline copies the rating to
//! `event.severity` as a number (docs/EVENT-SEVERITY.md).

use serde_json::Value;

pub(super) fn rate(persona: &str, e: &Value, techniques: &[String]) -> Option<&'static str> {
    let text = |key: &str| e.get(key).and_then(Value::as_str).unwrap_or("");
    let has = |id: &str| techniques.iter().any(|t| t == id || t.starts_with(&format!("{id}.")));

    if !text("canonical_shasum").is_empty() {
        return Some("critical");
    }
    if persona == "dnp3" {
        match crate::ics_severity::dnp3_function_severity(text("app_function")) {
            "" => {}
            band => return Some(band),
        }
    }
    let ran = !text("canonical_command").is_empty() && !super::attck::command_is_request_body(persona);
    let logged_in = matches!(text("eventid"), "cowrie.login.success" | "cowrie.telnet.exploit_success");
    if ran || logged_in || has("T1692") {
        Some("high")
    } else if has("T1110") || has("T1190") || has("T1059") || has("T1105") {
        Some("medium")
    } else if has("T1595") || has("T0886") {
        Some("low")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::super::attck::promote_attck_technique_fields;
    use serde_json::{json, Value};

    fn rated(persona: &str, mut e: Value) -> Value {
        promote_attck_technique_fields(persona, &mut e);
        e["canonical_severity"].clone()
    }

    #[test]
    fn each_band_has_its_evidence() {
        for (want, persona, event) in [
            ("critical", "cowrie", json!({"eventid": "cowrie.session.file_download", "canonical_shasum": "ab12"})),
            ("critical", "dnp3", json!({"app_function": "direct_operate"})),
            ("high", "dnp3", json!({"app_function": "cold_restart"})),
            ("high", "cowrie", json!({"eventid": "cowrie.login.success", "canonical_user": "root"})),
            ("high", "cowrie", json!({"eventid": "cowrie.command.input", "canonical_command": "uname -a"})),
            ("medium", "cowrie", json!({"eventid": "cowrie.login.failed"})),
            ("medium", "http-honeypot", json!({"path": "/wp-login.php"})),
            ("low", "http-honeypot", json!({"path": "/", "canonical_fingerprint": "zgrab"})),
            ("low", "conpot", json!({"event": "connect"})),
            ("low", "dnp3", json!({"app_function": "read"})),
        ] {
            assert_eq!(rated(persona, event.clone()), want, "{persona} {event}");
        }
    }

    #[test]
    fn no_evidence_no_rating() {
        assert_eq!(rated("cowrie", json!({"eventid": "cowrie.session.connect"})), Value::Null);
        assert_eq!(rated("rdp-honeypot", json!({"event": "connect", "canonical_user": "abc"})), Value::Null);
    }
}
