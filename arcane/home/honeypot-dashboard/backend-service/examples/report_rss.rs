//! Run each mode in a fresh process with GNU time. Models the worker's
//! save allocations through request serialization, excluding HTTP and PDF rendering.
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::hint::black_box;

fn send(doc: Value) {
    black_box(serde_json::to_vec(&doc).unwrap());
}

fn main() {
    let mode = std::env::args().nth(1).unwrap();
    let pdf = vec![255_u8; 12 << 20];
    let mut doc = json!({"id":"r0","size_bytes":pdf.len(),"title":"Synthetic"});
    match mode.as_str() {
        "legacy" => {
            let encoded = STANDARD.encode(&pdf);
            doc["pdf_base64"] = json!(encoded);
            assert!(serde_json::to_vec(&doc).unwrap().len() <= 24 << 20);
            send(doc);
            black_box((pdf, encoded));
        }
        "inline" => {
            doc["pdf_base64"] = json!("");
            let envelope = serde_json::to_vec(&doc).unwrap().len();
            assert!(envelope + base64::encoded_len(pdf.len(), true).unwrap() <= 24 << 20);
            doc["pdf_base64"] = Value::String(STANDARD.encode(pdf));
            send(doc);
        }
        "split" => {
            doc["sha256"] = json!(STANDARD.encode(Sha256::digest(&pdf)));
            let mut payload = json!({});
            payload["pdf_base64"] = Value::String(STANDARD.encode(pdf));
            send(payload);
            send(doc);
        }
        _ => panic!("expected legacy, inline or split"),
    }
}
