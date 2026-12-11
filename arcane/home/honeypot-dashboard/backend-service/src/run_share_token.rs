//! Signed, expiring share-link tokens for one run's report (#4102), issued
//! and checked here (apiary-dashboard#578).
//!
//! A token is `<payload>.<signature>`: the payload is the JSON claims
//! `{"v":1,"run":…,"share":…,"exp":…}` in base64url, the signature is
//! HMAC-SHA256 over the payload text with `SHARE_LINK_SECRET`, base64url.
//! That is the format the dashboard's BFF signed until the signing moved
//! here, with the same secret, so every link it issued still opens. The
//! token proves this deployment issued it and that its expiry was not
//! changed; it grants nothing by itself: the share record on the run is
//! checked on every open, so a revoked link stops working at once.

use aws_lc_rs::hmac;
use base64::Engine;
use serde::Deserialize;
use serde_json::json;

/// The secret's minimum length, as the BFF required.
pub const MIN_SECRET_LEN: usize = 32;

/// The signing secret, from `SHARE_LINK_SECRET` or the 0600 file named by
/// `SHARE_LINK_SECRET_FILE`; None when neither is set or it is too short.
pub fn secret() -> Option<Vec<u8>> {
    let env = |name: &str| std::env::var(name).ok();
    let read = |path: &str| std::fs::read_to_string(path);
    match crate::trust::secret(&env, &read, "SHARE_LINK_SECRET") {
        Ok(Some(key)) if key.len() >= MIN_SECRET_LEN => Some(key.into_bytes()),
        Ok(Some(_)) => {
            tracing::warn!("SHARE_LINK_SECRET is shorter than {MIN_SECRET_LEN} characters; share links are off");
            None
        }
        _ => None,
    }
}

fn b64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn key(secret: &[u8]) -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, secret)
}

/// The token naming one share on one run, valid until `exp` (Unix seconds).
pub fn sign(run: &str, share: &str, exp: i64, secret: &[u8]) -> String {
    let payload = b64url(json!({"v": 1, "run": run, "share": share, "exp": exp}).to_string().as_bytes());
    let mac = hmac::sign(&key(secret), payload.as_bytes());
    format!("{payload}.{}", b64url(mac.as_ref()))
}

/// What a valid token names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    pub run: String,
    pub share: String,
    pub exp: i64,
}

/// Why a token is refused, in the words the shared page uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Malformed,
    Signature,
    Expired,
}

impl Refusal {
    pub fn reason(self) -> &'static str {
        match self {
            Refusal::Malformed => "malformed",
            Refusal::Signature => "signature",
            Refusal::Expired => "expired",
        }
    }
}

#[derive(Deserialize)]
struct Wire {
    v: u8,
    run: String,
    share: String,
    exp: i64,
}

/// Checks the signature (in constant time) before reading anything, then the
/// claims, then the expiry against `now` (Unix seconds).
pub fn verify(token: &str, secret: &[u8], now: i64) -> Result<Claims, Refusal> {
    let (payload, signature) = token.split_once('.').ok_or(Refusal::Malformed)?;
    if payload.is_empty() || signature.is_empty() || signature.contains('.') {
        return Err(Refusal::Malformed);
    }
    let given = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(signature).map_err(|_| Refusal::Signature)?;
    hmac::verify(&key(secret), payload.as_bytes(), &given).map_err(|_| Refusal::Signature)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload).map_err(|_| Refusal::Malformed)?;
    let wire: Wire = serde_json::from_slice(&bytes).map_err(|_| Refusal::Malformed)?;
    if wire.v != 1 || wire.run.is_empty() || wire.share.is_empty() {
        return Err(Refusal::Malformed);
    }
    if wire.exp <= now {
        return Err(Refusal::Expired);
    }
    Ok(Claims { run: wire.run, share: wire.share, exp: wire.exp })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";
    const NOW: i64 = 1_765_000_000;

    #[test]
    fn a_signed_token_verifies_until_it_expires() {
        let token = sign("run_1", "share_1", NOW + 60, SECRET);
        assert_eq!(verify(&token, SECRET, NOW), Ok(Claims { run: "run_1".into(), share: "share_1".into(), exp: NOW + 60 }));
        assert_eq!(verify(&token, SECRET, NOW + 60), Err(Refusal::Expired));
    }

    /// A token the dashboard's BFF signed (server/runShare.ts) opens here: the
    /// same payload text, HMAC and encoding.
    #[test]
    fn a_link_the_bff_signed_still_opens() {
        let payload = b64url(br#"{"v":1,"run":"run_1","share":"share_1","exp":1765000060}"#);
        let mac = hmac::sign(&key(SECRET), payload.as_bytes());
        let token = format!("{payload}.{}", b64url(mac.as_ref()));
        assert_eq!(verify(&token, SECRET, NOW).map(|c| c.share), Ok("share_1".into()));
    }

    #[test]
    fn any_change_breaks_the_signature() {
        let token = sign("run_1", "share_1", NOW + 60, SECRET);
        let (_, signature) = token.split_once('.').unwrap();
        let extended = b64url(br#"{"v":1,"run":"run_1","share":"share_1","exp":1865000060}"#);
        assert_eq!(verify(&format!("{extended}.{signature}"), SECRET, NOW), Err(Refusal::Signature));
        assert_eq!(verify(&token, b"another-secret-another-secret-xx", NOW), Err(Refusal::Signature));
        assert_eq!(verify(&token[..token.len() - 2], SECRET, NOW), Err(Refusal::Signature));
    }

    #[test]
    fn junk_is_malformed() {
        for junk in ["", "a", "a.", ".b", "a.b.c"] {
            assert_eq!(verify(junk, SECRET, NOW), Err(Refusal::Malformed), "{junk}");
        }
        let payload = b64url(b"not json");
        let mac = hmac::sign(&key(SECRET), payload.as_bytes());
        assert_eq!(verify(&format!("{payload}.{}", b64url(mac.as_ref())), SECRET, NOW), Err(Refusal::Malformed));
    }
}
