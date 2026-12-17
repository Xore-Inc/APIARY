//! Access codes, lockout and the access log of run-report share links
//! (APIARY #4102, refinement of 2026-12-01).
//!
//! A share link opens for a signed-in user, or for anyone who holds the link's
//! access code. The code is generated with the link, shown once to its creator,
//! and only its salted SHA-256 is kept. Wrong codes count against the link and
//! lock it for code holders after `MAX_FAILED_ATTEMPTS`; the BFF also limits
//! attempts per client address. Every open and every refused attempt is logged
//! on the link, for its run's owner and administrators.
//!
//! The record lives in its own index, one document per share, so the code hash
//! never travels with the run document (which the owner's pages read).
//!
//! Why salted SHA-256 and not a slow hash: the code has about 49 bits of
//! entropy (10 characters from a 31-character alphabet), online guessing is
//! capped by the lockout and the BFF's per-address limit, and an offline attack
//! needs read access to this index, which already holds every run. A per-link
//! salt keeps equal codes from matching across links.

use rand::{Rng, RngExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const ACCESS_INDEX: &str = "dashboard-run-share-access-v1";
/// Wrong codes after which the link refuses every code holder.
pub const MAX_FAILED_ATTEMPTS: u32 = 5;
/// Log entries kept per link, newest last; older ones are dropped, the counts stay.
pub const MAX_ENTRIES: usize = 500;
pub const CODE_LEN: usize = 10;
/// No 0/O, 1/I/L: a code is read out or typed by hand.
const CODE_ALPHABET: &[u8] = b"23456789ABCDEFGHJKMNPQRSTUVWXYZ";
const MAX_USER_AGENT: usize = 300;
const MAX_CLIENT: usize = 64;

/// One open of a link, or one refused attempt.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct AccessEntry {
    #[serde(skip_serializing_if = "String::is_empty", deserialize_with = "crate::workbench_domain::nullable_stamp")]
    pub at: String,
    /// `user` (a signed-in user) or `code` (a code holder).
    pub via: String,
    /// The signed-in user's name; empty for a code holder.
    pub user: String,
    /// `ok`, `bad_code` or `locked`.
    pub outcome: String,
    /// The client's network as the BFF reports it (truncated, not the address).
    pub client: String,
    pub user_agent: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct ShareAccess {
    pub run_id: String,
    pub share_id: String,
    pub salt: String,
    pub code_hash: String,
    pub failed_attempts: u32,
    #[serde(skip_serializing_if = "String::is_empty", deserialize_with = "crate::workbench_domain::nullable_stamp")]
    pub locked_at: String,
    pub views: u64,
    #[serde(skip_serializing_if = "String::is_empty", deserialize_with = "crate::workbench_domain::nullable_stamp")]
    pub last_access_at: String,
    pub entries: Vec<AccessEntry>,
}

/// What an attempt to open a link came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opened {
    Granted,
    /// A wrong or missing code; `locked` when this attempt locked the link.
    BadCode { locked: bool, attempts_left: u32 },
    /// The link is locked for code holders.
    Locked,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A fresh access code.
pub fn new_code() -> String {
    let mut rng = rand::rng();
    (0..CODE_LEN)
        .map(|_| CODE_ALPHABET[rng.random_range(0..CODE_ALPHABET.len())] as char)
        .collect()
}

/// The code as typed, normalized: case, spaces and dashes do not matter.
pub fn normalize_code(code: &str) -> String {
    code.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .flat_map(char::to_uppercase)
        .collect()
}

pub fn hash_code(salt: &str, code: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(normalize_code(code).as_bytes());
    hex(&hasher.finalize())
}

/// Equal strings, compared without an early exit.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The access record for a new link, holding only the hash of `code`.
pub fn new_access(run_id: &str, share_id: &str, code: &str) -> ShareAccess {
    let mut salt = [0u8; 16];
    rand::rng().fill_bytes(&mut salt);
    let salt = hex(&salt);
    ShareAccess {
        run_id: run_id.to_string(),
        share_id: share_id.to_string(),
        code_hash: hash_code(&salt, code),
        salt,
        ..ShareAccess::default()
    }
}

fn clip(value: &str, max: usize) -> String {
    value.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// Decides one attempt and records it. A signed-in `viewer` opens the link
/// without a code, even when it is locked for code holders. A code holder
/// needs the right code and a link that is not locked.
pub fn open(
    access: &mut ShareAccess,
    viewer: Option<&str>,
    code: Option<&str>,
    client: &str,
    user_agent: &str,
    now: &str,
) -> Opened {
    let viewer = viewer.map(str::trim).filter(|v| !v.is_empty());
    let mut entry = AccessEntry {
        at: now.to_string(),
        via: if viewer.is_some() { "user" } else { "code" }.to_string(),
        user: viewer.map(|v| clip(v, 120)).unwrap_or_default(),
        outcome: "ok".to_string(),
        client: clip(client, MAX_CLIENT),
        user_agent: clip(user_agent, MAX_USER_AGENT),
    };
    let outcome = if viewer.is_some() {
        Opened::Granted
    } else if !access.locked_at.is_empty() {
        Opened::Locked
    } else {
        let given = code.map(normalize_code).unwrap_or_default();
        let right = !access.code_hash.is_empty() && !given.is_empty() && same(&hash_code(&access.salt, &given), &access.code_hash);
        if right {
            Opened::Granted
        } else {
            access.failed_attempts += 1;
            let locked = access.failed_attempts >= MAX_FAILED_ATTEMPTS;
            if locked {
                access.locked_at = now.to_string();
            }
            Opened::BadCode { locked, attempts_left: MAX_FAILED_ATTEMPTS.saturating_sub(access.failed_attempts) }
        }
    };
    match outcome {
        Opened::Granted => {
            access.views += 1;
            access.last_access_at = now.to_string();
        }
        Opened::BadCode { .. } => entry.outcome = "bad_code".to_string(),
        Opened::Locked => entry.outcome = "locked".to_string(),
    }
    access.entries.push(entry);
    if access.entries.len() > MAX_ENTRIES {
        let excess = access.entries.len() - MAX_ENTRIES;
        access.entries.drain(..excess);
    }
    outcome
}

/// What the run's owner and administrators see: counts, lock state and the
/// log, newest first. Never the salt or the hash.
pub fn summary(access: &ShareAccess) -> Value {
    json!({
        "share_id": access.share_id,
        "views": access.views,
        "last_access_at": access.last_access_at,
        "failed_attempts": access.failed_attempts,
        "locked_at": access.locked_at,
        "has_code": !access.code_hash.is_empty(),
        "entries": access.entries.iter().rev().collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "2026-12-01T03:00:00Z";

    #[test]
    fn unset_access_dates_are_omitted_but_the_summary_keeps_its_strings() {
        let access: ShareAccess = serde_json::from_value(json!({
            "locked_at": null, "last_access_at": "", "entries": [{"at": NOW}]
        })).unwrap();
        let stored = serde_json::to_value(&access).unwrap();
        for field in ["locked_at", "last_access_at"] {
            assert!(stored.get(field).is_none());
            assert_eq!(summary(&access)[field], "");
        }
        assert_eq!(stored["entries"][0]["at"], NOW);
    }

    #[test]
    fn a_code_is_ten_unambiguous_characters_and_only_its_hash_is_kept() {
        let code = new_code();
        assert_eq!(code.len(), CODE_LEN);
        assert!(code.bytes().all(|b| CODE_ALPHABET.contains(&b)));
        let access = new_access("run_1", "share_1", &code);
        let stored = serde_json::to_string(&access).unwrap();
        assert!(!stored.contains(&code), "the code itself is never stored");
        assert_eq!(access.code_hash, hash_code(&access.salt, &code));
        assert_ne!(new_access("run_1", "share_2", &code).code_hash, access.code_hash, "a per-link salt");
    }

    #[test]
    fn the_right_code_opens_and_is_logged_as_a_code_holder() {
        let mut access = new_access("run_1", "share_1", "ABCD234567");
        assert_eq!(open(&mut access, None, Some("abcd-2345 67"), "198.51.100.0/24", "UA", NOW), Opened::Granted);
        assert_eq!(access.views, 1);
        assert_eq!(access.last_access_at, NOW);
        let entry = access.entries.last().unwrap();
        assert_eq!((entry.via.as_str(), entry.outcome.as_str(), entry.user.as_str()), ("code", "ok", ""));
    }

    #[test]
    fn wrong_codes_lock_the_link_for_code_holders_after_the_limit() {
        let mut access = new_access("run_1", "share_1", "ABCD234567");
        for left in (1..MAX_FAILED_ATTEMPTS).rev() {
            assert_eq!(open(&mut access, None, Some("WRONG"), "c", "ua", NOW), Opened::BadCode { locked: false, attempts_left: left });
        }
        assert_eq!(open(&mut access, None, None, "c", "ua", NOW), Opened::BadCode { locked: true, attempts_left: 0 });
        assert_eq!(access.locked_at, NOW);
        // Locked: even the right code is refused now.
        assert_eq!(open(&mut access, None, Some("ABCD234567"), "c", "ua", NOW), Opened::Locked);
        assert_eq!(access.views, 0);
        assert_eq!(access.entries.last().unwrap().outcome, "locked");
    }

    #[test]
    fn a_signed_in_user_opens_without_a_code_even_when_locked() {
        let mut access = new_access("run_1", "share_1", "ABCD234567");
        access.locked_at = NOW.to_string();
        assert_eq!(open(&mut access, Some("viewer1"), None, "c", "ua", NOW), Opened::Granted);
        let entry = access.entries.last().unwrap();
        assert_eq!((entry.via.as_str(), entry.user.as_str()), ("user", "viewer1"));
    }

    #[test]
    fn a_link_without_a_code_record_opens_for_signed_in_users_only() {
        let mut access = ShareAccess::default();
        assert!(matches!(open(&mut access, None, Some(""), "c", "ua", NOW), Opened::BadCode { .. }));
        assert_eq!(open(&mut access, Some("alice"), None, "c", "ua", NOW), Opened::Granted);
    }

    #[test]
    fn the_log_is_capped_and_the_summary_never_carries_the_hash() {
        let mut access = new_access("run_1", "share_1", "ABCD234567");
        for _ in 0..(MAX_ENTRIES + 7) {
            open(&mut access, Some("u"), None, "c", "ua\u{7}x", NOW);
        }
        assert_eq!(access.entries.len(), MAX_ENTRIES);
        assert_eq!(access.views as usize, MAX_ENTRIES + 7);
        assert_eq!(access.entries[0].user_agent, "uax");
        let shown = summary(&access).to_string();
        assert!(!shown.contains(&access.code_hash) && !shown.contains(&access.salt));
    }
}
