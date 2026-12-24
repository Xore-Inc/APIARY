//! Verified identities on top of the #3577 trust boundary (#4422).
//!
//! `trust.rs` already pins the user assertion to Ed25519 (`alg: EdDSA`, the
//! public half only on this host), an audience, a short lifetime and one
//! request (`htm`/`htu`). This module adds what Xore's acceptance criteria on
//! #4422 ask for beyond that:
//!
//! 1. **Service identities.** A machine caller signs its own short-lived JWS
//!    (`x-service-assertion`) with its own Ed25519 key. The private key never
//!    leaves the caller's host (root 0600); this backend holds only the
//!    public halves, in a registry file (`SERVICE_IDENTITIES_FILE`) that binds
//!    a key id to one [`Caller`]. What a caller may reach is code
//!    ([`Caller::routes`]), never configuration, so the registry can issue or
//!    revoke an identity but never widen one.
//! 2. **Revocation without a redeploy.** `IDENTITY_DENYLIST_FILE` names key
//!    ids and key fingerprints ([`fingerprint`]); a listed key verifies
//!    nothing, the user assertion key included. Both files are re-read when
//!    they change ([`RELOAD_INTERVAL`]).
//! 3. **Replay.** A `jti` is accepted once per signing key until its expiry
//!    ([`ReplayCache`]).
//! 4. **The mode.** `IDENTITY_MODE` is `strict` unless set, wherever
//!    assertions are enforced. `observe` logs what
//!    `enforce` would refuse for the callers that predate this (an assertion
//!    without `iss`/`nbf`/`jti`, a replayed one, an admin-only read with no
//!    verified identity, an unsigned scoped bearer) and lets them through;
//!    `enforce` refuses them. A service assertion is new, so it is verified
//!    strictly in every mode.
//! 5. **Strict** (#4424). `IDENTITY_MODE=strict` also refuses what `enforce`
//!    still lets through and logs as `strict would refuse`: a request on a
//!    bearer alone (no verified user assertion, no service identity), and an
//!    assertion addressed to the generic audience instead of this instance's
//!    own (`IDENTITY_AUDIENCE`), which closes a replay against the other
//!    backend instance.
//!
//! Every reason string here is a fixed class: no claim value, header value
//! or token fragment ever reaches a log line or a response.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use axum::http::{HeaderMap, Method, StatusCode};
use base64::Engine;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::trust::{query_binding, split_target, Caller, QueryBinding, AUDIENCE, CLOCK_SKEW_SECS, MAX_LIFETIME_SECS};

/// The header a machine caller sends its own signed assertion in.
pub const SERVICE_ASSERTION_HEADER: &str = "x-service-assertion";
/// The `iss` the dashboard BFF puts on a user assertion.
pub const USER_ISSUER: &str = "apiary-dashboard";
/// The `sub` prefix of a service assertion: `service:<caller>`.
pub const SERVICE_SUBJECT_PREFIX: &str = "service:";
/// How often a watched file is stat-ed for a change.
pub const RELOAD_INTERVAL: Duration = Duration::from_secs(2);
/// A `jti` shorter than this is not random enough to be one.
pub const JTI_MIN_LEN: usize = 16;
pub const JTI_MAX_LEN: usize = 128;
/// The most unexpired `jti`s one process remembers. Every entry follows a
/// verified signature, so only a key holder can fill it, and a full cache
/// fails closed rather than forgetting.
pub const REPLAY_CAPACITY: usize = 200_000;
const MAX_SERVICE_ASSERTION_LEN: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IdentityMode {
    /// Log what `enforce` would refuse; refuse nothing new. The `Default`
    /// of the type (tests, the local dev instance); a configured backend that
    /// names no mode is `strict` (`trust::from_env`).
    #[default]
    Observe,
    /// Refuse the #4422 failures; log what `strict` would refuse.
    Enforce,
    /// `enforce`, and refuse the #4424 failures too: a bearer-only request
    /// and an assertion addressed to the generic audience.
    Strict,
}

impl IdentityMode {
    pub fn as_str(self) -> &'static str {
        match self {
            IdentityMode::Observe => "observe",
            IdentityMode::Enforce => "enforce",
            IdentityMode::Strict => "strict",
        }
    }

    /// `unset` is the mode of an instance that names none.
    pub fn parse(raw: Option<&str>, unset: IdentityMode) -> Result<Self, String> {
        match raw.map(str::trim) {
            None | Some("") => Ok(unset),
            Some("observe") => Ok(IdentityMode::Observe),
            Some("enforce") => Ok(IdentityMode::Enforce),
            Some("strict") => Ok(IdentityMode::Strict),
            Some(_) => Err("IDENTITY_MODE must be observe, enforce or strict".into()),
        }
    }

    /// The #4422 checks are refused, not only logged.
    pub fn enforces(self) -> bool {
        matches!(self, IdentityMode::Enforce | IdentityMode::Strict)
    }

    /// The #4424 checks are refused, not only logged.
    pub fn strict(self) -> bool {
        self == IdentityMode::Strict
    }
}

/// Whether an audience names this instance (#4424).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudienceMatch {
    /// This instance's own `IDENTITY_AUDIENCE`, or the generic one on an
    /// instance that has none configured.
    Instance,
    /// The generic `apiary-backend` on an instance with its own audience:
    /// a strict-level failure, since any instance would accept it.
    Generic,
    /// Neither: refused in every mode.
    Wrong,
}

/// A valid `IDENTITY_AUDIENCE`: 1..64 of `[A-Za-z0-9._:-]`, and not the
/// generic audience itself (that would close nothing).
pub fn valid_audience(aud: &str) -> bool {
    (1..=64).contains(&aud.len())
        && aud != AUDIENCE
        && aud.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// The reason logged and answered for a generic-audience assertion.
pub const GENERIC_AUDIENCE_REASON: &str = "assertion aud is the generic apiary-backend, not this instance's audience";
/// The reason logged and answered for a request on a bearer alone.
pub const BEARER_ONLY_REASON: &str = "bearer-only request: no verified actor assertion and no service identity";

/// The public, non-secret name of an Ed25519 public key: `ed25519:` plus the
/// first 22 base64url characters (132 bits) of SHA-256 over the 32 raw key
/// bytes. What the boot log prints for the configured user keys, and what a
/// denylist line names to revoke one.
///
/// Same value from a shell: `openssl pkey -pubin -in key.pub -outform DER |
/// tail -c 32 | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/'
/// '-_' | cut -c1-22`.
pub fn fingerprint(key: &[u8; 32]) -> String {
    let digest = Sha256::digest(key);
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
    format!("ed25519:{}", &encoded[..22])
}

// ---- watched files -------------------------------------------------------------

/// What a watched file held when it was last read: its SHA-256, or None when
/// it was absent. Compared by content, not mtime and size, so an edit that
/// keeps the length inside one timestamp tick is still seen.
type Stamp = Option<[u8; 32]>;

fn digest(text: &str) -> [u8; 32] {
    Sha256::digest(text.as_bytes()).into()
}

#[derive(Debug)]
struct WatchState<T> {
    value: Arc<T>,
    stamp: Stamp,
    checked: Instant,
}

/// A parsed file that follows its source: re-read within [`RELOAD_INTERVAL`]
/// of a change, so an operator revokes or issues an identity by editing the
/// file, with no redeploy. `None` path: a fixed value (tests, unset).
#[derive(Debug)]
pub struct Watched<T> {
    path: Option<PathBuf>,
    state: RwLock<WatchState<T>>,
    parse: fn(&str) -> Result<T, String>,
    /// What a changed file that no longer parses becomes.
    on_error: OnError,
    name: &'static str,
}

#[derive(Debug, Clone, Copy)]
enum OnError {
    /// Fail closed: the registry empties, so no service identity verifies
    /// until the file is fixed.
    Empty,
    /// Keep the last good value: a denylist that cannot be read keeps every
    /// revocation it had.
    KeepLast,
}

impl<T: Default> Watched<T> {
    pub fn fixed(value: T) -> Self {
        Self {
            path: None,
            state: RwLock::new(WatchState { value: Arc::new(value), stamp: None, checked: Instant::now() }),
            parse: |_| Ok(T::default()),
            on_error: OnError::KeepLast,
            name: "fixed",
        }
    }

    fn load(
        name: &'static str,
        path: PathBuf,
        contents: &str,
        parse: fn(&str) -> Result<T, String>,
        on_error: OnError,
    ) -> Result<Self, String> {
        let value = parse(contents).map_err(|e| format!("{name}: {e}"))?;
        // The digest of exactly what was parsed: a change that lands after
        // the boot read is seen on the first check.
        let stamp = Some(digest(contents));
        Ok(Self {
            path: Some(path),
            state: RwLock::new(WatchState { value: Arc::new(value), stamp, checked: Instant::now() }),
            parse,
            on_error,
            name,
        })
    }

    /// The current value, re-reading the file first if it changed.
    pub fn get(&self) -> Arc<T> {
        let Some(path) = &self.path else {
            return self.state.read().map(|s| s.value.clone()).unwrap_or_else(|p| p.into_inner().value.clone());
        };
        {
            let state = self.state.read().unwrap_or_else(|p| p.into_inner());
            if state.checked.elapsed() < RELOAD_INTERVAL {
                return state.value.clone();
            }
        }
        let mut state = self.state.write().unwrap_or_else(|p| p.into_inner());
        if state.checked.elapsed() < RELOAD_INTERVAL {
            return state.value.clone();
        }
        state.checked = Instant::now();
        let text = match std::fs::read_to_string(path) {
            Ok(text) => Some(text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => {
                tracing::error!(file = self.name, "[E-IDENTITY] cannot read the {} file; keeping what was loaded", self.name);
                return state.value.clone();
            }
        };
        let current = text.as_deref().map(digest);
        if current == state.stamp {
            return state.value.clone();
        }
        let next = match &text {
            None => Err("the file is gone".to_string()),
            Some(text) => (self.parse)(text),
        };
        state.stamp = current;
        match next {
            Ok(value) => {
                tracing::info!(file = self.name, "[E-IDENTITY] reloaded the {} file", self.name);
                state.value = Arc::new(value);
            }
            Err(reason) => match self.on_error {
                OnError::Empty => {
                    tracing::error!(file = self.name, "[E-IDENTITY] the {} file no longer loads ({reason}); every entry is refused until it is fixed", self.name);
                    state.value = Arc::new(T::default());
                }
                OnError::KeepLast => {
                    tracing::error!(file = self.name, "[E-IDENTITY] the {} file no longer loads ({reason}); keeping the last good copy", self.name);
                }
            },
        }
        state.value.clone()
    }
}

// ---- registry ------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredKey {
    pub kid: String,
    pub caller: Caller,
    pub key: [u8; 32],
}

/// `SERVICE_IDENTITIES_FILE`: one service identity per line,
/// `<kid> <caller> <public key>`, the key as the one-line base64 of its DER
/// (`openssl pkey -pubout -outform DER | base64 -w0`). `#` starts a comment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Registry {
    pub keys: Vec<RegisteredKey>,
}

pub fn valid_kid(kid: &str) -> bool {
    (1..=64).contains(&kid.len()) && kid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

impl Registry {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut keys: Vec<RegisteredKey> = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [kid, caller, key] = fields.as_slice() else {
                return Err(format!("line {}: expected <kid> <caller> <public key>", n + 1));
            };
            if !valid_kid(kid) {
                return Err(format!("line {}: a kid is 1..64 of [A-Za-z0-9._-]", n + 1));
            }
            let caller = Caller::ALL
                .iter()
                .copied()
                .find(|c| c.name() == *caller)
                .ok_or_else(|| format!("line {}: unknown caller (known: {})", n + 1, Caller::ALL.iter().map(|c| c.name()).collect::<Vec<_>>().join(", ")))?;
            let key = crate::trust::parse_public_key(key).map_err(|e| format!("line {}: {e}", n + 1))?;
            if keys.iter().any(|k| k.kid == *kid) {
                return Err(format!("line {}: duplicate kid", n + 1));
            }
            if keys.iter().any(|k| k.key == key) {
                return Err(format!("line {}: a key may back one kid only", n + 1));
            }
            keys.push(RegisteredKey { kid: kid.to_string(), caller, key });
        }
        Ok(Self { keys })
    }

    fn find(&self, kid: &str) -> Option<&RegisteredKey> {
        self.keys.iter().find(|k| k.kid == kid)
    }
}

// ---- denylist ------------------------------------------------------------------

/// `IDENTITY_DENYLIST_FILE`: one key id or key [`fingerprint`] per line, `#`
/// starts a comment. A listed key verifies nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Denylist {
    pub entries: HashSet<String>,
}

impl Denylist {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut entries = HashSet::new();
        for line in text.lines() {
            let entry = line.split('#').next().unwrap_or("").trim();
            if entry.is_empty() {
                continue;
            }
            // A fingerprint has one ':'; a kid has none. Anything else is a
            // typo, which must not silently revoke nothing.
            let ok = match entry.split_once(':') {
                Some(("ed25519", rest)) => rest.len() == 22 && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                Some(_) => false,
                None => valid_kid(entry),
            };
            if !ok {
                return Err("an entry is neither a kid nor an ed25519: fingerprint".into());
            }
            entries.insert(entry.to_string());
        }
        Ok(Self { entries })
    }

    pub fn denies(&self, kid: Option<&str>, key: &[u8; 32]) -> bool {
        kid.is_some_and(|kid| self.entries.contains(kid)) || self.entries.contains(&fingerprint(key))
    }
}

// ---- replay --------------------------------------------------------------------

/// The `jti`s seen per signing key, each until its assertion expires (plus
/// the clock skew). Per process: each backend instance keeps its own.
#[derive(Debug, Default)]
pub struct ReplayCache {
    seen: Mutex<HashMap<String, i64>>,
    capacity: Option<usize>,
    /// When a full cache was last pruned (Unix seconds): at most once a
    /// second, so a full cache does not scan every entry on every request.
    pruned: Mutex<i64>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReplayRefusal {
    Replayed,
    Full,
}

impl ReplayCache {
    pub fn with_capacity(capacity: usize) -> Self {
        Self { seen: Mutex::new(HashMap::new()), capacity: Some(capacity), pruned: Mutex::new(i64::MIN) }
    }

    /// Records `jti` for `signer` until `expires`; refuses one already seen.
    pub fn check_and_record(&self, signer: &str, jti: &str, expires: i64, now: i64) -> Result<(), ReplayRefusal> {
        let capacity = self.capacity.unwrap_or(REPLAY_CAPACITY);
        let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        let key = format!("{signer}\u{0}{jti}");
        if seen.get(&key).is_some_and(|until| *until > now) {
            return Err(ReplayRefusal::Replayed);
        }
        if seen.len() >= capacity {
            let mut pruned = self.pruned.lock().unwrap_or_else(|p| p.into_inner());
            if *pruned != now {
                *pruned = now;
                seen.retain(|_, until| *until > now);
            }
            if seen.len() >= capacity {
                return Err(ReplayRefusal::Full);
            }
        }
        seen.insert(key, expires.saturating_add(CLOCK_SKEW_SECS));
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.seen.lock().map(|s| s.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ---- the identity half of Trust ------------------------------------------------

#[derive(Debug, Clone)]
pub struct Identity {
    pub mode: IdentityMode,
    pub registry: Arc<Watched<Registry>>,
    pub denylist: Arc<Watched<Denylist>>,
    pub replay: Arc<ReplayCache>,
    /// The user assertion and dev keys. A registry line that names one of
    /// them, at boot or after a reload, verifies nothing: each signer has
    /// its own key.
    pub user_keys: Arc<Vec<[u8; 32]>>,
    /// This instance's own audience (`IDENTITY_AUDIENCE`, #4424). None: only
    /// the generic `apiary-backend` is accepted, as before.
    pub audience: Option<String>,
}

impl Default for Identity {
    fn default() -> Self {
        Self {
            mode: IdentityMode::Observe,
            registry: Arc::new(Watched::fixed(Registry::default())),
            denylist: Arc::new(Watched::fixed(Denylist::default())),
            replay: Arc::new(ReplayCache::default()),
            user_keys: Arc::new(Vec::new()),
            audience: None,
        }
    }
}

impl Identity {
    pub fn fixed(mode: IdentityMode, registry: Registry, denylist: Denylist) -> Self {
        Self { mode, registry: Arc::new(Watched::fixed(registry)), denylist: Arc::new(Watched::fixed(denylist)), replay: Arc::new(ReplayCache::default()), user_keys: Arc::new(Vec::new()), audience: None }
    }

    /// Whether `aud` addresses this instance (#4424).
    pub fn audience_match(&self, aud: &str) -> AudienceMatch {
        match &self.audience {
            Some(own) if aud == own => AudienceMatch::Instance,
            Some(_) if aud == AUDIENCE => AudienceMatch::Generic,
            None if aud == AUDIENCE => AudienceMatch::Instance,
            _ => AudienceMatch::Wrong,
        }
    }

    /// From `IDENTITY_MODE`, `IDENTITY_AUDIENCE`, `SERVICE_IDENTITIES_FILE`
    /// and `IDENTITY_DENYLIST_FILE`. A configured file that is missing or
    /// does not parse refuses to boot; at runtime a broken registry empties
    /// and a broken denylist keeps its last good copy. `strict` needs an
    /// instance audience: without one there is no replay across instances to
    /// close, and the generic audience would have to stay accepted. `unset`
    /// is the mode when `IDENTITY_MODE` names none.
    pub fn from_env(env: &dyn Fn(&str) -> Option<String>, read: &dyn Fn(&str) -> std::io::Result<String>, unset: IdentityMode) -> Result<Self, String> {
        let mode = IdentityMode::parse(env("IDENTITY_MODE").as_deref(), unset)?;
        let audience = match env("IDENTITY_AUDIENCE").map(|v| v.trim().to_string()).filter(|v| !v.is_empty()) {
            None => None,
            Some(aud) if valid_audience(&aud) => Some(aud),
            Some(_) => return Err("IDENTITY_AUDIENCE must be 1..64 of [A-Za-z0-9._:-] and not the generic apiary-backend".into()),
        };
        if mode.strict() && audience.is_none() {
            return Err("IDENTITY_MODE=strict (what it is when not set) needs IDENTITY_AUDIENCE (this instance's own audience, e.g. apiary-backend:api)".into());
        }
        let file = |name: &str| env(name).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let registry = match file("SERVICE_IDENTITIES_FILE") {
            None => Watched::fixed(Registry::default()),
            Some(path) => {
                let text = read(&path).map_err(|e| format!("SERVICE_IDENTITIES_FILE names {path:?}, which cannot be read: {e}"))?;
                Watched::load("service identities", PathBuf::from(path), &text, Registry::parse, OnError::Empty)?
            }
        };
        let denylist = match file("IDENTITY_DENYLIST_FILE") {
            None => Watched::fixed(Denylist::default()),
            Some(path) => {
                let text = read(&path).map_err(|e| format!("IDENTITY_DENYLIST_FILE names {path:?}, which cannot be read: {e}"))?;
                Watched::load("identity denylist", PathBuf::from(path), &text, Denylist::parse, OnError::KeepLast)?
            }
        };
        Ok(Self { mode, registry: Arc::new(registry), denylist: Arc::new(denylist), replay: Arc::new(ReplayCache::default()), user_keys: Arc::new(Vec::new()), audience })
    }

    pub fn describe(&self) -> String {
        format!(
            "identity_mode={} identity_audience={} service_identities={} identity_denylist={}",
            self.mode.as_str(),
            self.audience.as_deref().unwrap_or(AUDIENCE),
            self.registry.get().keys.len(),
            self.denylist.get().entries.len()
        )
    }

    /// Verify one service assertion for one request. The order matters: the
    /// header and key id are checked first, the signature against that one
    /// key, and only then is a claim read. `target` is the request's path
    /// with its query, as received.
    pub fn verify_service(&self, token: &str, method: &Method, target: &str, now: i64) -> Result<ServiceIdentity, ServiceRefusal> {
        use ServiceRefusal::*;
        let (path, query) = split_target(target);
        if token.len() > MAX_SERVICE_ASSERTION_LEN {
            return Err(Malformed);
        }
        let mut parts = token.split('.');
        let (Some(head), Some(body), Some(signature), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
            return Err(Malformed);
        };
        let header: ServiceHeader = decode_json(head).ok_or(Malformed)?;
        if header.alg != "EdDSA" {
            return Err(Alg);
        }
        if header.typ.as_deref().is_some_and(|typ| typ != "JWT") {
            return Err(Malformed);
        }
        let kid = header.kid.filter(|kid| valid_kid(kid)).ok_or(UnknownKid)?;
        let registry = self.registry.get();
        let registered = registry.find(&kid).ok_or(UnknownKid)?;
        if self.denylist.get().denies(Some(&kid), &registered.key) || self.user_keys.contains(&registered.key) {
            return Err(Revoked);
        }
        let signature = b64url(signature).ok_or(Malformed)?;
        let signed = &token.as_bytes()[..head.len() + 1 + body.len()];
        aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, registered.key)
            .verify(signed, &signature)
            .map_err(|_| Signature)?;
        let claims: ServiceClaims = decode_json(body).ok_or(Claims)?;
        let caller = registered.caller;
        if claims.iss != caller.name() || claims.sub != format!("{SERVICE_SUBJECT_PREFIX}{}", caller.name()) {
            return Err(Issuer);
        }
        let audience = self.audience_match(&claims.aud);
        if audience == AudienceMatch::Wrong {
            return Err(Audience);
        }
        // checked_sub: a wrapped difference must not pass the cap.
        let lifetime = claims.exp.checked_sub(claims.iat);
        if !lifetime.is_some_and(|d| (1..=MAX_LIFETIME_SECS).contains(&d)) || claims.nbf < claims.iat || claims.nbf > claims.exp {
            return Err(Lifetime);
        }
        if claims.iat > now + CLOCK_SKEW_SECS || claims.nbf > now + CLOCK_SKEW_SECS {
            return Err(NotYetValid);
        }
        if now >= claims.exp.saturating_add(CLOCK_SKEW_SECS) {
            return Err(Expired);
        }
        if claims.htm != method.as_str() || claims.htu != path {
            return Err(OtherRequest);
        }
        let binding = query_binding(claims.htq.as_deref(), query);
        if binding == QueryBinding::Other {
            return Err(OtherRequest);
        }
        if !valid_jti(&claims.jti) {
            return Err(Claims);
        }
        match self.replay.check_and_record(&fingerprint(&registered.key), &claims.jti, claims.exp, now) {
            Ok(()) => {}
            Err(ReplayRefusal::Replayed) => return Err(Replayed),
            Err(ReplayRefusal::Full) => return Err(ReplayFull),
        }
        Ok(ServiceIdentity { caller, kid, generic_audience: audience == AudienceMatch::Generic, query_unbound: binding == QueryBinding::Unbound })
    }
}

pub fn valid_jti(jti: &str) -> bool {
    (JTI_MIN_LEN..=JTI_MAX_LEN).contains(&jti.len()) && jti.bytes().all(|b| b.is_ascii_graphic())
}

/// A service assertion that verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceIdentity {
    pub caller: Caller,
    pub kid: String,
    /// It named the generic audience on an instance with its own (#4424):
    /// logged below `strict`, refused under it by `lib.rs::service_gate`.
    pub generic_audience: bool,
    /// The request has a query and the assertion does not name it (`htq`):
    /// accepted for one release, and counted.
    pub query_unbound: bool,
}

/// Why a service assertion was refused. Fixed classes only, so a log line
/// or response never carries a value from the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceRefusal {
    Malformed,
    Alg,
    UnknownKid,
    Revoked,
    Signature,
    Claims,
    Issuer,
    Audience,
    Lifetime,
    NotYetValid,
    Expired,
    OtherRequest,
    Replayed,
    ReplayFull,
}

impl ServiceRefusal {
    pub fn reason(self) -> &'static str {
        match self {
            ServiceRefusal::Malformed => "service assertion is not a compact JWS",
            ServiceRefusal::Alg => "service assertion alg is not EdDSA",
            ServiceRefusal::UnknownKid => "service assertion kid is not registered",
            ServiceRefusal::Revoked => "service assertion key is revoked",
            ServiceRefusal::Signature => "service assertion signature does not verify",
            ServiceRefusal::Claims => "service assertion claims are not the expected set",
            ServiceRefusal::Issuer => "service assertion iss/sub do not name the kid's caller",
            ServiceRefusal::Audience => "service assertion aud does not name this instance",
            ServiceRefusal::Lifetime => "service assertion lifetime is out of range",
            ServiceRefusal::NotYetValid => "service assertion is not valid yet",
            ServiceRefusal::Expired => "service assertion expired",
            ServiceRefusal::OtherRequest => "service assertion was minted for a different request",
            ServiceRefusal::Replayed => "service assertion jti was already used",
            ServiceRefusal::ReplayFull => "replay cache is full",
        }
    }

    pub fn status(self) -> StatusCode {
        match self {
            ServiceRefusal::ReplayFull => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::UNAUTHORIZED,
        }
    }
}

/// The checks a user assertion now also gets (#4422), each a fixed reason.
/// `observe` logs them, `enforce` refuses them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserSoftFailure {
    MissingIssuer,
    WrongIssuer,
    MissingNotBefore,
    NotYetValid,
    MissingJti,
    MalformedJti,
    Replayed,
    ReplayFull,
    /// #4424: the generic audience on an instance with its own. Refused only
    /// under `strict`; every other failure here is refused under `enforce`.
    GenericAudience,
    /// The request has a query and the assertion does not name it (`htq`).
    /// No mode refuses it yet: the dashboard starts to send the claim once
    /// this release runs, and the release after that refuses it under
    /// `strict`.
    QueryUnbound,
}

impl UserSoftFailure {
    /// Refused under `mode` (otherwise logged as what it would refuse).
    pub fn refused_under(self, mode: IdentityMode) -> bool {
        match self {
            UserSoftFailure::GenericAudience => mode.strict(),
            UserSoftFailure::QueryUnbound => false,
            _ => mode.enforces(),
        }
    }

    /// The level that refuses it, for the log line: `enforce` or `strict`.
    pub fn level(self) -> &'static str {
        match self {
            UserSoftFailure::GenericAudience | UserSoftFailure::QueryUnbound => "strict",
            _ => "enforce",
        }
    }

    pub fn reason(self) -> &'static str {
        match self {
            UserSoftFailure::MissingIssuer => "actor assertion has no iss",
            UserSoftFailure::WrongIssuer => "actor assertion iss is not apiary-dashboard",
            UserSoftFailure::MissingNotBefore => "actor assertion has no nbf",
            UserSoftFailure::NotYetValid => "actor assertion is not valid yet (nbf)",
            UserSoftFailure::MissingJti => "actor assertion has no jti",
            UserSoftFailure::MalformedJti => "actor assertion jti is malformed",
            UserSoftFailure::Replayed => "actor assertion jti was already used",
            UserSoftFailure::ReplayFull => "replay cache is full",
            UserSoftFailure::GenericAudience => GENERIC_AUDIENCE_REASON,
            UserSoftFailure::QueryUnbound => "actor assertion does not name the query (htq)",
        }
    }
}

/// The `iss`/`nbf`/`jti` checks and the replay record for a user assertion
/// whose signature and core claims already verified against `key`.
pub fn user_soft_checks(
    identity: &Identity,
    key: &[u8; 32],
    iss: Option<&str>,
    nbf: Option<i64>,
    jti: Option<&str>,
    exp: i64,
    now: i64,
) -> Vec<UserSoftFailure> {
    let mut out = Vec::new();
    match iss {
        None => out.push(UserSoftFailure::MissingIssuer),
        Some(iss) if iss != USER_ISSUER => out.push(UserSoftFailure::WrongIssuer),
        Some(_) => {}
    }
    match nbf {
        None => out.push(UserSoftFailure::MissingNotBefore),
        Some(nbf) if nbf > now + CLOCK_SKEW_SECS => out.push(UserSoftFailure::NotYetValid),
        Some(_) => {}
    }
    match jti {
        None => out.push(UserSoftFailure::MissingJti),
        Some(jti) if !valid_jti(jti) => out.push(UserSoftFailure::MalformedJti),
        Some(jti) => match identity.replay.check_and_record(&fingerprint(key), jti, exp, now) {
            Ok(()) => {}
            Err(ReplayRefusal::Replayed) => out.push(UserSoftFailure::Replayed),
            Err(ReplayRefusal::Full) => out.push(UserSoftFailure::ReplayFull),
        },
    }
    out
}

/// Whether a request carries anything that names an operator: a service
/// identity never does.
pub fn carries_actor(headers: &HeaderMap) -> bool {
    [crate::trust::ASSERTION_HEADER, crate::trust::ACTOR_USERNAME_HEADER, crate::trust::ACTOR_ROLE_HEADER]
        .iter()
        .any(|name| headers.contains_key(*name))
}

#[derive(Deserialize)]
struct ServiceHeader {
    alg: String,
    #[serde(default)]
    typ: Option<String>,
    #[serde(default)]
    kid: Option<String>,
}

/// Exactly these claims. `deny_unknown_fields`: a `role`, `username` or any
/// other operator claim on a service assertion is a refusal, so a service
/// identity can never be read as a user.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceClaims {
    iss: String,
    sub: String,
    aud: String,
    iat: i64,
    nbf: i64,
    exp: i64,
    jti: String,
    htm: String,
    htu: String,
    /// [`query_digest`](crate::trust::query_digest) of the request's query.
    #[serde(default)]
    htq: Option<String>,
}

fn b64url(part: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(part).ok()
}

fn decode_json<T: for<'de> Deserialize<'de>>(part: &str) -> Option<T> {
    serde_json::from_slice(&b64url(part)?).ok()
}

#[cfg(test)]
pub(crate) mod testkit {
    use super::*;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

    /// A machine caller's half of the contract: what
    /// `scripts/service-identity/mint-service-assertion.sh` does in shell.
    pub struct ServiceSigner {
        pair: Ed25519KeyPair,
        pub kid: String,
        pub caller: Caller,
    }

    impl ServiceSigner {
        pub fn generate(kid: &str, caller: Caller) -> Self {
            let rng = aws_lc_rs::rand::SystemRandom::new();
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("keygen");
            Self { pair: Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("pkcs8"), kid: kid.into(), caller }
        }

        pub fn public(&self) -> [u8; 32] {
            self.pair.public_key().as_ref().try_into().expect("32 bytes")
        }

        pub fn registered(&self) -> RegisteredKey {
            RegisteredKey { kid: self.kid.clone(), caller: self.caller, key: self.public() }
        }

        pub fn sign_raw(&self, header: &serde_json::Value, claims: &serde_json::Value) -> String {
            let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD;
            let input = format!("{}.{}", enc.encode(header.to_string()), enc.encode(claims.to_string()));
            format!("{input}.{}", enc.encode(self.pair.sign(input.as_bytes()).as_ref()))
        }

        pub fn claims(&self, method: &str, path: &str, iat: i64, jti: &str) -> serde_json::Value {
            serde_json::json!({
                "iss": self.caller.name(), "sub": format!("service:{}", self.caller.name()), "aud": AUDIENCE,
                "iat": iat, "nbf": iat, "exp": iat + 60, "jti": jti, "htm": method, "htu": path,
            })
        }

        pub fn header(&self) -> serde_json::Value {
            serde_json::json!({"alg": "EdDSA", "typ": "JWT", "kid": self.kid})
        }

        pub fn mint(&self, method: &str, path: &str, iat: i64, jti: &str) -> String {
            self.sign_raw(&self.header(), &self.claims(method, path, iat, jti))
        }

        /// [`ServiceSigner::mint`] addressed to one instance's audience (#4424).
        pub fn mint_for(&self, aud: &str, method: &str, path: &str, iat: i64, jti: &str) -> String {
            let mut claims = self.claims(method, path, iat, jti);
            claims["aud"] = serde_json::json!(aud);
            self.sign_raw(&self.header(), &claims)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::ServiceSigner;
    use super::*;

    const NOW: i64 = 1_800_000_000;
    const PATH: &str = "/api/v1/source-health";
    const JTI: &str = "0123456789abcdef0123";

    fn identity(signers: &[&ServiceSigner], deny: &[&str]) -> Identity {
        Identity::fixed(
            IdentityMode::Enforce,
            Registry { keys: signers.iter().map(|s| s.registered()).collect() },
            Denylist { entries: deny.iter().map(|s| s.to_string()).collect() },
        )
    }

    fn verify(identity: &Identity, token: &str) -> Result<ServiceIdentity, ServiceRefusal> {
        identity.verify_service(token, &Method::GET, PATH, NOW)
    }

    #[test]
    fn a_well_formed_service_assertion_names_its_caller_and_kid() {
        let signer = ServiceSigner::generate("diag-1", Caller::Diagnostics);
        let id = identity(&[&signer], &[]);
        let ok = verify(&id, &signer.mint("GET", PATH, NOW, JTI)).unwrap();
        assert_eq!(ok, ServiceIdentity { caller: Caller::Diagnostics, kid: "diag-1".into(), generic_audience: false, query_unbound: false });
    }

    #[test]
    fn a_forged_signature_or_another_key_is_refused() {
        let signer = ServiceSigner::generate("diag-1", Caller::Diagnostics);
        let id = identity(&[&signer], &[]);
        let token = signer.mint("GET", PATH, NOW, JTI);
        let (input, _) = token.rsplit_once('.').unwrap();
        let forged = format!("{input}.{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 64]));
        assert_eq!(verify(&id, &forged), Err(ServiceRefusal::Signature));
        // Same kid, signed by a key nobody registered.
        let impostor = ServiceSigner::generate("diag-1", Caller::Diagnostics);
        assert_eq!(verify(&id, &impostor.mint("GET", PATH, NOW, JTI)), Err(ServiceRefusal::Signature));
        // A kid nobody registered.
        let stranger = ServiceSigner::generate("other", Caller::Diagnostics);
        assert_eq!(verify(&id, &stranger.mint("GET", PATH, NOW, JTI)), Err(ServiceRefusal::UnknownKid));
        // No kid at all.
        let token = signer.sign_raw(&serde_json::json!({"alg": "EdDSA", "typ": "JWT"}), &signer.claims("GET", PATH, NOW, JTI));
        assert_eq!(verify(&id, &token), Err(ServiceRefusal::UnknownKid));
    }

    #[test]
    fn alg_none_hmac_and_algorithm_switching_are_refused() {
        let signer = ServiceSigner::generate("diag-1", Caller::Diagnostics);
        let id = identity(&[&signer], &[]);
        let claims = signer.claims("GET", PATH, NOW, JTI);
        for alg in ["none", "None", "HS256", "RS256", "ES256", "eddsa", ""] {
            let token = signer.sign_raw(&serde_json::json!({"alg": alg, "typ": "JWT", "kid": "diag-1"}), &claims);
            assert_eq!(verify(&id, &token), Err(ServiceRefusal::Alg), "{alg}");
        }
        // alg none with an empty signature, the classic shape.
        let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let unsigned = format!("{}.{}.", enc.encode(r#"{"alg":"none","kid":"diag-1"}"#), enc.encode(claims.to_string()));
        assert_eq!(verify(&id, &unsigned), Err(ServiceRefusal::Alg));
        // HMAC with the public key as the secret: still not EdDSA.
        let hs = format!("{}.{}.{}", enc.encode(r#"{"alg":"HS256","kid":"diag-1"}"#), enc.encode(claims.to_string()), enc.encode(signer.public()));
        assert_eq!(verify(&id, &hs), Err(ServiceRefusal::Alg));
    }

    #[test]
    fn expired_not_yet_valid_and_overlong_assertions_are_refused() {
        let signer = ServiceSigner::generate("diag-1", Caller::Diagnostics);
        let id = identity(&[&signer], &[]);
        let old = signer.mint("GET", PATH, NOW - 60 - CLOCK_SKEW_SECS, "expired-jti-0000001");
        assert_eq!(verify(&id, &old), Err(ServiceRefusal::Expired));
        let future = signer.mint("GET", PATH, NOW + CLOCK_SKEW_SECS + 1, "future-jti-00000001");
        assert_eq!(verify(&id, &future), Err(ServiceRefusal::NotYetValid));
        let mut claims = signer.claims("GET", PATH, NOW, "nbf-jti-000000000001");
        claims["nbf"] = serde_json::json!(NOW + CLOCK_SKEW_SECS + 5);
        assert_eq!(verify(&id, &signer.sign_raw(&signer.header(), &claims)), Err(ServiceRefusal::NotYetValid));
        let mut claims = signer.claims("GET", PATH, NOW, "long-jti-00000000001");
        claims["exp"] = serde_json::json!(NOW + MAX_LIFETIME_SECS + 1);
        assert_eq!(verify(&id, &signer.sign_raw(&signer.header(), &claims)), Err(ServiceRefusal::Lifetime));
    }

    #[test]
    fn a_wrong_audience_issuer_or_request_is_refused() {
        let signer = ServiceSigner::generate("diag-1", Caller::Diagnostics);
        let id = identity(&[&signer], &[]);
        let mut claims = signer.claims("GET", PATH, NOW, "aud-jti-000000000001");
        claims["aud"] = serde_json::json!("some-other-service");
        assert_eq!(verify(&id, &signer.sign_raw(&signer.header(), &claims)), Err(ServiceRefusal::Audience));
        let mut claims = signer.claims("GET", PATH, NOW, "iss-jti-000000000001");
        claims["iss"] = serde_json::json!("apiary-dashboard");
        assert_eq!(verify(&id, &signer.sign_raw(&signer.header(), &claims)), Err(ServiceRefusal::Issuer));
        let mut claims = signer.claims("GET", PATH, NOW, "sub-jti-000000000001");
        claims["sub"] = serde_json::json!("admin");
        assert_eq!(verify(&id, &signer.sign_raw(&signer.header(), &claims)), Err(ServiceRefusal::Issuer));
        let other = signer.mint("GET", "/api/v1/credentials", NOW, "htu-jti-000000000001");
        assert_eq!(verify(&id, &other), Err(ServiceRefusal::OtherRequest));
        let post = signer.mint("POST", PATH, NOW, "htm-jti-000000000001");
        assert_eq!(verify(&id, &post), Err(ServiceRefusal::OtherRequest));
    }

    #[test]
    fn a_service_assertion_names_its_query_too() {
        let signer = ServiceSigner::generate("diag-1", Caller::Diagnostics);
        let id = identity(&[&signer], &[]);
        let target = format!("{PATH}?window=1h");
        let mint = |jti: &str, htq: Option<&str>| {
            let mut claims = signer.claims("GET", PATH, NOW, jti);
            if let Some(query) = htq {
                claims["htq"] = crate::trust::query_digest(query).into();
            }
            signer.sign_raw(&signer.header(), &claims)
        };
        let check = |token: String, target: &str| id.verify_service(&token, &Method::GET, target, NOW).map(|ok| ok.query_unbound);
        assert_eq!(check(mint("htq-jti-000000000001", Some("window=1h")), &target), Ok(false));
        assert_eq!(check(mint("htq-jti-000000000002", Some("window=9h")), &target), Err(ServiceRefusal::OtherRequest));
        assert_eq!(check(mint("htq-jti-000000000003", Some("window=1h")), PATH), Err(ServiceRefusal::OtherRequest));
        // Today's minters name no query: accepted, and reported to be counted.
        assert_eq!(check(mint("htq-jti-000000000004", None), &target), Ok(true));
        assert_eq!(check(mint("htq-jti-000000000005", None), PATH), Ok(false));
    }

    #[test]
    fn a_service_assertion_can_carry_no_operator_claim() {
        let signer = ServiceSigner::generate("diag-1", Caller::Diagnostics);
        let id = identity(&[&signer], &[]);
        for (field, value) in [("role", "admin"), ("username", "alice"), ("internal", "true")] {
            let mut claims = signer.claims("GET", PATH, NOW, &format!("extra-{field}-0000000000"));
            claims[field] = serde_json::json!(value);
            assert_eq!(verify(&id, &signer.sign_raw(&signer.header(), &claims)), Err(ServiceRefusal::Claims), "{field}");
        }
        let mut claims = signer.claims("GET", PATH, NOW, "x");
        claims["jti"] = serde_json::json!("short");
        assert_eq!(verify(&id, &signer.sign_raw(&signer.header(), &claims)), Err(ServiceRefusal::Claims));
    }

    #[test]
    fn a_replayed_jti_is_refused_inside_the_window() {
        let signer = ServiceSigner::generate("diag-1", Caller::Diagnostics);
        let id = identity(&[&signer], &[]);
        let token = signer.mint("GET", PATH, NOW, JTI);
        assert!(verify(&id, &token).is_ok());
        assert_eq!(verify(&id, &token), Err(ServiceRefusal::Replayed));
        // The same jti from another signer is that signer's own.
        let other = ServiceSigner::generate("diag-2", Caller::Diagnostics);
        let id2 = identity(&[&signer, &other], &[]);
        assert!(id2.verify_service(&signer.mint("GET", PATH, NOW, JTI), &Method::GET, PATH, NOW).is_ok());
        assert!(id2.verify_service(&other.mint("GET", PATH, NOW, JTI), &Method::GET, PATH, NOW).is_ok());
    }

    #[test]
    fn a_denylisted_kid_or_fingerprint_verifies_nothing() {
        let signer = ServiceSigner::generate("diag-1", Caller::Diagnostics);
        let by_kid = identity(&[&signer], &["diag-1"]);
        assert_eq!(verify(&by_kid, &signer.mint("GET", PATH, NOW, JTI)), Err(ServiceRefusal::Revoked));
        let print = fingerprint(&signer.public());
        let by_print = identity(&[&signer], &[print.as_str()]);
        assert_eq!(verify(&by_print, &signer.mint("GET", PATH, NOW, JTI)), Err(ServiceRefusal::Revoked));
    }

    #[test]
    fn the_replay_cache_forgets_expired_entries_and_fails_closed_when_full() {
        let cache = ReplayCache::with_capacity(2);
        assert_eq!(cache.check_and_record("k", "a", NOW + 10, NOW), Ok(()));
        assert_eq!(cache.check_and_record("k", "a", NOW + 10, NOW), Err(ReplayRefusal::Replayed));
        assert_eq!(cache.check_and_record("k", "b", NOW + 10, NOW), Ok(()));
        assert_eq!(cache.check_and_record("k", "c", NOW + 10, NOW), Err(ReplayRefusal::Full));
        // Past expiry plus skew both are pruned, and c fits.
        let later = NOW + 10 + CLOCK_SKEW_SECS + 1;
        assert_eq!(cache.check_and_record("k", "c", later + 10, later), Ok(()));
        assert_eq!(cache.check_and_record("k", "a", later + 10, later), Ok(()));
    }

    #[test]
    fn registry_and_denylist_parse_strictly() {
        let signer = ServiceSigner::generate("diag-1", Caller::Diagnostics);
        let mut der = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
        der.extend_from_slice(&signer.public());
        let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
        let ok = Registry::parse(&format!("# comment\ndiag-1 diagnostics {b64}  # trailing\n\n")).unwrap();
        assert_eq!(ok.keys, vec![signer.registered()]);
        assert!(Registry::parse(&format!("diag-1 nobody {b64}")).is_err(), "unknown caller");
        assert!(Registry::parse(&format!("bad/kid diagnostics {b64}")).is_err(), "kid charset");
        assert!(Registry::parse(&format!("a diagnostics {b64}\nb diagnostics {b64}")).is_err(), "one key, two kids");
        assert!(Registry::parse(&format!("a diagnostics {b64}\na diagnostics {b64}")).is_err(), "duplicate kid");
        assert!(Registry::parse(&format!("a diagnostics -----BEGIN {} KEY-----", "PRIVATE")).is_err(), "private key");
        assert!(Registry::parse("a diagnostics").is_err(), "short line");
        let deny = Denylist::parse(&format!("diag-1\n{}\n# x\n", fingerprint(&signer.public()))).unwrap();
        assert_eq!(deny.entries.len(), 2);
        assert!(Denylist::parse("ed25519:short").is_err());
        assert!(Denylist::parse("sha1:abc").is_err());
        assert!(Denylist::parse("has space").is_err());
    }

    #[test]
    fn the_watched_files_reload_on_change_without_a_restart() {
        let dir = std::env::temp_dir().join(format!("identity-watch-{}-{}", std::process::id(), NOW));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("denylist");
        std::fs::write(&path, "").unwrap();
        let watched = Watched::load("identity denylist", path.clone(), "", Denylist::parse, OnError::KeepLast).unwrap();
        assert!(watched.get().entries.is_empty());
        std::fs::write(&path, "diag-1\nanother-kid\n").unwrap();
        // Force the next get() to stat the file.
        watched.state.write().unwrap().checked = Instant::now() - RELOAD_INTERVAL * 2;
        assert!(watched.get().entries.contains("diag-1"));
        // A broken denylist keeps every revocation it had.
        std::fs::write(&path, "not a valid / entry\n").unwrap();
        watched.state.write().unwrap().checked = Instant::now() - RELOAD_INTERVAL * 2;
        assert!(watched.get().entries.contains("diag-1"));
        // A broken registry empties: no identity verifies until it is fixed.
        let rpath = dir.join("registry");
        let signer = ServiceSigner::generate("diag-1", Caller::Diagnostics);
        let mut der = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
        der.extend_from_slice(&signer.public());
        let line = format!("diag-1 diagnostics {}\n", base64::engine::general_purpose::STANDARD.encode(&der));
        std::fs::write(&rpath, &line).unwrap();
        let registry = Watched::load("service identities", rpath.clone(), &line, Registry::parse, OnError::Empty).unwrap();
        assert_eq!(registry.get().keys.len(), 1);
        std::fs::write(&rpath, "garbage line here\n").unwrap();
        registry.state.write().unwrap().checked = Instant::now() - RELOAD_INTERVAL * 2;
        assert!(registry.get().keys.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn user_soft_checks_report_missing_wrong_and_replayed_claims() {
        let id = Identity::default();
        let key = [9u8; 32];
        let all_missing = user_soft_checks(&id, &key, None, None, None, NOW + 60, NOW);
        assert_eq!(all_missing, vec![UserSoftFailure::MissingIssuer, UserSoftFailure::MissingNotBefore, UserSoftFailure::MissingJti]);
        assert!(user_soft_checks(&id, &key, Some(USER_ISSUER), Some(NOW), Some(JTI), NOW + 60, NOW).is_empty());
        assert_eq!(user_soft_checks(&id, &key, Some(USER_ISSUER), Some(NOW), Some(JTI), NOW + 60, NOW), vec![UserSoftFailure::Replayed]);
        assert_eq!(user_soft_checks(&id, &key, Some("evil"), Some(NOW + 999), Some("x"), NOW + 60, NOW), vec![UserSoftFailure::WrongIssuer, UserSoftFailure::NotYetValid, UserSoftFailure::MalformedJti]);
    }

    /// The shell side of the contract (`scripts/service-identity/`): an
    /// identity issued and an assertion minted by the scripts verifies here,
    /// and the fingerprint the issuer prints is the one this module computes.
    /// Skipped where openssl is not installed.
    #[test]
    fn the_shell_issuer_and_minter_match_the_verifier() {
        if std::process::Command::new("openssl").arg("version").output().is_err() {
            eprintln!("openssl not installed; skipping");
            return;
        }
        let scripts = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../scripts/service-identity");
        let dir = std::env::temp_dir().join(format!("apiary-4422-shell-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let registry_path = dir.join("registry");
        let issued = std::process::Command::new("bash")
            .arg(scripts.join("issue-service-identity.sh"))
            .args(["diagnostics", "--registry"])
            .arg(&registry_path)
            .env("SERVICE_IDENTITY_DIR", dir.join("keys"))
            .env("SERVICE_IDENTITY_ALLOW_NONROOT", "1")
            .output()
            .expect("issue");
        assert!(issued.status.success(), "{}", String::from_utf8_lossy(&issued.stderr));
        let out = String::from_utf8(issued.stdout).unwrap();
        assert!(!out.contains("PRIVATE"), "the issuer printed key material");
        let registry = Registry::parse(&std::fs::read_to_string(&registry_path).unwrap()).unwrap();
        assert_eq!(registry.keys.len(), 1);
        assert!(out.contains(&format!("fingerprint: {}", fingerprint(&registry.keys[0].key))), "{out}");
        use std::os::unix::fs::PermissionsExt;
        let key = dir.join("keys").join(format!("{}.key", registry.keys[0].kid));
        assert_eq!(std::fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
        let id = Identity::fixed(IdentityMode::Enforce, registry, Denylist::default());
        let mint = || {
            let minted = std::process::Command::new("bash")
                .arg(scripts.join("mint-service-assertion.sh"))
                .args(["diagnostics", "GET", "/api/v1/source-health"])
                .env("SERVICE_IDENTITY_DIR", dir.join("keys"))
                .output()
                .expect("mint");
            assert!(minted.status.success(), "{}", String::from_utf8_lossy(&minted.stderr));
            String::from_utf8(minted.stdout).unwrap().trim().to_string()
        };
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let token = mint();
        let verified = id.verify_service(&token, &Method::GET, "/api/v1/source-health", now).expect("the shell assertion verifies");
        assert_eq!(verified.caller, Caller::Diagnostics);
        assert_eq!(id.verify_service(&token, &Method::GET, "/api/v1/source-health", now), Err(ServiceRefusal::Replayed));
        assert!(id.verify_service(&mint(), &Method::GET, "/api/v1/source-health", now).is_ok(), "a fresh jti each time");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_wrapping_lifetime_never_passes_the_cap() {
        let signer = ServiceSigner::generate("diag-1", Caller::Diagnostics);
        let id = identity(&[&signer], &[]);
        let mut claims = signer.claims("GET", PATH, NOW, "wrap-jti-00000000001");
        claims["iat"] = serde_json::json!(-100);
        claims["nbf"] = serde_json::json!(-100);
        claims["exp"] = serde_json::json!(i64::MAX - 30);
        assert_eq!(verify(&id, &signer.sign_raw(&signer.header(), &claims)), Err(ServiceRefusal::Lifetime));
        claims["iat"] = serde_json::json!(i64::MIN);
        claims["nbf"] = serde_json::json!(i64::MIN);
        claims["exp"] = serde_json::json!(i64::MAX);
        assert_eq!(verify(&id, &signer.sign_raw(&signer.header(), &claims)), Err(ServiceRefusal::Lifetime));
    }

    #[test]
    fn a_registry_line_with_a_user_key_verifies_nothing_even_after_a_reload() {
        let signer = ServiceSigner::generate("diag-1", Caller::Diagnostics);
        let mut id = identity(&[&signer], &[]);
        id.user_keys = Arc::new(vec![signer.public()]);
        assert_eq!(verify(&id, &signer.mint("GET", PATH, NOW, JTI)), Err(ServiceRefusal::Revoked));
    }

    #[test]
    fn a_same_length_denylist_edit_is_still_seen() {
        let dir = std::env::temp_dir().join(format!("identity-samelen-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("denylist");
        std::fs::write(&path, "diag-20261206-aaaaaa\n").unwrap();
        let watched = Watched::load("identity denylist", path.clone(), "diag-20261206-aaaaaa\n", Denylist::parse, OnError::KeepLast).unwrap();
        std::fs::write(&path, "diag-20261206-bbbbbb\n").unwrap();
        watched.state.write().unwrap().checked = Instant::now() - RELOAD_INTERVAL * 2;
        assert!(watched.get().entries.contains("diag-20261206-bbbbbb"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn modes_parse_strictly_and_a_blank_one_is_the_callers_default() {
        for unset in [IdentityMode::Observe, IdentityMode::Strict] {
            assert_eq!(IdentityMode::parse(None, unset), Ok(unset));
            assert_eq!(IdentityMode::parse(Some(" "), unset), Ok(unset));
            assert_eq!(IdentityMode::parse(Some("observe"), unset), Ok(IdentityMode::Observe));
            assert_eq!(IdentityMode::parse(Some("enforce"), unset), Ok(IdentityMode::Enforce));
            assert!(IdentityMode::parse(Some("on"), unset).is_err());
        }
    }

    #[test]
    fn reasons_are_fixed_text() {
        // No reason has a placeholder a token value could be formatted into.
        for r in [ServiceRefusal::Malformed, ServiceRefusal::Alg, ServiceRefusal::Claims, ServiceRefusal::Audience] {
            assert!(!r.reason().contains('{'));
        }
    }
}
