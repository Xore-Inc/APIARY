//! Who may call /api/v1, and whose actor identity the backend believes
//! (#3577).
//!
//! # The problem this replaces
//!
//! Until #3577 one shared `x-service-token` opened the whole API, and the
//! operator behind a request was whatever `x-actor-username` /
//! `x-actor-role` (or an `actor_*` query field) said. Anyone holding the
//! token could therefore name themselves admin, and the VPS blocklist pull
//! needed that same token, so a host that only reads a text file held a
//! credential that can restart services. A signature made with the bearer
//! token would not have helped: its holder can sign anything.
//!
//! # What this module decides
//!
//! 1. **Scoped credentials.** `SERVICE_TOKEN` is the BFF credential and
//!    reaches every route. The export-only bearer `EXPORT_TOKEN` (header
//!    `x-export-token`) that once reached `GET /api/v1/ip-block-export` was
//!    retired in #4424: nothing used it, the export is read through the
//!    dashboard's service identity, and a backend that still has it set
//!    refuses to boot.
//! 2. **Verified actor assertions.** The BFF signs a short-lived JWT
//!    (`x-actor-assertion`, alg `EdDSA`) with an Ed25519 private key that is
//!    not the bearer token. The backend holds only the public half, so
//!    neither a stolen bearer token nor the backend's own configuration can
//!    mint an identity. Claims: `sub`, `username`, `role` (`admin` or
//!    `viewer`), `aud` = `apiary-backend`, `iat`, `exp` (at most
//!    [`MAX_LIFETIME_SECS`] after `iat`), and `htm`/`htu`, the request method
//!    and path the assertion was minted for, so a captured assertion cannot
//!    be replayed against a different route. `htq` ([`query_digest`]) binds
//!    the query string the same way. One release accepts an assertion without
//!    it and counts it; an `htq` for another query is refused in every mode
//!    that verifies.
//! 3. **Mode.** `ACTOR_ASSERTION_MODE` is `enforce` (the default wherever
//!    `SERVICE_TOKEN` is configured), `log` (verify and log what `enforce`
//!    would refuse, change nothing), or `off` (nothing verified). `log` and
//!    `off` have to be written out.
//! 4. **Rotation.** Every credential has a `_PREVIOUS` predecessor accepted
//!    only until its `_PREVIOUS_UNTIL` instant, so an overlap window closes
//!    by itself even if nobody removes the old value.
//! 5. **Actors named in bodies and queries.** Handlers that take an actor
//!    from their own input (`actor_subject`, preferences `subject`, ML
//!    `actor`, ...) bind it through [`ActorBinding`]: overridden with the
//!    verified actor under `enforce`, reported under `log`, as sent under
//!    `off`.
//!
//! 6. **A dev credential pair** (#3866). `DEV_SERVICE_TOKEN` plus
//!    `DEV_ACTOR_ASSERTION_PUBLIC_KEY`, both or neither, give a workstation's
//!    local dashboard its own credentials, so the production token and
//!    signing key never leave the homeserver. The pair is bound: the dev
//!    token is only believed with an assertion signed by the dev key, and
//!    the production token only with one signed by the production key. With
//!    no assertion at all it is the production token with none, whatever
//!    that allows under the mode. It uses no rotation slot, and everything
//!    it does is marked `dev`. It exists only under
//!    `ACTOR_ASSERTION_MODE=enforce`: under `off` or `log` the verified actor
//!    that carries the marker is not what records are attributed to, so the
//!    boot is refused.
//!
//! 7. **Scoped machine callers** (#4235). A machine that reads the API
//!    without an operator behind it gets its own token, never the BFF's:
//!    [`Caller`] names each one, its env var and the fixed set of reads it
//!    may make, in code, so configuration can grant a token but never widen
//!    it. A caller token sends no actor (an assertion or `x-actor-*` header
//!    is a 403), is refused every mutation, every admin-only read and every
//!    route outside its set, and its answers are redacted as a viewer's
//!    (`credential_view`). It rotates on its own `_PREVIOUS` slot. The
//!    worker containers hold no credential at all: they serve no `/api/v1`
//!    (`BACKEND_ROLE=worker`, `lib.rs`) and call none.
//!
//! 8. **Verified identities** (#4422, `service_identity.rs`). Admin-only
//!    reads need a verified admin assertion: the bearer alone no longer
//!    reaches them. User assertions also carry `iss`, `nbf` and a `jti` that
//!    is accepted once. Machine callers sign their own short-lived
//!    `x-service-assertion` with their own Ed25519 key, bound by key id to a
//!    [`Caller`] and its allow-list. A key id or key fingerprint on the
//!    denylist file verifies nothing, without a redeploy. `IDENTITY_MODE`
//!    (`strict` by default beside `ACTOR_ASSERTION_MODE=enforce`, or
//!    `enforce` or `observe`) decides whether what predates this is refused
//!    or logged.
//!
//! Every secret can be given as `NAME` or as `NAME_FILE` (the swarm secret
//! convention from #3590), never both.
//!
//! The decisions are pure functions over headers, method, path and a clock,
//! so their truth tables are tested without a listener; `lib.rs`'s
//! `require_service_token` is the only caller that applies them.

use axum::http::{HeaderMap, Method, StatusCode};
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::Deserialize;

pub const SERVICE_TOKEN_HEADER: &str = "x-service-token";
/// The retired export bearer's header (#4424). Never a credential any more:
/// a request carrying it next to a service assertion is refused as two
/// credentials, and on its own it is a plain 401.
pub const EXPORT_TOKEN_HEADER: &str = "x-export-token";
pub const ASSERTION_HEADER: &str = "x-actor-assertion";
pub const ACTOR_USERNAME_HEADER: &str = "x-actor-username";
pub const ACTOR_ROLE_HEADER: &str = "x-actor-role";

/// The `aud` an assertion must carry. A token minted for some other
/// service that happens to trust the same key is not one for this one.
pub const AUDIENCE: &str = "apiary-backend";
/// The longest `exp - iat` accepted. The BFF mints one per call, so a
/// minute is plenty; five tolerates a slow hop without making a captured
/// assertion worth much.
pub const MAX_LIFETIME_SECS: i64 = 300;
/// Clock disagreement tolerated between the BFF host and this one.
pub const CLOCK_SKEW_SECS: i64 = 30;
/// An assertion longer than this is not one the BFF made.
const MAX_ASSERTION_LEN: usize = 4096;

/// Prefixed to the subject and username of an actor verified through the
/// dev credential pair (#3866). Every record fed from the verified actor (the
/// audit trail, config history, `created_by`, `BlockedBy`, preferences, ...)
/// then names the dev origin, with no handler having to know about it.
pub const DEV_ACTOR_PREFIX: &str = "dev:";

/// Response extension the trust middleware sets on every response to a
/// request the dev pair authenticated, so the outermost observability layer
/// can mark its request log line (#3866). Set on refusals too: a dev request
/// that was turned away is still a dev request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevRequest;

/// The blocklist export route, which the dashboard's service identity reads
/// for the VPS pull (#4424).
pub const EXPORT_ROUTE: &str = "/api/v1/ip-block-export";

// A `viewer` is strictly read-only (#3857): under `enforce`, every request
// that is not GET/HEAD/OPTIONS needs `admin`. There is no per-route
// allow-list for viewers; a new mutation is admin-only by default. The one
// exception (#4424) is opening a share link, which records the attempt and
// decides access itself (`is_share_open`). The
// dashboard's own policy (apiary-dashboard `src/server/authorize.ts`)
// refuses the same requests before they get here.
//
// Reads are open to a viewer except the admin-only ones (#3976, Xore
// 2026-11-27: viewers get analytics only), listed in `ADMIN_READ_ROUTES` and
// `ADMIN_READ_STORES` below and refused to a verified viewer with 403.

/// DER prefix of an Ed25519 SubjectPublicKeyInfo (RFC 8410): SEQUENCE {
/// SEQUENCE { OID 1.3.101.112 }, BIT STRING (0 unused bits) } followed by
/// the 32 key bytes. `openssl pkey -pubout` and Node's
/// `publicKey.export({type: 'spki', format: 'pem'})` both produce exactly
/// this.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssertionMode {
    Off,
    Log,
    Enforce,
}

impl AssertionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            AssertionMode::Off => "off",
            AssertionMode::Log => "log",
            AssertionMode::Enforce => "enforce",
        }
    }
}

/// A credential and, during a rotation, its predecessor with the instant
/// the predecessor stops working.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotating<T> {
    pub current: T,
    pub previous: Option<(T, DateTime<Utc>)>,
}

impl<T> Rotating<T> {
    pub fn new(current: T) -> Self {
        Self { current, previous: None }
    }

    /// The values accepted at `now`: the current one, plus the previous one
    /// strictly before its deadline.
    pub fn live(&self, now: DateTime<Utc>) -> impl Iterator<Item = &T> {
        let previous = self
            .previous
            .as_ref()
            .filter(|(_, until)| now < *until)
            .map(|(value, _)| value);
        std::iter::once(&self.current).chain(previous)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Principal {
    /// The BFF credential, or anyone at all on an APIARY_ALLOW_UNAUTH_DEV
    /// instance.
    Bff,
    /// The dev credential pair (#3866): a BFF request from a local dev
    /// dashboard, verified against the dev key only.
    Dev,
    /// A scoped machine caller (#4235): its own token, its own reads, no
    /// actor.
    Caller(Caller),
}

/// The machine callers (#4235, #4422, #4424), each with the fixed set of
/// requests it may make. The allow-list lives here rather than in
/// configuration on purpose: an operator can issue or revoke a caller's
/// identity, never widen what it reaches. A new caller is a new variant, with
/// its routes reviewed next to this table.
///
/// The worker roles are not here: their loops call no backend route, so they
/// hold no credential at all (`BACKEND_ROLE=worker` in `lib.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caller {
    /// The diagnostics workflow's root helper
    /// (`scripts/github-ci-runner/dashboard-source-health.sh`) and the
    /// manual gate `analysis/verify-stack.py`: the pipeline summary on the
    /// source-health card, and nothing else.
    Diagnostics,
    /// The dashboard BFF's calls with no operator behind them (#4424): the
    /// live event stream opened outside a request scope, a code holder's
    /// share-link open, and the blocklist export the VPS pulls through the
    /// dashboard. Signed with its own key, never the user-assertion key.
    Dashboard,
}

/// One entry of a caller's allow-list: a method and a route template.
pub type CallerRoute = (&'static str, &'static str);

/// The one non-read any service identity may make: opening a share link
/// records the attempt, and decides access itself (the link's code).
pub const SHARE_OPEN_ROUTE: &str = "/api/v1/workbench/runs/{id}/shares/{share_id}/open";

/// The same open by the link's token (apiary-dashboard#578): the backend
/// checks the token, so the BFF no longer holds the signing key.
pub const SHARE_LINK_OPEN_ROUTE: &str = "/api/v1/workbench/shares/open";

impl Caller {
    pub const ALL: &'static [Caller] = &[Caller::Diagnostics, Caller::Dashboard];

    pub fn name(self) -> &'static str {
        match self {
            Caller::Diagnostics => "diagnostics",
            Caller::Dashboard => "dashboard",
        }
    }

    /// The env var (or `_FILE`) its unsigned scoped bearer is read from
    /// (#4235). None: the caller only ever had a signed identity.
    pub fn env(self) -> Option<&'static str> {
        match self {
            Caller::Diagnostics => Some("DIAGNOSTICS_TOKEN"),
            Caller::Dashboard => None,
        }
    }

    /// What it may call: `GET` entries also allow `HEAD`. Never an
    /// admin-only read, and no mutation but the share-link open (unit tests
    /// hold every entry to both).
    pub fn routes(self) -> &'static [CallerRoute] {
        match self {
            Caller::Diagnostics => &[("GET", "/api/v1/source-health")],
            Caller::Dashboard => &[
                ("GET", "/api/v1/live"),
                ("GET", EXPORT_ROUTE),
                ("POST", SHARE_OPEN_ROUTE),
                ("POST", SHARE_LINK_OPEN_ROUTE),
            ],
        }
    }

    /// The allow-list as text for a refusal: `GET /a, POST /b`.
    pub fn describe_routes(self) -> String {
        self.routes().iter().map(|(method, route)| format!("{method} {route}")).collect::<Vec<_>>().join(", ")
    }
}

/// The shortest scoped caller token accepted (#4235), the same floor as the
/// dev token: a placeholder cannot be registered as a credential.
pub const CALLER_TOKEN_MIN_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Admin,
    Viewer,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Viewer => "viewer",
        }
    }
}

/// An operator identity whose assertion verified. Under `enforce` it is
/// inserted as a request extension, and `x-actor-username`/`x-actor-role`
/// are rewritten from it, so handlers never see a client-supplied value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedActor {
    pub subject: String,
    pub username: String,
    pub role: Role,
}

/// What the actor gate concluded about one BFF request.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// A read that claims no actor. Passes on the bearer token alone.
    Anonymous,
    /// A verified assertion that is allowed this route.
    Actor(VerifiedActor),
    /// Refused, with the status and a reason that names no secret.
    Deny(StatusCode, String),
}

#[derive(Debug, Clone)]
pub struct Trust {
    /// None only on an APIARY_ALLOW_UNAUTH_DEV instance, where every
    /// request is let in as the BFF (#2183).
    pub bff: Option<Rotating<String>>,
    pub mode: AssertionMode,
    pub keys: Option<Rotating<[u8; 32]>>,
    /// The optional dev pair (#3866). Never a rotation slot of `bff`/`keys`.
    pub dev: Option<DevCredential>,
    /// Scoped machine callers (#4235), each with its own rotating token.
    pub callers: Vec<(Caller, Rotating<String>)>,
    /// Service identities, the denylist, the replay cache and the rollout
    /// mode (#4422).
    pub identity: crate::service_identity::Identity,
}

/// What [`Trust::evaluate_full`] concluded, plus the checks `IDENTITY_MODE`
/// `observe` let through that `enforce` would refuse (#4422). Fixed reason
/// texts, never a token value.
#[derive(Debug)]
pub struct Evaluation {
    pub verdict: Verdict,
    pub would_refuse: Vec<SoftReason>,
    /// The assertion verified without naming the request's query (`htq`).
    /// Accepted for one release, and counted (`assertions_without_query`).
    pub query_unbound: bool,
}

/// A check a lower `IDENTITY_MODE` let through: the level that would refuse
/// it (`enforce` or `strict`) and its fixed reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoftReason {
    pub level: &'static str,
    pub reason: &'static str,
}

/// A dev service token and the one public key its assertions must verify
/// against. Both are `Rotating` only so the production constant-time compare
/// and key check are reused as they are; neither ever has a previous value.
#[derive(Debug, Clone)]
pub struct DevCredential {
    pub token: Rotating<String>,
    pub key: Rotating<[u8; 32]>,
}

/// `/api/v1/workbench/runs/{id}/shares/{share_id}/open` and
/// `/api/v1/workbench/shares/open`, and nothing else.
pub(crate) fn is_share_open(path: &str) -> bool {
    let parts: Vec<&str> = path.trim_end_matches('/').split('/').collect();
    matches!(parts.as_slice(), ["", "api", "v1", "workbench", "runs", run, "shares", share, "open"] if !run.is_empty() && !share.is_empty())
        || parts.as_slice() == ["", "api", "v1", "workbench", "shares", "open"]
}

impl Trust {
    /// The pre-#3577 posture: one token, nothing else. What tests and the
    /// default configuration amount to.
    pub fn bff_only(token: Option<String>) -> Self {
        Self {
            bff: token.map(Rotating::new),
            mode: AssertionMode::Off,
            keys: None,
            dev: None,
            callers: Vec::new(),
            identity: crate::service_identity::Identity::default(),
        }
    }

    /// A worker role's trust (#4235): no credential at all, and nothing a
    /// caller presents matches (the one expected value is empty, which
    /// `matches_any` never accepts), so even a route registered by mistake
    /// would answer 401 rather than fall open the way `bff: None` does. The
    /// worker router mounts no `/api/v1` route, so nothing consults it.
    pub fn closed() -> Self {
        Self { bff: Some(Rotating::new(String::new())), ..Self::bff_only(None) }
    }

    /// Which credential the request presents, or None (401).
    pub fn principal(&self, headers: &HeaderMap, now: DateTime<Utc>) -> Option<Principal> {
        let Some(bff) = &self.bff else {
            return Some(Principal::Bff);
        };
        let presented = header(headers, SERVICE_TOKEN_HEADER);
        if matches_any(bff, presented, now) {
            return Some(Principal::Bff);
        }
        if let Some(dev) = &self.dev {
            if matches_any(&dev.token, presented, now) {
                return Some(Principal::Dev);
            }
        }
        for (caller, token) in &self.callers {
            if matches_any(token, presented, now) {
                return Some(Principal::Caller(*caller));
            }
        }
        None
    }

    /// The actor gate for a BFF request, independent of the mode: what
    /// `enforce` does with the request. `log` reports a Deny and lets the
    /// request through unchanged; `off` never asks.
    ///
    /// - An assertion that does not verify is a 401, whatever the route.
    /// - No assertion: a mutation, or any request claiming an actor through
    ///   the plain headers, is a 401. A plain read passes as Anonymous.
    /// - A verified viewer on any mutation is a 403, whatever `x-actor-role`
    ///   says: viewers are read-only.
    /// - The dev credential (#3866) is a bound pair: its assertion is checked
    ///   against the dev key only. Without an assertion it is exactly the
    ///   production token without one (a plain read passes as Anonymous, a
    ///   mutation or an actor claim is a 401), so a local dev instance
    ///   behaves like production. The verified actor it yields carries
    ///   [`DEV_ACTOR_PREFIX`].
    ///
    /// `target` is the request's path with its query, as received.
    pub fn evaluate(
        &self,
        principal: Principal,
        method: &Method,
        target: &str,
        headers: &HeaderMap,
        now: DateTime<Utc>,
    ) -> Verdict {
        self.evaluate_full(principal, method, target, headers, now).verdict
    }

    /// [`Trust::evaluate`] plus what `IDENTITY_MODE=observe` let through
    /// (#4422): an assertion without `iss`/`nbf`/`jti`, or a replayed one.
    /// Under `enforce` those are a 401 in the verdict itself.
    pub fn evaluate_full(
        &self,
        principal: Principal,
        method: &Method,
        target: &str,
        headers: &HeaderMap,
        now: DateTime<Utc>,
    ) -> Evaluation {
        use crate::service_identity::UserSoftFailure;
        let evaluation = |verdict| Evaluation { verdict, would_refuse: Vec::new(), query_unbound: false };
        let deny = |status, reason: String| evaluation(Verdict::Deny(status, reason));
        let (path, _) = split_target(target);
        let mutation = !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
        let Some(raw) = headers.get(ASSERTION_HEADER) else {
            let claims_actor = headers.contains_key(ACTOR_USERNAME_HEADER)
                || headers.contains_key(ACTOR_ROLE_HEADER);
            // Opening a share link (#4102) is a POST only because it records the
            // attempt on the link; it takes no actor from headers and decides
            // access itself (a signed-in viewer the BFF names, or the link's
            // access code). It passes on the service token alone, like a read.
            if !claims_actor && *method == Method::POST && is_share_open(path) {
                return evaluation(Verdict::Anonymous);
            }
            if mutation || claims_actor {
                return deny(
                    StatusCode::UNAUTHORIZED,
                    "actor assertion required: send x-actor-assertion signed by the BFF".into(),
                );
            }
            return evaluation(Verdict::Anonymous);
        };
        let (actor, mut soft) = match raw
            .to_str()
            .map_err(|_| "not ASCII".to_string())
            .and_then(|token| self.verify_full(principal, token, method, target, now))
        {
            Ok(verified) => verified,
            Err(reason) => return deny(StatusCode::UNAUTHORIZED, format!("actor assertion rejected: {reason}")),
        };
        let mode = self.identity.mode;
        if let Some(first) = soft.iter().find(|failure| failure.refused_under(mode)) {
            // A full replay cache is this server's problem, not the caller's,
            // whatever else the assertion lacks.
            let full = soft.iter().any(|failure| *failure == UserSoftFailure::ReplayFull && failure.refused_under(mode));
            let status = if full {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::UNAUTHORIZED
            };
            return deny(status, format!("actor assertion rejected: {}", first.reason()));
        }
        // Counted, not logged per request: until the dashboard sends the claim
        // it is every read with a query.
        let query_unbound = soft.contains(&UserSoftFailure::QueryUnbound);
        soft.retain(|failure| *failure != UserSoftFailure::QueryUnbound);
        let would_refuse: Vec<SoftReason> = soft.iter().map(|failure| SoftReason { level: failure.level(), reason: failure.reason() }).collect();
        // #4424: opening a share link is the one POST a verified viewer may
        // make. It records the attempt and decides access itself; the
        // handler takes the viewer from this verified actor.
        let share_open = *method == Method::POST && is_share_open(path);
        if mutation && actor.role != Role::Admin && !share_open {
            return deny(StatusCode::FORBIDDEN, "administrator role required".into());
        }
        Evaluation { verdict: Verdict::Actor(actor), would_refuse, query_unbound }
    }

    /// Verify one assertion for one request. The signature is checked
    /// before any claim is read, against the key set the credential is
    /// bound to: for the BFF the current key and, inside its window, the
    /// previous one; for the dev pair its own key and nothing else. `target`
    /// is the request's path with its query, as received.
    pub fn verify(
        &self,
        principal: Principal,
        token: &str,
        method: &Method,
        target: &str,
        now: DateTime<Utc>,
    ) -> Result<VerifiedActor, String> {
        let (actor, soft) = self.verify_full(principal, token, method, target, now)?;
        match soft.iter().find(|failure| failure.refused_under(self.identity.mode)) {
            Some(first) => Err(first.reason().to_string()),
            None => Ok(actor),
        }
    }

    /// [`Trust::verify`], returning the #4422 checks (`iss`, `nbf`, `jti`,
    /// replay) separately so `observe` can log them and `enforce` refuse
    /// them. A key on the denylist is skipped, so an assertion it signed does
    /// not verify. Reasons are fixed texts: no claim or header value is
    /// quoted, since they end up in logs.
    pub fn verify_full(
        &self,
        principal: Principal,
        token: &str,
        method: &Method,
        target: &str,
        now: DateTime<Utc>,
    ) -> Result<(VerifiedActor, Vec<crate::service_identity::UserSoftFailure>), String> {
        let (path, query) = split_target(target);
        let keys = match principal {
            Principal::Dev => self.dev.as_ref().map(|dev| &dev.key),
            Principal::Bff => self.keys.as_ref(),
            Principal::Caller(caller) => {
                return Err(format!("the {} credential carries no actor assertion", caller.name()))
            }
        }
        .ok_or("no verification key is configured")?;
        if token.len() > MAX_ASSERTION_LEN {
            return Err("too long".into());
        }
        let mut parts = token.split('.');
        let (Some(head), Some(body), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("not a compact JWS (header.payload.signature)".into());
        };
        let header: JwsHeader = decode_json(head).map_err(|_| "header is not a JWS header".to_string())?;
        if header.alg != "EdDSA" {
            return Err("alg is not EdDSA".into());
        }
        let signature = b64url(signature).map_err(|_| "signature is not base64url".to_string())?;
        let signed = &token.as_bytes()[..head.len() + 1 + body.len()];
        let denylist = self.identity.denylist.get();
        let verified_by = keys.live(now).find(|key| {
            !denylist.denies(None, key)
                && aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, key)
                    .verify(signed, &signature)
                    .is_ok()
        });
        let Some(verified_by) = verified_by else {
            return Err("signature does not verify against a configured key".into());
        };
        let claims: Claims = decode_json(body).map_err(|_| "claims are not the expected set".to_string())?;
        let audience = self.identity.audience_match(&claims.aud);
        if audience == crate::service_identity::AudienceMatch::Wrong {
            return Err("aud does not name this instance".into());
        }
        // checked_sub: a wrapped difference must not pass the cap (#4422).
        if !claims.exp.checked_sub(claims.iat).is_some_and(|d| (1..=MAX_LIFETIME_SECS).contains(&d)) {
            return Err(format!("lifetime must be 1..={MAX_LIFETIME_SECS}s"));
        }
        let now = now.timestamp();
        if claims.iat > now + CLOCK_SKEW_SECS {
            return Err("issued in the future".into());
        }
        if now >= claims.exp.saturating_add(CLOCK_SKEW_SECS) {
            return Err("expired".into());
        }
        if claims.htm != method.as_str() || claims.htu != path {
            return Err("minted for a different request".into());
        }
        let binding = query_binding(claims.htq.as_deref(), query);
        if binding == QueryBinding::Other {
            return Err("minted for a different query".into());
        }
        let role = match claims.role.as_str() {
            "admin" => Role::Admin,
            "viewer" => Role::Viewer,
            _ => return Err("unknown role".into()),
        };
        let subject = identity(&claims.sub).ok_or("sub is empty or not printable")?;
        let username = identity(&claims.username).ok_or("username is empty or not printable")?;
        let (subject, username) = match principal {
            Principal::Dev => (format!("{DEV_ACTOR_PREFIX}{subject}"), format!("{DEV_ACTOR_PREFIX}{username}")),
            // The prefix is how a record says "made through the dev pair",
            // so no production identity may start with it.
            _ if subject.starts_with(DEV_ACTOR_PREFIX) || username.starts_with(DEV_ACTOR_PREFIX) => {
                return Err(format!("sub and username may not start with {DEV_ACTOR_PREFIX:?}, which marks the dev credential"))
            }
            _ => (subject, username),
        };
        let mut soft = crate::service_identity::user_soft_checks(
            &self.identity,
            verified_by,
            claims.iss.as_deref(),
            claims.nbf,
            claims.jti.as_deref(),
            claims.exp,
            now,
        );
        if audience == crate::service_identity::AudienceMatch::Generic {
            soft.push(crate::service_identity::UserSoftFailure::GenericAudience);
        }
        if binding == QueryBinding::Unbound {
            soft.push(crate::service_identity::UserSoftFailure::QueryUnbound);
        }
        Ok((VerifiedActor { subject, username, role }, soft))
    }

    /// One boot-log line saying what is configured. Names, never values.
    pub fn describe(&self) -> String {
        fn rotation<T>(name: &str, credential: &Option<Rotating<T>>) -> String {
            match credential {
                None => format!("{name}=unset"),
                Some(Rotating { previous: None, .. }) => format!("{name}=set"),
                Some(Rotating { previous: Some((_, until)), .. }) => {
                    format!("{name}=set+previous-until-{}", until.to_rfc3339())
                }
            }
        }
        // Only the callers that ever had a bearer: the dashboard's identity
        // (#4424) is signed only, so "dashboard_token=unset" would mislead.
        let callers: Vec<String> = Caller::ALL
            .iter()
            .filter(|caller| caller.env().is_some())
            .map(|caller| {
                let token = self.callers.iter().find(|(c, _)| c == caller).map(|(_, t)| t.clone());
                rotation(&format!("{}_token", caller.name()), &token)
            })
            .collect();
        // #4422: the public fingerprints of the user assertion keys, the
        // names a denylist line revokes one by. Not secret.
        let prints: Vec<String> = self
            .keys
            .iter()
            .flat_map(Rotating::current_and_previous)
            .chain(self.dev.iter().flat_map(|dev| dev.key.current_and_previous()))
            .map(crate::service_identity::fingerprint)
            .collect();
        format!(
            "{} {} dev_credential={} {} actor_assertion_mode={} {} assertion_key_fingerprints=[{}]",
            rotation("service_token", &self.bff),
            rotation("assertion_key", &self.keys),
            if self.dev.is_some() { "set" } else { "unset" },
            callers.join(" "),
            self.mode.as_str(),
            self.identity.describe(),
            prints.join(","),
        )
    }
}

// ---- actors named in bodies and queries ----------------------------------------

/// Which part of the operator's identity a request field claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorField {
    /// The OIDC subject (`sub`).
    Subject,
    /// The OIDC username (`username`), what the backend records and scopes by.
    Username,
    /// `admin` or `viewer`.
    Role,
    /// A display name. An assertion carries none, so under `enforce` a
    /// client-supplied one is dropped and the record falls back to the
    /// verified username.
    DisplayName,
}

impl ActorField {
    fn verified(self, actor: &VerifiedActor) -> &str {
        match self {
            ActorField::Subject => &actor.subject,
            ActorField::Username => &actor.username,
            ActorField::Role => actor.role.as_str(),
            ActorField::DisplayName => "",
        }
    }
}

/// What the trust middleware concluded about the operator, for handlers
/// that also take an actor from their own body or query (`actor_subject`,
/// `actor_username`, preferences `subject`, ML `actor`, ...).
///
/// The middleware attaches one to every request on the BFF credential, in
/// every mode, and handlers read it as an extractor. Each client-named
/// actor field goes through [`ActorBinding::bind`]:
///
/// - `off`: the client's value, as before #3577.
/// - `log`: the client's value, and `[E-ACTOR-ASSERTION]` when `enforce`
///   would treat it differently (it differs from the verified actor, or it
///   names an actor on a request with no assertion).
/// - `enforce`: always the verified actor's value, whatever the client sent
///   (overridden, never merged). A field that names an actor on a request
///   with no verified actor is a 401, the same answer the middleware gives
///   a plain `x-actor-*` header without an assertion.
///
/// Overriding rather than refusing a mismatch is deliberate: the field can
/// then never matter under `enforce`, and a BFF that still sends a display
/// name somewhere keeps working while `log` reports it.
#[derive(Debug, Clone)]
pub struct ActorBinding {
    mode: AssertionMode,
    actor: Option<VerifiedActor>,
    /// `log` only: the middleware already reported that `enforce` would
    /// refuse the whole request, so a field-level line would add nothing.
    refused: bool,
    /// `METHOD route` for the log line. Never a value from the request body.
    route: String,
}

/// A client-named actor `enforce` refuses (401).
#[derive(Debug, PartialEq, Eq)]
pub struct ActorRefusal(pub String);

impl From<ActorRefusal> for (StatusCode, String) {
    fn from(refusal: ActorRefusal) -> Self {
        (StatusCode::UNAUTHORIZED, refusal.0)
    }
}

impl ActorBinding {
    pub fn new(mode: AssertionMode, actor: Option<VerifiedActor>, refused: bool, route: String) -> Self {
        Self { mode, actor, refused, route }
    }

    /// The `off` binding: every client value passes through.
    pub fn off() -> Self {
        Self::new(AssertionMode::Off, None, false, String::new())
    }

    /// The value a handler acts on for one client-named actor field, and the
    /// warning to log, if any. Pure; [`ActorBinding::bind`] logs.
    pub fn decide(&self, field: &str, kind: ActorField, client: &str) -> (Result<String, ActorRefusal>, Option<String>) {
        let named = !client.is_empty();
        match (self.mode, &self.actor) {
            (AssertionMode::Off, _) => (Ok(client.to_string()), None),
            (AssertionMode::Log, actor) => {
                let warning = match actor {
                    _ if self.refused || !named => None,
                    Some(actor) if client != kind.verified(actor) => Some(format!(
                        "log mode: {field} differs from the asserted actor; enforce will use the assertion's"
                    )),
                    Some(_) => None,
                    None => Some(format!(
                        "log mode: enforce would refuse this request: {field} names an actor without an actor assertion"
                    )),
                };
                (Ok(client.to_string()), warning)
            }
            (AssertionMode::Enforce, Some(actor)) => {
                let verified = kind.verified(actor);
                let warning = (named && client != verified)
                    .then(|| format!("{field} differs from the asserted actor; the assertion's was used"));
                (Ok(verified.to_string()), warning)
            }
            (AssertionMode::Enforce, None) if named => (
                Err(ActorRefusal(format!(
                    "actor assertion required: {field} names an actor; send x-actor-assertion signed by the BFF"
                ))),
                None,
            ),
            (AssertionMode::Enforce, None) => (Ok(String::new()), None),
        }
    }

    /// [`ActorBinding::decide`], logging its warning as `[E-ACTOR-ASSERTION]`
    /// (field name and route only, never a value).
    pub fn bind(&self, field: &str, kind: ActorField, client: &str) -> Result<String, ActorRefusal> {
        let (value, warning) = self.decide(field, kind, client);
        if let Some(warning) = warning {
            tracing::warn!(route = %self.route, "[E-ACTOR-ASSERTION] {warning}");
        }
        value
    }

    /// The usual pair: `actor_subject` and `actor_username`.
    pub fn bind_pair(&self, subject: &str, username: &str) -> Result<(String, String), ActorRefusal> {
        Ok((
            self.bind("actor_subject", ActorField::Subject, subject)?,
            self.bind("actor_username", ActorField::Username, username)?,
        ))
    }
}

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for ActorBinding {
    type Rejection = (StatusCode, &'static str);

    /// Missing only if a route was registered outside the trust middleware.
    /// That is a bug, and it fails closed rather than believing the client.
    async fn from_request_parts(parts: &mut axum::http::request::Parts, _: &S) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<ActorBinding>().cloned().ok_or((
            StatusCode::INTERNAL_SERVER_ERROR,
            "this route is not behind the trust middleware",
        ))
    }
}

/// Reads only an administrator may make (#3976, Xore 2026-11-27: viewers get
/// analytics only). Matched by route template, so a path that does not route
/// cannot slip past by spelling. Mutations are already admin-only (#3857).
const ADMIN_READ_ROUTES: &[&str] = &[
    // The VNC bridge to a live detonation (dash#305) and the captured
    // username/password pairs on the overview (#4036).
    "/api/v1/sandbox/vnc",
    "/api/v1/overview/credential-pairs",
    // Credentials and bait: HoneyFS implants with their bait passwords, and
    // the credential pairs reused across addresses.
    "/api/v1/credentials",
    "/api/v1/credentials/page",
    "/api/v1/cred-reuse",
    // Raw EML, run artifacts (captures, reports) and configuration history.
    "/api/v1/mail/{session_id}",
    "/api/v1/artifacts/{kind}/{key}",
    "/api/v1/artifacts/{kind}/{key}/{filename}",
    // A sandbox run's guest output, written files and downloads (#4182).
    "/api/v1/workbench/runs/{id}/records/{analyzer_id}",
    // A run's whole data as one zip, with the sample (APIARY#4560).
    "/api/v1/run-reports/{kind}/{id}/zip",
    // The sandbox run viewer: its shell and its Results menu (apiary-dashboard#612).
    "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}",
    "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/results",
    "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/processes",
    "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/processes/{pid}",
    "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/processes/{pid}/detail",
    "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/processes/{pid}/events/{kind}",
    "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/processes/{pid}/behaviours/{behaviour}",
    "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/network/{tab}/{row}",
    "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/network/{tab}",
    "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/files",
    "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/debug",
    "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/pages",
    "/api/v1/workbench/runs/{id}/viewer/{analyzer_id}/behaviours",
    "/api/v1/config/history",
    // Every job of the shared GPU queue with its result (summaries of
    // payloads, answers from the notes). The workbench table reads `/page`,
    // which carries no result.
    "/api/v1/gpu-queue",
    // The canarytokens (#3976): the list, whose ids are the trap addresses, a
    // token's artifact, and the benchmark's self-test fires (APIARY#4522).
    // The mintable types stay a plain read, and so does `/page`, which leaves
    // the tokens out of a viewer's answer itself.
    "/api/v1/canarytokens",
    "/api/v1/canarytokens/{id}/download",
    "/api/v1/canarytokens/self-tests",
];

/// Stores behind `/api/v1/store/{name}` (and `/{name}/{id}`) only an
/// administrator may read (#3976): dead letters, problem reports and the
/// minted canarytokens.
const ADMIN_READ_STORES: &[&str] = &["dead-letters", "problem-reports", "canarytokens"];

/// Whether a read is admin-only (#3976). `matched` is the route template,
/// `path` the request path, read only for the store name, which axum hands
/// the handler percent-decoded and is therefore decoded here too.
pub fn admin_only_read(method: &Method, matched: Option<&str>, path: &str) -> bool {
    if !matches!(*method, Method::GET | Method::HEAD) {
        return false;
    }
    let Some(matched) = matched else {
        return false;
    };
    if ADMIN_READ_ROUTES.contains(&matched) {
        return true;
    }
    if matched == "/api/v1/store/{name}" || matched == "/api/v1/store/{name}/{id}" {
        let raw = path.strip_prefix("/api/v1/store/").unwrap_or("");
        let name = percent_decode(raw.split('/').next().unwrap_or(""));
        return ADMIN_READ_STORES.contains(&name.as_str());
    }
    false
}

/// Indicator kinds whose value is a secret (#3976): a credential is
/// `user:password`, a password is the password.
const SECRET_INDICATOR_KINDS: &[&str] = &["credential", "password"];

/// Whether a read pivots on a secret indicator, so that its path or query
/// itself names a password: `/api/v1/ioc/{credential|password}/{value}`, an
/// entity `ioc:`/`cluster:` id of those kinds, or an indicator cluster of
/// those kinds. Refused to a viewer like the admin-only reads (#3976).
pub fn secret_pivot_read(method: &Method, matched: Option<&str>, path: &str, query: &str) -> bool {
    if !matches!(*method, Method::GET | Method::HEAD) {
        return false;
    }
    let secret = |kind: &str| SECRET_INDICATOR_KINDS.contains(&kind.trim().to_ascii_lowercase().as_str());
    let segment = |prefix: &str| percent_decode(path.strip_prefix(prefix).unwrap_or("").split('/').next().unwrap_or(""));
    match matched {
        Some("/api/v1/ioc/{kind}/{value}") | Some("/api/v1/ioc/{kind}/{value}/members") => secret(&segment("/api/v1/ioc/")),
        Some("/api/v1/entities/{id}/related") | Some("/api/v1/entities/{id}/timeline") => {
            let id = segment("/api/v1/entities/");
            let id = id.trim();
            let rest = id.strip_prefix("ioc:").or_else(|| id.strip_prefix("cluster:"));
            rest.and_then(|rest| rest.split_once(':')).is_some_and(|(kind, _)| secret(kind))
        }
        Some("/api/v1/investigate/cluster") => query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .any(|(key, value)| percent_decode(key) == "kind" && secret(&percent_decode(&value.replace('+', " ")))),
        _ => false,
    }
}

/// The refusal for a verified non-administrator on an admin-only read, under
/// `enforce`. A request with no verified assertion is [`unverified_admin_read`]
/// (#4422), decided by `IDENTITY_MODE`.
pub fn admin_read_refusal(method: &Method, matched: Option<&str>, path: &str, verdict: &Verdict) -> Option<(StatusCode, String)> {
    admin_read_refusal_with_query(method, matched, path, "", verdict)
}

/// [`admin_read_refusal`] with the request's query string, which the secret
/// indicator pivots (`secret_pivot_read`) read.
pub fn admin_read_refusal_with_query(
    method: &Method,
    matched: Option<&str>,
    path: &str,
    query: &str,
    verdict: &Verdict,
) -> Option<(StatusCode, String)> {
    match verdict {
        Verdict::Actor(actor) if actor.role != Role::Admin && admin_only_read(method, matched, path) => {
            Some((StatusCode::FORBIDDEN, "administrator role required for this read".into()))
        }
        Verdict::Actor(actor) if actor.role != Role::Admin && secret_pivot_read(method, matched, path, query) => {
            Some((StatusCode::FORBIDDEN, "administrator role required: credential and password indicators are admin-only".into()))
        }
        _ => None,
    }
}

/// #4422: an admin-only read (or secret pivot) with no verified operator
/// behind it: the bearer alone, a share-link open, anything that is not a
/// verified assertion. A service identity never gets here: its own gate
/// refuses every admin-only read. Under `IDENTITY_MODE=enforce` this is a
/// 401; under `observe` it is logged.
pub fn unverified_admin_read(method: &Method, matched: Option<&str>, path: &str, query: &str, verdict: &Verdict) -> bool {
    !matches!(verdict, Verdict::Actor(_))
        && (admin_only_read(method, matched, path) || secret_pivot_read(method, matched, path, query))
}

pub(crate) fn percent_decode(text: &str) -> String {
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if let (Some(hi), Some(lo)) = (bytes.get(i + 1).and_then(|&b| hex(b)), bytes.get(i + 2).and_then(|&b| hex(b))) {
                out.push(hi * 16 + lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A machine caller's whole surface (#4235, #4424): one of its allow-listed
/// method and route pairs (a `GET` entry also allows `HEAD`), and never an
/// admin-only or secret-pivot read even if a route were listed by mistake.
/// Anything else is a 403 before a handler runs.
pub fn caller_may(caller: Caller, method: &Method, matched: Option<&str>, path: &str, query: &str) -> bool {
    let Some(matched) = matched else {
        return false;
    };
    let listed = caller.routes().iter().any(|(allowed, route)| {
        *route == matched
            && (method.as_str() == *allowed || (*allowed == "GET" && *method == Method::HEAD))
    });
    listed && !admin_only_read(method, Some(matched), path) && !secret_pivot_read(method, Some(matched), path, query)
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers.get(name).and_then(|value| value.to_str().ok()).unwrap_or("")
}

/// Constant-time against each accepted value. Every accepted value is
/// compared, so the time taken does not say which one matched.
pub(crate) fn matches_any(credential: &Rotating<String>, presented: &str, now: DateTime<Utc>) -> bool {
    !presented.is_empty()
        && credential.live(now).fold(false, |found, expected| found | ct_eq(expected, presented))
}

fn ct_eq(expected: &str, presented: &str) -> bool {
    let (expected, presented) = (expected.as_bytes(), presented.as_bytes());
    let mut diff = expected.len() ^ presented.len();
    for i in 0..expected.len().min(presented.len()) {
        diff |= (expected[i] ^ presented[i]) as usize;
    }
    diff == 0
}

fn identity(raw: &str) -> Option<String> {
    let value = raw.trim();
    (!value.is_empty() && !value.chars().any(char::is_control)).then(|| value.to_string())
}

/// A request target as its path and its query, without the `?`; no query is
/// the empty one.
pub(crate) fn split_target(target: &str) -> (&str, &str) {
    target.split_once('?').unwrap_or((target, ""))
}

/// The `htq` claim for a request's query: the SHA-256 of the query string as
/// sent (no `?`, still percent-encoded, empty when there is none), base64url
/// without padding. A digest, so a long query fits the assertion and a search
/// text stays out of it.
pub fn query_digest(query: &str) -> String {
    use sha2::Digest;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(query))
}

/// How an assertion's `htq` relates to the query of its request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryBinding {
    /// It names this query, or there is no query to name.
    Bound,
    /// The request has a query and the assertion says nothing about it.
    Unbound,
    /// It names another query: refused in every mode that verifies.
    Other,
}

pub fn query_binding(htq: Option<&str>, query: &str) -> QueryBinding {
    match htq {
        Some(claim) if claim == query_digest(query) => QueryBinding::Bound,
        Some(_) => QueryBinding::Other,
        None if query.is_empty() => QueryBinding::Bound,
        None => QueryBinding::Unbound,
    }
}

#[derive(Deserialize)]
struct JwsHeader {
    alg: String,
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    username: String,
    role: String,
    aud: String,
    iat: i64,
    exp: i64,
    htm: String,
    htu: String,
    /// [`query_digest`] of the request's query.
    #[serde(default)]
    htq: Option<String>,
    /// #4422: required under `IDENTITY_MODE=enforce`, logged when missing
    /// under `observe`.
    #[serde(default)]
    iss: Option<String>,
    #[serde(default)]
    nbf: Option<i64>,
    #[serde(default)]
    jti: Option<String>,
}

fn b64url(part: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|e| e.to_string())
}

fn decode_json<T: for<'de> Deserialize<'de>>(part: &str) -> Result<T, String> {
    serde_json::from_slice(&b64url(part)?).map_err(|e| e.to_string())
}

/// An Ed25519 public key as PEM (`-----BEGIN PUBLIC KEY-----`) or as the
/// one-line base64 of the same DER, which is easier to carry in an env
/// file. A private key is refused by name: it does not belong on this host.
pub fn parse_public_key(raw: &str) -> Result<[u8; 32], String> {
    if raw.contains("PRIVATE KEY") {
        return Err("this is a private key; the backend takes only the public half".into());
    }
    let body: String = raw
        .lines()
        .filter(|line| !line.trim_start().starts_with("-----"))
        .flat_map(|line| line.chars().filter(|c| !c.is_whitespace()))
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|e| format!("not base64: {e}"))?;
    match der.split_at_checked(ED25519_SPKI_PREFIX.len()) {
        Some((prefix, key)) if prefix == ED25519_SPKI_PREFIX && key.len() == 32 => {
            let mut out = [0u8; 32];
            out.copy_from_slice(key);
            Ok(out)
        }
        _ => Err("not an Ed25519 SubjectPublicKeyInfo".into()),
    }
}

// ---- configuration -----------------------------------------------------------

/// A boot refusal. Same posture as #2183's E-SERVICE-TOKEN: a
/// misconfigured trust boundary explains itself and the process does not
/// bind, instead of serving with a weaker boundary than the operator meant.
#[derive(Debug)]
pub struct TrustRefusal(pub String);

impl std::fmt::Display for TrustRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[E-TRUST-CONFIG] refusing to start: {} (see docs/BACKEND-TRUST-BOUNDARY.md)", self.0)
    }
}

impl std::error::Error for TrustRefusal {}

/// `NAME` or the contents of the file `NAME_FILE` names, either with
/// surrounding whitespace removed (the trailing newline of `echo > file`, or
/// a stray space in an env file: a client's header value is stripped of it on
/// the wire, so a padded secret could never match). An empty or
/// whitespace-only `NAME` counts as unset, as an empty one did before #3577. Setting both
/// is refused rather than resolved, since either precedence rule would
/// silently ignore something the operator wrote.
pub fn secret(
    env: &dyn Fn(&str) -> Option<String>,
    read: &dyn Fn(&str) -> std::io::Result<String>,
    name: &str,
) -> Result<Option<String>, TrustRefusal> {
    let file_key = format!("{name}_FILE");
    let direct = env(name).map(|value| value.trim().to_string()).filter(|value| !value.is_empty());
    let file = env(&file_key).filter(|value| !value.trim().is_empty());
    match (direct, file) {
        (Some(_), Some(_)) => Err(TrustRefusal(format!("both {name} and {file_key} are set; set one"))),
        (Some(value), None) => Ok(Some(value)),
        (None, Some(path)) => {
            let value = read(path.trim())
                .map_err(|e| TrustRefusal(format!("{file_key} names {path:?}, which cannot be read: {e}")))?;
            let value = value.trim();
            if value.is_empty() {
                return Err(TrustRefusal(format!("{file_key} names an empty file")));
            }
            Ok(Some(value.to_string()))
        }
        (None, None) => Ok(None),
    }
}

/// `NAME` plus its rotation predecessor `NAME_PREVIOUS`, which needs an
/// RFC 3339 `NAME_PREVIOUS_UNTIL`: an overlap window without an end is the
/// thing rotation exists to avoid.
pub(crate) fn rotating(
    env: &dyn Fn(&str) -> Option<String>,
    read: &dyn Fn(&str) -> std::io::Result<String>,
    name: &str,
    current: Option<String>,
) -> Result<Option<Rotating<String>>, TrustRefusal> {
    let previous_key = format!("{name}_PREVIOUS");
    let until_key = format!("{previous_key}_UNTIL");
    let previous = secret(env, read, &previous_key)?;
    match (current, previous) {
        (None, None) => Ok(None),
        (None, Some(_)) => Err(TrustRefusal(format!("{previous_key} is set but {name} is not"))),
        (Some(current), None) => Ok(Some(Rotating::new(current))),
        (Some(current), Some(previous)) => {
            let raw = env(&until_key).filter(|v| !v.trim().is_empty()).ok_or_else(|| {
                TrustRefusal(format!("{previous_key} is set without {until_key} (RFC 3339 end of the overlap window)"))
            })?;
            let until = DateTime::parse_from_rfc3339(raw.trim())
                .map_err(|e| TrustRefusal(format!("{until_key}={raw:?} is not RFC 3339: {e}")))?
                .with_timezone(&Utc);
            Ok(Some(Rotating { current, previous: Some((previous, until)) }))
        }
    }
}

/// Everything except the service token itself, which `main` resolves first
/// through `resolve_service_token` so #2183's refusal text stays exactly
/// what the cutover doc and dashboards grep for.
pub fn from_env(
    env: &dyn Fn(&str) -> Option<String>,
    read: &dyn Fn(&str) -> std::io::Result<String>,
    service_token: Option<String>,
) -> Result<Trust, TrustRefusal> {
    let bff = rotating(env, read, "SERVICE_TOKEN", service_token)?;
    refuse_retired_export_token(env)?;
    let mode = match env("ACTOR_ASSERTION_MODE").as_deref().map(str::trim) {
        // Not set: verified, unless this is the APIARY_ALLOW_UNAUTH_DEV
        // instance, which has no credential to verify behind.
        None | Some("") if bff.is_some() => AssertionMode::Enforce,
        None | Some("") | Some("off") => AssertionMode::Off,
        Some("log") => AssertionMode::Log,
        Some("enforce") => AssertionMode::Enforce,
        Some(other) => {
            return Err(TrustRefusal(format!("ACTOR_ASSERTION_MODE={other:?}; use off, log or enforce")))
        }
    };
    let keys = match rotating(env, read, "ACTOR_ASSERTION_PUBLIC_KEY", secret(env, read, "ACTOR_ASSERTION_PUBLIC_KEY")?)? {
        None => None,
        Some(Rotating { current, previous }) => {
            let parse = |name: &str, raw: &str| {
                parse_public_key(raw).map_err(|e| TrustRefusal(format!("{name}: {e}")))
            };
            Some(Rotating {
                current: parse("ACTOR_ASSERTION_PUBLIC_KEY", &current)?,
                previous: match previous {
                    None => None,
                    Some((raw, until)) => Some((parse("ACTOR_ASSERTION_PUBLIC_KEY_PREVIOUS", &raw)?, until)),
                },
            })
        }
    };
    if mode != AssertionMode::Off && keys.is_none() {
        return Err(TrustRefusal(format!(
            "ACTOR_ASSERTION_MODE={} (enforce when it is not set) needs ACTOR_ASSERTION_PUBLIC_KEY (or _FILE)",
            mode.as_str()
        )));
    }
    let dev = dev_credential(env, read, mode, bff.as_ref(), keys.as_ref())?;
    let callers = callers(env, read, bff.as_ref(), dev.as_ref())?;
    let identity = identity_config(env, read, mode, bff.as_ref(), keys.as_ref(), dev.as_ref())?;
    Ok(Trust { bff, mode, keys, dev, callers, identity })
}

/// The export bearer's variables, retired in #4424. Any of them set refuses
/// the boot rather than being silently ignored: an operator who still sets
/// one expects it to do something, and the VPS pull reads the export through
/// the dashboard instead.
pub const RETIRED_EXPORT_VARS: &[&str] = &[
    "EXPORT_TOKEN",
    "EXPORT_TOKEN_FILE",
    "EXPORT_TOKEN_PREVIOUS",
    "EXPORT_TOKEN_PREVIOUS_FILE",
    "EXPORT_TOKEN_PREVIOUS_UNTIL",
];

fn refuse_retired_export_token(env: &dyn Fn(&str) -> Option<String>) -> Result<(), TrustRefusal> {
    match RETIRED_EXPORT_VARS.iter().find(|name| env(name).is_some_and(|v| !v.trim().is_empty())) {
        Some(name) => Err(TrustRefusal(format!(
            "{name} is set, but the export bearer was retired (#4424): the blocklist export is read through the dashboard's service identity; unset it"
        ))),
        None => Ok(()),
    }
}

/// #4422: `IDENTITY_MODE`, `SERVICE_IDENTITIES_FILE` and
/// `IDENTITY_DENYLIST_FILE`. Not set, the mode is `strict` where assertions
/// are enforced and `observe` elsewhere. `enforce` needs `ACTOR_ASSERTION_MODE=enforce`
/// (there is no verified operator to require otherwise); a registry needs
/// `SERVICE_TOKEN` (without it every request is let in as the BFF); and no
/// service identity may share a key with the user assertion or dev key.
fn identity_config(
    env: &dyn Fn(&str) -> Option<String>,
    read: &dyn Fn(&str) -> std::io::Result<String>,
    mode: AssertionMode,
    bff: Option<&Rotating<String>>,
    keys: Option<&Rotating<[u8; 32]>>,
    dev: Option<&DevCredential>,
) -> Result<crate::service_identity::Identity, TrustRefusal> {
    let unset = if mode == AssertionMode::Enforce {
        crate::service_identity::IdentityMode::Strict
    } else {
        crate::service_identity::IdentityMode::Observe
    };
    let identity = crate::service_identity::Identity::from_env(env, read, unset).map_err(TrustRefusal)?;
    if identity.mode.enforces() && mode != AssertionMode::Enforce {
        return Err(TrustRefusal(format!(
            "IDENTITY_MODE={} needs ACTOR_ASSERTION_MODE=enforce (it is {}): without verified assertions there is no identity to require",
            identity.mode.as_str(),
            mode.as_str()
        )));
    }
    let registry = identity.registry.get();
    if !registry.keys.is_empty() && bff.is_none() {
        return Err(TrustRefusal(
            "SERVICE_IDENTITIES_FILE lists identities but SERVICE_TOKEN is not set; without it every request is let in as the BFF".into(),
        ));
    }
    let user_keys: Vec<&[u8; 32]> = keys
        .into_iter()
        .flat_map(Rotating::current_and_previous)
        .chain(dev.into_iter().flat_map(|dev| dev.key.current_and_previous()))
        .collect();
    if registry.keys.iter().any(|k| user_keys.contains(&&k.key)) {
        return Err(TrustRefusal(
            "a service identity uses a user assertion key (ACTOR_ASSERTION_PUBLIC_KEY or the dev key); each signer needs its own key".into(),
        ));
    }
    // A reloaded registry is held to the same rule on every verification.
    let user_keys: Vec<[u8; 32]> = user_keys.into_iter().copied().collect();
    Ok(crate::service_identity::Identity { user_keys: std::sync::Arc::new(user_keys), ..identity })
}

/// The optional dev pair (#3866): `DEV_SERVICE_TOKEN` and
/// `DEV_ACTOR_ASSERTION_PUBLIC_KEY` (each also as `_FILE`). Both or neither;
/// unset is no dev access at all. The token must be its own secret, and the
/// key must not be one the production credential is verified with: a shared
/// key would let a production-signed assertion pass as the dev pair's, and
/// the pair would no longer be bound. It exists only under `enforce`: under
/// `off` or `log` the dev token would be a bearer credential whose actor is
/// whatever the client names, unmarked, which is the one thing the pair is
/// there to avoid. The token must also be at least [`DEV_TOKEN_MIN_LEN`]
/// characters, so a placeholder cannot be registered.
fn dev_credential(
    env: &dyn Fn(&str) -> Option<String>,
    read: &dyn Fn(&str) -> std::io::Result<String>,
    mode: AssertionMode,
    bff: Option<&Rotating<String>>,
    keys: Option<&Rotating<[u8; 32]>>,
) -> Result<Option<DevCredential>, TrustRefusal> {
    let token = secret(env, read, "DEV_SERVICE_TOKEN")?;
    let key = secret(env, read, "DEV_ACTOR_ASSERTION_PUBLIC_KEY")?;
    let (token, key) = match (token, key) {
        (None, None) => return Ok(None),
        (Some(_), None) => {
            return Err(TrustRefusal(
                "DEV_SERVICE_TOKEN is set without DEV_ACTOR_ASSERTION_PUBLIC_KEY; the dev credential is a pair, set both or neither".into(),
            ))
        }
        (None, Some(_)) => {
            return Err(TrustRefusal(
                "DEV_ACTOR_ASSERTION_PUBLIC_KEY is set without DEV_SERVICE_TOKEN; the dev credential is a pair, set both or neither".into(),
            ))
        }
        (Some(token), Some(key)) => (token, key),
    };
    if token.chars().count() < DEV_TOKEN_MIN_LEN {
        return Err(TrustRefusal(format!(
            "DEV_SERVICE_TOKEN is shorter than {DEV_TOKEN_MIN_LEN} characters; generate it with dev-credentials.sh (apiary-dashboard) or openssl rand"
        )));
    }
    let Some(bff) = bff else {
        return Err(TrustRefusal("DEV_SERVICE_TOKEN is set but SERVICE_TOKEN is not; the dev pair adds to the BFF credential, it does not replace it".into()));
    };
    if bff.current_and_previous().any(|value| *value == token) {
        return Err(TrustRefusal(
            "DEV_SERVICE_TOKEN equals a SERVICE_TOKEN value (or its _PREVIOUS); the dev credential must be its own secret".into(),
        ));
    }
    let key = parse_public_key(&key).map_err(|e| TrustRefusal(format!("DEV_ACTOR_ASSERTION_PUBLIC_KEY: {e}")))?;
    if keys.is_some_and(|keys| keys.current_and_previous().any(|value| *value == key)) {
        return Err(TrustRefusal(
            "DEV_ACTOR_ASSERTION_PUBLIC_KEY equals an ACTOR_ASSERTION_PUBLIC_KEY value (or its _PREVIOUS); the dev key must be its own key".into(),
        ));
    }
    if mode != AssertionMode::Enforce {
        return Err(TrustRefusal(format!(
            "the dev credential pair needs ACTOR_ASSERTION_MODE=enforce (it is {}); under off or log its requests would be attributed to whatever the client names, unmarked",
            mode.as_str()
        )));
    }
    Ok(Some(DevCredential { token: Rotating::new(token), key: Rotating::new(key) }))
}

/// The scoped caller tokens (#4235), each `NAME` or `NAME_FILE` with its own
/// `_PREVIOUS` rotation slot. Each must be its own secret: equal to the BFF,
/// export or dev token (or a `_PREVIOUS` of one), or to another caller's, it
/// would carry that credential's reach or blur whose request it was. A caller
/// token on an instance without `SERVICE_TOKEN` is refused too: there every
/// request is let in as the BFF, and the scope would mean nothing.
fn callers(
    env: &dyn Fn(&str) -> Option<String>,
    read: &dyn Fn(&str) -> std::io::Result<String>,
    bff: Option<&Rotating<String>>,
    dev: Option<&DevCredential>,
) -> Result<Vec<(Caller, Rotating<String>)>, TrustRefusal> {
    let mut taken: Vec<String> = bff
        .into_iter()
        .chain(dev.map(|dev| &dev.token))
        .flat_map(Rotating::current_and_previous)
        .cloned()
        .collect();
    let mut out = Vec::new();
    for &caller in Caller::ALL {
        let Some(name) = caller.env() else {
            continue;
        };
        let Some(token) = rotating(env, read, name, secret(env, read, name)?)? else {
            continue;
        };
        if bff.is_none() {
            return Err(TrustRefusal(format!(
                "{name} is set but SERVICE_TOKEN is not; without it every request is let in as the BFF and the {} scope would mean nothing",
                caller.name()
            )));
        }
        for value in token.current_and_previous() {
            if value.chars().count() < CALLER_TOKEN_MIN_LEN {
                return Err(TrustRefusal(format!(
                    "{name} (or its _PREVIOUS) is shorter than {CALLER_TOKEN_MIN_LEN} characters; generate it with openssl rand -hex 32"
                )));
            }
            if taken.contains(value) {
                return Err(TrustRefusal(format!(
                    "{name} (or its _PREVIOUS) equals another credential's value (SERVICE_TOKEN, DEV_SERVICE_TOKEN or another caller's); each caller token must be its own secret"
                )));
            }
        }
        taken.extend(token.current_and_previous().cloned());
        out.push((caller, token));
    }
    Ok(out)
}

/// The shortest `DEV_SERVICE_TOKEN` accepted: 32 characters (the generator
/// writes 43, 256 bits of base64url).
pub const DEV_TOKEN_MIN_LEN: usize = 32;

/// The bearer values this process holds, which `HOST_GATEWAY_TOKEN` must not
/// equal: `SERVICE_TOKEN` (already resolved by `main`), `DEV_SERVICE_TOKEN`
/// and every scoped caller token (#4235).
pub fn bearer_values(
    env: &dyn Fn(&str) -> Option<String>,
    read: &dyn Fn(&str) -> std::io::Result<String>,
    service_token: Option<&str>,
) -> Result<Vec<String>, TrustRefusal> {
    let mut values: Vec<String> = service_token
        .map(str::to_string)
        .into_iter()
        .chain(secret(env, read, "DEV_SERVICE_TOKEN")?)
        .collect();
    for name in Caller::ALL.iter().filter_map(|caller| caller.env()) {
        values.extend(secret(env, read, name)?);
    }
    Ok(values)
}

impl<T> Rotating<T> {
    /// Both values regardless of the clock, for configuration checks.
    fn current_and_previous(&self) -> impl Iterator<Item = &T> {
        std::iter::once(&self.current).chain(self.previous.as_ref().map(|(value, _)| value))
    }
}

#[cfg(test)]
pub(crate) mod testkit {
    //! Assertion minting for tests: the BFF's half of the contract, in Rust.
    use super::*;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

    pub struct Signer(Ed25519KeyPair);

    impl Signer {
        pub fn generate() -> Self {
            let rng = aws_lc_rs::rand::SystemRandom::new();
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("keygen");
            Signer(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("pkcs8"))
        }

        pub fn public(&self) -> [u8; 32] {
            self.0.public_key().as_ref().try_into().expect("32 bytes")
        }

        /// The public key as the PEM an operator would paste.
        pub fn public_pem(&self) -> String {
            let mut der = ED25519_SPKI_PREFIX.to_vec();
            der.extend_from_slice(&self.public());
            let body = base64::engine::general_purpose::STANDARD.encode(der);
            format!("-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n")
        }

        pub fn sign_claims(&self, claims: &serde_json::Value) -> String {
            self.sign_raw(r#"{"alg":"EdDSA","typ":"JWT"}"#, claims)
        }

        pub fn sign_raw(&self, header: &str, claims: &serde_json::Value) -> String {
            let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD;
            let input = format!("{}.{}", enc.encode(header), enc.encode(claims.to_string()));
            let signature = self.0.sign(input.as_bytes());
            format!("{input}.{}", enc.encode(signature.as_ref()))
        }

        /// [`Signer::mint_full`] with `htq`, the query it is for.
        pub fn mint_for_query(&self, role: &str, method: &str, path: &str, query: &str, iat: i64) -> String {
            let token = self.mint_full(role, method, path, iat);
            let mut claims: serde_json::Value = decode_json(token.split('.').nth(1).expect("claims")).expect("own claims");
            claims["htq"] = query_digest(query).into();
            self.sign_claims(&claims)
        }

        /// What the dashboard mints since #4422: [`Signer::mint`] plus
        /// `iss`, `nbf` and a fresh random `jti`.
        pub fn mint_full(&self, role: &str, method: &str, path: &str, iat: i64) -> String {
            let mut jti = [0u8; 16];
            aws_lc_rs::rand::fill(&mut jti).expect("rng");
            self.sign_claims(&serde_json::json!({
                "sub": "sub-alice", "username": "alice", "role": role, "aud": AUDIENCE,
                "iat": iat, "exp": iat + 60, "htm": method, "htu": path,
                "iss": crate::service_identity::USER_ISSUER, "nbf": iat,
                "jti": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(jti),
            }))
        }

        /// [`Signer::mint_full`] addressed to one instance's audience (#4424).
        pub fn mint_for(&self, aud: &str, role: &str, method: &str, path: &str, iat: i64) -> String {
            let mut jti = [0u8; 16];
            aws_lc_rs::rand::fill(&mut jti).expect("rng");
            self.sign_claims(&serde_json::json!({
                "sub": "sub-alice", "username": "alice", "role": role, "aud": aud,
                "iat": iat, "exp": iat + 60, "htm": method, "htu": path,
                "iss": crate::service_identity::USER_ISSUER, "nbf": iat,
                "jti": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(jti),
            }))
        }

        /// A well-formed assertion for `method path` issued at `iat`.
        pub fn mint(&self, role: &str, method: &str, path: &str, iat: i64) -> String {
            self.mint_as("alice", role, method, path, iat)
        }

        /// [`Signer::mint`] for one account.
        pub fn mint_as(&self, name: &str, role: &str, method: &str, path: &str, iat: i64) -> String {
            self.sign_claims(&serde_json::json!({
                "sub": format!("sub-{name}"), "username": name, "role": role, "aud": AUDIENCE,
                "iat": iat, "exp": iat + 60, "htm": method, "htu": path,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::Signer;
    use super::*;

    /// #3976: the admin-only reads by route template, the store names among
    /// them, and nothing for a mutation (already admin-only) or another read.
    #[test]
    fn secret_indicator_pivots_are_refused_to_a_viewer() {
        let get = Method::GET;
        let ioc = Some("/api/v1/ioc/{kind}/{value}");
        assert!(secret_pivot_read(&get, ioc, "/api/v1/ioc/credential/root%3Atoor", ""));
        assert!(secret_pivot_read(&get, ioc, "/api/v1/ioc/password/toor", ""));
        assert!(secret_pivot_read(&get, ioc, "/api/v1/ioc/%70assword/toor", ""), "percent-encoded kind");
        assert!(!secret_pivot_read(&get, ioc, "/api/v1/ioc/username/root", ""));
        let members = Some("/api/v1/ioc/{kind}/{value}/members");
        assert!(secret_pivot_read(&get, members, "/api/v1/ioc/password/toor/members", ""));
        assert!(!secret_pivot_read(&get, members, "/api/v1/ioc/technique/T1110/members", ""));
        let related = Some("/api/v1/entities/{id}/related");
        assert!(secret_pivot_read(&get, related, "/api/v1/entities/ioc%3Acredential%3Aroot%3Atoor/related", ""));
        assert!(secret_pivot_read(&get, Some("/api/v1/entities/{id}/timeline"), "/api/v1/entities/cluster:password:toor/timeline", ""));
        assert!(!secret_pivot_read(&get, related, "/api/v1/entities/ip%3A192.0.2.1/related", ""));
        assert!(!secret_pivot_read(&get, related, "/api/v1/entities/ioc:username:root/related", ""));
        let cluster = Some("/api/v1/investigate/cluster");
        assert!(secret_pivot_read(&get, cluster, "/api/v1/investigate/cluster", "kind=credential&value=root%3Atoor"));
        assert!(!secret_pivot_read(&get, cluster, "/api/v1/investigate/cluster", "kind=asn&value=13335"));
        assert!(!secret_pivot_read(&Method::POST, ioc, "/api/v1/ioc/password/toor", ""));

        let viewer = Verdict::Actor(VerifiedActor { subject: "v".into(), username: "v".into(), role: Role::Viewer });
        let admin = Verdict::Actor(VerifiedActor { subject: "a".into(), username: "a".into(), role: Role::Admin });
        assert!(admin_read_refusal_with_query(&get, ioc, "/api/v1/ioc/password/toor", "", &viewer).is_some());
        assert!(admin_read_refusal_with_query(&get, ioc, "/api/v1/ioc/password/toor", "", &admin).is_none());
        assert!(admin_read_refusal_with_query(&get, ioc, "/api/v1/ioc/password/toor", "", &Verdict::Anonymous).is_none());
    }

    #[test]
    fn admin_only_reads_follow_the_viewer_decision() {
        let get = Method::GET;
        for route in ADMIN_READ_ROUTES {
            assert!(admin_only_read(&get, Some(route), route), "{route}");
            assert!(admin_only_read(&Method::HEAD, Some(route), route), "{route}");
        }
        assert!(!admin_only_read(&Method::POST, Some("/api/v1/credentials"), "/api/v1/credentials"));
        assert!(!admin_only_read(&get, Some("/api/v1/events"), "/api/v1/events"));
        assert!(!admin_only_read(&get, None, "/api/v1/credentials"));
        let store = Some("/api/v1/store/{name}");
        assert!(admin_only_read(&get, store, "/api/v1/store/dead-letters"));
        assert!(admin_only_read(&get, store, "/api/v1/store/problem-reports"));
        assert!(admin_only_read(&get, store, "/api/v1/store/dead%2Dletters"));
        assert!(admin_only_read(&get, store, "/api/v1/store/canarytokens"));
        assert!(admin_only_read(&get, Some("/api/v1/canarytokens/{id}/download"), "/api/v1/canarytokens/t1/download"));
        assert!(admin_only_read(&get, Some("/api/v1/canarytokens"), "/api/v1/canarytokens"));
        for open in ["/api/v1/canarytokens/types", "/api/v1/canarytokens/page"] {
            assert!(!admin_only_read(&get, Some(open), open), "{open}");
        }
        assert!(admin_only_read(&get, Some("/api/v1/store/{name}/{id}"), "/api/v1/store/dead-letters/x"));
        assert!(!admin_only_read(&get, store, "/api/v1/store/ml-anomalies"));
        assert!(!admin_only_read(&get, store, "/api/v1/store/%"));
        assert!(!admin_only_read(&get, store, "/api/v1/store/%e2%82"));
    }

    #[test]
    fn only_a_verified_non_admin_is_refused_an_admin_read() {
        let actor = |role| Verdict::Actor(VerifiedActor { subject: "s".into(), username: "u".into(), role });
        let route = Some("/api/v1/mail/{session_id}");
        let path = "/api/v1/mail/x";
        let refused = admin_read_refusal(&Method::GET, route, path, &actor(Role::Viewer));
        assert_eq!(refused.map(|(status, _)| status), Some(StatusCode::FORBIDDEN));
        assert!(admin_read_refusal(&Method::GET, route, path, &actor(Role::Admin)).is_none());
        assert!(admin_read_refusal(&Method::GET, route, path, &Verdict::Anonymous).is_none());
        assert!(admin_read_refusal(&Method::GET, Some("/api/v1/events"), "/api/v1/events", &actor(Role::Viewer)).is_none());
    }

    use axum::http::HeaderValue;
    use std::collections::HashMap;

    fn at(ts: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(ts, 0).unwrap()
    }

    const NOW: i64 = 1_800_000_000;

    fn trust_with(signer: &Signer, mode: AssertionMode) -> Trust {
        Trust {
            bff: Some(Rotating::new("bff-token".into())),
            mode,
            keys: Some(Rotating::new(signer.public())),
            dev: None,
            callers: Vec::new(),
            identity: crate::service_identity::Identity::default(),
        }
    }

    const DEV_TOKEN: &str = "dev-token";

    /// `trust_with` plus the dev pair: `DEV_TOKEN` bound to `dev`'s key.
    fn trust_with_dev(signer: &Signer, dev: &Signer, mode: AssertionMode) -> Trust {
        Trust {
            dev: Some(DevCredential { token: Rotating::new(DEV_TOKEN.into()), key: Rotating::new(dev.public()) }),
            callers: Vec::new(),
            ..trust_with(signer, mode)
        }
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    // ---- credentials -------------------------------------------------------

    #[test]
    fn each_credential_is_its_own_principal() {
        let trust = trust_with(&Signer::generate(), AssertionMode::Off);
        let now = at(NOW);
        assert_eq!(trust.principal(&headers(&[("x-service-token", "bff-token")]), now), Some(Principal::Bff));
        // #4424: the retired export header is no credential at all, not even
        // with the BFF token in it.
        assert_eq!(trust.principal(&headers(&[("x-export-token", "export-token")]), now), None);
        assert_eq!(trust.principal(&headers(&[("x-export-token", "bff-token")]), now), None);
        assert_eq!(trust.principal(&headers(&[("x-service-token", "bff-token-")]), now), None);
        assert_eq!(trust.principal(&HeaderMap::new(), now), None);
    }

    #[test]
    fn the_retired_export_token_refuses_to_boot() {
        for name in RETIRED_EXPORT_VARS {
            let message = refusal(&[("SERVICE_TOKEN", "bff"), (name, "anything")]);
            assert!(message.contains("E-TRUST-CONFIG") && message.contains(name) && message.contains("#4424"), "{message}");
            assert!(!message.contains("anything"), "the value is never echoed: {message}");
        }
        // Empty is unset, as with every other variable here.
        assert!(config(&[("SERVICE_TOKEN", "bff"), ("EXPORT_TOKEN", "  ")]).is_ok());
    }

    #[test]
    fn no_token_configured_means_the_dev_override_lets_everyone_in() {
        let trust = Trust::bff_only(None);
        assert_eq!(trust.principal(&HeaderMap::new(), at(NOW)), Some(Principal::Bff));
    }

    #[test]
    fn a_previous_token_works_inside_its_window_and_fails_after_it() {
        let trust = Trust {
            bff: Some(Rotating { current: "new".into(), previous: Some(("old".into(), at(NOW))) }),
            ..Trust::bff_only(None)
        };
        let old = headers(&[("x-service-token", "old")]);
        assert_eq!(trust.principal(&old, at(NOW - 1)), Some(Principal::Bff));
        assert_eq!(trust.principal(&old, at(NOW)), None, "the deadline itself is outside the window");
        assert_eq!(trust.principal(&old, at(NOW + 3600)), None);
        let new = headers(&[("x-service-token", "new")]);
        assert_eq!(trust.principal(&new, at(NOW + 3600)), Some(Principal::Bff));
    }

    // ---- assertions ---------------------------------------------------------

    fn verdict(trust: &Trust, method: Method, path: &str, pairs: &[(&'static str, &str)]) -> Verdict {
        trust.evaluate(Principal::Bff, &method, path, &headers(pairs), at(NOW))
    }

    #[test]
    fn opening_a_share_link_passes_on_the_token_alone_and_nothing_else_does() {
        let trust = Trust { mode: AssertionMode::Enforce, ..Trust::bff_only(Some("t".into())) };
        let open = "/api/v1/workbench/runs/run_1/shares/share_1/open";
        assert_eq!(verdict(&trust, Method::POST, open, &[]), Verdict::Anonymous);
        // Claiming an actor through the plain headers still needs an assertion.
        assert!(matches!(verdict(&trust, Method::POST, open, &[("x-actor-username", "alice")]), Verdict::Deny(StatusCode::UNAUTHORIZED, _)));
        // Every other mutation, the share create and revoke included, still does.
        for path in ["/api/v1/workbench/runs/run_1/shares", "/api/v1/workbench/runs/run_1/shares/share_1", "/api/v1/workbench/runs/run_1/shares/share_1/open/x", "/api/v1/workbench/runs//shares/share_1/open"] {
            assert!(matches!(verdict(&trust, Method::POST, path, &[]), Verdict::Deny(StatusCode::UNAUTHORIZED, _)), "{path}");
        }
        assert!(matches!(verdict(&trust, Method::DELETE, open, &[]), Verdict::Deny(StatusCode::UNAUTHORIZED, _)));
    }

    #[test]
    fn a_valid_admin_assertion_names_the_actor() {
        let signer = Signer::generate();
        let trust = trust_with(&signer, AssertionMode::Enforce);
        let path = "/api/v1/services/cowrie/restart";
        let token = signer.mint("admin", "POST", path, NOW);
        assert_eq!(
            verdict(&trust, Method::POST, path, &[("x-actor-assertion", &token)]),
            Verdict::Actor(VerifiedActor { subject: "sub-alice".into(), username: "alice".into(), role: Role::Admin })
        );
    }

    #[test]
    fn forged_actor_headers_without_an_assertion_are_refused() {
        let trust = trust_with(&Signer::generate(), AssertionMode::Enforce);
        let forged = [("x-actor-username", "root"), ("x-actor-role", "admin")];
        let Verdict::Deny(status, _) = verdict(&trust, Method::GET, "/api/v1/workbench/runs", &forged) else {
            panic!("a read claiming an actor without proof must be refused");
        };
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let Verdict::Deny(status, _) = verdict(&trust, Method::POST, "/api/v1/services/x/stop", &forged) else {
            panic!("a mutation without an assertion must be refused");
        };
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn a_plain_read_needs_no_assertion() {
        let trust = trust_with(&Signer::generate(), AssertionMode::Enforce);
        assert_eq!(verdict(&trust, Method::GET, "/api/v1/events", &[]), Verdict::Anonymous);
    }

    #[test]
    fn a_missing_assertion_on_a_mutation_is_refused() {
        let trust = trust_with(&Signer::generate(), AssertionMode::Enforce);
        assert!(matches!(
            verdict(&trust, Method::PUT, "/api/v1/preferences", &[]),
            Verdict::Deny(StatusCode::UNAUTHORIZED, _)
        ));
    }

    fn rejected(trust: &Trust, token: &str, method: Method, path: &str) -> String {
        match trust.evaluate(Principal::Bff, &method, path, &headers(&[("x-actor-assertion", token)]), at(NOW)) {
            Verdict::Deny(StatusCode::UNAUTHORIZED, reason) => reason,
            other => panic!("expected a 401, got {other:?}"),
        }
    }

    #[test]
    fn an_expired_assertion_is_refused() {
        let signer = Signer::generate();
        let trust = trust_with(&signer, AssertionMode::Enforce);
        // exp = iat + 60; skew 30. Issued 91s ago means expired 1s past skew.
        let token = signer.mint("admin", "GET", "/api/v1/events", NOW - 91);
        assert!(rejected(&trust, &token, Method::GET, "/api/v1/events").contains("expired"));
        // Inside the skew it still verifies.
        let token = signer.mint("admin", "GET", "/api/v1/events", NOW - 89);
        assert!(matches!(verdict(&trust, Method::GET, "/api/v1/events", &[("x-actor-assertion", &token)]), Verdict::Actor(_)));
    }

    #[test]
    fn an_assertion_from_the_future_or_too_long_lived_is_refused() {
        let signer = Signer::generate();
        let trust = trust_with(&signer, AssertionMode::Enforce);
        let token = signer.mint("admin", "GET", "/api/v1/events", NOW + 120);
        assert!(rejected(&trust, &token, Method::GET, "/api/v1/events").contains("future"));
        let token = signer.sign_claims(&serde_json::json!({
            "sub": "s", "username": "alice", "role": "admin", "aud": AUDIENCE,
            "iat": NOW, "exp": NOW + MAX_LIFETIME_SECS + 1, "htm": "GET", "htu": "/api/v1/events",
        }));
        assert!(rejected(&trust, &token, Method::GET, "/api/v1/events").contains("lifetime"));
    }

    #[test]
    fn an_assertion_signed_by_another_key_is_refused() {
        let trust = trust_with(&Signer::generate(), AssertionMode::Enforce);
        let stranger = Signer::generate();
        let token = stranger.mint("admin", "GET", "/api/v1/events", NOW);
        assert!(rejected(&trust, &token, Method::GET, "/api/v1/events").contains("signature"));
    }

    #[test]
    fn tampered_claims_break_the_signature() {
        let signer = Signer::generate();
        let trust = trust_with(&signer, AssertionMode::Enforce);
        let token = signer.mint("viewer", "GET", "/api/v1/events", NOW);
        let parts: Vec<&str> = token.split('.').collect();
        let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let mut claims: serde_json::Value = serde_json::from_slice(&enc.decode(parts[1]).unwrap()).unwrap();
        claims["role"] = "admin".into();
        let forged = format!("{}.{}.{}", parts[0], enc.encode(claims.to_string()), parts[2]);
        assert!(rejected(&trust, &forged, Method::GET, "/api/v1/events").contains("signature"));
    }

    #[test]
    fn alg_none_and_other_algorithms_are_refused() {
        let signer = Signer::generate();
        let trust = trust_with(&signer, AssertionMode::Enforce);
        let claims = serde_json::json!({
            "sub": "s", "username": "alice", "role": "admin", "aud": AUDIENCE,
            "iat": NOW, "exp": NOW + 60, "htm": "GET", "htu": "/api/v1/events",
        });
        for header in [r#"{"alg":"none"}"#, r#"{"alg":"HS256"}"#] {
            let token = signer.sign_raw(header, &claims);
            assert!(rejected(&trust, &token, Method::GET, "/api/v1/events").contains("not EdDSA"), "{header}");
        }
        let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let unsigned = format!("{}.{}.", enc.encode(r#"{"alg":"EdDSA"}"#), enc.encode(claims.to_string()));
        assert!(rejected(&trust, &unsigned, Method::GET, "/api/v1/events").contains("signature"));
    }

    #[test]
    fn a_wrong_audience_is_refused() {
        let signer = Signer::generate();
        let trust = trust_with(&signer, AssertionMode::Enforce);
        let token = signer.sign_claims(&serde_json::json!({
            "sub": "s", "username": "alice", "role": "admin", "aud": "some-other-service",
            "iat": NOW, "exp": NOW + 60, "htm": "GET", "htu": "/api/v1/events",
        }));
        assert!(rejected(&trust, &token, Method::GET, "/api/v1/events").contains("aud"));
    }

    #[test]
    fn an_assertion_replayed_against_another_route_is_refused() {
        let signer = Signer::generate();
        let trust = trust_with(&signer, AssertionMode::Enforce);
        let token = signer.mint("admin", "GET", "/api/v1/workbench/runs", NOW);
        assert!(rejected(&trust, &token, Method::POST, "/api/v1/services/cowrie/stop").contains("different request"));
        assert!(rejected(&trust, &token, Method::POST, "/api/v1/workbench/runs").contains("different request"));
    }

    #[test]
    fn an_assertion_names_the_query_it_was_minted_for() {
        let signer = Signer::generate();
        let trust = trust_with(&signer, AssertionMode::Enforce);
        let path = "/api/v1/events";
        let query = "q=Key%3A%22a%22&size=50";
        let target = format!("{path}?{query}");
        let bound = signer.mint_for_query("viewer", "GET", path, query, NOW);
        let evaluate = |token: &str, target: &str| {
            trust.evaluate_full(Principal::Bff, &Method::GET, target, &headers(&[("x-actor-assertion", token)]), at(NOW))
        };
        let same = evaluate(&bound, &target);
        assert!(matches!(same.verdict, Verdict::Actor(_)) && !same.query_unbound, "{same:?}");
        // The same path with another query, the same words written
        // differently, or no query at all: another request.
        for other in ["/api/v1/events?size=50", "/api/v1/events?size=50&q=Key%3A%22a%22", "/api/v1/events?q=Key:%22a%22&size=50", path] {
            assert!(rejected(&trust, &bound, Method::GET, other).contains("different query"), "{other}");
        }
        // Minted for no query, it is not one for any.
        let none = signer.mint_for_query("viewer", "GET", path, "", NOW);
        assert!(matches!(evaluate(&none, path).verdict, Verdict::Actor(_)));
        assert!(matches!(evaluate(&none, "/api/v1/events?").verdict, Verdict::Actor(_)), "an empty query is none");
        assert!(rejected(&trust, &none, Method::GET, &target).contains("different query"));
    }

    #[test]
    fn an_assertion_without_the_query_claim_passes_and_is_counted() {
        let signer = Signer::generate();
        for trust in [trust_with(&signer, AssertionMode::Enforce), strict(&signer, &[])] {
            let evaluate = |target: &str| {
                let token = signer.mint_full("viewer", "GET", "/api/v1/events", NOW);
                trust.evaluate_full(Principal::Bff, &Method::GET, target, &headers(&[("x-actor-assertion", &token)]), at(NOW))
            };
            let with_query = evaluate("/api/v1/events?size=50");
            assert!(matches!(with_query.verdict, Verdict::Actor(_)));
            assert!(with_query.query_unbound);
            assert!(with_query.would_refuse.is_empty(), "no log line per request: {:?}", with_query.would_refuse);
            assert!(!evaluate("/api/v1/events").query_unbound, "nothing to name");
        }
    }

    #[test]
    fn a_viewer_cannot_escalate_with_the_role_header() {
        let signer = Signer::generate();
        let trust = trust_with(&signer, AssertionMode::Enforce);
        let path = "/api/v1/services/cowrie/stop";
        let token = signer.mint("viewer", "POST", path, NOW);
        assert_eq!(
            verdict(&trust, Method::POST, path, &[("x-actor-assertion", &token), ("x-actor-role", "admin"), ("x-actor-username", "root")]),
            Verdict::Deny(StatusCode::FORBIDDEN, "administrator role required".into())
        );
    }

    /// Every mutation the dashboard used to let viewers make (#3857), reopen
    /// (the ack route with `ack: false`) included: a viewer is refused, an
    /// admin is not.
    const FORMER_VIEWER_MUTATIONS: [(&str, &str); 8] = [
        ("POST", "/api/v1/alerts/k1/ack"),
        ("POST", "/api/v1/alerts/ack-all"),
        ("POST", "/api/v1/canarytokens"),
        ("POST", "/api/v1/config/validate"),
        ("PUT", "/api/v1/preferences"),
        ("POST", "/api/v1/preferences/reset"),
        ("POST", "/api/v1/problem-reports"),
        ("POST", "/api/v1/reports/preview"),
    ];

    #[test]
    fn a_viewer_may_make_no_mutation_at_all() {
        let signer = Signer::generate();
        let trust = trust_with(&signer, AssertionMode::Enforce);
        for (method, path) in FORMER_VIEWER_MUTATIONS {
            let method: Method = method.parse().unwrap();
            let token = signer.mint("viewer", method.as_str(), path, NOW);
            assert_eq!(
                verdict(&trust, method.clone(), path, &[("x-actor-assertion", &token)]),
                Verdict::Deny(StatusCode::FORBIDDEN, "administrator role required".into()),
                "{method} {path}"
            );
            let token = signer.mint("admin", method.as_str(), path, NOW);
            assert!(
                matches!(
                    verdict(&trust, method.clone(), path, &[("x-actor-assertion", &token)]),
                    Verdict::Actor(VerifiedActor { role: Role::Admin, .. })
                ),
                "{method} {path}"
            );
        }
        // Reads stay open to a viewer.
        let token = signer.mint("viewer", "GET", "/api/v1/preferences", NOW);
        assert!(matches!(
            verdict(&trust, Method::GET, "/api/v1/preferences", &[("x-actor-assertion", &token)]),
            Verdict::Actor(VerifiedActor { role: Role::Viewer, .. })
        ));
    }

    // ---- #4422: verified identities -----------------------------------------

    use crate::service_identity::{Denylist, Identity, IdentityMode, Registry};

    fn strict(signer: &Signer, deny: &[String]) -> Trust {
        Trust {
            identity: Identity::fixed(IdentityMode::Enforce, Registry::default(), Denylist { entries: deny.iter().cloned().collect() }),
            ..trust_with(signer, AssertionMode::Enforce)
        }
    }

    #[test]
    fn enforce_requires_iss_nbf_and_jti_and_observe_only_reports_them() {
        let signer = Signer::generate();
        let legacy = signer.mint("admin", "GET", "/api/v1/events", NOW);
        let strict_trust = strict(&signer, &[]);
        assert!(rejected(&strict_trust, &legacy, Method::GET, "/api/v1/events").contains("no iss"));
        let full = signer.mint_full("admin", "GET", "/api/v1/events", NOW);
        assert!(matches!(verdict(&strict_trust, Method::GET, "/api/v1/events", &[("x-actor-assertion", &full)]), Verdict::Actor(_)));
        // Observe: the same legacy assertion passes, and says why enforce would not.
        let observe = trust_with(&signer, AssertionMode::Enforce);
        let legacy = signer.mint("admin", "GET", "/api/v1/events", NOW);
        let evaluation = observe.evaluate_full(Principal::Bff, &Method::GET, "/api/v1/events", &headers(&[("x-actor-assertion", &legacy)]), at(NOW));
        assert!(matches!(evaluation.verdict, Verdict::Actor(_)));
        assert_eq!(evaluation.would_refuse.iter().map(|r| r.reason).collect::<Vec<_>>(), vec!["actor assertion has no iss", "actor assertion has no nbf", "actor assertion has no jti"]);
    }

    #[test]
    fn a_replayed_user_assertion_is_refused_under_enforce() {
        let signer = Signer::generate();
        let trust = strict(&signer, &[]);
        let token = signer.mint_full("viewer", "GET", "/api/v1/events", NOW);
        assert!(matches!(verdict(&trust, Method::GET, "/api/v1/events", &[("x-actor-assertion", &token)]), Verdict::Actor(_)));
        assert!(rejected(&trust, &token, Method::GET, "/api/v1/events").contains("already used"));
        // Observe lets the replay through but reports it.
        let observe = trust_with(&signer, AssertionMode::Enforce);
        let token = signer.mint_full("viewer", "GET", "/api/v1/events", NOW);
        let first = observe.evaluate_full(Principal::Bff, &Method::GET, "/api/v1/events", &headers(&[("x-actor-assertion", &token)]), at(NOW));
        assert!(first.would_refuse.is_empty());
        let second = observe.evaluate_full(Principal::Bff, &Method::GET, "/api/v1/events", &headers(&[("x-actor-assertion", &token)]), at(NOW));
        assert!(matches!(second.verdict, Verdict::Actor(_)));
        assert_eq!(second.would_refuse.iter().map(|r| r.reason).collect::<Vec<_>>(), vec!["actor assertion jti was already used"]);
    }

    #[test]
    fn a_wrong_issuer_or_future_nbf_is_refused_under_enforce() {
        let signer = Signer::generate();
        let trust = strict(&signer, &[]);
        let claims = |iss: &str, nbf: i64, jti: &str| serde_json::json!({
            "sub": "s", "username": "alice", "role": "admin", "aud": AUDIENCE,
            "iat": NOW, "exp": NOW + 60, "htm": "GET", "htu": "/api/v1/events", "iss": iss, "nbf": nbf, "jti": jti,
        });
        let token = signer.sign_claims(&claims("someone-else", NOW, "jti-wrong-issuer-0001"));
        assert!(rejected(&trust, &token, Method::GET, "/api/v1/events").contains("iss"));
        let token = signer.sign_claims(&claims(crate::service_identity::USER_ISSUER, NOW + 31, "jti-future-nbf-000001"));
        assert!(rejected(&trust, &token, Method::GET, "/api/v1/events").contains("nbf"));
        let token = signer.sign_claims(&claims(crate::service_identity::USER_ISSUER, NOW, "short"));
        assert!(rejected(&trust, &token, Method::GET, "/api/v1/events").contains("jti"));
    }

    #[test]
    fn a_denylisted_user_key_verifies_nothing_in_either_mode() {
        let signer = Signer::generate();
        let print = crate::service_identity::fingerprint(&signer.public());
        let revoked = strict(&signer, std::slice::from_ref(&print));
        let token = signer.mint_full("admin", "GET", "/api/v1/events", NOW);
        assert!(rejected(&revoked, &token, Method::GET, "/api/v1/events").contains("signature"));
        let observe = Trust {
            identity: Identity::fixed(IdentityMode::Observe, Registry::default(), Denylist { entries: [print].into_iter().collect() }),
            ..trust_with(&signer, AssertionMode::Enforce)
        };
        let token = signer.mint_full("admin", "GET", "/api/v1/events", NOW);
        assert!(rejected(&observe, &token, Method::GET, "/api/v1/events").contains("signature"));
        // During a rotation the other key still works.
        let next = Signer::generate();
        let rotating = Trust {
            keys: Some(Rotating { current: next.public(), previous: Some((signer.public(), at(NOW + 600))) }),
            ..revoked
        };
        let token = next.mint_full("admin", "GET", "/api/v1/events", NOW);
        assert!(matches!(verdict(&rotating, Method::GET, "/api/v1/events", &[("x-actor-assertion", &token)]), Verdict::Actor(_)));
    }

    #[test]
    fn a_wrapping_user_assertion_lifetime_is_refused() {
        let signer = Signer::generate();
        let trust = trust_with(&signer, AssertionMode::Enforce);
        let token = signer.sign_claims(&serde_json::json!({
            "sub": "s", "username": "alice", "role": "admin", "aud": AUDIENCE,
            "iat": -100, "exp": i64::MAX - 30, "htm": "GET", "htu": "/api/v1/events",
        }));
        assert!(rejected(&trust, &token, Method::GET, "/api/v1/events").contains("lifetime"));
    }

    #[test]
    fn a_full_replay_cache_is_a_503_under_enforce() {
        let signer = Signer::generate();
        let mut trust = strict(&signer, &[]);
        trust.identity.replay = std::sync::Arc::new(crate::service_identity::ReplayCache::with_capacity(1));
        let first = signer.mint_full("admin", "GET", "/api/v1/events", NOW);
        assert!(matches!(verdict(&trust, Method::GET, "/api/v1/events", &[("x-actor-assertion", &first)]), Verdict::Actor(_)));
        let second = signer.mint_full("admin", "GET", "/api/v1/events", NOW);
        assert!(matches!(verdict(&trust, Method::GET, "/api/v1/events", &[("x-actor-assertion", &second)]), Verdict::Deny(StatusCode::SERVICE_UNAVAILABLE, _)));
    }

    #[test]
    fn an_admin_only_read_without_a_verified_operator_is_flagged() {
        let get = Method::GET;
        let viewer = Verdict::Actor(VerifiedActor { subject: "v".into(), username: "v".into(), role: Role::Viewer });
        let admin = Verdict::Actor(VerifiedActor { subject: "a".into(), username: "a".into(), role: Role::Admin });
        for route in ADMIN_READ_ROUTES {
            assert!(unverified_admin_read(&get, Some(route), route, "", &Verdict::Anonymous), "{route}");
            assert!(!unverified_admin_read(&get, Some(route), route, "", &admin), "{route}");
            // A viewer is refused by admin_read_refusal instead (403).
            assert!(!unverified_admin_read(&get, Some(route), route, "", &viewer), "{route}");
        }
        let store = Some("/api/v1/store/{name}");
        assert!(unverified_admin_read(&get, store, "/api/v1/store/problem-reports", "", &Verdict::Anonymous));
        assert!(!unverified_admin_read(&get, store, "/api/v1/store/ml-anomalies", "", &Verdict::Anonymous));
        assert!(unverified_admin_read(&get, Some("/api/v1/ioc/{kind}/{value}"), "/api/v1/ioc/password/x", "", &Verdict::Anonymous));
        assert!(!unverified_admin_read(&get, Some("/api/v1/events"), "/api/v1/events", "", &Verdict::Anonymous));
    }

    #[test]
    fn identity_enforce_needs_assertion_enforce_and_service_keys_are_their_own() {
        let signer = Signer::generate();
        let pem = signer.public_pem();
        assert!(refusal(&[("ACTOR_ASSERTION_MODE", "log"), ("ACTOR_ASSERTION_PUBLIC_KEY", &pem), ("IDENTITY_MODE", "enforce")]).contains("IDENTITY_MODE=enforce needs"));
        assert!(refusal(&[("IDENTITY_MODE", "lax")]).contains("observe, enforce or strict"));
        assert!(config(&[("ACTOR_ASSERTION_MODE", "enforce"), ("ACTOR_ASSERTION_PUBLIC_KEY", &pem), ("IDENTITY_MODE", "enforce")]).is_ok());
        // #4424: strict needs enforce assertions and this instance's own audience.
        let enforce = [("SERVICE_TOKEN", "bff"), ("ACTOR_ASSERTION_MODE", "enforce"), ("ACTOR_ASSERTION_PUBLIC_KEY", pem.as_str())];
        let with = |extra: &[(&'static str, &'static str)]| [enforce.as_slice(), extra].concat();
        assert!(refusal(&with(&[("IDENTITY_MODE", "strict")])).contains("needs IDENTITY_AUDIENCE"));
        assert!(refusal(&[("ACTOR_ASSERTION_MODE", "log"), ("ACTOR_ASSERTION_PUBLIC_KEY", &pem), ("IDENTITY_MODE", "strict"), ("IDENTITY_AUDIENCE", "apiary-backend:api")]).contains("IDENTITY_MODE=strict needs ACTOR_ASSERTION_MODE=enforce"));
        for bad in ["apiary-backend", "has space", "quote\"", &"a".repeat(65)] {
            let bad: &'static str = Box::leak(bad.to_string().into_boxed_str());
            assert!(refusal(&with(&[("IDENTITY_AUDIENCE", bad)])).contains("IDENTITY_AUDIENCE must be"), "{bad}");
        }
        let strict = config(&with(&[("IDENTITY_MODE", "strict"), ("IDENTITY_AUDIENCE", "apiary-backend:api")])).unwrap();
        assert!(strict.identity.mode.strict() && strict.identity.mode.enforces());
        assert!(strict.describe().contains("identity_mode=strict identity_audience=apiary-backend:api"), "{}", strict.describe());
        // An audience under enforce is fine: the generic one is then logged.
        assert!(config(&with(&[("IDENTITY_MODE", "enforce"), ("IDENTITY_AUDIENCE", "apiary-backend:mounted")])).is_ok());
        assert!(refusal(&[("SERVICE_IDENTITIES_FILE", "/nonexistent/registry")]).contains("cannot be read"));
        assert!(refusal(&[("IDENTITY_DENYLIST_FILE", "/nonexistent/denylist")]).contains("cannot be read"));
        let line = |pem: &str| {
            let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            format!("diag-1 diagnostics {body}\n")
        };
        let path = std::env::temp_dir().join(format!("apiary-4422-registry-{}", std::process::id()));
        let registry = path.to_str().unwrap().to_string();
        let real = |pairs: &[(&str, &str)]| {
            let env: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            from_env(&|key| env.get(key).cloned(), &|path| std::fs::read_to_string(path), Some("bff-token".into()))
        };
        std::fs::write(&path, line(&pem)).unwrap();
        let base = [("ACTOR_ASSERTION_MODE", "enforce"), ("ACTOR_ASSERTION_PUBLIC_KEY", pem.as_str()), ("IDENTITY_MODE", "observe"), ("SERVICE_IDENTITIES_FILE", registry.as_str())];
        let shared = real(&base).unwrap_err().to_string();
        assert!(shared.contains("user assertion key"), "{shared}");
        let own = Signer::generate();
        std::fs::write(&path, line(&own.public_pem())).unwrap();
        let trust = real(&base).unwrap();
        assert_eq!(trust.identity.registry.get().keys.len(), 1);
        assert!(trust.describe().contains("service_identities=1"));
        assert!(trust.describe().contains(&crate::service_identity::fingerprint(&signer.public())));
        // A registry with no SERVICE_TOKEN behind it is refused.
        let env: HashMap<String, String> = base.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let open = from_env(&|key| env.get(key).cloned(), &|path| std::fs::read_to_string(path), None).unwrap_err().to_string();
        assert!(open.contains("SERVICE_TOKEN is not set"), "{open}");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn an_unknown_role_is_refused() {
        let signer = Signer::generate();
        let trust = trust_with(&signer, AssertionMode::Enforce);
        let token = signer.mint("superuser", "GET", "/api/v1/events", NOW);
        assert!(rejected(&trust, &token, Method::GET, "/api/v1/events").contains("role"));
    }

    #[test]
    fn the_previous_key_verifies_inside_its_window_only() {
        let old = Signer::generate();
        let new = Signer::generate();
        let trust = Trust {
            keys: Some(Rotating { current: new.public(), previous: Some((old.public(), at(NOW + 10))) }),
            ..trust_with(&new, AssertionMode::Enforce)
        };
        let token = old.mint("admin", "GET", "/api/v1/events", NOW);
        assert!(trust.verify(Principal::Bff, &token, &Method::GET, "/api/v1/events", at(NOW)).is_ok());
        assert!(trust.verify(Principal::Bff, &token, &Method::GET, "/api/v1/events", at(NOW + 10)).is_err());
    }

    // ---- actors named in bodies and queries ---------------------------------

    fn alice(role: Role) -> Option<VerifiedActor> {
        Some(VerifiedActor { subject: "sub-alice".into(), username: "alice".into(), role })
    }

    fn binding(mode: AssertionMode, actor: Option<VerifiedActor>) -> ActorBinding {
        ActorBinding::new(mode, actor, false, "PUT /api/v1/preferences".into())
    }

    #[test]
    fn off_takes_every_client_value_and_says_nothing() {
        for actor in [None, alice(Role::Viewer)] {
            let off = binding(AssertionMode::Off, actor);
            assert_eq!(off.decide("subject", ActorField::Subject, "sub-bob"), (Ok("sub-bob".into()), None));
            assert_eq!(off.decide("actor", ActorField::Username, ""), (Ok(String::new()), None));
        }
        assert_eq!(ActorBinding::off().decide("role", ActorField::Role, "admin"), (Ok("admin".into()), None));
    }

    #[test]
    fn log_takes_the_client_value_and_warns_where_enforce_would_differ() {
        let log = binding(AssertionMode::Log, alice(Role::Viewer));
        let (value, warning) = log.decide("subject", ActorField::Subject, "sub-bob");
        assert_eq!(value, Ok("sub-bob".into()));
        let warning = warning.expect("a mismatch is reported");
        assert!(warning.contains("subject") && !warning.contains("sub-bob"), "names the field, never the value: {warning}");
        // Matching, or not named at all: nothing to report.
        assert_eq!(log.decide("subject", ActorField::Subject, "sub-alice"), (Ok("sub-alice".into()), None));
        assert_eq!(log.decide("actor", ActorField::Username, ""), (Ok(String::new()), None));
        assert_eq!(log.decide("role", ActorField::Role, "viewer"), (Ok("viewer".into()), None));
        assert!(log.decide("role", ActorField::Role, "admin").1.is_some());
        // A display name has no verified counterpart: any one is reported.
        assert!(log.decide("actor_display_name", ActorField::DisplayName, "Alice").1.is_some());

        // No assertion behind a named actor: enforce would refuse it.
        let anonymous = binding(AssertionMode::Log, None);
        let (value, warning) = anonymous.decide("subject", ActorField::Subject, "sub-bob");
        assert_eq!(value, Ok("sub-bob".into()));
        assert!(warning.unwrap().contains("would refuse"));
        // The middleware already reported this request: one line, not two.
        let refused = ActorBinding::new(AssertionMode::Log, None, true, String::new());
        assert_eq!(refused.decide("subject", ActorField::Subject, "sub-bob"), (Ok("sub-bob".into()), None));
    }

    #[test]
    fn enforce_overrides_every_client_value_with_the_verified_actor() {
        for role in [Role::Viewer, Role::Admin] {
            let enforce = binding(AssertionMode::Enforce, alice(role));
            let (value, warning) = enforce.decide("subject", ActorField::Subject, "sub-bob");
            assert_eq!(value, Ok("sub-alice".into()));
            assert!(warning.is_some());
            assert_eq!(enforce.decide("actor", ActorField::Username, ""), (Ok("alice".into()), None), "filled in when absent");
            assert_eq!(enforce.decide("actor", ActorField::Username, "alice"), (Ok("alice".into()), None));
            assert_eq!(enforce.decide("role", ActorField::Role, "admin").0, Ok(role.as_str().to_string()));
            assert_eq!(enforce.decide("actor_display_name", ActorField::DisplayName, "Bob").0, Ok(String::new()));
            assert_eq!(enforce.bind_pair("sub-bob", "bob"), Ok(("sub-alice".into(), "alice".into())));
        }
    }

    #[test]
    fn enforce_refuses_a_named_actor_with_no_assertion_behind_it() {
        let enforce = binding(AssertionMode::Enforce, None);
        let (value, _) = enforce.decide("subject", ActorField::Subject, "sub-bob");
        let refusal = value.expect_err("must refuse");
        assert!(refusal.0.contains("subject names an actor"), "{refusal:?}");
        assert_eq!(<(StatusCode, String)>::from(refusal).0, StatusCode::UNAUTHORIZED);
        // Naming nobody is fine: the handler sees an empty value, as before.
        assert_eq!(enforce.decide("subject", ActorField::Subject, ""), (Ok(String::new()), None));
    }

    // ---- configuration ------------------------------------------------------

    /// [`from_settings`] for the tests that are not about the modes: one they
    /// do not name is written out as `off`/`observe`, not left to its default.
    fn config(pairs: &[(&str, &str)]) -> Result<Trust, TrustRefusal> {
        let mut pairs = pairs.to_vec();
        for (name, value) in [("ACTOR_ASSERTION_MODE", "off"), ("IDENTITY_MODE", "observe")] {
            if !pairs.iter().any(|(key, _)| *key == name) {
                pairs.push((name, value));
            }
        }
        from_settings(&pairs)
    }

    /// `from_env` over exactly these settings.
    fn from_settings(pairs: &[(&str, &str)]) -> Result<Trust, TrustRefusal> {
        let env: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let files: HashMap<&str, &str> = [
            ("/run/secrets/export", "export-from-file\n"),
            ("/run/secrets/empty", "\n"),
            ("/run/secrets/dev", "dev-token-from-a-file-0123456789abcdef\n"),
            ("/run/secrets/diagnostics", "diagnostics-token-from-a-file-0123456789\n"),
        ].into();
        let service = env.get("SERVICE_TOKEN").cloned();
        from_env(
            &|key| env.get(key).cloned(),
            &|path| files.get(path).map(|v| v.to_string()).ok_or_else(|| std::io::Error::other("no such file")),
            service,
        )
    }

    fn refusal(pairs: &[(&str, &str)]) -> String {
        config(pairs).expect_err("must refuse").to_string()
    }

    #[test]
    fn without_modes_the_backend_verifies_or_says_what_is_missing() {
        let pem = Signer::generate().public_pem();
        let audience = ("IDENTITY_AUDIENCE", "apiary-backend:api");
        // A blank value (a compose `${VAR:-}`) is not a choice either.
        for modes in [vec![], vec![("ACTOR_ASSERTION_MODE", ""), ("IDENTITY_MODE", "  ")]] {
            let with = |extra: &[(&'static str, &str)]| -> Result<Trust, TrustRefusal> {
                let mut pairs: Vec<(&str, &str)> = vec![("SERVICE_TOKEN", "bff")];
                pairs.extend(modes.iter().copied());
                pairs.extend(extra.iter().copied());
                from_settings(&pairs)
            };
            let trust = with(&[("ACTOR_ASSERTION_PUBLIC_KEY", &pem), audience]).unwrap();
            assert_eq!((trust.mode, trust.identity.mode), (AssertionMode::Enforce, IdentityMode::Strict));
            let no_key = with(&[]).unwrap_err().to_string();
            assert!(no_key.contains("E-TRUST-CONFIG") && no_key.contains("ACTOR_ASSERTION_PUBLIC_KEY"), "{no_key}");
            let no_audience = with(&[("ACTOR_ASSERTION_PUBLIC_KEY", &pem)]).unwrap_err().to_string();
            assert!(no_audience.contains("E-TRUST-CONFIG") && no_audience.contains("IDENTITY_AUDIENCE"), "{no_audience}");
        }
        // Less than that is written out, and then it is what was written.
        let trust = from_settings(&[("SERVICE_TOKEN", "bff"), ("ACTOR_ASSERTION_MODE", "off")]).unwrap();
        assert_eq!((trust.mode, trust.identity.mode), (AssertionMode::Off, IdentityMode::Observe));
        assert!(trust.keys.is_none() && trust.dev.is_none());
        assert_eq!(trust.bff, Some(Rotating::new("bff".into())));
        let trust = from_settings(&[("SERVICE_TOKEN", "bff"), ("ACTOR_ASSERTION_PUBLIC_KEY", &pem), ("IDENTITY_MODE", "observe")]).unwrap();
        assert_eq!((trust.mode, trust.identity.mode), (AssertionMode::Enforce, IdentityMode::Observe));
        // The unauthenticated local instance (no SERVICE_TOKEN; `main` asks
        // for APIARY_ALLOW_UNAUTH_DEV=1 first) starts with nothing set.
        let trust = from_settings(&[]).unwrap();
        assert_eq!((trust.mode, trust.identity.mode), (AssertionMode::Off, IdentityMode::Observe));
    }

    #[test]
    fn secrets_can_come_from_files() {
        let trust = config(&[("SERVICE_TOKEN", "bff"), ("DIAGNOSTICS_TOKEN_FILE", "/run/secrets/diagnostics")]).unwrap();
        assert_eq!(trust.callers, vec![(Caller::Diagnostics, Rotating::new("diagnostics-token-from-a-file-0123456789".into()))]);
        assert!(refusal(&[("SERVICE_TOKEN", "bff"), ("DIAGNOSTICS_TOKEN_FILE", "/run/secrets/missing")]).contains("cannot be read"));
        assert!(refusal(&[("SERVICE_TOKEN", "bff"), ("DIAGNOSTICS_TOKEN_FILE", "/run/secrets/empty")]).contains("empty"));
        assert!(refusal(&[("SERVICE_TOKEN", "bff"), ("DIAGNOSTICS_TOKEN", "x"), ("DIAGNOSTICS_TOKEN_FILE", "/run/secrets/diagnostics")]).contains("both"));
    }

    #[test]
    fn a_previous_value_needs_an_end_to_its_window() {
        assert!(refusal(&[("SERVICE_TOKEN", "new"), ("SERVICE_TOKEN_PREVIOUS", "old")]).contains("SERVICE_TOKEN_PREVIOUS_UNTIL"));
        assert!(refusal(&[("SERVICE_TOKEN", "new"), ("SERVICE_TOKEN_PREVIOUS", "old"), ("SERVICE_TOKEN_PREVIOUS_UNTIL", "tomorrow")]).contains("RFC 3339"));
        assert!(refusal(&[("SERVICE_TOKEN", "bff"), ("DIAGNOSTICS_TOKEN_PREVIOUS", DIAG), ("DIAGNOSTICS_TOKEN_PREVIOUS_UNTIL", "2030-01-01T00:00:00Z")]).contains("DIAGNOSTICS_TOKEN is not"));
        let trust = config(&[("SERVICE_TOKEN", "new"), ("SERVICE_TOKEN_PREVIOUS", "old"), ("SERVICE_TOKEN_PREVIOUS_UNTIL", "2030-01-01T00:00:00+02:00")]).unwrap();
        assert_eq!(trust.bff.unwrap().previous, Some(("old".into(), at(1_893_448_800))));
    }

    #[test]
    fn modes_parse_strictly_and_need_a_key() {
        let signer = Signer::generate();
        let pem = signer.public_pem();
        assert!(refusal(&[("SERVICE_TOKEN", "bff"), ("ACTOR_ASSERTION_MODE", "true")]).contains("off, log or enforce"));
        assert!(refusal(&[("SERVICE_TOKEN", "bff"), ("ACTOR_ASSERTION_MODE", "enforce")]).contains("needs ACTOR_ASSERTION_PUBLIC_KEY"));
        let trust = config(&[("SERVICE_TOKEN", "bff"), ("ACTOR_ASSERTION_MODE", "log"), ("ACTOR_ASSERTION_PUBLIC_KEY", &pem)]).unwrap();
        assert_eq!(trust.mode, AssertionMode::Log);
        assert_eq!(trust.keys.unwrap().current, signer.public());
    }

    #[test]
    fn public_keys_parse_from_pem_or_one_line_base64_and_private_keys_are_refused() {
        let signer = Signer::generate();
        let pem = signer.public_pem();
        assert_eq!(parse_public_key(&pem).unwrap(), signer.public());
        let one_line: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        assert_eq!(parse_public_key(&one_line).unwrap(), signer.public());
        // Armor assembled at runtime so the repository's leak scan does not
        // read a test fixture as a committed key. The body is a truncated
        // PKCS#8 prefix, not a key.
        let private = format!("-----BEGIN {0} KEY-----\nMC4CAQAwBQYDK2VwBCIEIA==\n-----END {0} KEY-----", "PRIVATE");
        assert!(parse_public_key(&private).unwrap_err().contains("private"));
        assert!(parse_public_key("bm90IGEga2V5").unwrap_err().contains("Ed25519"));
    }

    #[test]
    fn describe_names_no_values() {
        // A low-entropy stand-in long enough for the 32-character floor.
        let diag = "s3cret".repeat(6);
        let trust = config(&[("SERVICE_TOKEN", "s3cret-bff"), ("DIAGNOSTICS_TOKEN", diag.as_str())]).unwrap();
        let line = trust.describe();
        assert!(!line.contains("s3cret"), "{line}");
        assert!(line.contains("diagnostics_token=set") && line.contains("actor_assertion_mode=off"), "{line}");
        assert!(!line.contains("export_token"), "the export bearer is retired: {line}");
        assert!(line.contains("dev_credential=unset"), "{line}");
        let (prod, dev) = (Signer::generate().public_pem(), Signer::generate().public_pem());
        let line = config(&[
            ("SERVICE_TOKEN", "s3cret-bff"), ("ACTOR_ASSERTION_MODE", "enforce"), ("ACTOR_ASSERTION_PUBLIC_KEY", &prod),
            ("DEV_SERVICE_TOKEN", "s3cret-dev-0123456789-0123456789-0123"), ("DEV_ACTOR_ASSERTION_PUBLIC_KEY", &dev),
        ]).unwrap().describe();
        assert!(line.contains("dev_credential=set") && !line.contains("s3cret") && !line.contains(&dev), "{line}");
    }

    // ---- the dev credential pair (#3866) --------------------------------------

    fn dev_headers(token: &str) -> HeaderMap {
        headers(&[("x-service-token", token)])
    }

    #[test]
    fn the_dev_pair_is_a_credential_of_its_own_and_unset_revokes_it() {
        let (prod, dev) = (Signer::generate(), Signer::generate());
        let trust = trust_with_dev(&prod, &dev, AssertionMode::Enforce);
        let now = at(NOW);
        assert_eq!(trust.principal(&dev_headers(DEV_TOKEN), now), Some(Principal::Dev));
        assert_eq!(trust.principal(&dev_headers("bff-token"), now), Some(Principal::Bff));
        // Only in the service-token header, and only whole.
        assert_eq!(trust.principal(&headers(&[("x-export-token", DEV_TOKEN)]), now), None);
        assert_eq!(trust.principal(&dev_headers("dev-token-"), now), None);
        // Unset the pair and the same request is just an unknown token.
        let revoked = trust_with(&prod, AssertionMode::Enforce);
        assert_eq!(revoked.principal(&dev_headers(DEV_TOKEN), now), None);
        assert_eq!(revoked.principal(&dev_headers("bff-token"), now), Some(Principal::Bff), "production is untouched");
        // Neither the previous production token nor a rotation window is
        // involved: an expired previous slot does not make a dev token.
        let rotated = Trust {
            bff: Some(Rotating { current: "new".into(), previous: Some(("old".into(), at(NOW - 1))) }),
            ..revoked
        };
        assert_eq!(rotated.principal(&dev_headers("old"), now), None);
    }

    fn dev_verdict(trust: &Trust, principal: Principal, method: Method, path: &str, assertion: Option<&str>) -> Verdict {
        let pairs: Vec<(&'static str, &str)> = assertion.map(|a| ("x-actor-assertion", a)).into_iter().collect();
        trust.evaluate(principal, &method, path, &headers(&pairs), at(NOW))
    }

    #[test]
    fn a_dev_token_is_bound_to_the_dev_key_and_otherwise_acts_like_the_production_token() {
        let (prod, dev) = (Signer::generate(), Signer::generate());
        let trust = trust_with_dev(&prod, &dev, AssertionMode::Enforce);
        let path = "/api/v1/services/cowrie/restart";

        // The pair: accepted, and the actor is marked as the dev one's.
        let token = dev.mint("admin", "POST", path, NOW);
        assert_eq!(
            dev_verdict(&trust, Principal::Dev, Method::POST, path, Some(&token)),
            Verdict::Actor(VerifiedActor { subject: "dev:sub-alice".into(), username: "dev:alice".into(), role: Role::Admin })
        );

        // A dev token with a production-signed assertion: refused.
        let production_signed = prod.mint("admin", "POST", path, NOW);
        let Verdict::Deny(status, reason) = dev_verdict(&trust, Principal::Dev, Method::POST, path, Some(&production_signed)) else {
            panic!("dev token + production assertion must be refused");
        };
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(reason.contains("signature"), "{reason}");
        // A production token with a dev-signed assertion: refused.
        let Verdict::Deny(status, reason) = dev_verdict(&trust, Principal::Bff, Method::POST, path, Some(&token)) else {
            panic!("production token + dev assertion must be refused");
        };
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(reason.contains("signature"), "{reason}");
        // The production pair still works beside it, unmarked.
        assert_eq!(
            dev_verdict(&trust, Principal::Bff, Method::POST, path, Some(&production_signed)),
            Verdict::Actor(VerifiedActor { subject: "sub-alice".into(), username: "alice".into(), role: Role::Admin })
        );

        // The bare token behaves exactly as the production token does: a
        // read passes with no actor, a write or an actor claim is a 401.
        for principal in [Principal::Dev, Principal::Bff] {
            assert_eq!(dev_verdict(&trust, principal, Method::GET, "/api/v1/events", None), Verdict::Anonymous, "{principal:?}");
            assert!(matches!(
                dev_verdict(&trust, principal, Method::POST, path, None),
                Verdict::Deny(StatusCode::UNAUTHORIZED, _)
            ), "{principal:?}");
            let claim = headers(&[("x-actor-username", "root")]);
            assert!(matches!(
                trust.evaluate(principal, &Method::GET, "/api/v1/events", &claim, at(NOW)),
                Verdict::Deny(StatusCode::UNAUTHORIZED, _)
            ), "{principal:?}");
        }
    }

    #[test]
    fn a_dev_viewer_is_read_only_and_a_dev_admin_is_not() {
        let (prod, dev) = (Signer::generate(), Signer::generate());
        let trust = trust_with_dev(&prod, &dev, AssertionMode::Enforce);
        for (method, path) in FORMER_VIEWER_MUTATIONS {
            let method: Method = method.parse().unwrap();
            let viewer = dev.mint("viewer", method.as_str(), path, NOW);
            assert_eq!(
                dev_verdict(&trust, Principal::Dev, method.clone(), path, Some(&viewer)),
                Verdict::Deny(StatusCode::FORBIDDEN, "administrator role required".into()),
                "{method} {path}"
            );
            let admin = dev.mint("admin", method.as_str(), path, NOW);
            assert!(
                matches!(
                    dev_verdict(&trust, Principal::Dev, method.clone(), path, Some(&admin)),
                    Verdict::Actor(VerifiedActor { role: Role::Admin, .. })
                ),
                "{method} {path}"
            );
        }
        let viewer = dev.mint("viewer", "GET", "/api/v1/preferences", NOW);
        assert!(matches!(
            dev_verdict(&trust, Principal::Dev, Method::GET, "/api/v1/preferences", Some(&viewer)),
            Verdict::Actor(VerifiedActor { role: Role::Viewer, .. })
        ));
    }

    #[test]
    fn the_dev_pair_has_no_previous_slot_and_no_key_of_its_own_means_no_verification() {
        let prod = Signer::generate();
        // Dev principal on an instance that has no dev pair (cannot happen
        // through `principal`, but `verify` must still fail closed).
        let trust = trust_with(&prod, AssertionMode::Enforce);
        let token = prod.mint("admin", "GET", "/api/v1/events", NOW);
        assert!(trust.verify(Principal::Dev, &token, &Method::GET, "/api/v1/events", at(NOW)).is_err());
    }

    /// A valid dev token: at least [`DEV_TOKEN_MIN_LEN`] characters.
    const LONG_DEV: &str = "dev-token-0123456789-abcdefghijklmnop";

    /// `config` for an instance that may carry the dev pair: enforce mode and
    /// a production key, plus `extra`.
    fn dev_config(prod_pem: &str, extra: &[(&str, &str)]) -> Result<Trust, TrustRefusal> {
        let mut pairs = vec![("SERVICE_TOKEN", "bff"), ("ACTOR_ASSERTION_MODE", "enforce"), ("ACTOR_ASSERTION_PUBLIC_KEY", prod_pem)];
        pairs.extend_from_slice(extra);
        config(&pairs)
    }

    fn dev_refusal(prod_pem: &str, extra: &[(&str, &str)]) -> String {
        dev_config(prod_pem, extra).expect_err("must refuse").to_string()
    }

    #[test]
    fn the_dev_pair_configures_from_values_or_files_and_unset_means_none() {
        let prod = Signer::generate().public_pem();
        let key = Signer::generate();
        let pem = key.public_pem();
        let trust = dev_config(&prod, &[("DEV_SERVICE_TOKEN", LONG_DEV), ("DEV_ACTOR_ASSERTION_PUBLIC_KEY", &pem)]).unwrap();
        let dev = trust.dev.expect("configured");
        assert_eq!((dev.token, dev.key), (Rotating::new(LONG_DEV.into()), Rotating::new(key.public())));
        assert!(dev_config(&prod, &[]).unwrap().dev.is_none());
        // Empty or whitespace-only is unset, as everywhere else (a compose
        // `${VAR:-}` passthrough, a stray space in an env file).
        for blank in ["", "   ", "\t\n"] {
            let trust = dev_config(&prod, &[("DEV_SERVICE_TOKEN", blank), ("DEV_ACTOR_ASSERTION_PUBLIC_KEY", blank)]).unwrap();
            assert!(trust.dev.is_none(), "{blank:?}");
        }
        // A padded value is trimmed, like the _FILE form.
        let padded = format!("  {LONG_DEV}\n");
        let trust = dev_config(&prod, &[("DEV_SERVICE_TOKEN", &padded), ("DEV_ACTOR_ASSERTION_PUBLIC_KEY", &pem)]).unwrap();
        assert_eq!(trust.dev.unwrap().token, Rotating::new(LONG_DEV.into()));
        let from_file = dev_config(&prod, &[("DEV_SERVICE_TOKEN_FILE", "/run/secrets/dev"), ("DEV_ACTOR_ASSERTION_PUBLIC_KEY", &pem)]).unwrap();
        assert_eq!(from_file.dev.unwrap().token, Rotating::new("dev-token-from-a-file-0123456789abcdef".into()));
        assert!(dev_refusal(&prod, &[("DEV_SERVICE_TOKEN", LONG_DEV), ("DEV_SERVICE_TOKEN_FILE", "/run/secrets/dev"), ("DEV_ACTOR_ASSERTION_PUBLIC_KEY", &pem)]).contains("both"));
    }

    #[test]
    fn secrets_are_trimmed_so_a_padded_value_matches_what_a_client_sends() {
        // Behaviour shared with SERVICE_TOKEN and the rest: a header value is
        // stripped of surrounding whitespace on the wire, so a padded value
        // could never have matched; now it is the value it was meant to be.
        let resolve = |value: &str| {
            let env = |name: &str| (name == "SERVICE_TOKEN").then(|| value.to_string());
            secret(&env, &|_| unreachable!(), "SERVICE_TOKEN").unwrap()
        };
        assert_eq!(resolve("  bff-padded \n"), Some("bff-padded".to_string()));
        assert_eq!(resolve("   "), None, "whitespace only is unset");
        assert_eq!(resolve(""), None);
    }

    #[test]
    fn half_a_dev_pair_refuses_to_boot() {
        let prod = Signer::generate().public_pem();
        let pem = Signer::generate().public_pem();
        let token_only = dev_refusal(&prod, &[("DEV_SERVICE_TOKEN", LONG_DEV)]);
        assert!(token_only.contains("E-TRUST-CONFIG") && token_only.contains("DEV_ACTOR_ASSERTION_PUBLIC_KEY"), "{token_only}");
        let key_only = dev_refusal(&prod, &[("DEV_ACTOR_ASSERTION_PUBLIC_KEY", &pem)]);
        assert!(key_only.contains("E-TRUST-CONFIG") && key_only.contains("without DEV_SERVICE_TOKEN"), "{key_only}");
        // Nothing is silently dropped: a bad key is an error, not no dev pair.
        assert!(dev_refusal(&prod, &[("DEV_SERVICE_TOKEN", LONG_DEV), ("DEV_ACTOR_ASSERTION_PUBLIC_KEY", "bm90IGEga2V5")]).contains("Ed25519"));
        let private = format!("-----BEGIN {0} KEY-----\nAAAA\n-----END {0} KEY-----", "PRIVATE");
        assert!(dev_refusal(&prod, &[("DEV_SERVICE_TOKEN", LONG_DEV), ("DEV_ACTOR_ASSERTION_PUBLIC_KEY", &private)]).contains("private"));
    }

    #[test]
    fn the_dev_token_must_be_long_enough() {
        let prod = Signer::generate().public_pem();
        let pem = Signer::generate().public_pem();
        let short = "x".repeat(DEV_TOKEN_MIN_LEN - 1);
        let message = dev_refusal(&prod, &[("DEV_SERVICE_TOKEN", &short), ("DEV_ACTOR_ASSERTION_PUBLIC_KEY", &pem)]);
        assert!(message.contains("E-TRUST-CONFIG") && message.contains("shorter than 32"), "{message}");
        let exact = "x".repeat(DEV_TOKEN_MIN_LEN);
        assert!(dev_config(&prod, &[("DEV_SERVICE_TOKEN", &exact), ("DEV_ACTOR_ASSERTION_PUBLIC_KEY", &pem)]).unwrap().dev.is_some());
        // Padding does not count towards the length.
        let padded = format!("{short}  ");
        assert!(dev_refusal(&prod, &[("DEV_SERVICE_TOKEN", &padded), ("DEV_ACTOR_ASSERTION_PUBLIC_KEY", &pem)]).contains("shorter"));
    }

    #[test]
    fn the_dev_pair_refuses_to_boot_unless_the_mode_is_enforce() {
        let prod = Signer::generate().public_pem();
        let pem = Signer::generate().public_pem();
        let pair = [("DEV_SERVICE_TOKEN", LONG_DEV), ("DEV_ACTOR_ASSERTION_PUBLIC_KEY", pem.as_str())];
        for mode in [None, Some("off"), Some("log")] {
            let mut pairs = vec![("SERVICE_TOKEN", "bff"), ("ACTOR_ASSERTION_PUBLIC_KEY", prod.as_str())];
            if let Some(mode) = mode {
                pairs.push(("ACTOR_ASSERTION_MODE", mode));
            }
            pairs.extend(pair);
            let message = refusal(&pairs);
            assert!(message.contains("E-TRUST-CONFIG") && message.contains("ACTOR_ASSERTION_MODE=enforce"), "{mode:?}: {message}");
        }
        // Without the pair, off and log are exactly as before.
        for mode in ["off", "log"] {
            assert!(config(&[("SERVICE_TOKEN", "bff"), ("ACTOR_ASSERTION_MODE", mode), ("ACTOR_ASSERTION_PUBLIC_KEY", &prod)]).is_ok(), "{mode}");
        }
        assert!(config(&[("SERVICE_TOKEN", "bff"), ("ACTOR_ASSERTION_MODE", "enforce"), ("ACTOR_ASSERTION_PUBLIC_KEY", &prod),
            pair[0], pair[1]]).unwrap().dev.is_some());
    }

    #[test]
    fn the_dev_token_must_be_its_own_secret() {
        let prod = Signer::generate().public_pem();
        let pem = Signer::generate().public_pem();
        let with = |service: &[(&str, &str)], dev: &str| {
            let mut pairs = service.to_vec();
            pairs.extend([("DEV_SERVICE_TOKEN", dev), ("DEV_ACTOR_ASSERTION_PUBLIC_KEY", pem.as_str())]);
            dev_refusal(&prod, &pairs)
        };
        let until = ("SERVICE_TOKEN_PREVIOUS_UNTIL", "2030-01-01T00:00:00Z");
        // dev_config already sets SERVICE_TOKEN=bff, so this overrides it
        // through a different channel: the previous slot.
        let message = with(&[("SERVICE_TOKEN_PREVIOUS", LONG_DEV), until], LONG_DEV);
        assert!(message.contains("E-TRUST-CONFIG") && message.contains("own secret"), "{message}");
        // The current service token, spelled out (a long one).
        let message = refusal(&[
            ("SERVICE_TOKEN", LONG_DEV), ("ACTOR_ASSERTION_MODE", "enforce"), ("ACTOR_ASSERTION_PUBLIC_KEY", &prod),
            ("DEV_SERVICE_TOKEN", LONG_DEV), ("DEV_ACTOR_ASSERTION_PUBLIC_KEY", &pem),
        ]);
        assert!(message.contains("own secret"), "{message}");
        // And without a production token there is nothing for the pair to add to.
        let dev_only = refusal(&[("DEV_SERVICE_TOKEN", LONG_DEV), ("DEV_ACTOR_ASSERTION_PUBLIC_KEY", &pem)]);
        assert!(dev_only.contains("SERVICE_TOKEN is not"), "{dev_only}");
    }

    #[test]
    fn the_host_gateway_token_must_not_be_the_dev_token() {
        // The bearer values `main` hands the host-gateway client check.
        let configure = |gateway: &str| {
            let pairs: Vec<(String, String)> = [
                ("SERVICE_TOKEN", "bff"), ("DEV_SERVICE_TOKEN", LONG_DEV), ("HOST_GATEWAY_URL", "http://gateway.invalid:8083"),
                ("HOST_GATEWAY_TOKEN", gateway),
            ].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            let env = |key: &str| pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone());
            let read = |_: &str| -> std::io::Result<String> { Err(std::io::Error::other("no files")) };
            let others = bearer_values(&env, &read, Some("bff")).expect("values");
            let refs: Vec<&str> = others.iter().map(String::as_str).collect();
            crate::host_fs::configure_from_env(&env, &read, &refs).map(|_| ())
        };
        let error = configure(LONG_DEV).expect_err("the dev token is not the gateway's");
        assert!(error.to_string().contains("own secret"), "{error}");
        configure("gateway-token-of-its-own-0123456789").expect("a distinct gateway token is fine");
    }

    #[test]
    fn the_dev_key_must_not_be_a_production_key() {
        let prod = Signer::generate();
        let pem = prod.public_pem();
        let reused = dev_refusal(&pem, &[("DEV_SERVICE_TOKEN", LONG_DEV), ("DEV_ACTOR_ASSERTION_PUBLIC_KEY", &pem)]);
        assert!(reused.contains("own key"), "{reused}");
        let old = Signer::generate();
        let previous = dev_refusal(&pem, &[
            ("ACTOR_ASSERTION_PUBLIC_KEY_PREVIOUS", &old.public_pem()), ("ACTOR_ASSERTION_PUBLIC_KEY_PREVIOUS_UNTIL", "2030-01-01T00:00:00Z"),
            ("DEV_SERVICE_TOKEN", LONG_DEV), ("DEV_ACTOR_ASSERTION_PUBLIC_KEY", &old.public_pem()),
        ]);
        assert!(previous.contains("own key"), "{previous}");
        // A different key is fine under enforce.
        let dev = Signer::generate().public_pem();
        assert!(dev_config(&pem, &[("DEV_SERVICE_TOKEN", LONG_DEV), ("DEV_ACTOR_ASSERTION_PUBLIC_KEY", &dev)]).unwrap().dev.is_some());
    }

    // ---- what the dev pair's assertions may and may not be ------------------

    #[test]
    fn a_dev_assertion_that_is_expired_or_for_another_request_is_refused() {
        let (prod, dev) = (Signer::generate(), Signer::generate());
        let trust = trust_with_dev(&prod, &dev, AssertionMode::Enforce);
        let path = "/api/v1/events";
        let reason = |token: &str, method: Method, path: &str| match dev_verdict(&trust, Principal::Dev, method, path, Some(token)) {
            Verdict::Deny(StatusCode::UNAUTHORIZED, reason) => reason,
            other => panic!("expected a 401, got {other:?}"),
        };
        assert!(reason(&dev.mint("admin", "GET", path, NOW - 91), Method::GET, path).contains("expired"));
        assert!(reason(&dev.mint("admin", "GET", path, NOW + 120), Method::GET, path).contains("future"));
        let token = dev.mint("admin", "GET", path, NOW);
        assert!(reason(&token, Method::POST, path).contains("different request"), "method");
        assert!(reason(&token, Method::GET, "/api/v1/workbench/runs").contains("different request"), "path");
        assert!(matches!(dev_verdict(&trust, Principal::Dev, Method::GET, path, Some(&token)), Verdict::Actor(_)));
    }

    #[test]
    fn the_production_previous_key_does_not_verify_a_dev_request() {
        let (old, new, dev) = (Signer::generate(), Signer::generate(), Signer::generate());
        let trust = Trust {
            keys: Some(Rotating { current: new.public(), previous: Some((old.public(), at(NOW + 3600))) }),
            ..trust_with_dev(&new, &dev, AssertionMode::Enforce)
        };
        let path = "/api/v1/events";
        // Inside its window the previous key still verifies for the production token...
        let token = old.mint("admin", "GET", path, NOW);
        assert!(matches!(dev_verdict(&trust, Principal::Bff, Method::GET, path, Some(&token)), Verdict::Actor(_)));
        // ...and not for the dev one, nor does the current production key.
        for signer in [&old, &new] {
            let token = signer.mint("admin", "GET", path, NOW);
            assert!(matches!(
                dev_verdict(&trust, Principal::Dev, Method::GET, path, Some(&token)),
                Verdict::Deny(StatusCode::UNAUTHORIZED, _)
            ));
        }
    }

    #[test]
    fn a_dev_username_that_already_starts_with_the_prefix_is_prefixed_again() {
        let (prod, dev) = (Signer::generate(), Signer::generate());
        let trust = trust_with_dev(&prod, &dev, AssertionMode::Enforce);
        let token = dev.sign_claims(&serde_json::json!({
            "sub": "dev:s", "username": "dev:x", "role": "admin", "aud": AUDIENCE,
            "iat": NOW, "exp": NOW + 60, "htm": "GET", "htu": "/api/v1/events",
        }));
        assert_eq!(
            dev_verdict(&trust, Principal::Dev, Method::GET, "/api/v1/events", Some(&token)),
            Verdict::Actor(VerifiedActor { subject: "dev:dev:s".into(), username: "dev:dev:x".into(), role: Role::Admin })
        );
    }

    #[test]
    fn a_production_identity_may_not_look_like_a_dev_actor() {
        let (prod, dev) = (Signer::generate(), Signer::generate());
        let trust = trust_with_dev(&prod, &dev, AssertionMode::Enforce);
        let path = "/api/v1/events";
        for (sub, username) in [("dev:s", "alice"), ("sub-alice", "dev:alice"), ("DEV", "alice")] {
            let token = prod.sign_claims(&serde_json::json!({
                "sub": sub, "username": username, "role": "admin", "aud": AUDIENCE,
                "iat": NOW, "exp": NOW + 60, "htm": "GET", "htu": path,
            }));
            let outcome = dev_verdict(&trust, Principal::Bff, Method::GET, path, Some(&token));
            if sub == "DEV" {
                assert!(matches!(outcome, Verdict::Actor(_)), "only the exact prefix is reserved: {outcome:?}");
            } else {
                let Verdict::Deny(StatusCode::UNAUTHORIZED, reason) = outcome else { panic!("{sub}/{username}: {outcome:?}") };
                assert!(reason.contains("dev:"), "{reason}");
            }
        }
    }

    // ---- scoped machine callers (#4235) -------------------------------------

    const DIAG: &str = "diagnostics-token-0123456789abcdef0123";

    #[test]
    fn a_caller_token_is_its_own_secret() {
        let trust = config(&[("SERVICE_TOKEN", "bff"), ("DIAGNOSTICS_TOKEN", DIAG)]).unwrap();
        assert_eq!(trust.callers, vec![(Caller::Diagnostics, Rotating::new(DIAG.into()))]);
        let trust = config(&[("SERVICE_TOKEN", "bff"), ("DIAGNOSTICS_TOKEN_FILE", "/run/secrets/diagnostics")]).unwrap();
        assert_eq!(trust.callers[0].1.current, "diagnostics-token-from-a-file-0123456789");
        assert!(config(&[("SERVICE_TOKEN", "bff")]).unwrap().callers.is_empty(), "unset is no caller");

        let long_bff = "bff-token-long-enough-0123456789abcdef";
        for (pairs, needle) in [
            (vec![("SERVICE_TOKEN", "bff"), ("DIAGNOSTICS_TOKEN", "short")], "shorter than"),
            (vec![("SERVICE_TOKEN", long_bff), ("DIAGNOSTICS_TOKEN", long_bff)], "own secret"),
            (vec![
                ("SERVICE_TOKEN", "bff"), ("SERVICE_TOKEN_PREVIOUS", DIAG),
                ("SERVICE_TOKEN_PREVIOUS_UNTIL", "2030-01-01T00:00:00Z"), ("DIAGNOSTICS_TOKEN", DIAG),
            ], "own secret"),
            (vec![("DIAGNOSTICS_TOKEN", DIAG)], "SERVICE_TOKEN is not"),
            (vec![("SERVICE_TOKEN", "bff"), ("DIAGNOSTICS_TOKEN", DIAG), ("DIAGNOSTICS_TOKEN_PREVIOUS", "old-diagnostics-token-0123456789abcdef")], "DIAGNOSTICS_TOKEN_PREVIOUS_UNTIL"),
            (vec![("SERVICE_TOKEN", "bff"), ("DIAGNOSTICS_TOKEN", DIAG), ("DIAGNOSTICS_TOKEN_PREVIOUS", "short"), ("DIAGNOSTICS_TOKEN_PREVIOUS_UNTIL", "2030-01-01T00:00:00Z")], "shorter than"),
            (vec![("SERVICE_TOKEN", "bff"), ("DIAGNOSTICS_TOKEN", DIAG), ("DIAGNOSTICS_TOKEN_FILE", "/run/secrets/diagnostics")], "both"),
        ] {
            let message = refusal(&pairs);
            assert!(message.contains(needle), "{pairs:?}: {message}");
            assert!(!message.contains(DIAG) && !message.contains(long_bff) && !message.contains("s3cret"), "a value leaked: {message}");
        }
        // The dev token may not double as one either.
        let signer = Signer::generate();
        let pem = signer.public_pem();
        let dev = Signer::generate().public_pem();
        let message = refusal(&[
            ("SERVICE_TOKEN", "bff"), ("ACTOR_ASSERTION_MODE", "enforce"), ("ACTOR_ASSERTION_PUBLIC_KEY", &pem),
            ("DEV_SERVICE_TOKEN", DIAG), ("DEV_ACTOR_ASSERTION_PUBLIC_KEY", &dev), ("DIAGNOSTICS_TOKEN", DIAG),
        ]);
        assert!(message.contains("own secret"), "{message}");
    }

    #[test]
    fn a_caller_token_names_its_caller_and_rotates_on_its_own() {
        let trust = Trust {
            callers: vec![(Caller::Diagnostics, Rotating { current: "diag-new".into(), previous: Some(("diag-old".into(), at(NOW))) })],
            ..Trust::bff_only(Some("bff".into()))
        };
        let caller = Some(Principal::Caller(Caller::Diagnostics));
        assert_eq!(trust.principal(&headers(&[("x-service-token", "diag-new")]), at(NOW)), caller);
        assert_eq!(trust.principal(&headers(&[("x-service-token", "diag-old")]), at(NOW - 1)), caller);
        assert_eq!(trust.principal(&headers(&[("x-service-token", "diag-old")]), at(NOW)), None);
        assert_eq!(trust.principal(&headers(&[("x-service-token", "bff")]), at(NOW)), Some(Principal::Bff));
        assert_eq!(trust.principal(&headers(&[("x-export-token", "diag-new")]), at(NOW)), None);
        let line = trust.describe();
        assert!(line.contains("diagnostics_token=set+previous-until-"), "{line}");
        assert!(!line.contains("diag-new") && !line.contains("diag-old"), "{line}");
        assert!(Trust::bff_only(Some("bff".into())).describe().contains("diagnostics_token=unset"));
    }

    #[test]
    fn a_caller_reaches_its_reads_only_and_never_an_admin_one() {
        let get = Method::GET;
        let health = Some("/api/v1/source-health");
        assert!(caller_may(Caller::Diagnostics, &get, health, "/api/v1/source-health", ""));
        assert!(caller_may(Caller::Diagnostics, &Method::HEAD, health, "/api/v1/source-health", ""));
        for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            assert!(!caller_may(Caller::Diagnostics, &method, health, "/api/v1/source-health", ""), "{method}");
        }
        assert!(!caller_may(Caller::Diagnostics, &get, Some("/api/v1/events"), "/api/v1/events", ""));
        assert!(!caller_may(Caller::Diagnostics, &get, None, "/api/v1/source-health", ""), "an unrouted path is no route");
        for route in ADMIN_READ_ROUTES {
            assert!(!caller_may(Caller::Diagnostics, &get, Some(route), route, ""), "{route}");
        }
        // No caller's table may list an admin-only read, a secret pivot or
        // anything outside /api/v1, and the only non-read is the share-link
        // open (#4424).
        for &caller in Caller::ALL {
            assert!(!caller.routes().is_empty(), "{caller:?} has no routes; drop the variant instead");
            for (method, route) in caller.routes() {
                assert!(route.starts_with("/api/v1/"), "{caller:?}: {route}");
                assert!(*method == "GET" || (*method == "POST" && (*route == SHARE_OPEN_ROUTE || *route == SHARE_LINK_OPEN_ROUTE)), "{caller:?}: {method} {route} is a mutation");
                assert!(!admin_only_read(&get, Some(route), route), "{caller:?} lists the admin-only read {route}");
                assert!(!route.contains("/store/") && !route.contains("/ioc/") && !route.contains("/entities/"),
                    "{caller:?}: {route} can reach admin-only or secret data by parameter");
            }
            assert!(caller.env().is_none_or(|env| env.ends_with("_TOKEN")), "{caller:?}");
        }
        assert!(is_share_open("/api/v1/workbench/runs/r/shares/s/open"));
        assert!(is_share_open("/api/v1/workbench/shares/open"));
        assert!(!is_share_open("/api/v1/workbench/shares/open/x"));
        assert!(!is_share_open("/api/v1/workbench/shares"));
    }

    #[test]
    fn the_dashboard_identity_reaches_its_three_calls_only() {
        let dash = Caller::Dashboard;
        assert!(caller_may(dash, &Method::GET, Some("/api/v1/live"), "/api/v1/live", ""));
        assert!(caller_may(dash, &Method::HEAD, Some("/api/v1/live"), "/api/v1/live", ""));
        assert!(caller_may(dash, &Method::GET, Some(EXPORT_ROUTE), EXPORT_ROUTE, ""));
        let open = "/api/v1/workbench/runs/r1/shares/s1/open";
        assert!(caller_may(dash, &Method::POST, Some(SHARE_OPEN_ROUTE), open, ""));
        // Not GET on the share route, not POST on the reads.
        assert!(!caller_may(dash, &Method::GET, Some(SHARE_OPEN_ROUTE), open, ""));
        assert!(!caller_may(dash, &Method::POST, Some("/api/v1/live"), "/api/v1/live", ""));
        assert!(!caller_may(dash, &Method::DELETE, Some(SHARE_OPEN_ROUTE), open, ""));
        // Nothing else: a mutation, an analytics read, the diagnostics read,
        // and every admin-only read.
        for (method, route) in [
            (Method::POST, "/api/v1/workbench/runs"),
            (Method::GET, "/api/v1/events"),
            (Method::GET, "/api/v1/source-health"),
            (Method::POST, "/api/v1/services/{name}/{action}"),
        ] {
            assert!(!caller_may(dash, &method, Some(route), route, ""), "{method} {route}");
        }
        for route in ADMIN_READ_ROUTES {
            assert!(!caller_may(dash, &Method::GET, Some(route), route, ""), "{route}");
        }
        // The open by token, the same way.
        let link = SHARE_LINK_OPEN_ROUTE;
        assert!(caller_may(dash, &Method::POST, Some(link), link, ""));
        assert!(!caller_may(dash, &Method::GET, Some(link), link, ""));
        // And the diagnostics identity cannot open a share link.
        assert!(!caller_may(Caller::Diagnostics, &Method::POST, Some(SHARE_OPEN_ROUTE), open, ""));
        assert!(!caller_may(Caller::Diagnostics, &Method::POST, Some(link), link, ""));
    }

    #[test]
    fn a_caller_verifies_no_assertion() {
        let signer = Signer::generate();
        let trust = trust_with(&signer, AssertionMode::Enforce);
        let token = signer.mint("admin", "GET", "/api/v1/source-health", NOW);
        let outcome = trust.verify(Principal::Caller(Caller::Diagnostics), &token, &Method::GET, "/api/v1/source-health", at(NOW));
        assert!(outcome.unwrap_err().contains("diagnostics"));
    }

    #[test]
    fn caller_tokens_are_bearer_values_the_gateway_token_must_avoid() {
        let env: HashMap<&str, &str> = [("DEV_SERVICE_TOKEN", "d"), ("DIAGNOSTICS_TOKEN", DIAG)].into();
        let values = bearer_values(&|key| env.get(key).map(|v| v.to_string()), &|_| Err(std::io::Error::other("none")), Some("bff")).unwrap();
        assert_eq!(values, vec!["bff".to_string(), "d".to_string(), DIAG.to_string()]);
    }
}
