//! Read-only share links for one run's report (APIARY #4102, phase 1).
//!
//! A share is a record on the run: an id, who made it, when it expires, and
//! whether it was revoked. The BFF signs a token that names the run and the
//! share; the token proves the BFF issued it, and this record decides whether it
//! still grants anything. Revocation takes effect on the next view because the
//! record is read every time. The view returned to the BFF is redacted: no
//! owner, no result links, no paths, no sample bytes, and no raw results.

use chrono::{DateTime, Utc};
use serde_json::{json, Value};

use crate::workbench_domain::{WorkbenchRun, RunShare};

pub const MIN_EXPIRY_DAYS: u32 = 1;
pub const MAX_EXPIRY_DAYS: u32 = 30;
pub const MAX_LABEL_CHARS: usize = 80;
/// Live links one run may carry at a time; revoked and expired ones do not count.
pub const MAX_LIVE_SHARES: usize = 20;

/// A new share, expiring `days` from `now`, with the creator's optional label.
/// A run carries as many links as its owner makes (each with its own expiry and
/// access code), up to `MAX_LIVE_SHARES` live at once.
pub fn new_share(created_by: &str, days: u32, label: &str, now: DateTime<Utc>) -> Result<RunShare, String> {
    if !(MIN_EXPIRY_DAYS..=MAX_EXPIRY_DAYS).contains(&days) {
        return Err(format!("expires_in_days must be between {MIN_EXPIRY_DAYS} and {MAX_EXPIRY_DAYS}"));
    }
    let label: String = label.chars().filter(|c| !c.is_control()).collect::<String>().trim().to_string();
    if label.chars().count() > MAX_LABEL_CHARS {
        return Err(format!("label must be at most {MAX_LABEL_CHARS} characters"));
    }
    Ok(RunShare {
        label,
        id: crate::workbench_domain::random_id("share"),
        created_at: now.to_rfc3339(),
        expires_at: (now + chrono::Duration::days(i64::from(days))).to_rfc3339(),
        revoked_at: String::new(),
        created_by: created_by.to_string(),
        revoked_by: String::new(),
    })
}

/// Whether a share still grants the view at `now`: not revoked, and not expired.
pub fn share_is_live(share: &RunShare, now: DateTime<Utc>) -> bool {
    if !share.revoked_at.is_empty() {
        return false;
    }
    match DateTime::parse_from_rfc3339(&share.expires_at) {
        Ok(expires) => expires.with_timezone(&Utc) > now,
        Err(_) => false,
    }
}

/// The report a share shows: the run's state and its children's summaries.
/// Everything else on the run stays with the owner.
pub fn redacted_view(run: &WorkbenchRun, share: &RunShare) -> Value {
    json!({
        "run": {
            "id": run.id,
            "payload_sha256": run.payload_sha256,
            "state": run.state,
            "created_at": run.created_at,
            "updated_at": run.updated_at,
            "children": run.children.iter().map(|child| json!({
                "analyzer_id": child.analyzer_id,
                "display_name": child.display_name,
                "state": child.state,
                "summary": child.summary,
            })).collect::<Vec<_>>(),
        },
        "share": {"id": share.id, "expires_at": share.expires_at},
    })
}

/// Looks up one share on a run, if it is there.
pub fn find_share<'a>(run: &'a WorkbenchRun, share_id: &str) -> Option<&'a RunShare> {
    run.shares.iter().find(|share| share.id == share_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-11-30T12:00:00Z").unwrap().with_timezone(&Utc)
    }

    #[test]
    fn the_creator_picks_an_expiry_within_bounds() {
        assert!(new_share("alice", 0, "", now()).is_err());
        assert!(new_share("alice", 31, "", now()).is_err());
        let share = new_share("alice", 7, "", now()).unwrap();
        assert!(share.id.starts_with("share_"));
        assert_eq!(share.created_by, "alice");
        assert!(share.revoked_at.is_empty());
    }

    #[test]
    fn a_label_is_kept_trimmed_and_bounded() {
        assert_eq!(new_share("alice", 7, "  for vendor X \u{7}", now()).unwrap().label, "for vendor X");
        assert!(new_share("alice", 7, &"x".repeat(MAX_LABEL_CHARS + 1), now()).is_err());
        assert!(new_share("alice", 7, "", now()).unwrap().label.is_empty());
    }

    #[test]
    fn a_share_is_live_until_its_expiry() {
        let share = new_share("alice", 2, "", now()).unwrap();
        assert!(share_is_live(&share, now()));
        assert!(share_is_live(&share, now() + Duration::days(1)));
        assert!(!share_is_live(&share, now() + Duration::days(2)), "expired at the expiry instant");
        assert!(!share_is_live(&share, now() + Duration::days(3)));
    }

    #[test]
    fn a_revoked_share_grants_nothing_even_before_expiry() {
        let mut share = new_share("alice", 30, "", now()).unwrap();
        share.revoked_at = now().to_rfc3339();
        assert!(!share_is_live(&share, now()));
    }

    #[test]
    fn an_unparseable_expiry_grants_nothing() {
        let mut share = new_share("alice", 2, "", now()).unwrap();
        share.expires_at = "not a date".into();
        assert!(!share_is_live(&share, now()));
    }

    #[test]
    fn the_view_carries_no_owner_or_links() {
        let mut run = WorkbenchRun { owner: "alice".into(), id: "run_x".into(), ..Default::default() };
        run.children.push(crate::workbench_domain::WorkbenchChild {
            analyzer_id: "linux-sandbox".into(),
            display_name: "Linux sandbox".into(),
            state: "completed".into(),
            summary: "risk 46/100".into(),
            result_url: "/payloads/abc/sandbox".into(),
            ..Default::default()
        });
        let share = new_share("alice", 1, "", now()).unwrap();
        let view = redacted_view(&run, &share).to_string();
        assert!(!view.contains("alice"), "owner leaked: {view}");
        assert!(!view.contains("result_url") && !view.contains("/payloads/"), "link leaked: {view}");
        assert!(view.contains("risk 46/100"));
    }
}
