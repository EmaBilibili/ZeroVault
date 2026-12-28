//! Phase 4: Offline password health audit (weak, reused, and old passwords).

use std::collections::BTreeMap;

use crate::config::OLD_PASSWORD_DAYS;
use crate::models::{
    AuditItemRef, ItemKind, PasswordAuditReport, ReusedPasswordGroup, VaultItemDetail,
};

const MIN_STRONG_PASSWORD_CHARS: usize = 10;
const SECS_PER_DAY: i64 = 86_400;

const WEAK_PENALTY_WEIGHT: f64 = 45.0;
const REUSED_PENALTY_WEIGHT: f64 = 35.0;
const OLD_PENALTY_WEIGHT: f64 = 20.0;

fn to_item_ref(item: &VaultItemDetail) -> AuditItemRef {
    AuditItemRef {
        id: item.id.clone(),
        title: item.payload.title.clone(),
        username: item.payload.username.clone(),
    }
}

fn is_weak_password(password: &str) -> bool {
    if password.chars().count() < MIN_STRONG_PASSWORD_CHARS {
        return true;
    }
    let score = u8::from(zxcvbn::zxcvbn(password, &[]).score());
    score <= 2
}

fn compute_score(
    total_logins: usize,
    weak_count: usize,
    reused_count: usize,
    old_count: usize,
) -> u8 {
    if total_logins == 0 {
        return 100;
    }

    let total = total_logins as f64;
    let penalty = (weak_count as f64 / total) * WEAK_PENALTY_WEIGHT
        + (reused_count as f64 / total) * REUSED_PENALTY_WEIGHT
        + (old_count as f64 / total) * OLD_PENALTY_WEIGHT;

    (100.0 - penalty).round().clamp(0.0, 100.0) as u8
}

/// Runs a 100% offline password health audit across active login items.
///
/// Ignores trashed items (`deleted_at.is_some()`), non-login items, and logins
/// with missing or empty passwords. Reused passwords are grouped using BLAKE3
/// hashes so plaintext passwords are never retained in intermediate maps.
pub fn run_audit(items: &[VaultItemDetail], now_unix: i64) -> PasswordAuditReport {
    let max_age_secs = OLD_PASSWORD_DAYS.saturating_mul(SECS_PER_DAY);

    let mut total_logins: usize = 0;
    let mut weak: Vec<AuditItemRef> = Vec::new();
    let mut old: Vec<AuditItemRef> = Vec::new();
    let mut reuse_groups: BTreeMap<[u8; 32], Vec<AuditItemRef>> = BTreeMap::new();

    for item in items {
        if item.deleted_at.is_some() || item.payload.kind != ItemKind::Login {
            continue;
        }
        let Some(password) = item.payload.password.as_deref() else {
            continue;
        };
        if password.is_empty() {
            continue;
        }

        total_logins += 1;
        let item_ref = to_item_ref(item);

        if is_weak_password(password) {
            weak.push(item_ref.clone());
        }

        let digest = *blake3::hash(password.as_bytes()).as_bytes();
        reuse_groups
            .entry(digest)
            .or_default()
            .push(item_ref.clone());

        let last_changed = item.payload.password_updated_at.unwrap_or(item.updated_at);
        if now_unix.saturating_sub(last_changed) > max_age_secs {
            old.push(item_ref);
        }
    }

    let mut reused: Vec<ReusedPasswordGroup> = reuse_groups
        .into_values()
        .filter(|group| group.len() >= 2)
        .map(|mut group| {
            group.sort_by(|a, b| a.title.cmp(&b.title).then_with(|| a.id.cmp(&b.id)));
            ReusedPasswordGroup {
                count: group.len(),
                items: group,
            }
        })
        .collect();

    reused.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.items[0].title.cmp(&b.items[0].title))
            .then_with(|| a.items[0].id.cmp(&b.items[0].id))
    });

    weak.sort_by(|a, b| a.title.cmp(&b.title).then_with(|| a.id.cmp(&b.id)));
    old.sort_by(|a, b| a.title.cmp(&b.title).then_with(|| a.id.cmp(&b.id)));

    let reused_item_count: usize = reused.iter().map(|g| g.count).sum();
    let score = compute_score(total_logins, weak.len(), reused_item_count, old.len());

    PasswordAuditReport {
        score,
        total_logins,
        weak,
        reused,
        old,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::VaultItemPayload;

    const NOW: i64 = 1_800_000_000;
    const DAY: i64 = 86_400;

    fn make_login(
        id: &str,
        title: &str,
        password: Option<&str>,
        password_updated_at: Option<i64>,
        updated_at: i64,
        deleted_at: Option<i64>,
    ) -> VaultItemDetail {
        VaultItemDetail {
            id: id.to_string(),
            payload: VaultItemPayload {
                kind: ItemKind::Login,
                title: title.to_string(),
                favorite: false,
                folder_id: None,
                tags: Vec::new(),
                notes: String::new(),
                custom_fields: Vec::new(),
                username: Some(format!("{id}@example.com")),
                password: password.map(str::to_string),
                password_updated_at,
                password_history: None,
                urls: None,
                totp: None,
                cardholder: None,
                card_number: None,
                exp_month: None,
                exp_year: None,
                cvv: None,
                pin: None,
                ..Default::default()
            },
            created_at: updated_at,
            updated_at,
            deleted_at,
        }
    }

    fn make_note(id: &str, title: &str) -> VaultItemDetail {
        VaultItemDetail {
            id: id.to_string(),
            payload: VaultItemPayload {
                kind: ItemKind::Note,
                title: title.to_string(),
                favorite: false,
                folder_id: None,
                tags: Vec::new(),
                notes: "secret note".to_string(),
                custom_fields: Vec::new(),
                username: None,
                password: None,
                password_updated_at: None,
                password_history: None,
                urls: None,
                totp: None,
                cardholder: None,
                card_number: None,
                exp_month: None,
                exp_year: None,
                cvv: None,
                pin: None,
                ..Default::default()
            },
            created_at: NOW,
            updated_at: NOW,
            deleted_at: None,
        }
    }

    #[test]
    fn empty_vault_scores_100() {
        let report = run_audit(&[], NOW);
        assert_eq!(report.score, 100);
        assert_eq!(report.total_logins, 0);
        assert!(report.weak.is_empty());
        assert!(report.reused.is_empty());
        assert!(report.old.is_empty());
    }

    #[test]
    fn excludes_trashed_notes_and_empty_passwords() {
        let items = vec![
            make_login(
                "1",
                "TrashedWeak",
                Some("1234"),
                Some(NOW - 500 * DAY),
                NOW,
                Some(NOW),
            ),
            make_login("2", "EmptyPass", Some(""), Some(NOW), NOW, None),
            make_login("3", "NoPass", None, Some(NOW), NOW, None),
            make_note("4", "SecureNote"),
            make_login(
                "5",
                "Healthy",
                Some("k9#Vx2!mQ7$pL4&zR8"),
                Some(NOW - 10 * DAY),
                NOW - 10 * DAY,
                None,
            ),
        ];

        let report = run_audit(&items, NOW);
        assert_eq!(report.total_logins, 1);
        assert_eq!(report.score, 100);
        assert!(report.weak.is_empty());
        assert!(report.reused.is_empty());
        assert!(report.old.is_empty());
    }

    #[test]
    fn detects_weak_reused_and_old_passwords() {
        let shared = "rT9!qW4#xP7$mK2&vN";
        let items = vec![
            make_login("1", "WeakShort", Some("aB3!"), Some(NOW), NOW, None),
            make_login("2", "WeakCommon", Some("password123"), Some(NOW), NOW, None),
            make_login("3", "SiteA", Some(shared), Some(NOW), NOW, None),
            make_login("4", "SiteB", Some(shared), Some(NOW), NOW, None),
            make_login(
                "5",
                "OldExplicit",
                Some("hF8@nB3!cZ6$wE1*yU"),
                Some(NOW - (OLD_PASSWORD_DAYS + 1) * DAY),
                NOW,
                None,
            ),
            make_login(
                "6",
                "OldFallback",
                Some("jM5#pD9$sL2&gK7%qA"),
                None,
                NOW - (OLD_PASSWORD_DAYS + 5) * DAY,
                None,
            ),
            make_login(
                "7",
                "BorderlineFresh",
                Some("uY3!tR7#eW1$qP9&oI"),
                Some(NOW - OLD_PASSWORD_DAYS * DAY),
                NOW,
                None,
            ),
        ];

        let report = run_audit(&items, NOW);
        assert_eq!(report.total_logins, 7);

        let weak_ids: Vec<&str> = report.weak.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(weak_ids, vec!["2", "1"]);

        assert_eq!(report.reused.len(), 1);
        assert_eq!(report.reused[0].count, 2);
        let reused_ids: Vec<&str> = report.reused[0]
            .items
            .iter()
            .map(|i| i.id.as_str())
            .collect();
        assert_eq!(reused_ids, vec!["3", "4"]);

        let old_ids: Vec<&str> = report.old.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(old_ids, vec!["5", "6"]);
        assert!(report.score < 100);
    }

    #[test]
    fn score_is_monotonic_as_issues_increase() {
        let fresh = NOW - 5 * DAY;
        let stale = NOW - (OLD_PASSWORD_DAYS + 30) * DAY;

        let all_good = vec![
            make_login(
                "1",
                "A",
                Some("k9#Vx2!mQ7$pL4&zR8"),
                Some(fresh),
                fresh,
                None,
            ),
            make_login(
                "2",
                "B",
                Some("hF8@nB3!cZ6$wE1*yU"),
                Some(fresh),
                fresh,
                None,
            ),
            make_login(
                "3",
                "C",
                Some("jM5#pD9$sL2&gK7%qA"),
                Some(fresh),
                fresh,
                None,
            ),
        ];
        let one_old = vec![
            make_login(
                "1",
                "A",
                Some("k9#Vx2!mQ7$pL4&zR8"),
                Some(stale),
                fresh,
                None,
            ),
            make_login(
                "2",
                "B",
                Some("hF8@nB3!cZ6$wE1*yU"),
                Some(fresh),
                fresh,
                None,
            ),
            make_login(
                "3",
                "C",
                Some("jM5#pD9$sL2&gK7%qA"),
                Some(fresh),
                fresh,
                None,
            ),
        ];
        let one_weak_one_old = vec![
            make_login("1", "A", Some("123456"), Some(stale), fresh, None),
            make_login(
                "2",
                "B",
                Some("hF8@nB3!cZ6$wE1*yU"),
                Some(fresh),
                fresh,
                None,
            ),
            make_login(
                "3",
                "C",
                Some("jM5#pD9$sL2&gK7%qA"),
                Some(fresh),
                fresh,
                None,
            ),
        ];
        let weak_reused_old = vec![
            make_login("1", "A", Some("123456"), Some(stale), fresh, None),
            make_login("2", "B", Some("123456"), Some(stale), fresh, None),
            make_login("3", "C", Some("123456"), Some(stale), fresh, None),
        ];

        let s0 = run_audit(&all_good, NOW).score;
        let s1 = run_audit(&one_old, NOW).score;
        let s2 = run_audit(&one_weak_one_old, NOW).score;
        let s3 = run_audit(&weak_reused_old, NOW).score;

        assert_eq!(s0, 100);
        assert!(s0 > s1);
        assert!(s1 > s2);
        assert!(s2 > s3);
        assert_eq!(s3, 0);
    }
}
