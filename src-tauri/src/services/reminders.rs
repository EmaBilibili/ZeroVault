//! Expiration reminders evaluation service for vault items with `expires_at` dates.

use chrono::NaiveDate;

use crate::models::{ExpiringItem, ExpiryStatus, VaultItemSummary};

/// Strictly parses an ISO date string formatted as `YYYY-MM-DD`.
pub fn parse_expiry_date(raw: &str) -> Option<NaiveDate> {
    let trimmed = raw.trim();
    if trimmed.len() != 10 {
        return None;
    }
    NaiveDate::parse_from_str(trimmed, "%Y-%m-%d").ok()
}

/// Evaluates active vault items and returns those that are expired or expiring within `days_ahead`.
///
/// Excludes trashed items (`deleted_at.is_some()`), items without valid `YYYY-MM-DD` expiry dates,
/// and items expiring strictly after `days_ahead` days from `today`.
/// Results are sorted ascending by `days_remaining`, then `title`, then `id`.
pub fn compute_expiring_items(
    items: &[VaultItemSummary],
    today: NaiveDate,
    days_ahead: i64,
) -> Vec<ExpiringItem> {
    let window = days_ahead.max(0);
    let mut expiring = Vec::new();

    for item in items {
        if item.deleted_at.is_some() {
            continue;
        }
        let Some(raw_date) = item.expires_at.as_deref() else {
            continue;
        };
        let Some(expiry_date) = parse_expiry_date(raw_date) else {
            continue;
        };

        let days_remaining = (expiry_date - today).num_days();
        let status = if days_remaining < 0 {
            ExpiryStatus::Expired
        } else if days_remaining <= window {
            ExpiryStatus::ExpiringSoon
        } else {
            continue;
        };

        expiring.push(ExpiringItem {
            id: item.id.clone(),
            title: item.title.clone(),
            kind: item.kind,
            expires_at: expiry_date.format("%Y-%m-%d").to_string(),
            days_remaining,
            status,
        });
    }

    expiring.sort_by(|a, b| {
        a.days_remaining
            .cmp(&b.days_remaining)
            .then_with(|| a.title.cmp(&b.title))
            .then_with(|| a.id.cmp(&b.id))
    });

    expiring
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ItemKind;

    fn make_summary(
        id: &str,
        title: &str,
        kind: ItemKind,
        expires_at: Option<&str>,
        deleted_at: Option<i64>,
    ) -> VaultItemSummary {
        VaultItemSummary {
            id: id.to_string(),
            kind,
            title: title.to_string(),
            subtitle: None,
            favorite: false,
            folder_id: None,
            tags: Vec::new(),
            has_totp: false,
            primary_url: None,
            expires_at: expires_at.map(str::to_string),
            passkey_count: 0,
            attachment_count: 0,
            updated_at: 1_700_000_000,
            deleted_at,
        }
    }

    #[test]
    fn parse_expiry_date_accepts_strict_iso_date() {
        assert_eq!(
            parse_expiry_date("2026-12-31"),
            NaiveDate::from_ymd_opt(2026, 12, 31)
        );
        assert_eq!(
            parse_expiry_date(" 2026-01-05 "),
            NaiveDate::from_ymd_opt(2026, 1, 5)
        );
        assert!(parse_expiry_date("2026-1-5").is_none());
        assert!(parse_expiry_date("2026/01/05").is_none());
        assert!(parse_expiry_date("2026-13-01").is_none());
        assert!(parse_expiry_date("not-a-date").is_none());
    }

    #[test]
    fn computes_expired_and_expiring_soon_and_excludes_others() {
        let today = NaiveDate::from_ymd_opt(2026, 6, 15).expect("valid date");
        let items = vec![
            make_summary(
                "1",
                "Expired Card",
                ItemKind::Card,
                Some("2026-06-10"),
                None,
            ),
            make_summary(
                "2",
                "Expiring License",
                ItemKind::License,
                Some("2026-07-05"),
                None,
            ),
            make_summary(
                "3",
                "Boundary License",
                ItemKind::License,
                Some("2026-07-15"),
                None,
            ),
            make_summary(
                "4",
                "Far Future Passport",
                ItemKind::Identity,
                Some("2027-01-01"),
                None,
            ),
            make_summary(
                "5",
                "Trashed Card",
                ItemKind::Card,
                Some("2026-06-01"),
                Some(1_700_000_001),
            ),
            make_summary("6", "Invalid Date", ItemKind::Note, Some("invalid"), None),
            make_summary("7", "No Expiry", ItemKind::Login, None, None),
        ];

        let results = compute_expiring_items(&items, today, 30);
        let ids: Vec<&str> = results.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, vec!["1", "2", "3"]);

        assert_eq!(results[0].days_remaining, -5);
        assert_eq!(results[0].status, ExpiryStatus::Expired);
        assert_eq!(results[1].days_remaining, 20);
        assert_eq!(results[1].status, ExpiryStatus::ExpiringSoon);
        assert_eq!(results[2].days_remaining, 30);
        assert_eq!(results[2].status, ExpiryStatus::ExpiringSoon);
    }

    #[test]
    fn sorts_by_days_remaining_then_title() {
        let today = NaiveDate::from_ymd_opt(2026, 6, 15).expect("valid date");
        let items = vec![
            make_summary(
                "a",
                "Zeta License",
                ItemKind::License,
                Some("2026-06-20"),
                None,
            ),
            make_summary("b", "Alpha Card", ItemKind::Card, Some("2026-06-20"), None),
            make_summary(
                "c",
                "Today Due",
                ItemKind::License,
                Some("2026-06-15"),
                None,
            ),
            make_summary("d", "Past Due", ItemKind::Card, Some("2026-06-14"), None),
        ];

        let results = compute_expiring_items(&items, today, 30);
        let ordered: Vec<(&str, i64)> = results
            .iter()
            .map(|r| (r.title.as_str(), r.days_remaining))
            .collect();
        assert_eq!(
            ordered,
            vec![
                ("Past Due", -1),
                ("Today Due", 0),
                ("Alpha Card", 5),
                ("Zeta License", 5),
            ]
        );
    }
}
