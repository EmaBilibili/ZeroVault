use chrono::Utc;
use tauri::State;

use crate::config::DEFAULT_EXPIRY_WARNING_DAYS;
use crate::error::{AppError, AppResult};
use crate::models::{ExpiringItem, ItemKind, VaultItemSummary, WifiQrSvg};
use crate::services::{db, reminders, wifi_qr};
use crate::state::{self, AppState, VaultSession};

#[tauri::command]
pub fn get_expiring_items(
    state: State<'_, AppState>,
    days_ahead: Option<i64>,
) -> AppResult<Vec<ExpiringItem>> {
    let items: Vec<VaultItemSummary> = {
        let guard = state.session.lock().map_err(|_| AppError::CryptoFailure)?;
        let VaultSession::Unlocked(vault) = &*guard else {
            return Err(AppError::VaultLocked);
        };
        vault.item_index.values().cloned().collect()
    };

    let today = Utc::now().date_naive();
    let window = days_ahead.unwrap_or(DEFAULT_EXPIRY_WARNING_DAYS);
    Ok(reminders::compute_expiring_items(&items, today, window))
}

#[tauri::command]
pub fn generate_wifi_qr_svg(state: State<'_, AppState>, item_id: String) -> AppResult<WifiQrSvg> {
    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let conn = db::open_connection(&vault_path)?;
    let detail = db::get_item_detail(&conn, &vault_id, &vault_key, &item_id)?;

    if detail.payload.kind != ItemKind::Wifi {
        return Err(AppError::InvalidInput {
            message: "Item is not a Wi-Fi entry".to_string(),
        });
    }

    let ssid = detail.payload.wifi_ssid.as_deref().unwrap_or("");
    let password = detail.payload.wifi_password.as_deref().unwrap_or("");
    let security = detail.payload.wifi_security.as_deref().unwrap_or("WPA2");
    let hidden = detail.payload.wifi_hidden.unwrap_or(false);

    wifi_qr::render_wifi_qr_svg(ssid, password, security, hidden)
}
