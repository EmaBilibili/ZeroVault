use chrono::Utc;
use tauri::State;

use crate::error::{AppError, AppResult};
use crate::models::{BreachCheckReport, PasswordAuditReport};
use crate::services::{audit, breach_check, db};
use crate::state::{self, AppState};

#[tauri::command]
pub fn run_password_audit(state: State<'_, AppState>) -> AppResult<PasswordAuditReport> {
    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let conn = db::open_connection(&vault_path)?;
    let items = db::load_all_items(&conn, &vault_id, &vault_key)?;
    Ok(audit::run_audit(&items, Utc::now().timestamp()))
}

#[tauri::command]
pub async fn run_breach_check(state: State<'_, AppState>) -> AppResult<BreachCheckReport> {
    let enabled = state
        .settings
        .lock()
        .map_err(|_| AppError::CryptoFailure)?
        .breach_check_enabled;
    if !enabled {
        return Err(AppError::BreachCheckDisabled);
    }

    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let items = {
        let conn = db::open_connection(&vault_path)?;
        db::load_all_items(&conn, &vault_id, &vault_key)?
    };
    breach_check::check_passwords_hibp(enabled, &items).await
}
