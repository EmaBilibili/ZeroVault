use std::time::Duration;

use tauri::{AppHandle, Manager, State};
use zeroize::Zeroizing;

use crate::config::DEFAULT_AUTO_TYPE_SEQUENCE;
use crate::error::{AppError, AppResult};
use crate::models::AutoTypeStatus;
use crate::platform::shortcut;
use crate::services::{autotype, db, totp};
use crate::state::{self, AppState};

const QUICK_ACCESS_HIDE_DELAY_MS: u64 = 120;

#[tauri::command]
pub fn get_auto_type_status() -> AppResult<AutoTypeStatus> {
    Ok(autotype::detect_autotype_status())
}

#[tauri::command]
pub async fn install_auto_type_deps() -> AppResult<AutoTypeStatus> {
    tauri::async_runtime::spawn_blocking(autotype::install_autotype_deps)
        .await
        .map_err(|_| AppError::AutoTypeFailed {
            message: "Auto-Type dependency installation task failed".to_string(),
        })?
}

#[tauri::command]
pub fn validate_auto_type_sequence(sequence: String) -> AppResult<Vec<String>> {
    autotype::validate_sequence(&sequence)
}

#[tauri::command]
pub async fn execute_auto_type(
    app: AppHandle,
    state: State<'_, AppState>,
    item_id: String,
    sequence_override: Option<String>,
) -> AppResult<()> {
    let mut steps = {
        let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
        let conn = db::open_connection(&vault_path)?;
        let detail = db::get_item_detail(&conn, &vault_id, &vault_key, &item_id)?;
        drop(conn);

        let effective_sequence = sequence_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                detail
                    .payload
                    .auto_type_sequence
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or(DEFAULT_AUTO_TYPE_SEQUENCE);

        let tokens = autotype::validate_sequence(effective_sequence)?;
        let needs_totp = tokens.iter().any(|t| t == "{TOTP}");

        let totp_code = if needs_totp {
            let cfg = detail.payload.totp.as_ref().ok_or(AppError::InvalidTotp)?;
            let generated = totp::generate_totp_code(cfg)?;
            Some(Zeroizing::new(generated.code))
        } else {
            None
        };

        autotype::parse_sequence(
            effective_sequence,
            &detail.payload,
            totp_code.as_deref().map(String::as_str),
        )?
    };

    let status = autotype::detect_autotype_status();
    if !status.available {
        autotype::zeroize_steps(&mut steps);
        return Err(AppError::AutoTypeUnavailable {
            message: status
                .warning
                .unwrap_or_else(|| "No Auto-Type backend is available".to_string()),
        });
    }

    let quick_access_visible = app
        .get_webview_window("quick-access")
        .and_then(|w| w.is_visible().ok())
        .unwrap_or(false);
    if quick_access_visible {
        shortcut::hide_quick_access_window(&app);
        tokio::time::sleep(Duration::from_millis(QUICK_ACCESS_HIDE_DELAY_MS)).await;
    }

    tokio::task::spawn_blocking(move || autotype::execute_steps(&mut steps))
        .await
        .map_err(|_| AppError::AutoTypeFailed {
            message: "Auto-Type execution task failed".to_string(),
        })??;

    state::reset_autolock_timer(&app, &state);
    Ok(())
}
