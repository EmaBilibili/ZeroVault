use tauri::{AppHandle, State};

use crate::error::{AppError, AppResult};
use crate::models::{UpdateCheckResult, UpdateInstallResult};
use crate::services::updater;
use crate::state::AppState;

fn resolve_update_repo(state: &AppState, override_repo: Option<String>) -> AppResult<String> {
    if let Some(raw) = override_repo {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return updater::validate_repo_slug(trimmed);
        }
    }
    let configured = state
        .settings
        .lock()
        .map_err(|_| AppError::CryptoFailure)?
        .update_repo
        .clone();
    match configured {
        Some(repo) if !repo.trim().is_empty() => updater::validate_repo_slug(&repo),
        _ => Err(AppError::InvalidInput {
            message: "No GitHub update repository is configured".to_string(),
        }),
    }
}

#[tauri::command]
pub async fn check_for_updates(
    _app: AppHandle,
    state: State<'_, AppState>,
    repo: Option<String>,
) -> AppResult<UpdateCheckResult> {
    let resolved = resolve_update_repo(&state, repo)?;
    updater::check_for_updates(&resolved).await
}

#[tauri::command]
pub async fn download_and_install_update(
    app: AppHandle,
    state: State<'_, AppState>,
    repo: Option<String>,
) -> AppResult<UpdateInstallResult> {
    let resolved = resolve_update_repo(&state, repo)?;
    updater::download_and_install_update(&app, &resolved).await
}
