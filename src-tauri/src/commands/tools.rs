use tauri::State;

use crate::error::{AppError, AppResult};
use crate::models::{
    GeneratedSecret, ParsedTotpInput, PassphraseOptions, PasswordOptions, TotpCode,
};
use crate::services::{db, generator, totp};
use crate::state::{self, AppState};

#[tauri::command]
pub fn generate_password(options: PasswordOptions) -> AppResult<GeneratedSecret> {
    generator::generate_password(&options)
}

#[tauri::command]
pub fn generate_passphrase(options: PassphraseOptions) -> AppResult<GeneratedSecret> {
    generator::generate_passphrase(&options)
}

#[tauri::command]
pub fn get_totp_code(state: State<'_, AppState>, item_id: String) -> AppResult<TotpCode> {
    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let conn = db::open_connection(&vault_path)?;
    let detail = db::get_item_detail(&conn, &vault_id, &vault_key, &item_id)?;
    let cfg = detail.payload.totp.ok_or(AppError::InvalidTotp)?;
    totp::generate_totp_code(&cfg)
}

#[tauri::command]
pub fn parse_totp_input(raw_or_image_path: String) -> AppResult<ParsedTotpInput> {
    totp::parse_totp_input(&raw_or_image_path)
}
