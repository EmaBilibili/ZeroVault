//! JNI bridge exposing read-only, signature-verified Autofill queries to
//! `com.zerovault.app.autofill.VaultBridge` and Tauri v2 mobile plugin wrappers
//! for `com.zerovault.app.biometric.BiometricUnlockPlugin` on Android.
//!
//! Security invariants:
//! - Holds only a minimal in-memory snapshot while a vault is unlocked; cleared
//!   and zeroized immediately on `lock_session` and app exit.
//! - Fails closed (`false` / `"[]"`) when locked, on invalid input, or on any error.
//! - The 256-bit vault key never crosses into the WebView/JS layer.
//! - Never logs credentials, usernames, passwords, TOTP secrets, or fingerprints.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use chrono::Utc;
use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jstring, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use secrecy::{ExposeSecret, SecretBox};
use serde::{Deserialize, Serialize};
use tauri::plugin::{PluginHandle, TauriPlugin};
use tauri::{AppHandle, Manager, Runtime, Wry};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::config::{DEFAULT_AUTO_LOCK_MINUTES, VAULT_KEY_LEN};
use crate::error::{AppError, AppResult};
use crate::models::{AndroidAutofillQuery, TotpConfig};
use crate::services::{android_autofill, db, totp};
use crate::state::VaultKeyBytes;

struct AutofillSession {
    vault_id: String,
    db_path: PathBuf,
    vault_key: Zeroizing<[u8; VAULT_KEY_LEN]>,
    auto_lock_minutes: u64,
    last_activity_unix: i64,
}

static ACTIVE_SESSION: OnceLock<Mutex<Option<AutofillSession>>> = OnceLock::new();

fn session_slot() -> &'static Mutex<Option<AutofillSession>> {
    ACTIVE_SESSION.get_or_init(|| Mutex::new(None))
}

fn is_session_expired(session: &AutofillSession, now_unix: i64) -> bool {
    if session.auto_lock_minutes == 0 {
        return false;
    }
    let timeout_secs = session.auto_lock_minutes.saturating_mul(60) as i64;
    now_unix.saturating_sub(session.last_activity_unix) > timeout_secs
}

/// Records the active unlocked vault snapshot for Android Autofill JNI queries.
pub fn set_active_vault(
    vault_id: String,
    db_path: PathBuf,
    vault_key: &[u8; VAULT_KEY_LEN],
    auto_lock_minutes: u64,
) {
    let mut guard = session_slot().lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some(AutofillSession {
        vault_id,
        db_path,
        vault_key: Zeroizing::new(*vault_key),
        auto_lock_minutes,
        last_activity_unix: Utc::now().timestamp(),
    });
}

/// Zeroizes and clears the active Android Autofill vault snapshot.
pub fn clear_active_vault() {
    let mut guard = session_slot().lock().unwrap_or_else(|e| e.into_inner());
    // Dropping `AutofillSession` drops and zeroizes `vault_key`.
    *guard = None;
}

fn snapshot_session() -> Option<(String, PathBuf, SecretBox<VaultKeyBytes>)> {
    let now = Utc::now().timestamp();
    let mut guard = session_slot().lock().unwrap_or_else(|e| e.into_inner());
    let session = guard.as_mut()?;
    if is_session_expired(session, now) {
        *guard = None;
        return None;
    }
    session.last_activity_unix = now;
    let mut key_copy = Box::new(VaultKeyBytes([0u8; VAULT_KEY_LEN]));
    key_copy.0.copy_from_slice(session.vault_key.as_ref());
    Some((
        session.vault_id.clone(),
        session.db_path.clone(),
        SecretBox::new(key_copy),
    ))
}

fn is_session_unlocked() -> bool {
    let now = Utc::now().timestamp();
    let mut guard = session_slot().lock().unwrap_or_else(|e| e.into_inner());
    let Some(session) = guard.as_ref() else {
        return false;
    };
    if is_session_expired(session, now) {
        *guard = None;
        return false;
    }
    true
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JniAutofillCandidate {
    id: String,
    title: String,
    username: Option<String>,
    password: Option<String>,
    totp_code: Option<String>,
}

fn read_jstring(env: &mut JNIEnv, value: &JString) -> Option<String> {
    if value.is_null() {
        return None;
    }
    env.get_string(value).ok().map(Into::into)
}

fn empty_json_array(env: &mut JNIEnv) -> jstring {
    env.new_string("[]")
        .map(JString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

fn query_candidates_json(
    package_name: String,
    sha256_cert: String,
    web_domain_raw: String,
) -> Option<Zeroizing<String>> {
    let (vault_id, db_path, vault_key) = snapshot_session()?;
    let conn = db::open_connection(&db_path).ok()?;
    let items = db::load_all_items(&conn, &vault_id, &vault_key).ok()?;
    drop(conn);

    let trimmed_domain = web_domain_raw.trim();
    let web_domain = (!trimmed_domain.is_empty()).then(|| trimmed_domain.to_string());

    let query = AndroidAutofillQuery {
        package_name,
        sha256_cert_fingerprint: sha256_cert,
        web_domain,
    };

    let matched = android_autofill::query_autofill_candidates(true, &items, &query).ok()?;
    if matched.is_empty() {
        return Some(Zeroizing::new("[]".to_string()));
    }

    let totp_by_id: HashMap<&str, &TotpConfig> = items
        .iter()
        .filter_map(|item| {
            item.payload
                .totp
                .as_ref()
                .map(|cfg| (item.id.as_str(), cfg))
        })
        .collect();

    let out: Vec<JniAutofillCandidate> = matched
        .into_iter()
        .map(|candidate| {
            let totp_code = if candidate.has_totp {
                totp_by_id
                    .get(candidate.id.as_str())
                    .and_then(|cfg| totp::generate_totp_code(cfg).ok())
                    .map(|code| code.code)
            } else {
                None
            };
            JniAutofillCandidate {
                id: candidate.id,
                title: candidate.title,
                username: candidate.username,
                password: candidate.password,
                totp_code,
            }
        })
        .collect();

    serde_json::to_string(&out).ok().map(Zeroizing::new)
}

/// Returns `JNI_TRUE` only when an unlocked vault snapshot is currently held in memory.
#[no_mangle]
#[allow(non_snake_case)]
pub extern "system" fn Java_com_zerovault_app_autofill_VaultBridge_nativeIsVaultUnlocked(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    if is_session_unlocked() {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

/// Queries signature-verified Autofill candidates and returns a JSON array
/// `[{ id, title, username, password, totpCode }]`. Fails closed to `"[]"`.
#[no_mangle]
#[allow(non_snake_case)]
pub extern "system" fn Java_com_zerovault_app_autofill_VaultBridge_nativeQueryAutofillCandidates(
    mut env: JNIEnv,
    _class: JClass,
    package_name: JString,
    sha256_cert: JString,
    web_domain: JString,
) -> jstring {
    let result = (|| -> Option<Zeroizing<String>> {
        if !is_session_unlocked() {
            return Some(Zeroizing::new("[]".to_string()));
        }
        let pkg = read_jstring(&mut env, &package_name)?;
        let cert = read_jstring(&mut env, &sha256_cert)?;
        let domain = read_jstring(&mut env, &web_domain).unwrap_or_default();
        query_candidates_json(pkg, cert, domain)
    })();

    let json = match result {
        Some(value) => value,
        None => return empty_json_array(&mut env),
    };

    env.new_string(json.as_str())
        .map(JString::into_raw)
        .unwrap_or_else(|_| empty_json_array(&mut env))
}

/// Returns `JNI_TRUE` if a ZeroVault database exists under `data_dir` / `package_name`.
#[no_mangle]
#[allow(non_snake_case)]
pub extern "system" fn Java_com_zerovault_app_autofill_VaultBridge_nativeHasVault(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    package_name: JString,
) -> jboolean {
    let found = (|| -> Option<bool> {
        let dir = read_jstring(&mut env, &data_dir)?;
        let pkg = read_jstring(&mut env, &package_name)?;
        Some(android_autofill::resolve_android_vault_location(Path::new(&dir), &pkg).is_some())
    })()
    .unwrap_or(false);

    if found {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

/// Unlocks the native Autofill session directly using a 32-byte `VaultKey` unwrapped via
/// Android Keystore `BiometricPrompt`, verifying `vault_id` and AEAD row decryption.
#[no_mangle]
#[allow(non_snake_case)]
pub extern "system" fn Java_com_zerovault_app_autofill_VaultBridge_nativeUnlockWithVaultKey(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    package_name: JString,
    expected_vault_id: JString,
    vault_key_b64: JString,
) -> jboolean {
    let ok = (|| -> Option<bool> {
        let dir = read_jstring(&mut env, &data_dir)?;
        let pkg = read_jstring(&mut env, &package_name)?;
        let expected_id = read_jstring(&mut env, &expected_vault_id)?;
        let key_b64 = Zeroizing::new(read_jstring(&mut env, &vault_key_b64)?);

        let (db_path, auto_lock_minutes) =
            android_autofill::resolve_android_vault_location(Path::new(&dir), &pkg)?;
        let (vault_id, vault_key) = android_autofill::verify_and_decode_vault_key_for_db(
            &db_path,
            &expected_id,
            key_b64.as_str(),
        )
        .ok()?;

        set_active_vault(
            vault_id,
            db_path,
            &vault_key.expose_secret().0,
            auto_lock_minutes,
        );
        Some(true)
    })()
    .unwrap_or(false);

    if ok {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

/// Unlocks the native Autofill session directly with the master password (Argon2id + XChaCha20).
#[no_mangle]
#[allow(non_snake_case)]
pub extern "system" fn Java_com_zerovault_app_autofill_VaultBridge_nativeUnlockWithPassword(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    package_name: JString,
    master_password: JString,
) -> jboolean {
    let ok = (|| -> Option<bool> {
        let dir = read_jstring(&mut env, &data_dir)?;
        let pkg = read_jstring(&mut env, &package_name)?;
        let password = Zeroizing::new(read_jstring(&mut env, &master_password)?);
        if password.is_empty() {
            return Some(false);
        }

        let (db_path, auto_lock_minutes) =
            android_autofill::resolve_android_vault_location(Path::new(&dir), &pkg)?;
        let (meta, vault_key) = db::unlock_vault_db(&db_path, password.as_str()).ok()?;
        let effective_timeout = if auto_lock_minutes == 0 {
            0
        } else {
            auto_lock_minutes.max(1)
        };
        set_active_vault(
            meta.vault_id,
            db_path,
            &vault_key.expose_secret().0,
            if effective_timeout == 0 {
                0
            } else {
                effective_timeout.max(DEFAULT_AUTO_LOCK_MINUTES.min(effective_timeout))
            },
        );
        Some(true)
    })()
    .unwrap_or(false);

    if ok {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

/// Returns active login summaries (without passwords) as JSON for the native Autofill picker.
#[no_mangle]
#[allow(non_snake_case)]
pub extern "system" fn Java_com_zerovault_app_autofill_VaultBridge_nativeListAllLogins(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let json = (|| -> Option<String> {
        let (vault_id, db_path, vault_key) = snapshot_session()?;
        let conn = db::open_connection(&db_path).ok()?;
        let list =
            android_autofill::list_active_login_pick_items(&conn, &vault_id, &vault_key).ok()?;
        serde_json::to_string(&list).ok()
    })();

    let Some(payload) = json else {
        return empty_json_array(&mut env);
    };

    env.new_string(payload)
        .map(JString::into_raw)
        .unwrap_or_else(|_| empty_json_array(&mut env))
}

/// Resolves a single active login credential just-in-time after the user selects it in the picker.
#[no_mangle]
#[allow(non_snake_case)]
pub extern "system" fn Java_com_zerovault_app_autofill_VaultBridge_nativeGetLoginCandidate(
    mut env: JNIEnv,
    _class: JClass,
    item_id: JString,
) -> jstring {
    let empty_obj = |e: &mut JNIEnv| -> jstring {
        e.new_string("")
            .map(JString::into_raw)
            .unwrap_or(std::ptr::null_mut())
    };

    let json = (|| -> Option<Zeroizing<String>> {
        let id = read_jstring(&mut env, &item_id)?;
        let (vault_id, db_path, vault_key) = snapshot_session()?;
        let conn = db::open_connection(&db_path).ok()?;
        let candidate =
            android_autofill::get_single_login_candidate(&conn, &vault_id, &vault_key, &id).ok()?;
        serde_json::to_string(&candidate).ok().map(Zeroizing::new)
    })();

    let Some(payload) = json else {
        return empty_obj(&mut env);
    };

    env.new_string(payload.as_str())
        .map(JString::into_raw)
        .unwrap_or_else(|_| empty_obj(&mut env))
}

/// Binds a signature-verified native Android app `(packageName, sha256Cert)` to an active login.
#[no_mangle]
#[allow(non_snake_case)]
pub extern "system" fn Java_com_zerovault_app_autofill_VaultBridge_nativeBindAndroidApp(
    mut env: JNIEnv,
    _class: JClass,
    item_id: JString,
    package_name: JString,
    sha256_cert: JString,
) -> jboolean {
    let ok = (|| -> Option<bool> {
        let id = read_jstring(&mut env, &item_id)?;
        let pkg = read_jstring(&mut env, &package_name)?;
        let cert = read_jstring(&mut env, &sha256_cert)?;
        let (vault_id, db_path, vault_key) = snapshot_session()?;
        let conn = db::open_connection(&db_path).ok()?;
        android_autofill::bind_android_app_to_login(&conn, &vault_id, &vault_key, &id, &pkg, &cert)
            .ok()
    })()
    .unwrap_or(false);

    if ok {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

/// Removes a signature-verified native Android app `(packageName, sha256Cert)` binding from an
/// active login. Returns `JNI_TRUE` only when a matching binding was removed and persisted.
#[no_mangle]
#[allow(non_snake_case)]
pub extern "system" fn Java_com_zerovault_app_autofill_VaultBridge_nativeUnbindAndroidApp(
    mut env: JNIEnv,
    _class: JClass,
    item_id: JString,
    package_name: JString,
    sha256_cert: JString,
) -> jboolean {
    let ok = (|| -> Option<bool> {
        let id = read_jstring(&mut env, &item_id)?;
        let pkg = read_jstring(&mut env, &package_name)?;
        let cert = read_jstring(&mut env, &sha256_cert)?;
        let (vault_id, db_path, vault_key) = snapshot_session()?;
        let conn = db::open_connection(&db_path).ok()?;
        android_autofill::unbind_android_app_from_login(
            &conn, &vault_id, &vault_key, &id, &pkg, &cert,
        )
        .ok()
    })()
    .unwrap_or(false);

    if ok {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

/// Binds a validated HTTP(S) web origin to an active login for verified mobile browsers.
#[no_mangle]
#[allow(non_snake_case)]
pub extern "system" fn Java_com_zerovault_app_autofill_VaultBridge_nativeBindWebUrl(
    mut env: JNIEnv,
    _class: JClass,
    item_id: JString,
    web_origin: JString,
) -> jboolean {
    let ok = (|| -> Option<bool> {
        let id = read_jstring(&mut env, &item_id)?;
        let origin = read_jstring(&mut env, &web_origin)?;
        let (vault_id, db_path, vault_key) = snapshot_session()?;
        let conn = db::open_connection(&db_path).ok()?;
        android_autofill::bind_web_url_to_login(&conn, &vault_id, &vault_key, &id, &origin).ok()
    })()
    .unwrap_or(false);

    if ok {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

/// Managed handle for the native Android `BiometricUnlockPlugin`.
pub struct AndroidBiometricPlugin<R: Runtime>(pub PluginHandle<R>);

/// Registers `com.zerovault.app.biometric.BiometricUnlockPlugin` as a native Tauri v2 plugin
/// so Rust invokes it directly without exposing plugin ACLs or vault keys to the WebView.
pub fn init_android_biometric_plugin<R: Runtime>() -> TauriPlugin<R> {
    tauri::plugin::Builder::new("zerovault-biometric")
        .setup(|app, api| {
            let handle = api
                .register_android_plugin("com.zerovault.app.biometric", "BiometricUnlockPlugin")?;
            app.manage(AndroidBiometricPlugin(handle));
            Ok(())
        })
        .build()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginAvailabilityResponse {
    pub available: bool,
    pub reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginEnabledResponse {
    pub enabled: bool,
    pub vault_id: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PluginEnabledArgs {
    vault_id: Option<String>,
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct PluginEnableArgs {
    vault_id: String,
    vault_key_b64: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PluginOkResponse {
    #[allow(dead_code)]
    ok: bool,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct PluginUnlockResponse {
    pub vault_id: String,
    pub vault_key_b64: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PluginOpenedResponse {
    opened: bool,
}

#[derive(Serialize)]
struct PluginAllowScreenshotsArgs {
    allow: bool,
}

#[derive(Deserialize)]
struct PluginAllowScreenshotsResponse {
    allow: bool,
}

#[derive(Serialize)]
struct PluginSystemBarsArgs {
    light: bool,
}

#[derive(Deserialize)]
struct PluginSystemBarsResponse {
    light: bool,
}

fn plugin_error(err: impl std::fmt::Display) -> AppError {
    AppError::InvalidInput {
        message: err.to_string(),
    }
}

fn get_plugin_handle(app: &AppHandle) -> PluginHandle<Wry> {
    app.state::<AndroidBiometricPlugin<Wry>>().0.clone()
}

pub async fn biometric_is_available(app: &AppHandle) -> AppResult<PluginAvailabilityResponse> {
    let handle = get_plugin_handle(app);
    tauri::async_runtime::spawn_blocking(move || {
        handle
            .run_mobile_plugin("isAvailable", serde_json::json!({}))
            .map_err(plugin_error)
    })
    .await
    .map_err(|_| AppError::CryptoFailure)?
}

pub async fn biometric_is_enabled(
    app: &AppHandle,
    vault_id: Option<String>,
) -> AppResult<PluginEnabledResponse> {
    let handle = get_plugin_handle(app);
    tauri::async_runtime::spawn_blocking(move || {
        handle
            .run_mobile_plugin("isEnabled", PluginEnabledArgs { vault_id })
            .map_err(plugin_error)
    })
    .await
    .map_err(|_| AppError::CryptoFailure)?
}

pub async fn biometric_enable(
    app: &AppHandle,
    vault_id: String,
    mut vault_key_b64: Zeroizing<String>,
) -> AppResult<()> {
    let handle = get_plugin_handle(app);
    let args = PluginEnableArgs {
        vault_id,
        vault_key_b64: std::mem::take(&mut *vault_key_b64),
    };
    let _: PluginOkResponse = tauri::async_runtime::spawn_blocking(move || {
        handle
            .run_mobile_plugin("enable", args)
            .map_err(plugin_error)
    })
    .await
    .map_err(|_| AppError::CryptoFailure)??;
    Ok(())
}

pub async fn biometric_unlock(app: &AppHandle) -> AppResult<PluginUnlockResponse> {
    let handle = get_plugin_handle(app);
    tauri::async_runtime::spawn_blocking(move || {
        handle
            .run_mobile_plugin("unlock", serde_json::json!({}))
            .map_err(plugin_error)
    })
    .await
    .map_err(|_| AppError::CryptoFailure)?
}

pub async fn biometric_disable(app: &AppHandle) -> AppResult<()> {
    let handle = get_plugin_handle(app);
    let _: PluginOkResponse = tauri::async_runtime::spawn_blocking(move || {
        handle
            .run_mobile_plugin("disable", serde_json::json!({}))
            .map_err(plugin_error)
    })
    .await
    .map_err(|_| AppError::CryptoFailure)??;
    Ok(())
}

pub async fn open_autofill_settings(app: &AppHandle) -> AppResult<bool> {
    let handle = get_plugin_handle(app);
    let resp: PluginOpenedResponse = tauri::async_runtime::spawn_blocking(move || {
        handle
            .run_mobile_plugin("openAutofillSettings", serde_json::json!({}))
            .map_err(plugin_error)
    })
    .await
    .map_err(|_| AppError::CryptoFailure)??;
    Ok(resp.opened)
}

pub async fn get_allow_screenshots(app: &AppHandle) -> AppResult<bool> {
    let handle = get_plugin_handle(app);
    let resp: PluginAllowScreenshotsResponse = tauri::async_runtime::spawn_blocking(move || {
        handle
            .run_mobile_plugin("getAllowScreenshots", serde_json::json!({}))
            .map_err(plugin_error)
    })
    .await
    .map_err(|_| AppError::CryptoFailure)??;
    Ok(resp.allow)
}

pub async fn set_allow_screenshots(app: &AppHandle, allow: bool) -> AppResult<bool> {
    let handle = get_plugin_handle(app);
    let resp: PluginAllowScreenshotsResponse = tauri::async_runtime::spawn_blocking(move || {
        handle
            .run_mobile_plugin("setAllowScreenshots", PluginAllowScreenshotsArgs { allow })
            .map_err(plugin_error)
    })
    .await
    .map_err(|_| AppError::CryptoFailure)??;
    Ok(resp.allow)
}

pub async fn set_system_bars(app: &AppHandle, light: bool) -> AppResult<bool> {
    let handle = get_plugin_handle(app);
    let resp: PluginSystemBarsResponse = tauri::async_runtime::spawn_blocking(move || {
        handle
            .run_mobile_plugin("setSystemBars", PluginSystemBarsArgs { light })
            .map_err(plugin_error)
    })
    .await
    .map_err(|_| AppError::CryptoFailure)??;
    Ok(resp.light)
}
