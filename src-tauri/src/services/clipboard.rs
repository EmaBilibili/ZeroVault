use std::time::Duration;

use subtle::ConstantTimeEq;
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_clipboard_manager::ClipboardExt;
use tokio::sync::oneshot;

use crate::error::{AppError, AppResult};
use crate::state::AppState;

/// Event emitted to the frontend whenever the clipboard is cleared by ZeroVault.
pub const CLIPBOARD_CLEARED_EVENT: &str = "clipboard-cleared";

/// Computes a BLAKE3 digest of a clipboard secret so plaintext is never retained in RAM.
pub fn hash_secret(value: &str) -> [u8; 32] {
    *blake3::hash(value.as_bytes()).as_bytes()
}

/// Returns `true` iff the current clipboard contents match `expected_hash` in constant time.
pub fn should_clear_clipboard(current: &str, expected_hash: &[u8; 32]) -> bool {
    let current_hash = hash_secret(current);
    bool::from(current_hash.ct_eq(expected_hash))
}

/// Copies a secret to the OS clipboard, records only its BLAKE3 hash, and schedules a
/// cancellable auto-clear task that clears the clipboard only if its contents still match.
///
/// On Android, delegates to `tauri-plugin-clipboard-manager`'s `write_secret`, which sets
/// `ClipDescription.EXTRA_IS_SENSITIVE` (Android 13+) / `android.content.extra.IS_SENSITIVE`
/// so secrets are hidden from clipboard previews and IME suggestion strips. Desktop keeps
/// the existing `write_text` path unchanged.
pub fn copy_secret_with_auto_clear(
    app: &AppHandle,
    state: &AppState,
    value: &str,
    timeout_secs: u64,
) -> AppResult<()> {
    #[cfg(target_os = "android")]
    let write_res = app.clipboard().write_secret(value.to_string());
    #[cfg(not(target_os = "android"))]
    let write_res = app.clipboard().write_text(value.to_string());
    write_res.map_err(|_| AppError::ClipboardError)?;

    let secret_hash = hash_secret(value);
    let (tx, rx) = oneshot::channel::<()>();
    let old_tx = {
        let mut cancel_guard = state
            .clipboard_cancel
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut hash_guard = state
            .last_clipboard_hash
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *hash_guard = Some(secret_hash);
        cancel_guard.replace(tx)
    };
    if let Some(sender) = old_tx {
        let _ = sender.send(());
    }

    let app_handle = app.clone();
    // Use `tauri::async_runtime::spawn` so this works reliably from both sync and async commands.
    tauri::async_runtime::spawn(async move {
        let timed_out = tokio::time::timeout(Duration::from_secs(timeout_secs), rx)
            .await
            .is_err();
        if !timed_out {
            return;
        }

        let state = app_handle.state::<AppState>();
        let still_expected = {
            let mut cancel_guard = state
                .clipboard_cancel
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut hash_guard = state
                .last_clipboard_hash
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            // `rx` was dropped when `timeout` completed, so `is_closed()` identifies this timer's sender.
            let is_current_timer = cancel_guard
                .as_ref()
                .is_some_and(|sender| sender.is_closed());
            if is_current_timer
                && hash_guard
                    .as_ref()
                    .is_some_and(|stored| bool::from(stored.ct_eq(&secret_hash)))
            {
                *cancel_guard = None;
                *hash_guard = None;
                true
            } else {
                false
            }
        };

        if still_expected {
            if let Ok(current) = app_handle.clipboard().read_text() {
                if should_clear_clipboard(&current, &secret_hash) {
                    let _ = app_handle.clipboard().clear();
                    let _ = app_handle.emit(CLIPBOARD_CLEARED_EVENT, ());
                }
            }
        }
    });

    Ok(())
}

/// Immediately cancels any pending auto-clear timer, clears the stored hash, clears the
/// OS clipboard, and notifies the frontend.
pub fn clear_clipboard_now(app: &AppHandle, state: &AppState) -> AppResult<()> {
    cancel_pending_timer(state);
    {
        let mut hash_guard = state
            .last_clipboard_hash
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *hash_guard = None;
    }
    app.clipboard()
        .clear()
        .map_err(|_| AppError::ClipboardError)?;
    let _ = app.emit(CLIPBOARD_CLEARED_EVENT, ());
    Ok(())
}

/// Cancels any pending timer, clears the stored hash, and clears the OS clipboard only if
/// it still contains the last secret copied by ZeroVault (intended for `lock_vault`).
pub fn clear_clipboard_if_matching(app: &AppHandle, state: &AppState) {
    cancel_pending_timer(state);
    let expected = {
        let mut hash_guard = state
            .last_clipboard_hash
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        hash_guard.take()
    };

    if let Some(expected_hash) = expected {
        if let Ok(current) = app.clipboard().read_text() {
            if should_clear_clipboard(&current, &expected_hash) {
                let _ = app.clipboard().clear();
                let _ = app.emit(CLIPBOARD_CLEARED_EVENT, ());
            }
        }
    }
}

fn cancel_pending_timer(state: &AppState) {
    let tx = {
        let mut cancel_guard = state
            .clipboard_cancel
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cancel_guard.take()
    };
    if let Some(sender) = tx {
        let _ = sender.send(());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_secret_is_deterministic_and_distinct() {
        let h1 = hash_secret("correct-horse-battery-staple");
        let h2 = hash_secret("correct-horse-battery-staple");
        let h3 = hash_secret("different-secret");

        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
    }

    #[test]
    fn should_clear_clipboard_matches_only_expected_secret() {
        let secret = "S3cr3t!P@ssword";
        let expected = hash_secret(secret);

        assert!(should_clear_clipboard(secret, &expected));
        assert!(!should_clear_clipboard(
            "user copied something else",
            &expected
        ));
        assert!(!should_clear_clipboard("S3cr3t!P@ssword ", &expected));
        assert!(!should_clear_clipboard("", &expected));
    }

    #[test]
    fn cancel_pending_timer_signals_receiver() {
        let state = AppState::new();
        let (tx, mut rx) = oneshot::channel::<()>();
        {
            let mut guard = state.clipboard_cancel.lock().expect("lock cancel");
            *guard = Some(tx);
        }

        cancel_pending_timer(&state);
        assert!(rx.try_recv().is_ok());
        assert!(state
            .clipboard_cancel
            .lock()
            .expect("lock cancel")
            .is_none());
    }
}
