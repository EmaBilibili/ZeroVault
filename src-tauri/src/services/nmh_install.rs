//! Browser Native Messaging Host manifest generator and installer.
//!
//! Writes `com.zerovault.nmh.json` into detected Chromium-family and Firefox
//! NativeMessagingHosts directories without needing elevated privileges.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use uuid::Uuid;

use crate::config::{DEFAULT_CHROMIUM_EXTENSION_ID, FIREFOX_EXTENSION_ID, NMH_HOST_NAME};
use crate::error::{AppError, AppResult};
use crate::models::BrowserInstallTarget;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BrowserFamily {
    Chromium,
    Firefox,
}

#[derive(Debug, Clone)]
struct BrowserSpec {
    name: &'static str,
    family: BrowserFamily,
    profile_root: PathBuf,
    manifest_dir: PathBuf,
}

fn manifest_file_name() -> String {
    format!("{NMH_HOST_NAME}.json")
}

/// Resolves the path to the companion `zerovault-nmh` binary.
///
/// Looks next to the current executable first; falls back to `/usr/bin/zerovault-nmh`
/// on Unix if not co-located.
pub fn resolve_nmh_binary_path() -> PathBuf {
    #[cfg(windows)]
    let bin_name = "zerovault-nmh.exe";
    #[cfg(not(windows))]
    let bin_name = "zerovault-nmh";

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join(bin_name);
            if candidate.exists() {
                return candidate;
            }
        }
    }

    #[cfg(unix)]
    {
        PathBuf::from("/usr/bin/zerovault-nmh")
    }
    #[cfg(windows)]
    {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                return dir.join(bin_name);
            }
        }
        PathBuf::from(bin_name)
    }
    #[cfg(not(any(unix, windows)))]
    {
        PathBuf::from(bin_name)
    }
}

fn browser_specs() -> Vec<BrowserSpec> {
    let mut specs = Vec::new();

    #[cfg(target_os = "linux")]
    if let Ok(home) = std::env::var("HOME") {
        let base = PathBuf::from(home);
        let config = base.join(".config");
        specs.push(BrowserSpec {
            name: "Google Chrome",
            family: BrowserFamily::Chromium,
            profile_root: config.join("google-chrome"),
            manifest_dir: config.join("google-chrome").join("NativeMessagingHosts"),
        });
        specs.push(BrowserSpec {
            name: "Chromium",
            family: BrowserFamily::Chromium,
            profile_root: config.join("chromium"),
            manifest_dir: config.join("chromium").join("NativeMessagingHosts"),
        });
        specs.push(BrowserSpec {
            name: "Brave",
            family: BrowserFamily::Chromium,
            profile_root: config.join("BraveSoftware").join("Brave-Browser"),
            manifest_dir: config
                .join("BraveSoftware")
                .join("Brave-Browser")
                .join("NativeMessagingHosts"),
        });
        specs.push(BrowserSpec {
            name: "Microsoft Edge",
            family: BrowserFamily::Chromium,
            profile_root: config.join("microsoft-edge"),
            manifest_dir: config.join("microsoft-edge").join("NativeMessagingHosts"),
        });
        specs.push(BrowserSpec {
            name: "Vivaldi",
            family: BrowserFamily::Chromium,
            profile_root: config.join("vivaldi"),
            manifest_dir: config.join("vivaldi").join("NativeMessagingHosts"),
        });
        specs.push(BrowserSpec {
            name: "Firefox",
            family: BrowserFamily::Firefox,
            profile_root: base.join(".mozilla"),
            manifest_dir: base.join(".mozilla").join("native-messaging-hosts"),
        });
    }

    #[cfg(target_os = "macos")]
    if let Ok(home) = std::env::var("HOME") {
        let app_support = PathBuf::from(home)
            .join("Library")
            .join("Application Support");
        specs.push(BrowserSpec {
            name: "Google Chrome",
            family: BrowserFamily::Chromium,
            profile_root: app_support.join("Google").join("Chrome"),
            manifest_dir: app_support
                .join("Google")
                .join("Chrome")
                .join("NativeMessagingHosts"),
        });
        specs.push(BrowserSpec {
            name: "Chromium",
            family: BrowserFamily::Chromium,
            profile_root: app_support.join("Chromium"),
            manifest_dir: app_support.join("Chromium").join("NativeMessagingHosts"),
        });
        specs.push(BrowserSpec {
            name: "Brave",
            family: BrowserFamily::Chromium,
            profile_root: app_support.join("BraveSoftware").join("Brave-Browser"),
            manifest_dir: app_support
                .join("BraveSoftware")
                .join("Brave-Browser")
                .join("NativeMessagingHosts"),
        });
        specs.push(BrowserSpec {
            name: "Microsoft Edge",
            family: BrowserFamily::Chromium,
            profile_root: app_support.join("Microsoft Edge"),
            manifest_dir: app_support
                .join("Microsoft Edge")
                .join("NativeMessagingHosts"),
        });
        specs.push(BrowserSpec {
            name: "Firefox",
            family: BrowserFamily::Firefox,
            profile_root: app_support.join("Mozilla"),
            manifest_dir: app_support.join("Mozilla").join("NativeMessagingHosts"),
        });
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let local_base = PathBuf::from(local);
            specs.push(BrowserSpec {
                name: "Google Chrome",
                family: BrowserFamily::Chromium,
                profile_root: local_base.join("Google").join("Chrome").join("User Data"),
                manifest_dir: local_base.join("ZeroVault").join("nmh").join("chrome"),
            });
            specs.push(BrowserSpec {
                name: "Chromium",
                family: BrowserFamily::Chromium,
                profile_root: local_base.join("Chromium").join("User Data"),
                manifest_dir: local_base.join("ZeroVault").join("nmh").join("chromium"),
            });
            specs.push(BrowserSpec {
                name: "Brave",
                family: BrowserFamily::Chromium,
                profile_root: local_base
                    .join("BraveSoftware")
                    .join("Brave-Browser")
                    .join("User Data"),
                manifest_dir: local_base.join("ZeroVault").join("nmh").join("brave"),
            });
            specs.push(BrowserSpec {
                name: "Microsoft Edge",
                family: BrowserFamily::Chromium,
                profile_root: local_base.join("Microsoft").join("Edge").join("User Data"),
                manifest_dir: local_base.join("ZeroVault").join("nmh").join("edge"),
            });
        }
        if let Ok(roaming) = std::env::var("APPDATA") {
            let roaming_base = PathBuf::from(roaming);
            specs.push(BrowserSpec {
                name: "Firefox",
                family: BrowserFamily::Firefox,
                profile_root: roaming_base.join("Mozilla").join("Firefox"),
                manifest_dir: roaming_base.join("Mozilla").join("NativeMessagingHosts"),
            });
        }
    }

    specs
}

/// Detects supported browsers on the current system and reports manifest installation status.
pub fn detect_browser_targets() -> Vec<BrowserInstallTarget> {
    let filename = manifest_file_name();
    browser_specs()
        .into_iter()
        .map(|spec| {
            let manifest_path = spec.manifest_dir.join(&filename);
            let installed = spec.profile_root.exists();
            let manifest_written = manifest_path.exists();
            BrowserInstallTarget {
                browser: spec.name.to_string(),
                installed,
                manifest_path: manifest_path.to_string_lossy().into_owned(),
                manifest_written,
            }
        })
        .collect()
}

/// Returns `true` if `raw` is a valid Chromium extension ID (`^[a-p]{32}$`).
pub fn is_valid_chromium_extension_id(raw: &str) -> bool {
    raw.len() == 32 && raw.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

/// Builds a Native Messaging Host manifest JSON for Chromium-family browsers.
pub fn build_chromium_manifest(binary_path: &Path, extension_ids: &[String]) -> Value {
    let mut origins: Vec<String> = vec![format!(
        "chrome-extension://{DEFAULT_CHROMIUM_EXTENSION_ID}/"
    )];
    for raw in extension_ids {
        let trimmed = raw.trim();
        if !is_valid_chromium_extension_id(trimmed) {
            continue;
        }
        let origin = format!("chrome-extension://{trimmed}/");
        if !origins.contains(&origin) {
            origins.push(origin);
        }
    }

    json!({
        "name": NMH_HOST_NAME,
        "description": "ZeroVault local native messaging host",
        "path": binary_path.to_string_lossy(),
        "type": "stdio",
        "allowed_origins": origins,
    })
}

/// Builds a Native Messaging Host manifest JSON for Mozilla Firefox.
pub fn build_firefox_manifest(binary_path: &Path) -> Value {
    json!({
        "name": NMH_HOST_NAME,
        "description": "ZeroVault local native messaging host",
        "path": binary_path.to_string_lossy(),
        "type": "stdio",
        "allowed_extensions": [FIREFOX_EXTENSION_ID],
    })
}

/// Atomically writes a JSON manifest file with restrictive permissions on Unix.
pub fn write_manifest_file(path: &Path, manifest: &Value) -> AppResult<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|_| AppError::IoError)?;

    let bytes = serde_json::to_vec_pretty(manifest).map_err(|_| AppError::SerializationError)?;
    let tmp_path = parent.join(format!(".{NMH_HOST_NAME}.{}.tmp", Uuid::new_v4()));

    let write_res = (|| -> AppResult<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|_| AppError::IoError)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = file.metadata() {
                let mut perms = meta.permissions();
                perms.set_mode(0o600);
                let _ = file.set_permissions(perms);
            }
        }

        file.write_all(&bytes).map_err(|_| AppError::IoError)?;
        file.sync_all().map_err(|_| AppError::IoError)?;
        drop(file);
        fs::rename(&tmp_path, path).map_err(|_| AppError::IoError)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    write_res
}

/// Installs `com.zerovault.nmh.json` manifests into every detected browser's
/// NativeMessagingHosts directory and returns the updated target list.
pub fn install_manifests(extra_chromium_ids: &[String]) -> AppResult<Vec<BrowserInstallTarget>> {
    let binary_path = resolve_nmh_binary_path();
    let chromium_manifest = build_chromium_manifest(&binary_path, extra_chromium_ids);
    let firefox_manifest = build_firefox_manifest(&binary_path);
    let filename = manifest_file_name();

    let mut targets = Vec::new();
    for spec in browser_specs() {
        let installed = spec.profile_root.exists();
        let manifest_path = spec.manifest_dir.join(&filename);
        let mut manifest_written = manifest_path.exists();

        if installed {
            let manifest = match spec.family {
                BrowserFamily::Chromium => &chromium_manifest,
                BrowserFamily::Firefox => &firefox_manifest,
            };
            write_manifest_file(&manifest_path, manifest)?;
            manifest_written = true;
        }

        targets.push(BrowserInstallTarget {
            browser: spec.name.to_string(),
            installed,
            manifest_path: manifest_path.to_string_lossy().into_owned(),
            manifest_written,
        });
    }

    Ok(targets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chromium_manifest_formats_and_deduplicates_origins() {
        let bin = Path::new("/usr/bin/zerovault-nmh");
        let default_origin = format!("chrome-extension://{DEFAULT_CHROMIUM_EXTENSION_ID}/");
        let valid_a = "abcdefghijklmnopabcdefghijklmnop";
        let valid_b = "ponmlkjihgfedcbaponmlkjihgfedcba";
        let ids = vec![
            DEFAULT_CHROMIUM_EXTENSION_ID.to_string(),
            valid_a.to_string(),
            format!("  {valid_a}  "),
            "".to_string(),
            "too-short".to_string(),
            "abcdefghijklmnop".to_string(),
            "ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP".to_string(),
            "abcdefghijklmnopabcdefghijklmnoq".to_string(),
            valid_b.to_string(),
        ];
        let manifest = build_chromium_manifest(bin, &ids);
        assert_eq!(
            manifest.get("name").and_then(Value::as_str),
            Some(NMH_HOST_NAME)
        );
        assert_eq!(manifest.get("type").and_then(Value::as_str), Some("stdio"));
        assert_eq!(
            manifest.get("path").and_then(Value::as_str),
            Some("/usr/bin/zerovault-nmh")
        );
        let origins = manifest
            .get("allowed_origins")
            .and_then(Value::as_array)
            .expect("allowed_origins");
        assert_eq!(origins.len(), 3);
        assert_eq!(origins[0].as_str(), Some(default_origin.as_str()));
        assert_eq!(
            origins[1].as_str(),
            Some(format!("chrome-extension://{valid_a}/").as_str())
        );
        assert_eq!(
            origins[2].as_str(),
            Some(format!("chrome-extension://{valid_b}/").as_str())
        );
        assert!(manifest.get("allowed_extensions").is_none());
    }

    #[test]
    fn chromium_manifest_always_includes_default_id_when_empty() {
        let bin = Path::new("/usr/bin/zerovault-nmh");
        let expected = format!("chrome-extension://{DEFAULT_CHROMIUM_EXTENSION_ID}/");
        let manifest = build_chromium_manifest(bin, &[]);
        let origins = manifest
            .get("allowed_origins")
            .and_then(Value::as_array)
            .expect("allowed_origins");
        assert_eq!(origins.len(), 1);
        assert_eq!(origins[0].as_str(), Some(expected.as_str()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_browser_specs_include_vivaldi() {
        if std::env::var_os("HOME").is_none() {
            return;
        }
        let specs = browser_specs();
        let vivaldi = specs.iter().find(|s| s.name == "Vivaldi");
        assert!(vivaldi.is_some());
        let vivaldi = vivaldi.unwrap();
        assert_eq!(vivaldi.family, BrowserFamily::Chromium);
        assert!(vivaldi.profile_root.ends_with(".config/vivaldi"));
        assert!(vivaldi
            .manifest_dir
            .ends_with(".config/vivaldi/NativeMessagingHosts"));
    }

    #[test]
    fn firefox_manifest_uses_allowed_extensions() {
        let bin = Path::new("/opt/zerovault/zerovault-nmh");
        let manifest = build_firefox_manifest(bin);
        assert_eq!(
            manifest.get("name").and_then(Value::as_str),
            Some(NMH_HOST_NAME)
        );
        assert_eq!(manifest.get("type").and_then(Value::as_str), Some("stdio"));
        assert_eq!(
            manifest.get("path").and_then(Value::as_str),
            Some("/opt/zerovault/zerovault-nmh")
        );
        let allowed = manifest
            .get("allowed_extensions")
            .and_then(Value::as_array)
            .expect("allowed_extensions");
        assert_eq!(allowed.len(), 1);
        assert_eq!(allowed[0].as_str(), Some(FIREFOX_EXTENSION_ID));
        assert!(manifest.get("allowed_origins").is_none());
    }

    #[test]
    fn write_manifest_file_writes_valid_json_in_temp_dir() {
        let temp_dir = std::env::temp_dir().join(format!("zv-nmh-install-{}", Uuid::new_v4()));
        let target = temp_dir
            .join("NativeMessagingHosts")
            .join("com.zerovault.nmh.json");
        let manifest = build_firefox_manifest(Path::new("/usr/bin/zerovault-nmh"));
        write_manifest_file(&target, &manifest).expect("write manifest");

        let raw = fs::read_to_string(&target).expect("read manifest");
        let parsed: Value = serde_json::from_str(&raw).expect("parse manifest");
        assert_eq!(parsed, manifest);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
