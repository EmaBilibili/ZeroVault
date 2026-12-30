//! Cross-platform Auto-Type service with safe token validation and secret zeroization.

use std::time::Duration;

use zeroize::Zeroize;

use crate::config::{DEFAULT_AUTO_TYPE_SEQUENCE, MAX_AUTO_TYPE_DELAY_MS};
use crate::error::{AppError, AppResult};
use crate::models::{AutoTypeStatus, VaultItemPayload};

#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};

/// A single executable Auto-Type action.
///
/// Any `Text` buffer is automatically zeroized on drop and can also be cleared
/// explicitly via [`zeroize_steps`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoTypeStep {
    Text(String),
    Tab,
    Enter,
    Space,
    Clear,
    DelayMs(u64),
}

impl Drop for AutoTypeStep {
    fn drop(&mut self) {
        if let Self::Text(s) = self {
            s.zeroize();
        }
    }
}

/// Immediately zeroizes every `Text` buffer inside `steps`.
pub fn zeroize_steps(steps: &mut [AutoTypeStep]) {
    for step in steps {
        if let AutoTypeStep::Text(s) = step {
            s.zeroize();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SequencePart {
    Literal(String),
    Username,
    Password,
    Totp,
    Title,
    Url,
    Tab,
    Enter,
    Space,
    Clear,
    DelayMs(u64),
}

impl SequencePart {
    fn canonical_token(&self) -> Option<String> {
        match self {
            Self::Literal(_) => None,
            Self::Username => Some("{USERNAME}".to_string()),
            Self::Password => Some("{PASSWORD}".to_string()),
            Self::Totp => Some("{TOTP}".to_string()),
            Self::Title => Some("{TITLE}".to_string()),
            Self::Url => Some("{URL}".to_string()),
            Self::Tab => Some("{TAB}".to_string()),
            Self::Enter => Some("{ENTER}".to_string()),
            Self::Space => Some("{SPACE}".to_string()),
            Self::Clear => Some("{CLEAR}".to_string()),
            Self::DelayMs(ms) => Some(format!("{{DELAY {ms}}}")),
        }
    }
}

fn parse_token_name(token: &str) -> AppResult<SequencePart> {
    if token.contains('{') {
        return Err(AppError::InvalidInput {
            message: "Invalid Auto-Type token syntax".to_string(),
        });
    }

    match token {
        "USERNAME" => Ok(SequencePart::Username),
        "PASSWORD" => Ok(SequencePart::Password),
        "TOTP" => Ok(SequencePart::Totp),
        "TITLE" => Ok(SequencePart::Title),
        "URL" => Ok(SequencePart::Url),
        "TAB" => Ok(SequencePart::Tab),
        "ENTER" => Ok(SequencePart::Enter),
        "SPACE" => Ok(SequencePart::Space),
        "CLEAR" => Ok(SequencePart::Clear),
        _ => {
            if let Some(rest) = token.strip_prefix("DELAY ") {
                let raw_ms = rest.trim();
                let ms = raw_ms.parse::<u64>().map_err(|_| AppError::InvalidInput {
                    message: "Invalid Auto-Type DELAY duration; expected non-negative integer milliseconds".to_string(),
                })?;
                Ok(SequencePart::DelayMs(ms.min(MAX_AUTO_TYPE_DELAY_MS)))
            } else {
                Err(AppError::InvalidInput {
                    message: "Unknown Auto-Type token; allowed tokens are USERNAME, PASSWORD, TOTP, TITLE, URL, TAB, ENTER, SPACE, CLEAR, DELAY <ms>".to_string(),
                })
            }
        }
    }
}

fn tokenize_sequence(sequence: &str) -> AppResult<Vec<SequencePart>> {
    let effective = if sequence.trim().is_empty() {
        DEFAULT_AUTO_TYPE_SEQUENCE
    } else {
        sequence
    };

    let mut parts = Vec::new();
    let mut rest = effective;

    while let Some(open_idx) = rest.find('{') {
        if open_idx > 0 {
            parts.push(SequencePart::Literal(rest[..open_idx].to_string()));
        }

        let after_open = &rest[open_idx + 1..];
        let close_idx = after_open.find('}').ok_or_else(|| AppError::InvalidInput {
            message: "Invalid Auto-Type sequence: unclosed '{'".to_string(),
        })?;

        let token = &after_open[..close_idx];
        parts.push(parse_token_name(token)?);
        rest = &after_open[close_idx + 1..];
    }

    if !rest.is_empty() {
        parts.push(SequencePart::Literal(rest.to_string()));
    }

    Ok(parts)
}

/// Validates an Auto-Type sequence and returns the ordered list of recognized tokens.
///
/// An empty or whitespace-only sequence falls back to [`DEFAULT_AUTO_TYPE_SEQUENCE`].
/// Rejects unknown `{...}` tokens or unclosed `{` braces.
pub fn validate_sequence(sequence: &str) -> AppResult<Vec<String>> {
    let parts = tokenize_sequence(sequence)?;
    Ok(parts
        .into_iter()
        .filter_map(|part| part.canonical_token())
        .collect())
}

/// Parses an Auto-Type sequence and resolves placeholders against `item` and an optional TOTP code.
pub fn parse_sequence(
    sequence: &str,
    item: &VaultItemPayload,
    totp_code: Option<&str>,
) -> AppResult<Vec<AutoTypeStep>> {
    let parts = tokenize_sequence(sequence)?;
    let mut steps = Vec::with_capacity(parts.len());

    for part in parts {
        match part {
            SequencePart::Literal(text) => {
                if !text.is_empty() {
                    steps.push(AutoTypeStep::Text(text));
                }
            }
            SequencePart::Username => {
                if let Some(username) = item.username.as_deref() {
                    if !username.is_empty() {
                        steps.push(AutoTypeStep::Text(username.to_string()));
                    }
                }
            }
            SequencePart::Password => {
                if let Some(password) = item.password.as_deref() {
                    if !password.is_empty() {
                        steps.push(AutoTypeStep::Text(password.to_string()));
                    }
                }
            }
            SequencePart::Totp => {
                let code =
                    totp_code
                        .filter(|c| !c.is_empty())
                        .ok_or_else(|| AppError::InvalidInput {
                            message:
                                "Auto-Type sequence requires {TOTP}, but no TOTP code is available"
                                    .to_string(),
                        })?;
                steps.push(AutoTypeStep::Text(code.to_string()));
            }
            SequencePart::Title => {
                if !item.title.is_empty() {
                    steps.push(AutoTypeStep::Text(item.title.clone()));
                }
            }
            SequencePart::Url => {
                if let Some(url) = item.urls.as_deref().and_then(|urls| urls.first()) {
                    if !url.is_empty() {
                        steps.push(AutoTypeStep::Text(url.clone()));
                    }
                }
            }
            SequencePart::Tab => steps.push(AutoTypeStep::Tab),
            SequencePart::Enter => steps.push(AutoTypeStep::Enter),
            SequencePart::Space => steps.push(AutoTypeStep::Space),
            SequencePart::Clear => steps.push(AutoTypeStep::Clear),
            SequencePart::DelayMs(ms) => {
                steps.push(AutoTypeStep::DelayMs(ms.min(MAX_AUTO_TYPE_DELAY_MS)));
            }
        }
    }

    Ok(steps)
}

#[cfg(any(target_os = "linux", test))]
fn map_distro_token(token: &str) -> Option<&'static str> {
    let lower = token.trim().to_ascii_lowercase();
    match lower.as_str() {
        "arch" | "cachyos" | "manjaro" | "endeavouros" => Some("arch"),
        "debian" | "ubuntu" | "linuxmint" | "pop" => Some("debian"),
        "fedora" | "rhel" | "centos" | "nobara" => Some("fedora"),
        "opensuse" | "suse" => Some("suse"),
        "alpine" => Some("alpine"),
        other if other.starts_with("opensuse-") => Some("suse"),
        _ => None,
    }
}

#[cfg(any(target_os = "linux", test))]
fn strip_os_release_value(raw: &str) -> &str {
    raw.trim().trim_matches('"').trim_matches('\'')
}

/// Parses `/etc/os-release` content and returns the normalized Linux distribution family.
#[cfg(any(target_os = "linux", test))]
pub fn detect_distro_family_from_os_release(content: &str) -> Option<&'static str> {
    let mut id_value: Option<&str> = None;
    let mut id_like_value: Option<&str> = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("ID=") {
            id_value = Some(strip_os_release_value(rest));
        } else if let Some(rest) = trimmed.strip_prefix("ID_LIKE=") {
            id_like_value = Some(strip_os_release_value(rest));
        }
    }

    if let Some(id) = id_value {
        if let Some(family) = map_distro_token(id) {
            return Some(family);
        }
    }

    if let Some(id_like) = id_like_value {
        for token in id_like.split_whitespace() {
            if let Some(family) = map_distro_token(token) {
                return Some(family);
            }
        }
    }

    None
}

/// Builds the non-interactive `(package_manager, args)` plan to install Linux Auto-Type
/// dependencies for the given `distro_family` and `session_type`.
#[cfg(any(target_os = "linux", test))]
pub fn build_linux_install_plan(
    distro_family: &str,
    session_type: &str,
) -> Option<(String, Vec<String>)> {
    let packages: &[&str] = match session_type {
        "x11" => &["xdotool"],
        _ => &["ydotool", "wtype"],
    };

    let (bin, base_args): (&str, &[&str]) = match distro_family {
        "arch" => ("pacman", &["-S", "--needed", "--noconfirm"]),
        "debian" => ("apt-get", &["install", "-y"]),
        "fedora" => ("dnf", &["install", "-y"]),
        "suse" => ("zypper", &["install", "-y"]),
        "alpine" => ("apk", &["add"]),
        _ => return None,
    };

    let mut args: Vec<String> = base_args.iter().map(|s| (*s).to_string()).collect();
    args.extend(packages.iter().map(|s| (*s).to_string()));
    Some((bin.to_string(), args))
}

#[cfg(any(target_os = "linux", test))]
fn format_human_install_command(pkg_mgr: &str, args: &[String]) -> String {
    let mut parts = vec!["sudo", pkg_mgr];
    for arg in args {
        if arg != "--noconfirm" && arg != "-y" {
            parts.push(arg.as_str());
        }
    }
    parts.join(" ")
}

#[cfg(any(target_os = "linux", test))]
fn detect_linux_status_with_install(
    session_type: &str,
    has_ydotool: bool,
    has_wtype: bool,
    has_xdotool: bool,
    distro_family: Option<&str>,
    has_installer: bool,
) -> AutoTypeStatus {
    let (available, backend, normalized_session, warning) = match session_type {
        "wayland" => {
            if has_ydotool {
                (true, "ydotool", "wayland", None)
            } else if has_wtype {
                (true, "wtype", "wayland", None)
            } else {
                (
                    false,
                    "none",
                    "wayland",
                    Some(
                        "Auto-Type no está disponible en Wayland porque no se encontró 'ydotool' ni 'wtype' en PATH. Instala 'ydotool' o 'wtype', o usa la copia en 1 clic."
                            .to_string(),
                    ),
                )
            }
        }
        "x11" => {
            if has_xdotool {
                (true, "xdotool", "x11", None)
            } else if has_ydotool {
                (true, "ydotool", "x11", None)
            } else {
                (
                    false,
                    "none",
                    "x11",
                    Some(
                        "Auto-Type no está disponible en X11 porque no se encontró 'xdotool' ni 'ydotool' en PATH. Instala 'xdotool' o usa la copia en 1 clic."
                            .to_string(),
                    ),
                )
            }
        }
        _ => {
            if has_ydotool {
                (true, "ydotool", "unknown", None)
            } else if has_wtype {
                (true, "wtype", "unknown", None)
            } else if has_xdotool {
                (true, "xdotool", "unknown", None)
            } else {
                (
                    false,
                    "none",
                    "unknown",
                    Some(
                        "No se detectó un backend de Auto-Type ('ydotool', 'wtype' o 'xdotool'). Instala uno o usa la copia en 1 clic."
                            .to_string(),
                    ),
                )
            }
        }
    };

    let install_plan = if !available {
        distro_family.and_then(|family| build_linux_install_plan(family, normalized_session))
    } else {
        None
    };

    let install_command = install_plan
        .as_ref()
        .map(|(pkg_mgr, args)| format_human_install_command(pkg_mgr, args));
    let can_auto_install = !available && install_plan.is_some() && has_installer;

    AutoTypeStatus {
        available,
        backend: backend.to_string(),
        session_type: normalized_session.to_string(),
        warning,
        can_auto_install,
        install_command,
        distro_family: distro_family.map(ToOwned::to_owned),
    }
}

#[cfg(test)]
fn detect_linux_status(
    session_type: &str,
    has_ydotool: bool,
    has_wtype: bool,
    has_xdotool: bool,
) -> AutoTypeStatus {
    detect_linux_status_with_install(
        session_type,
        has_ydotool,
        has_wtype,
        has_xdotool,
        None,
        false,
    )
}

#[cfg(target_os = "linux")]
const SUPPORTED_TERMINALS: &[&str] = &["konsole", "alacritty", "gnome-terminal", "kitty", "xterm"];

#[cfg(target_os = "linux")]
fn first_available_terminal() -> Option<&'static str> {
    SUPPORTED_TERMINALS
        .iter()
        .copied()
        .find(|term| command_exists(term))
}

#[cfg(target_os = "linux")]
fn detect_host_distro_family() -> Option<&'static str> {
    let content = std::fs::read_to_string("/etc/os-release").ok()?;
    detect_distro_family_from_os_release(&content)
}

#[cfg(target_os = "linux")]
fn command_exists(name: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;

    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };

    std::env::split_paths(&path_var).any(|dir| {
        let candidate = dir.join(name);
        candidate
            .metadata()
            .is_ok_and(|meta| meta.is_file() && (meta.permissions().mode() & 0o111 != 0))
    })
}

#[cfg(target_os = "linux")]
fn detect_linux_session_type() -> &'static str {
    if let Ok(xdg) = std::env::var("XDG_SESSION_TYPE") {
        let normalized = xdg.trim().to_ascii_lowercase();
        if normalized == "wayland" {
            return "wayland";
        }
        if normalized == "x11" {
            return "x11";
        }
    }

    if std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty()) {
        return "wayland";
    }
    if std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty()) {
        return "x11";
    }

    "unknown"
}

/// Detects platform Auto-Type availability, active session type, and backend.
pub fn detect_autotype_status() -> AutoTypeStatus {
    #[cfg(target_os = "windows")]
    {
        AutoTypeStatus {
            available: true,
            backend: "enigo-sendinput".to_string(),
            session_type: "windows".to_string(),
            warning: None,
            can_auto_install: false,
            install_command: None,
            distro_family: None,
        }
    }

    #[cfg(target_os = "linux")]
    {
        let session = detect_linux_session_type();
        let distro_family = detect_host_distro_family();
        let has_installer = command_exists("pkexec") || first_available_terminal().is_some();
        detect_linux_status_with_install(
            session,
            command_exists("ydotool"),
            command_exists("wtype"),
            command_exists("xdotool"),
            distro_family,
            has_installer,
        )
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        AutoTypeStatus {
            available: false,
            backend: "none".to_string(),
            session_type: std::env::consts::OS.to_string(),
            warning: Some(
                "Auto-Type no está soportado en esta plataforma. Usa la copia en 1 clic."
                    .to_string(),
            ),
            can_auto_install: false,
            install_command: None,
            distro_family: None,
        }
    }
}

/// Installs platform Auto-Type dependencies (on Linux via `pkexec` or a fallback terminal)
/// and returns the refreshed [`AutoTypeStatus`].
pub fn install_autotype_deps() -> AppResult<AutoTypeStatus> {
    #[cfg(target_os = "linux")]
    {
        let current = detect_autotype_status();
        if current.available {
            return Ok(current);
        }

        let session = detect_linux_session_type();
        let distro = detect_host_distro_family().ok_or_else(|| AppError::AutoTypeUnavailable {
            message: "No se pudo detectar una distribución Linux soportada para la instalación automática"
                .to_string(),
        })?;
        let (pkg_mgr, args) = build_linux_install_plan(distro, session).ok_or_else(|| {
            AppError::AutoTypeUnavailable {
                message: "No existe un plan de instalación automática para esta distribución"
                    .to_string(),
            }
        })?;

        let status = if command_exists("pkexec") {
            Command::new("pkexec")
                .arg(&pkg_mgr)
                .args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_err(|_| AppError::AutoTypeFailed {
                    message: "No se pudo ejecutar 'pkexec' para instalar las dependencias"
                        .to_string(),
                })?
        } else if let Some(terminal) = first_available_terminal() {
            let human_cmd = format_human_install_command(&pkg_mgr, &args);
            let shell_cmd =
                format!("{human_cmd}; printf '\\nPresiona Enter para cerrar... '; read -r _");
            let mut cmd = Command::new(terminal);
            match terminal {
                "gnome-terminal" => {
                    cmd.args(["--", "sh", "-c", &shell_cmd]);
                }
                "kitty" => {
                    cmd.args(["sh", "-c", &shell_cmd]);
                }
                _ => {
                    cmd.args(["-e", "sh", "-c", &shell_cmd]);
                }
            }
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_err(|_| AppError::AutoTypeFailed {
                    message: format!("No se pudo abrir la terminal '{terminal}'"),
                })?
        } else {
            return Err(AppError::AutoTypeUnavailable {
                message: "No se encontró 'pkexec' ni una terminal compatible".to_string(),
            });
        };

        if !status.success() {
            return Err(AppError::AutoTypeFailed {
                message: match status.code() {
                    Some(code) => format!("La instalación finalizó con código {code}"),
                    None => "La instalación fue cancelada o interrumpida".to_string(),
                },
            });
        }

        if session == "wayland" && command_exists("systemctl") && command_exists("ydotool") {
            let _ = Command::new("systemctl")
                .args(["--user", "enable", "--now", "ydotool"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }

        Ok(detect_autotype_status())
    }

    #[cfg(not(target_os = "linux"))]
    {
        Ok(detect_autotype_status())
    }
}

/// Executes a sequence of Auto-Type steps using the native OS backend.
///
/// Always zeroizes all `Text` buffers in `steps` before returning, whether
/// execution succeeds or fails. Error messages never include typed secrets.
pub fn execute_steps(steps: &mut [AutoTypeStep]) -> AppResult<()> {
    let result = execute_steps_inner(steps);
    zeroize_steps(steps);
    result
}

#[cfg(target_os = "windows")]
fn execute_steps_inner(steps: &[AutoTypeStep]) -> AppResult<()> {
    use enigo::{Direction, Enigo, Key, Keyboard, Settings};

    let mut enigo = Enigo::new(&Settings::default()).map_err(|_| AppError::AutoTypeFailed {
        message: "Failed to initialize Windows SendInput backend".to_string(),
    })?;

    for step in steps {
        match step {
            AutoTypeStep::Text(text) => {
                enigo.text(text).map_err(|_| AppError::AutoTypeFailed {
                    message: "Failed to inject text via SendInput".to_string(),
                })?;
            }
            AutoTypeStep::Tab => {
                enigo
                    .key(Key::Tab, Direction::Click)
                    .map_err(|_| AppError::AutoTypeFailed {
                        message: "Failed to send Tab key".to_string(),
                    })?;
            }
            AutoTypeStep::Enter => {
                enigo
                    .key(Key::Return, Direction::Click)
                    .map_err(|_| AppError::AutoTypeFailed {
                        message: "Failed to send Enter key".to_string(),
                    })?;
            }
            AutoTypeStep::Space => {
                enigo
                    .key(Key::Space, Direction::Click)
                    .map_err(|_| AppError::AutoTypeFailed {
                        message: "Failed to send Space key".to_string(),
                    })?;
            }
            AutoTypeStep::Clear => {
                enigo.key(Key::Control, Direction::Press).map_err(|_| {
                    AppError::AutoTypeFailed {
                        message: "Failed to press Control key".to_string(),
                    }
                })?;
                let select_res = enigo.key(Key::Unicode('a'), Direction::Click);
                let release_res = enigo.key(Key::Control, Direction::Release);
                select_res.map_err(|_| AppError::AutoTypeFailed {
                    message: "Failed to send select-all shortcut".to_string(),
                })?;
                release_res.map_err(|_| AppError::AutoTypeFailed {
                    message: "Failed to release Control key".to_string(),
                })?;
                enigo.key(Key::Backspace, Direction::Click).map_err(|_| {
                    AppError::AutoTypeFailed {
                        message: "Failed to send Backspace key".to_string(),
                    }
                })?;
            }
            AutoTypeStep::DelayMs(ms) => {
                std::thread::sleep(Duration::from_millis((*ms).min(MAX_AUTO_TYPE_DELAY_MS)));
            }
        }
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn run_backend_cmd(backend: &str, args: &[&str]) -> AppResult<()> {
    let output = Command::new(backend)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| AppError::AutoTypeFailed {
            message: format!("Failed to invoke '{backend}'"),
        })?;

    if !output.status.success() {
        return Err(AppError::AutoTypeFailed {
            message: match output.status.code() {
                Some(code) => format!("Backend '{backend}' exited with status {code}"),
                None => format!("Backend '{backend}' was terminated by signal"),
            },
        });
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn run_backend_cmd_with_stdin(backend: &str, args: &[&str], input: &str) -> AppResult<()> {
    use std::io::Write;

    let mut child = Command::new(backend)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| AppError::AutoTypeFailed {
            message: format!("Failed to invoke '{backend}'"),
        })?;

    let write_res = if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input.as_bytes())
    } else {
        Ok(())
    };
    let status = child.wait().map_err(|_| AppError::AutoTypeFailed {
        message: format!("Failed to wait for '{backend}'"),
    })?;
    if write_res.is_err() {
        return Err(AppError::AutoTypeFailed {
            message: format!("Failed to pipe text to '{backend}'"),
        });
    }
    if !status.success() {
        return Err(AppError::AutoTypeFailed {
            message: match status.code() {
                Some(code) => format!("Backend '{backend}' exited with status {code}"),
                None => format!("Backend '{backend}' was terminated by signal"),
            },
        });
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn execute_steps_inner(steps: &[AutoTypeStep]) -> AppResult<()> {
    let status = detect_autotype_status();
    if !status.available {
        return Err(AppError::AutoTypeUnavailable {
            message: status
                .warning
                .unwrap_or_else(|| "No Auto-Type backend is available".to_string()),
        });
    }

    let backend = status.backend.as_str();
    for step in steps {
        match step {
            AutoTypeStep::Text(text) => match backend {
                // Pipe secrets over stdin so they are never exposed in /proc/<pid>/cmdline.
                "ydotool" => run_backend_cmd_with_stdin(
                    "ydotool",
                    &["type", "--key-delay", "10", "--file", "-"],
                    text,
                )?,
                // wtype does not uniformly support a `--file -` stdin flag across releases;
                // retain argv invocation without shell to preserve KDE Wayland compatibility.
                "wtype" => run_backend_cmd("wtype", &["--", text])?,
                "xdotool" => run_backend_cmd_with_stdin(
                    "xdotool",
                    &["type", "--clearmodifiers", "--delay", "10", "--file", "-"],
                    text,
                )?,
                _ => {
                    return Err(AppError::AutoTypeUnavailable {
                        message: "No Auto-Type backend is available".to_string(),
                    });
                }
            },
            AutoTypeStep::Tab => match backend {
                // Linux evdev KEY_TAB = 15
                "ydotool" => run_backend_cmd("ydotool", &["key", "15:1", "15:0"])?,
                "wtype" => run_backend_cmd("wtype", &["-k", "Tab"])?,
                "xdotool" => run_backend_cmd("xdotool", &["key", "--clearmodifiers", "Tab"])?,
                _ => {
                    return Err(AppError::AutoTypeUnavailable {
                        message: "No Auto-Type backend is available".to_string(),
                    });
                }
            },
            AutoTypeStep::Enter => match backend {
                // Linux evdev KEY_ENTER = 28
                "ydotool" => run_backend_cmd("ydotool", &["key", "28:1", "28:0"])?,
                "wtype" => run_backend_cmd("wtype", &["-k", "Return"])?,
                "xdotool" => run_backend_cmd("xdotool", &["key", "--clearmodifiers", "Return"])?,
                _ => {
                    return Err(AppError::AutoTypeUnavailable {
                        message: "No Auto-Type backend is available".to_string(),
                    });
                }
            },
            AutoTypeStep::Space => match backend {
                // Linux evdev KEY_SPACE = 57
                "ydotool" => run_backend_cmd("ydotool", &["key", "57:1", "57:0"])?,
                "wtype" => run_backend_cmd("wtype", &["-k", "space"])?,
                "xdotool" => run_backend_cmd("xdotool", &["key", "--clearmodifiers", "space"])?,
                _ => {
                    return Err(AppError::AutoTypeUnavailable {
                        message: "No Auto-Type backend is available".to_string(),
                    });
                }
            },
            AutoTypeStep::Clear => match backend {
                // Linux evdev KEY_LEFTCTRL = 29, KEY_A = 30, KEY_BACKSPACE = 14
                "ydotool" => run_backend_cmd(
                    "ydotool",
                    &["key", "29:1", "30:1", "30:0", "29:0", "14:1", "14:0"],
                )?,
                "wtype" => run_backend_cmd(
                    "wtype",
                    &[
                        "-M",
                        "ctrl",
                        "-P",
                        "a",
                        "-p",
                        "a",
                        "-m",
                        "ctrl",
                        "-k",
                        "BackSpace",
                    ],
                )?,
                "xdotool" => run_backend_cmd(
                    "xdotool",
                    &["key", "--clearmodifiers", "ctrl+a", "BackSpace"],
                )?,
                _ => {
                    return Err(AppError::AutoTypeUnavailable {
                        message: "No Auto-Type backend is available".to_string(),
                    });
                }
            },
            AutoTypeStep::DelayMs(ms) => {
                std::thread::sleep(Duration::from_millis((*ms).min(MAX_AUTO_TYPE_DELAY_MS)));
            }
        }
    }

    Ok(())
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn execute_steps_inner(_steps: &[AutoTypeStep]) -> AppResult<()> {
    Err(AppError::AutoTypeUnavailable {
        message: "Auto-Type is not supported on this platform".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ItemKind;

    fn sample_item() -> VaultItemPayload {
        VaultItemPayload {
            kind: ItemKind::Login,
            title: "Example Corp".to_string(),
            username: Some("alice@example.com".to_string()),
            password: Some("s3cr3t!-pass".to_string()),
            urls: Some(vec![
                "https://login.example.com".to_string(),
                "https://backup.example.com".to_string(),
            ]),
            ..Default::default()
        }
    }

    #[test]
    fn validate_sequence_returns_ordered_tokens() {
        let tokens = validate_sequence("{CLEAR}{USERNAME}{TAB}{PASSWORD}{DELAY 250}{ENTER}")
            .expect("valid sequence");
        assert_eq!(
            tokens,
            vec![
                "{CLEAR}",
                "{USERNAME}",
                "{TAB}",
                "{PASSWORD}",
                "{DELAY 250}",
                "{ENTER}"
            ]
        );
    }

    #[test]
    fn validate_sequence_empty_falls_back_to_default() {
        let tokens = validate_sequence("   ").expect("empty falls back to default");
        assert_eq!(tokens, vec!["{USERNAME}", "{TAB}", "{PASSWORD}", "{ENTER}"]);
    }

    #[test]
    fn validate_sequence_clamps_delay_and_accepts_all_tokens() {
        let tokens = validate_sequence("prefix-{TITLE}{SPACE}{URL}{TAB}{TOTP}{DELAY 99999}-suffix")
            .expect("valid sequence");
        assert_eq!(
            tokens,
            vec![
                "{TITLE}",
                "{SPACE}",
                "{URL}",
                "{TAB}",
                "{TOTP}",
                "{DELAY 5000}",
            ]
        );
    }

    #[test]
    fn validate_sequence_rejects_unknown_and_unclosed_tokens() {
        assert!(matches!(
            validate_sequence("{USERNAME}{UNKNOWN}"),
            Err(AppError::InvalidInput { .. })
        ));
        assert!(matches!(
            validate_sequence("{USERNAME}{PASSWORD"),
            Err(AppError::InvalidInput { .. })
        ));
        assert!(matches!(
            validate_sequence("{DELAY abc}"),
            Err(AppError::InvalidInput { .. })
        ));
        assert!(matches!(
            validate_sequence("{DELAY -5}"),
            Err(AppError::InvalidInput { .. })
        ));
        assert!(matches!(
            validate_sequence("{}"),
            Err(AppError::InvalidInput { .. })
        ));
        assert!(matches!(
            validate_sequence("{USER{NAME}}"),
            Err(AppError::InvalidInput { .. })
        ));
    }

    #[test]
    fn parse_sequence_substitutes_placeholders_and_literals() {
        let item = sample_item();
        let steps = parse_sequence(
            "user={USERNAME}{TAB}{PASSWORD}{TAB}{TOTP}{DELAY 8000}{ENTER}",
            &item,
            Some("123456"),
        )
        .expect("parse sequence");

        assert_eq!(
            steps,
            vec![
                AutoTypeStep::Text("user=".to_string()),
                AutoTypeStep::Text("alice@example.com".to_string()),
                AutoTypeStep::Tab,
                AutoTypeStep::Text("s3cr3t!-pass".to_string()),
                AutoTypeStep::Tab,
                AutoTypeStep::Text("123456".to_string()),
                AutoTypeStep::DelayMs(MAX_AUTO_TYPE_DELAY_MS),
                AutoTypeStep::Enter,
            ]
        );
    }

    #[test]
    fn parse_sequence_resolves_title_and_first_url_and_requires_totp() {
        let item = sample_item();
        let steps =
            parse_sequence("{TITLE}{SPACE}{URL}{CLEAR}", &item, None).expect("parse title and url");
        assert_eq!(
            steps,
            vec![
                AutoTypeStep::Text("Example Corp".to_string()),
                AutoTypeStep::Space,
                AutoTypeStep::Text("https://login.example.com".to_string()),
                AutoTypeStep::Clear,
            ]
        );

        let err = parse_sequence("{USERNAME}{TAB}{TOTP}", &item, None)
            .expect_err("missing totp must fail");
        assert!(matches!(err, AppError::InvalidInput { .. }));
    }

    #[test]
    fn zeroize_steps_clears_text_buffers() {
        let mut steps = vec![
            AutoTypeStep::Text("super-secret-password".to_string()),
            AutoTypeStep::Tab,
            AutoTypeStep::Text("654321".to_string()),
            AutoTypeStep::Enter,
        ];
        zeroize_steps(&mut steps);

        assert_eq!(steps[0], AutoTypeStep::Text(String::new()));
        assert_eq!(steps[1], AutoTypeStep::Tab);
        assert_eq!(steps[2], AutoTypeStep::Text(String::new()));
        assert_eq!(steps[3], AutoTypeStep::Enter);
    }

    #[test]
    fn detect_linux_status_covers_wayland_and_x11() {
        let wayland_missing = detect_linux_status("wayland", false, false, true);
        assert!(!wayland_missing.available);
        assert_eq!(wayland_missing.backend, "none");
        assert_eq!(wayland_missing.session_type, "wayland");
        let warning = wayland_missing.warning.expect("warning expected");
        assert!(warning.contains("ydotool"));
        assert!(warning.contains("wtype"));

        let wayland_wtype = detect_linux_status("wayland", false, true, false);
        assert!(wayland_wtype.available);
        assert_eq!(wayland_wtype.backend, "wtype");
        assert!(wayland_wtype.warning.is_none());

        let wayland_ydotool = detect_linux_status("wayland", true, true, true);
        assert!(wayland_ydotool.available);
        assert_eq!(wayland_ydotool.backend, "ydotool");

        let x11_xdotool = detect_linux_status("x11", true, false, true);
        assert!(x11_xdotool.available);
        assert_eq!(x11_xdotool.backend, "xdotool");

        let x11_missing = detect_linux_status("x11", false, true, false);
        assert!(!x11_missing.available);
        assert_eq!(x11_missing.backend, "none");
    }

    #[test]
    fn detect_autotype_status_returns_valid_session_type() {
        let status = detect_autotype_status();
        assert!(!status.backend.is_empty());
        assert!(!status.session_type.is_empty());
        if !status.available {
            assert!(status.warning.is_some());
        }
    }

    #[test]
    fn detect_distro_family_maps_id_and_id_like() {
        assert_eq!(
            detect_distro_family_from_os_release("NAME=\"Arch Linux\"\nID=arch\n"),
            Some("arch")
        );
        assert_eq!(
            detect_distro_family_from_os_release("ID=cachyos\nID_LIKE=arch\n"),
            Some("arch")
        );
        assert_eq!(
            detect_distro_family_from_os_release("ID=manjaro\nID_LIKE=arch\n"),
            Some("arch")
        );
        assert_eq!(
            detect_distro_family_from_os_release("ID=endeavouros\n"),
            Some("arch")
        );
        assert_eq!(
            detect_distro_family_from_os_release("ID=ubuntu\nID_LIKE=debian\n"),
            Some("debian")
        );
        assert_eq!(
            detect_distro_family_from_os_release("ID=pop\nID_LIKE=\"ubuntu debian\"\n"),
            Some("debian")
        );
        assert_eq!(
            detect_distro_family_from_os_release("ID=linuxmint\n"),
            Some("debian")
        );
        assert_eq!(
            detect_distro_family_from_os_release("ID=nobara\nID_LIKE=fedora\n"),
            Some("fedora")
        );
        assert_eq!(
            detect_distro_family_from_os_release(
                "ID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\"\n"
            ),
            Some("suse")
        );
        assert_eq!(
            detect_distro_family_from_os_release("ID=alpine\n"),
            Some("alpine")
        );
        assert_eq!(
            detect_distro_family_from_os_release("ID=customos\nID_LIKE=\"foo debian bar\"\n"),
            Some("debian")
        );
        assert_eq!(detect_distro_family_from_os_release("ID=nixos\n"), None);
    }

    #[test]
    fn build_linux_install_plan_generates_wayland_and_x11_commands() {
        let (bin, args) = build_linux_install_plan("arch", "wayland").expect("arch wayland plan");
        assert_eq!(bin, "pacman");
        assert_eq!(
            args,
            vec!["-S", "--needed", "--noconfirm", "ydotool", "wtype"]
        );
        assert_eq!(
            format_human_install_command(&bin, &args),
            "sudo pacman -S --needed ydotool wtype"
        );

        let (bin, args) = build_linux_install_plan("arch", "x11").expect("arch x11 plan");
        assert_eq!(bin, "pacman");
        assert_eq!(args, vec!["-S", "--needed", "--noconfirm", "xdotool"]);
        assert_eq!(
            format_human_install_command(&bin, &args),
            "sudo pacman -S --needed xdotool"
        );

        let (bin, args) =
            build_linux_install_plan("debian", "wayland").expect("debian wayland plan");
        assert_eq!(bin, "apt-get");
        assert_eq!(args, vec!["install", "-y", "ydotool", "wtype"]);
        assert_eq!(
            format_human_install_command(&bin, &args),
            "sudo apt-get install ydotool wtype"
        );

        let (bin, args) = build_linux_install_plan("fedora", "x11").expect("fedora x11 plan");
        assert_eq!(bin, "dnf");
        assert_eq!(args, vec!["install", "-y", "xdotool"]);

        let (bin, args) = build_linux_install_plan("suse", "wayland").expect("suse wayland plan");
        assert_eq!(bin, "zypper");
        assert_eq!(args, vec!["install", "-y", "ydotool", "wtype"]);

        let (bin, args) = build_linux_install_plan("alpine", "x11").expect("alpine x11 plan");
        assert_eq!(bin, "apk");
        assert_eq!(args, vec!["add", "xdotool"]);

        assert!(build_linux_install_plan("unknown", "wayland").is_none());

        let status =
            detect_linux_status_with_install("wayland", false, false, false, Some("arch"), true);
        assert!(!status.available);
        assert!(status.can_auto_install);
        assert_eq!(status.distro_family.as_deref(), Some("arch"));
        assert_eq!(
            status.install_command.as_deref(),
            Some("sudo pacman -S --needed ydotool wtype")
        );

        let no_installer =
            detect_linux_status_with_install("wayland", false, false, false, Some("arch"), false);
        assert!(!no_installer.can_auto_install);
        assert_eq!(
            no_installer.install_command.as_deref(),
            Some("sudo pacman -S --needed ydotool wtype")
        );

        let already_ok =
            detect_linux_status_with_install("wayland", true, false, false, Some("arch"), true);
        assert!(already_ok.available);
        assert!(!already_ok.can_auto_install);
        assert!(already_ok.install_command.is_none());
    }
}
