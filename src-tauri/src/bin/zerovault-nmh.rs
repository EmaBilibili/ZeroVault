//! Pure-`std` Browser Native Messaging Host bridge for ZeroVault.
//!
//! Reads 4-byte little-endian length-prefixed JSON messages from `stdin`
//! (capped at 1 MiB), relays them over the local ZeroVault Unix domain socket
//! (or Windows named pipe), and writes the framed response to `stdout`.
//!
//! Security invariant: NEVER write logs or debug output to `stdout`.

use std::io::{self, ErrorKind, Read, Write};
use std::path::PathBuf;

const MAX_MESSAGE_BYTES: usize = 1_048_576;
const APP_NOT_RUNNING_JSON: &str =
    r#"{"ok":false,"code":"APP_NOT_RUNNING","message":"ZeroVault no está abierto"}"#;
const BRIDGE_ERROR_JSON: &str =
    r#"{"ok":false,"code":"BRIDGE_ERROR","message":"Error de comunicación con ZeroVault"}"#;
const INVALID_FRAME_JSON: &str =
    r#"{"ok":false,"code":"INVALID_FRAME","message":"Mensaje inválido o demasiado grande"}"#;

#[cfg(unix)]
fn current_euid() -> Option<u32> {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(euid_str) = rest.split_whitespace().nth(1) {
                    if let Ok(euid) = euid_str.parse::<u32>() {
                        return Some(euid);
                    }
                }
            }
        }
    }
    if let Ok(meta) = std::fs::metadata("/proc/self") {
        use std::os::unix::fs::MetadataExt;
        return Some(meta.uid());
    }
    if let Ok(uid) = std::env::var("UID") {
        if let Ok(parsed) = uid.trim().parse::<u32>() {
            return Some(parsed);
        }
    }
    None
}

#[cfg(unix)]
fn current_uid_string() -> String {
    current_euid().unwrap_or(0).to_string()
}

#[cfg(unix)]
fn is_safe_socket_path(socket_path: &std::path::Path) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    let Some(euid) = current_euid() else {
        return false;
    };
    let Some(parent) = socket_path.parent() else {
        return false;
    };
    let Ok(parent_meta) = std::fs::symlink_metadata(parent) else {
        return false;
    };
    if parent_meta.file_type().is_symlink()
        || !parent_meta.is_dir()
        || parent_meta.uid() != euid
        || (parent_meta.permissions().mode() & 0o777) != 0o700
    {
        return false;
    }

    let Ok(sock_meta) = std::fs::symlink_metadata(socket_path) else {
        return false;
    };
    !sock_meta.file_type().is_symlink()
        && sock_meta.file_type().is_socket()
        && sock_meta.uid() == euid
        && (sock_meta.permissions().mode() & 0o077) == 0
}

fn is_valid_caller_origin_arg(arg: &str) -> bool {
    // Chromium passes `chrome-extension://<32 a-p chars>/` as argv[1].
    // Firefox passes the manifest path as argv[1], so only enforce on chrome-extension://.
    let Some(rest) = arg.strip_prefix("chrome-extension://") else {
        return true;
    };
    let id = rest.trim_end_matches('/');
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

fn default_socket_path() -> PathBuf {
    #[cfg(unix)]
    {
        if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
            let trimmed = runtime_dir.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join("zerovault").join("nmh.sock");
            }
        }
        let uid = current_uid_string();
        PathBuf::from(format!("/tmp/zerovault-{uid}")).join("nmh.sock")
    }
    #[cfg(windows)]
    {
        PathBuf::from(r"\\.\pipe\zerovault-nmh-v1")
    }
    #[cfg(not(any(unix, windows)))]
    {
        PathBuf::from("/tmp/zerovault-0/nmh.sock")
    }
}

enum ReadFrameResult {
    Frame(Vec<u8>),
    Eof,
    Invalid,
}

fn read_frame<R: Read>(reader: &mut R) -> ReadFrameResult {
    let mut len_buf = [0u8; 4];
    let mut offset = 0usize;
    while offset < 4 {
        match reader.read(&mut len_buf[offset..]) {
            Ok(0) => {
                if offset == 0 {
                    return ReadFrameResult::Eof;
                }
                return ReadFrameResult::Invalid;
            }
            Ok(n) => offset += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return ReadFrameResult::Invalid,
        }
    }

    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_MESSAGE_BYTES {
        return ReadFrameResult::Invalid;
    }

    let mut payload = vec![0u8; len];
    if reader.read_exact(&mut payload).is_err() {
        return ReadFrameResult::Invalid;
    }
    ReadFrameResult::Frame(payload)
}

fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "payload exceeds maximum frame size",
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "payload length overflow"))?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

#[cfg(unix)]
fn relay_to_app(socket_path: &PathBuf, payload: &[u8]) -> Vec<u8> {
    use std::os::unix::net::UnixStream;

    if !socket_path.exists() {
        return APP_NOT_RUNNING_JSON.as_bytes().to_vec();
    }
    if !is_safe_socket_path(socket_path) {
        return BRIDGE_ERROR_JSON.as_bytes().to_vec();
    }

    let mut stream = match UnixStream::connect(socket_path) {
        Ok(s) => s,
        Err(_) => return APP_NOT_RUNNING_JSON.as_bytes().to_vec(),
    };

    if write_frame(&mut stream, payload).is_err() {
        return BRIDGE_ERROR_JSON.as_bytes().to_vec();
    }

    match read_frame(&mut stream) {
        ReadFrameResult::Frame(resp) => resp,
        ReadFrameResult::Eof | ReadFrameResult::Invalid => BRIDGE_ERROR_JSON.as_bytes().to_vec(),
    }
}

#[cfg(windows)]
fn relay_to_app(pipe_path: &PathBuf, payload: &[u8]) -> Vec<u8> {
    use std::fs::OpenOptions;

    let mut pipe = match OpenOptions::new().read(true).write(true).open(pipe_path) {
        Ok(p) => p,
        Err(_) => return APP_NOT_RUNNING_JSON.as_bytes().to_vec(),
    };

    if write_frame(&mut pipe, payload).is_err() {
        return BRIDGE_ERROR_JSON.as_bytes().to_vec();
    }

    match read_frame(&mut pipe) {
        ReadFrameResult::Frame(resp) => resp,
        ReadFrameResult::Eof | ReadFrameResult::Invalid => BRIDGE_ERROR_JSON.as_bytes().to_vec(),
    }
}

#[cfg(not(any(unix, windows)))]
fn relay_to_app(_socket_path: &PathBuf, _payload: &[u8]) -> Vec<u8> {
    APP_NOT_RUNNING_JSON.as_bytes().to_vec()
}

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    if let Some(caller_arg) = std::env::args().nth(1) {
        if !is_valid_caller_origin_arg(&caller_arg) {
            let _ = write_frame(&mut writer, INVALID_FRAME_JSON.as_bytes());
            return;
        }
    }

    let socket_path = default_socket_path();

    loop {
        match read_frame(&mut reader) {
            ReadFrameResult::Eof => break,
            ReadFrameResult::Invalid => {
                let _ = write_frame(&mut writer, INVALID_FRAME_JSON.as_bytes());
                break;
            }
            ReadFrameResult::Frame(payload) => {
                let response = relay_to_app(&socket_path, &payload);
                if write_frame(&mut writer, &response).is_err() {
                    break;
                }
            }
        }
    }
}
