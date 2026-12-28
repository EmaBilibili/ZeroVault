//! Headless zero-knowledge HTTPS sync relay mode (`zerovault --headless`).
//!
//! Runs the embedded HTTPS sync server without initializing GTK/WebKit or opening any
//! vault key material. All stored rows remain encrypted at rest inside a `0o600` SQLite
//! database with no `vault_meta` table.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::config::DEFAULT_SYNC_PORT;
use crate::services::{db, sync_server};

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_unix_signal(_sig: i32) {
    SHUTDOWN_REQUESTED.store(true, Ordering::Release);
}

#[cfg(unix)]
fn install_signal_handlers() {
    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;
    extern "C" {
        fn signal(signum: i32, handler: extern "C" fn(i32)) -> usize;
    }
    // SAFETY: `handle_unix_signal` only performs an async-signal-safe atomic store.
    unsafe {
        let _ = signal(SIGINT, handle_unix_signal);
        let _ = signal(SIGTERM, handle_unix_signal);
    }
}

#[cfg(not(unix))]
fn install_signal_handlers() {}

fn default_headless_vault_path() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join("zerovault")
                .join("headless.vaultdb");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join(".local")
                .join("share")
                .join("zerovault")
                .join("headless.vaultdb");
        }
    }
    PathBuf::from("headless.vaultdb")
}

fn print_usage() {
    println!(
        "\
ZeroVault Headless Sync Server (zero-knowledge relay / servidor sin conocimiento cero)

USAGE / USO:
  zerovault --headless [OPTIONS]

OPTIONS / OPCIONES:
  --vault <path>          Path to headless SQLite relay DB / Ruta de la BD relay
                          (default: $XDG_DATA_HOME/zerovault/headless.vaultdb)
  --bind <ip:port>        Address and port to bind / Dirección IP y puerto
                          (default: 0.0.0.0:{DEFAULT_SYNC_PORT})
  --vault-id <id>         Optional vault ID lock / ID de bóveda opcional
  --device-name <name>    Label shown in pairing info / Nombre del nodo
  --pair                  Print initial one-time pairing URI / Imprime URI inicial
  -h, --help              Show this help message and exit / Mostrar esta ayuda"
    );
}

#[derive(Debug)]
struct HeadlessConfig {
    show_help: bool,
    vault_path: PathBuf,
    bind_addr: SocketAddr,
    vault_id: Option<String>,
    device_name: String,
    print_pair: bool,
}

fn parse_args(args: &[String]) -> Result<HeadlessConfig, String> {
    let mut cfg = HeadlessConfig {
        show_help: false,
        vault_path: default_headless_vault_path(),
        bind_addr: format!("0.0.0.0:{DEFAULT_SYNC_PORT}")
            .parse()
            .expect("valid default bind addr"),
        vault_id: None,
        device_name: "ZeroVault Headless".to_string(),
        print_pair: false,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--headless" => {}
            "-h" | "--help" => {
                cfg.show_help = true;
                return Ok(cfg);
            }
            "--pair" => cfg.print_pair = true,
            "--vault" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "Missing value for --vault".to_string())?;
                cfg.vault_path = PathBuf::from(value);
            }
            "--bind" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "Missing value for --bind".to_string())?;
                cfg.bind_addr = value
                    .parse::<SocketAddr>()
                    .map_err(|_| format!("Invalid --bind socket address: {value}"))?;
            }
            "--vault-id" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "Missing value for --vault-id".to_string())?;
                let trimmed = value.trim();
                if !trimmed.is_empty() {
                    cfg.vault_id = Some(trimmed.to_string());
                }
            }
            "--device-name" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "Missing value for --device-name".to_string())?;
                let trimmed = value.trim();
                if !trimmed.is_empty() {
                    cfg.device_name = trimmed.to_string();
                }
            }
            unknown => {
                return Err(format!("Unknown headless option: {unknown}"));
            }
        }
        i += 1;
    }

    Ok(cfg)
}

/// Entry point for `zerovault --headless`. Returns a process exit code (`0` on clean exit).
pub fn run_headless(args: &[String]) -> i32 {
    let cfg = match parse_args(args) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("Error: {msg}");
            eprintln!("Run `zerovault --headless --help` for usage.");
            return 2;
        }
    };

    if cfg.show_help {
        print_usage();
        return 0;
    }

    if let Err(err) = db::create_headless_sync_db(&cfg.vault_path, cfg.vault_id.as_deref()) {
        eprintln!("Failed to initialize headless sync database: {err}");
        return 1;
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("Failed to create Tokio runtime: {err}");
            return 1;
        }
    };

    SHUTDOWN_REQUESTED.store(false, Ordering::Release);
    install_signal_handlers();

    let _guard = runtime.enter();
    let mut handle = match sync_server::start_server(
        cfg.vault_path.clone(),
        cfg.vault_id.clone(),
        cfg.bind_addr,
    ) {
        Ok(h) => h,
        Err(err) => {
            eprintln!("Failed to start headless sync server: {err}");
            return 1;
        }
    };

    let status = handle.status();
    println!(
        "ZeroVault headless sync server listening on {}",
        status.bind_address
    );
    println!("Reachable addresses: {}", status.addresses.join(", "));
    if let Some(ref fp) = status.fingerprint {
        println!("TLS Fingerprint: {fp}");
    }

    if cfg.print_pair {
        let pair_vault_id = cfg.vault_id.as_deref().unwrap_or("");
        match sync_server::create_pairing_info(&handle, pair_vault_id, &cfg.device_name) {
            Ok(info) => {
                println!("Pairing URI (one-time, expires at {}):", info.expires_at);
                println!("{}", info.pairing_uri);
            }
            Err(err) => {
                eprintln!("Failed to generate initial pairing URI: {err}");
            }
        }
    }

    // Avoid `tokio::signal` because the workspace Cargo.toml does not enable that feature.
    runtime.block_on(async {
        while !SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    });

    handle.shutdown();
    println!("ZeroVault headless sync server stopped.");
    0
}
