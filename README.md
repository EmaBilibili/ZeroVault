# ZeroVault

Gestor de contraseñas, 2FA (TOTP), passkeys y notas seguras **local-first**, sin nube y con cifrado E2EE real para **Linux**, **Android** y **navegadores** (`v0.7.4`).

## Qué incluye

- **Modo Fácil por defecto:** arranca con una interfaz simple, tranquila y texto grande; un interruptor de 1 toque a **Modo Avanzado** en Ajustes desbloquea todas las funciones avanzadas.
- **Bóveda cifrada:** SQLite local (`.vaultdb`) con `Argon2id` + `XChaCha20-Poly1305` (AEAD), *envelope encryption*, backups `.zvbak`, logins, notas, tarjetas, identidades, Wi-Fi (QR), licencias y SSH.
- **2FA, Passkeys y adjuntos:** TOTP (Base32 / `otpauth://` / QR), *Passkeys* WebAuthn (`ES256`/`Ed25519`, CXF) y adjuntos cifrados en bloques de 256 KiB con deduplicación `BLAKE3`.
- **Sincronización P2P:** delta directa por **LAN / Tailscale** (`hyper` + `rustls`) con TLS pinning `BLAKE3`, QR de un solo uso y resolución de conflictos. Soporta relay `--headless`, carpeta y WebDAV `https://`.
- **Extensión de navegador (MV3):** puente local *Native Messaging* (`zerovault-nmh`, cero puertos TCP), emparejamiento de 6 dígitos, 5 reglas anti-phishing y detección LatAm (`CUIL`/`CUIT`/`DNI`).
- **Android 11+ y biometría:** *Autofill* nativo con verificación de firma APK SHA-256 y huella respaldada por `AndroidKeyStore`.
- **Importador con vista previa:** **1Password (`.1pux` / CSV)**, **Bitwarden (JSON / CSV)** y **Chrome / Firefox / Brave (CSV)** con detección de duplicados.
- **Actualizaciones firmadas:** verificador en GitHub Releases con firmas **Ed25519** y validación **SHA-256**.
- **Extras:** *Quick Access*, *Auto-Type*, generador, auditoría offline, vencimientos y *Breach Check* opt-in (*k-anonimato*).

## Descargas

Instaladores e historial de cambios en [**GitHub Releases (`v0.7.4`)**](https://github.com/EmaBilibili/ZeroVault/releases/latest).

| Plataforma | Artefacto | Notas |
| :--- | :--- | :--- |
| **Linux** | Paquetes / binarios de escritorio | Incluye `zerovault` y `zerovault-nmh` |
| **Android** | APK ARM64 (`aarch64`) | Autofill y biometría por huella |
| **Navegador** | Extensión MV3 | Chrome / Brave / Firefox |

## Compilar desde código

```bash
npm install
npm run tauri build -- --no-bundle
npm run check
cargo test --manifest-path src-tauri/Cargo.toml
```

Extras:

- Extensión MV3: `npm run build:extension` (`extension/dist/chromium` y `firefox`).
- Host NMH: `cargo build --manifest-path src-tauri/Cargo.toml --release --bin zerovault-nmh`.
- Android y relay `--headless`: ver [`packaging/android/README_ANDROID.md`](packaging/android/README_ANDROID.md) y [`packaging/systemd/zerovault-headless.service`](packaging/systemd/zerovault-headless.service).

## Seguridad (resumen)

- **Cero nube y cero telemetría:** sync y *Breach Check* (*k-anonimato*) son 100 % opt-in desde Rust.
- **CSP estricta:** WebView sin red externa (`connect-src 'self' ipc: http://ipc.localhost; object-src 'none'; frame-ancestors 'none'`).
- **Claves en memoria:** `VaultKey` vive solo en Rust (`secrecy` / `zeroize`) y se borra al bloquear; biometría Android en `AndroidKeyStore` (`AES/GCM/NoPadding`, 256 bits).
- **Auditable y sin secretos:** primitivas estándar (`argon2`, `chacha20poly1305`, `blake3`, `ed25519-dalek`, `subtle`), sin credenciales en logs.

> Sin recuperación en la nube: si olvidas la contraseña maestra sin backup (`.zvbak`), nadie puede descifrar la bóveda.

## Licencia

**MIT** (declarada en [`packaging/aur/PKGBUILD`](packaging/aur/PKGBUILD); sin archivo `LICENSE` en raíz aún).
