# ZeroVault

Gestor local de contraseñas, notas seguras, tarjetas bancarias, identidades, redes Wi-Fi, licencias, claves SSH y códigos 2FA (TOTP) **local-first**, construido con **Tauri v2 (Rust)**, **SvelteKit / Svelte 5 (runes)**, **TypeScript** y **Tailwind CSS v4**.

> **Local-first · Zero-cloud · Zero-telemetry** — Tus datos nunca pasan por servidores de terceros. El WebView mantiene una CSP estricta sin conexiones de red; la sincronización multi-dispositivo (desde `v0.3`) y la detección de filtraciones (*Breach Check* con *k-anonimato*, desde `v0.5`) son **100 % opt-in** y gestionadas íntegramente por Rust, y la integración con navegadores (desde `v0.4`) usa exclusivamente **Native Messaging** local (cero puertos TCP abiertos).

---

## Funcionalidades `v0.5`

### Base de bóveda cifrada (desde `v0.1`)

- **Bóveda cifrada local (`.vaultdb`) y onboarding simplificado:** pantalla inicial con 2 opciones (**«Nueva bóveda»** y **«Abrir bóveda existente»**), creación y apertura desde cualquier ruta, recordatorio del último archivo utilizado y cambio rápido de contraseña maestra.
- **Autenticador 2FA (TOTP — RFC 6238):** códigos de 6 u 8 dígitos (SHA-1, SHA-256, SHA-512) con anillo visual de tiempo restante (30 s / 60 s). Alta mediante Base32, enlace `otpauth://` o **imagen de código QR** (`rqrr`).
- **Generador integrado:** contraseñas aleatorias (8–128 caracteres, opción de excluir ambiguos `0/O/1/l/I`) y frases de paso (*passphrases*) con estimación de entropía.
- **Auditoría de salud offline:** puntaje global (0–100) y detección local de contraseñas **débiles** (`zxcvbn`), **reutilizadas** y **antiguas** (> 365 días).
- **Importación con vista previa:** soporte para **Bitwarden (JSON / CSV)** y **Chrome / Firefox / Brave (CSV)** con detección de posibles duplicados antes de confirmar.
- **Backups y exportación:**
  - **Backup cifrado portable (`.zvbak`)** protegido con `Argon2id` + `XChaCha20-Poly1305` y checksum `BLAKE3` en tiempo constante.
  - **Restauración segura** hacia un archivo de bóveda nuevo sin sobrescribir la bóveda activa.
  - **Exportación en texto plano (JSON / CSV)** protegida con re-verificación obligatoria de la contraseña maestra y advertencia de seguridad.
- **Protección diaria:**
  - **Auto-bloqueo por inactividad** configurable (o al minimizar).
  - **Bandeja del sistema (Tray)** con acceso rápido, apertura de *Quick Access* y bloqueo inmediato.
  - **Portapapeles inteligente:** borra el secreto tras N segundos (25 s por defecto) **únicamente** si el portapapeles aún coincide con su hash `BLAKE3` (comparación en tiempo constante).
  - **Backoff progresivo** tras 3 intentos fallidos de desbloqueo (`1s → 2s → 4s → 8s → 16s → 30s`).
  - **Instancia única** para evitar escrituras simultáneas sobre la misma bóveda.

### Comodidad diaria (desde `v0.2`)

- **Ventana flotante *Quick Access*:** invocación rápida desde el atajo global `CommandOrControl+Shift+Space` (configurable), el menú de la bandeja del sistema (*Tray*) o el atajo interno `Ctrl/Cmd + Shift + Space` / botón **Acceso rápido** en la barra lateral (fallback cuando el entorno de escritorio bloquea atajos globales). Incluye búsqueda instantánea, iconos locales y acciones rápidas:
  - `↵` (*Enter*): copiar secreto principal (contraseña, número de tarjeta, Wi-Fi, licencia, etc.).
  - `Ctrl/Cmd + ↵`: copiar usuario / correo / titular / SSID.
  - `Ctrl/Cmd + T`: copiar código 2FA (TOTP).
  - `Ctrl/Cmd + Shift + A`: ejecutar **Auto-Type**.
  - `Esc`: ocultar *Quick Access*.
- **Auto-Type multiplataforma e instalador en 1 clic:** secuencia personalizable (por defecto `{USERNAME}{TAB}{PASSWORD}{ENTER}`) con zeroización automática de los buffers en memoria tras su ejecución.
  - **Placeholders soportados:** `{USERNAME}`, `{PASSWORD}`, `{TOTP}`, `{TITLE}`, `{URL}`, `{TAB}`, `{ENTER}`, `{SPACE}`, `{CLEAR}`, `{DELAY <ms>}` (máximo `5000 ms`).
  - **Backends por plataforma:**
    - **Linux (Wayland):** requiere `ydotool` o `wtype`.
    - **Linux (X11):** requiere `xdotool`.
    - **Windows:** nativo mediante `enigo` (*SendInput*).
  - **Instalador de dependencias en 1 clic (Linux Wayland/X11):** disponible tanto en **Ajustes** como en el banner en línea dentro del detalle del elemento y *Quick Access* cuando no se detecta backend. Ejecuta la instalación vía `pkexec` o, como alternativa, abre una terminal compatible (`konsole`, `alacritty`, `gnome-terminal`, `kitty`, `xterm`). Además ofrece botón para **copiar el comando** y botón **Comprobar** para re-verificar el estado sin reiniciar la app. Si no hay backend, la copia en 1 clic sigue funcionando.
- **Desbloqueo rápido del SO (*OS Quick Unlock*, opt-in):** permite desbloquear la bóveda sin reescribir la contraseña maestra en cada sesión. Almacenado en el llavero nativo del sistema operativo (*Secret Service* en Linux, *Credential Manager* en Windows, *Keychain* en macOS):
  - Guarda **únicamente** la `VaultKey` aleatoria de 256 bits — **nunca** la contraseña maestra.
  - Se invalida y elimina automáticamente tras **reiniciar el sistema** (cambio de `boot_id`), al **expirar** el plazo configurado (`1–30 días`, `7` por defecto), si cambia la **contraseña maestra** o ante inconsistencias de reloj / `vault_id`.
- **4 nuevas plantillas de elementos** (7 tipos en total junto a inicios de sesión, notas seguras y tarjetas bancarias):
  - **Identidad:** nombre completo, correo, documento, teléfono y dirección.
  - **Wi-Fi:** SSID, tipo de cifrado, contraseña y generación de **código QR offline escaneable** (SVG local con el crate `qrcode`, sin red).
  - **Licencia de software:** clave de licencia, producto, licenciatario, correo y fecha de vencimiento.
  - **Clave SSH:** clave pública, clave privada cifrada, *passphrase* y metadatos.
- **Recordatorios de vencimiento:** vista dedicada **Por vencer** con insignia en la barra lateral que agrupa tarjetas bancarias (vencimiento derivado), licencias de software y fechas programadas (vencidas o próximas en 30 días por defecto).
- **Iconos locales de sitios (sin red):** badges e iconos deterministas generados localmente a partir del dominio/título, sin descargar favicons de internet.
- **Múltiples bóvedas / perfiles:** selector rápido en la pantalla de desbloqueo y en la barra lateral (con color identificador) para administrar y alternar entre distintas bóvedas `.vaultdb` (personal, trabajo, etc.).

### Multi-dispositivo (desde `v0.3`)

- **Sincronización delta directa por LAN / Tailscale:** servidor y cliente HTTPS embebidos en Rust con **`hyper` 1.x** y **`rustls`** (backend `ring`), sin intermediarios ni servicios en la nube. Solo se intercambian registros cifrados modificados.
- **Pinning de certificado TLS `BLAKE3` en tiempo constante:** cada dispositivo genera su identidad TLS autofirmada y verifica el certificado DER del par mediante comparación `BLAKE3` en tiempo constante (`subtle::ConstantTimeEq`), evitando suplantaciones (MitM) en red local o VPN.
- **Emparejamiento QR de un solo uso y clonado rápido desde PC:** generación de código QR / URI temporal `zerovault-pair://...` de un solo uso con expiración automática para vincular pares desde la vista **Sincronización** o traer la bóveda a un dispositivo nuevo desde **«Abrir bóveda existente»** mediante `POST /api/v1/bootstrap` (con pinning TLS `BLAKE3` y verificación local de la contraseña maestra).
- **Resolución de conflictos sin pérdida de datos:** insignia **Conflicto** en la barra lateral y en la lista de elementos, junto con un modal comparativo lado a lado que ofrece 3 opciones explícitas:
  - **Conservar local**
  - **Usar versión remota**
  - **Conservar ambos**
- **Modo servidor `--headless` (relay de conocimiento cero):** ejecuta el servidor HTTPS de sincronización sin iniciar GTK/WebKit ni almacenar material de descifrado ni tabla `vault_meta` (solo filas cifradas en una base SQLite con permisos `0o600`).
  ```bash
  zerovault --headless --bind 0.0.0.0:8443
  # Opciones: --vault <ruta>  --bind <ip:puerto>  --vault-id <id>  --device-name <nombre>  --pair  --help
  ```
  Incluye unidad **`systemd --user`** en [`packaging/systemd/zerovault-headless.service`](packaging/systemd/zerovault-headless.service):
  ```bash
  install -Dm644 packaging/systemd/zerovault-headless.service ~/.config/systemd/user/zerovault-headless.service
  systemctl --user daemon-reload
  systemctl --user enable --now zerovault-headless.service
  ```
- **Sincronización opt-in por carpeta compartida o WebDAV (`https://`):** sobres delta portables `<device_id>.zvsync` con **doble cifrado** (registros ya cifrados AEAD con la `VaultKey` + checksum `BLAKE3` verificado en tiempo constante antes de fusionar) y escritura atómica (`0o600` + `sync_all` + rename). WebDAV exige `https://` validado contra raíces Mozilla WebPKI (solo permite `http://` en loopback) y guarda la contraseña en el **llavero nativo del SO** (nunca en `settings.json`).
- **Preparación para Android:** los plugins y comportamientos de escritorio están aislados bajo `#[cfg(desktop)]` y la interfaz se adapta a pantallas `< 768px` con cajón deslizable (*slide-over drawer*). Consulta [`packaging/android/README_ANDROID.md`](packaging/android/README_ANDROID.md) para requisitos y pasos de compilación APK con Tauri v2 (requiere Android SDK/NDK).

### Navegador y móvil (desde `v0.4`)

- **Puente *Native Messaging* local (`zerovault-nmh`, cero puertos TCP):**
  - El binario auxiliar `zerovault-nmh` (Rust `std` puro, sin dependencias de red) lee mensajes JSON con prefijo de longitud de **4 bytes little-endian** desde `stdin` (tope de `1 MiB`) y los reenvía al proceso principal de ZeroVault a través de un **Unix Domain Socket** privado (`$XDG_RUNTIME_DIR/zerovault/nmh.sock`, permisos `0o600`, con respaldo `/tmp/zerovault-<uid>/nmh.sock`) o un **Named Pipe** en Windows (`\\.\pipe\zerovault-nmh-v1`).
  - Nunca abre puertos TCP/UDP ni escribe logs en `stdout`.
  - Si ZeroVault no está abierto, responde de forma controlada con `{"ok":false,"code":"APP_NOT_RUNNING",...}`.
- **Puente automático al iniciar la app:**
  - La extensión Chromium usa una clave determinista con **ID fijo (`nefehhefamjaofahjmgknfjnjkbopnfe`)**, por lo que **no necesitás copiar ni pegar ningún ID**.
  - Al iniciar en escritorio, ZeroVault **auto-configura** el puente *Native Messaging* (`com.zerovault.nmh`) para **Google Chrome, Chromium, Brave, Microsoft Edge, Vivaldi y Firefox** en cuanto detecta el binario `zerovault-nmh`.
  - En **Ajustes → Extensión de navegador** puedes comprobar el estado del socket, del binario `zerovault-nmh` y de los navegadores detectados, usar **Reinstalar puente**, abrir directamente los paquetes con **Abrir carpeta Chrome / Brave** y **Abrir carpeta Firefox**, o desplegar **Opciones avanzadas: IDs adicionales** solo si usás un build personalizado sin la clave fija.
- **Emparejamiento visual con código de 6 dígitos:**
  - Al vincular la extensión por primera vez, ZeroVault muestra una solicitud de confirmación con un **código de verificación de 6 dígitos** que debes comparar visualmente entre la extensión y la app de escritorio antes de autorizar.
  - Las extensiones autorizadas se listan en **Ajustes → Extensión de navegador**, donde puedes revocarlas en cualquier momento.
- **Carga paso a paso de la extensión (Manifest V3, sin URLs externas):**
  1. Compila los paquetes (si aún no existen) con `npm run build:extension` (genera `extension/dist/chromium` con ID fijo `nefehhefamjaofahjmgknfjnjkbopnfe` y `extension/dist/firefox` con `zerovault@zerovault.app`).
  2. **Chrome / Brave / Edge / Chromium / Vivaldi:**
     - Abre `chrome://extensions` (o `brave://extensions`, `edge://extensions`, `vivaldi://extensions`).
     - Activa el **Modo desarrollador**.
     - Pulsa **Abrir carpeta Chrome / Brave** en **Ajustes → Extensión de navegador** (o elige `extension/dist/chromium`), haz clic en **Cargar descomprimida** y selecciona esa carpeta.
     - No hace falta copiar ningún ID: el puente *Native Messaging* ya queda enlazado automáticamente.
  3. **Firefox:**
     - Abre `about:debugging#/runtime/this-firefox`.
     - Pulsa **Abrir carpeta Firefox** en **Ajustes → Extensión de navegador** (o ubica `extension/dist/firefox`), haz clic en **Cargar complemento temporal...** y selecciona `extension/dist/firefox/manifest.json`.
  > **Nota:** hasta que la extensión se publique en la **Chrome Web Store** / **Firefox Add-ons**, en Chrome/Brave (y derivados Chromium) sigue siendo necesario cargar la carpeta descomprimida una sola vez desde el Modo desarrollador.
- **Autocompletado inteligente en navegador:**
  - **Píldora flotante superior estilo 1Password (Shadow DOM cerrado):** al detectar un formulario de inicio de sesión aparece centrada arriba con **favicon del mismo origen** (fallback monograma + insignia `ZV`), botón principal **Iniciar sesión** (completa, copia TOTP si existe y enfoca el envío), cierre `×` hasta recargar la página, y una pestaña curva acoplada **Otras credenciales de inicio de sesión** que despliega otras coincidencias del sitio y un **buscador en línea**. Si la bóveda está bloqueada, muestra una cápsula compacta con botón **Abrir**; el icono inline en el campo se mantiene como alternativa.
  - **Detección de campos LatAm y etiquetas `<label>`:** además de los atributos clásicos de usuario/correo, reconoce campos (`text` y `number` junto a contraseña o pista coincidente) por su `<label>` asociado/envolvente y términos habituales en la región (`CUIL`, `CUIT`, `DNI`, `Documento`, `Legajo`, `RUT`, `RFC`, `CURP`, `Socio`, `Cliente`, `CBU`).
  - **Inicios de sesión en 2 pasos** (primero usuario/correo y luego contraseña), **auto-copia de código 2FA (TOTP)** tras autocompletar cuando corresponde y **banner de guardar / actualizar** para almacenar credenciales nuevas o actualizadas directamente en la bóveda local.
- **5 reglas de coincidencia de URL anti-phishing:** cada inicio de sesión admite un modo de coincidencia explícito (validado en Rust):
  1. **Dominio base (`eTLD+1`)** — `baseDomain` (por defecto).
  2. **Host exacto** — `exactHost`.
  3. **Origen exacto (con puerto)** — `exactOrigin`.
  4. **Expresión regular** acotada — `regex`.
  5. **Nunca sugerir** — `never`.
- **Android Autofill con verificación de firma APK SHA-256:**
  - Plantillas nativas listas para integrar en [`packaging/android/autofill/ZeroVaultAutofillService.kt`](packaging/android/autofill/ZeroVaultAutofillService.kt), `AndroidManifest.autofill.xml` y `autofill_service.xml`, respaldadas por el módulo Rust `android_autofill.rs`.
  - Verifica la huella **SHA-256** del certificado de firma del APK llamante en tiempo constante (`subtle::ConstantTimeEq`) usando `GET_SIGNING_CERTIFICATES` (API 28+, fallback `GET_SIGNATURES` en API 26–27) para bloquear apps falsas que suplanten el `packageName`.
  - Si la bóveda está bloqueada, solo expone un *dataset* de autenticación para desbloquear ZeroVault (cero credenciales filtradas). Consulta [`packaging/android/README_ANDROID.md`](packaging/android/README_ANDROID.md) para los pasos de integración y endurecimiento (`FLAG_SECURE`, `BiometricPrompt`).

### Novedades de `v0.5` (Estándar moderno)

- **Passkeys (WebAuthn / FIDO2):**
  - Soporte nativo para claves **`ES256` (P-256)** y **`Ed25519`** generadas y almacenadas cifradas dentro de la bóveda local (`passkeys.rs`, `commands/passkeys.rs`), con contador de firmas (`sign_count`) persistido en cada aserción.
  - **Interceptación en navegador** de `navigator.credentials.create` y `navigator.credentials.get` mediante `page_webauthn.js` (empaquetado en la extensión `v0.5.0` junto a `background.js` y `content.js`) y enrutada por el puente *Native Messaging* (`webauthn_create`, `webauthn_get`, `poll_passkey_request`) sin puertos TCP.
  - **Validación anti-phishing `rpId` / `origin`** en Rust antes de aceptar o firmar cualquier solicitud WebAuthn.
  - **Confirmación visual obligatoria** en la app de escritorio (`PasskeyConfirmModal`) para cada registro o autenticación con Passkey, re-verificando en backend que la credencial seleccionada pertenezca al conjunto coincidente (`matching_item_ids`).
  - **Exportación e importación FIDO CXF protegida:** exportar exige re-verificación de la contraseña maestra (`db::unlock_vault_db` + `constant_time_eq`) y escribe de forma atómica con permisos `0o600`; importar deduplica automáticamente por `credential_id_b64url`.
  - **Plantilla Android 14+ `CredentialProviderService`:** integración base en [`packaging/android/passkeys/ZeroVaultCredentialProviderService.kt`](packaging/android/passkeys/ZeroVaultCredentialProviderService.kt) para ofrecer Passkeys en Android.
- **Archivos adjuntos cifrados en bloques:**
  - Almacenamiento segmentado en bloques de **256 KiB** con **deduplicación `BLAKE3`** por contenido (`attachments.rs`, `commands/attachments.rs`) y cifrado autenticado **`XChaCha20-Poly1305` + AAD** en cada bloque.
  - **Límite configurable** por archivo de **1–50 MB** (`attachment_max_mb`, `25 MB` por defecto) y limpieza automática de bloques huérfanos al eliminar adjuntos.
  - **Vista previa segura en RAM (`tmpfs`):** al abrir un adjunto, se descifra temporalmente en `$XDG_RUNTIME_DIR/zerovault/preview/` con permisos **`0o600`** y se ejecuta **borrado seguro (*shred*)** al bloquear la bóveda, al cerrar la aplicación (`RunEvent::Exit`), ante error de apertura o al expirar el temporizador automático.
  - **Sincronización bajo demanda por bloques:** endpoints `GET` y `PUT /api/v1/chunks/<hash>` en el servidor/cliente HTTPS de sincronización (`sync_server.rs`, `sync_client.rs`) para transferir solo los bloques cifrados requeridos.
- **Detección de filtraciones (*Breach Check*, opt-in):**
  - **Desactivada por defecto** (`breach_check_enabled: false`) para preservar el enfoque offline estricto; solo se ejecuta bajo petición explícita tras activarla en Ajustes.
  - Usa ***k-anonimato*:** calcula `SHA-1` localmente en Rust y envía únicamente los **5 primeros caracteres hexadecimales** del hash junto con la cabecera **`Add-Padding: true`**, comparando los sufijos devueltos en local (ninguna contraseña ni hash completo abandona el equipo).

---

## Arquitectura criptográfica y de seguridad

ZeroVault usa exclusivamente primitivas estándar recomendadas por OWASP en crates Rust auditables (cero algoritmos propios):

| Capa | Mecanismo | Detalles |
| :--- | :--- | :--- |
| **KDF** | `Argon2id` (`0x13`) | `m = 64 MiB` (`65536 KiB`), `t = 3`, `p = 4`, salt aleatorio de `32 bytes` (`OsRng`) |
| **Clave envuelta** | *Envelope Encryption* | `VaultKey` aleatoria de `32 bytes` cifrada con `MasterKey` (cambiar la contraseña maestra solo re-envuelve la clave) |
| **Cifrado de filas** | `XChaCha20-Poly1305` (AEAD) | Nonce aleatorio nuevo de `24 bytes` en cada escritura |
| **AAD** | Autenticación de contexto | `format_version_be \|\| len(vault_id) \|\| vault_id \|\| len(entity_id) \|\| entity_id` (impide sustitución o trasplante de filas entre registros o bóvedas) |
| **Almacenamiento** | SQLite en modo `WAL` (`rusqlite bundled`) | Sin títulos, tipos, nombres de carpeta ni favoritos en texto plano en disco; permisos `0o600` en Unix |
| **Sync P2P (LAN / Tailscale)** | `hyper` 1.x + `rustls` (`ring`) | Pinning de certificado TLS `BLAKE3` en tiempo constante (`subtle::ConstantTimeEq`) y emparejamiento QR de un solo uso |
| **Sync carpeta / WebDAV** | Sobres `.zvsync` cifrados | Registros AEAD + checksum `BLAKE3` en tiempo constante, escritura atómica `0o600`, WebDAV `https://` con raíces WebPKI y clave en llavero del SO |
| **Relay `--headless`** | SQLite sin `vault_meta` | No abre ni almacena la `VaultKey`; solo retransmite filas cifradas (conocimiento cero) |
| **Quick Unlock (SO)** | `keyring` nativo (opt-in) | Almacena solo `VaultKey` (nunca la contraseña maestra); invalidación por `boot_id`, vencimiento (`1–30 días`) o cambio de contraseña maestra |
| **Auto-Type** | Buffers `zeroize` | Las cadenas expandidas (`{PASSWORD}`, `{TOTP}`, etc.) se sobrescriben con ceros al finalizar o ante error |
| **Memoria RAM** | `zeroize` + `secrecy` | `MasterKey` y `VaultKey` viven solo en Rust (`SecretBox<VaultKeyBytes>`) y se borran con ceros al bloquear |
| **Frontera UI** | Evento `vault-locked` | Al bloquearse, el frontend purga inmediatamente todos los stores reactivos, modales, campos revelados y *Quick Access*, y detiene el servidor sync |
| **Puente navegador (`v0.4`)** | `zerovault-nmh` (*Native Messaging*) | Unix Domain Socket `0o600` (`nmh.sock`) o Named Pipe (`\\.\pipe\zerovault-nmh-v1`), framing LE de 4 bytes (máx. `1 MiB`), cero puertos TCP y emparejamiento visual de 6 dígitos |
| **Anti-phishing y Android (`v0.4`)** | `domain_match` + `android_autofill` | 5 reglas URL (`eTLD+1`, host exacto, origen exacto, regex acotada, nunca) y verificación de huella SHA-256 de firma APK en tiempo constante (`subtle::ConstantTimeEq`) |
| **Passkeys (`v0.5`)** | `p256` (`ES256`) + `ed25519-dalek` (`Ed25519`) | Interceptación `navigator.credentials.create/get`, validación anti-phishing `rpId`/`origin`, confirmación visual obligatoria y exportación CXF con re-verificación de contraseña maestra (`0o600`) |
| **Adjuntos en bloques (`v0.5`)** | `BLAKE3` + `XChaCha20-Poly1305` | Bloques de `256 KiB` deduplicados con AAD, límite configurable `1–50 MB`, vista previa `tmpfs` (`0o600`) con borrado seguro (bloqueo/cierre/timer) y sync bajo demanda `GET`/`PUT /api/v1/chunks/<hash>` |
| **Breach Check (`v0.5`)** | `sha1` + *k-anonimato* (opt-in) | Desactivado por defecto; envía solo 5 caracteres del prefijo `SHA-1` con `Add-Padding: true` (cero fugas de contraseñas o hashes completos) |
| **Red / CSP (WebView)** | CSP estricta sin red externa | `connect-src 'self' ipc: http://ipc.localhost; img-src 'self' data: blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'` (la red sync vive solo en Rust y es opt-in) |
| **Enlaces externos** | Validación estricta | Solo esquemas `http://` y `https://` antes de abrir con `tauri-plugin-opener` |
| **Logs / Errores** | `AppError { code, message }` | Sin `println!`, `dbg!` ni secretos en mensajes de error (`headless.rs` solo imprime CLI, direcciones, huella TLS y URI temporal de emparejamiento si se usa `--pair`) |

---

## Atajos de teclado

### Ventana principal

| Atajo | Acción |
| :--- | :--- |
| `Ctrl/Cmd + Shift + Space` | Abrir / ocultar *Quick Access* (atajo global y fallback interno) |
| `Ctrl/Cmd + K` | Enfocar búsqueda instantánea |
| `Ctrl/Cmd + N` | Crear nuevo elemento |
| `Ctrl/Cmd + G` | Abrir generador de contraseñas / frases de paso |
| `Ctrl/Cmd + L` | Bloquear la bóveda inmediatamente |
| `Escape` | Cerrar modal / cajón móvil abierto o limpiar búsqueda |

### Ventana flotante *Quick Access*

| Atajo | Acción |
| :--- | :--- |
| `↑ / ↓` | Navegar entre resultados |
| `↵` (`Enter`) | Copiar secreto principal |
| `Ctrl/Cmd + ↵` | Copiar usuario / correo / SSID |
| `Ctrl/Cmd + T` | Copiar código 2FA (TOTP) |
| `Ctrl/Cmd + Shift + A` | Ejecutar **Auto-Type** |
| `Escape` | Ocultar *Quick Access* |

---

## Comandos de desarrollo y verificación

```bash
# Instalar dependencias frontend
npm install

# Ejecutar en modo desarrollo (Tauri + Vite)
npm run tauri dev

# Verificación completa de tipos, compilación, extensión, formato, lints y tests
npm run check
npm run build
npm run build:extension
cargo fmt --manifest-path src-tauri/Cargo.toml --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml

# Compilar ambos binarios standalone de release
# (zerovault embebe el frontend; zerovault-nmh es el host Native Messaging)
npm run tauri build -- --no-bundle
cargo build --manifest-path src-tauri/Cargo.toml --release --bin zerovault-nmh

# Verificar modo servidor headless
./src-tauri/target/release/zerovault --headless --help
```

> **Importante:** usa siempre `npm run tauri build -- --no-bundle` (no `cargo build --release` directo) para activar la feature `custom-protocol` y embeber el frontend dentro del ejecutable.

Los binarios compilados quedan en `src-tauri/target/release/zerovault` y `src-tauri/target/release/zerovault-nmh`, y los paquetes de la extensión en `extension/dist/chromium` y `extension/dist/firefox`.

---

## Empaquetado

La configuración de `bundle` en [`src-tauri/tauri.conf.json`](src-tauri/tauri.conf.json) prepara los instaladores para **Linux** y **Windows**.

### Linux (`.AppImage`, `.deb`, `.rpm`)

```bash
npm run tauri build
# O por formato específico:
npm run tauri build -- --bundles deb
npm run tauri build -- --bundles rpm
npm run tauri build -- --bundles appimage
```

### Arch Linux (AUR `PKGBUILD`)

Se incluye el archivo [`packaging/aur/PKGBUILD`](packaging/aur/PKGBUILD) (`pkgver=0.5.0`), que compila e instala tanto `/usr/bin/zerovault` como `/usr/bin/zerovault-nmh`, con las dependencias nativas (`webkit2gtk-4.1`, `gtk3`, `librsvg`, `libayatana-appindicator`, `libsecret`, `hicolor-icon-theme`):

```bash
cd packaging/aur
makepkg -si
```

Para soporte opcional de Auto-Type en Linux puedes instalar `ydotool` o `wtype` (Wayland) o `xdotool` (X11) directamente desde **Ajustes → Auto-Type** en 1 clic.

### Servicio `systemd --user` (`--headless`)

Se incluye [`packaging/systemd/zerovault-headless.service`](packaging/systemd/zerovault-headless.service) para ejecutar `/usr/bin/zerovault --headless --bind 0.0.0.0:8443` en segundo plano con `Restart=on-failure`, `NoNewPrivileges=true` y `PrivateTmp=true`.

### Windows (`.exe` NSIS / `.msi`)

Ejecutar en Windows (con WebView2 y Visual Studio Build Tools):

```bash
npm run tauri build -- --bundles nsis
npm run tauri build -- --bundles msi
```

### Android (APK con Tauri v2)

Consulta [`packaging/android/README_ANDROID.md`](packaging/android/README_ANDROID.md) para los requisitos de Android SDK/NDK, targets de Rust (`aarch64-linux-android`), comandos `npx tauri android init` / `build --apk` y los pasos de integración de [`ZeroVaultAutofillService.kt`](packaging/android/autofill/ZeroVaultAutofillService.kt), `FLAG_SECURE` y `BiometricPrompt`.

---

## Hoja de ruta resumida

| Versión | Enfoque principal | Novedad clave |
| :--- | :--- | :--- |
| **`v0.1`** | Bóveda local blindada | Logins, notas, tarjetas, 2FA TOTP + QR, generador, auditoría offline, importación y backup cifrado |
| **`v0.2`** | Comodidad diaria | *Quick Access*, *Auto-Type*, desbloqueo rápido del SO, 4 nuevas plantillas (Wi-Fi QR), vencimientos, iconos locales y múltiples perfiles |
| **`v0.3`** | Multi-dispositivo | Sincronización delta directa por LAN / Tailscale (`hyper` + `rustls` con pinning TLS `BLAKE3`), QR de un solo uso, conflictos lado a lado, `--headless` + `systemd --user`, carpeta compartida / WebDAV `.zvsync`, instalador Auto-Type en 1 clic y preparación Android |
| **`v0.4`** | Navegador y móvil | Extensión Chrome / Chromium / Brave / Edge / Vivaldi / Firefox MV3 con ID fijo (`nefehhefamjaofahjmgknfjnjkbopnfe`) y puente *Native Messaging* auto-configurado (`zerovault-nmh`, cero puertos TCP, emparejamiento visual de 6 dígitos), píldora flotante estilo 1Password + detección LatAm (`CUIL`/`CUIT`/`DNI`/`Documento`/`Legajo`), 2 pasos + auto-copia 2FA + banner guardar/actualizar, 5 reglas URL anti-phishing y Android Autofill (`ZeroVaultAutofillService.kt`) con verificación SHA-256 de firma APK |
| **`v0.5`** | Estándar moderno *(implementado)* | *Passkeys* WebAuthn / FIDO2 (`ES256` P-256 + `Ed25519`, interceptación `navigator.credentials.create/get`, anti-phishing `rpId`/`origin`, confirmación visual obligatoria, exportación/importación FIDO CXF protegida y plantilla Android 14+ `CredentialProviderService`), adjuntos cifrados en bloques de `256 KiB` (deduplicación `BLAKE3`, `XChaCha20-Poly1305` + AAD, límite `1–50 MB`, vista previa RAM `tmpfs` `0o600` con borrado seguro y sync bajo demanda `GET`/`PUT /api/v1/chunks/<hash>`) y *Breach Check* opt-in con *k-anonimato* (`SHA-1` 5 chars + `Add-Padding: true`) |
| **`v1.0`** | Estable | Formato congelado, auditoría integral, releases firmados y paridad multiplataforma |

---

## Aviso de seguridad

ZeroVault es un gestor **local-first sin recuperación mágica**: si olvidas tu contraseña maestra y no tienes una copia de respaldo con otra contraseña conocida, **nadie** podrá descifrar tu bóveda. Mantén backups cifrados (`.zvbak`) periódicos en un medio externo seguro.
