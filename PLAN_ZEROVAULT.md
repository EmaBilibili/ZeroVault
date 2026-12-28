# Planificación — ZeroVault (Gestor Local de Contraseñas, 2FA y Passkeys)

> **Estado:** Listo para iniciar desarrollo en una nueva conversación  
> **Nombre elegido:** **ZeroVault** (repo sugerido: `zerovault`)  
> **Versión inicial:** **`v0.1`** (y evolución progresiva `v0.2` → `v0.3` → `v0.4` → `v0.5` hasta definir la **`v1.0`**)  
> **Stack base:** Tauri v2 (Rust) + SvelteKit / Svelte 5 (runes) + TypeScript + Tailwind CSS v4  
> **Plataformas `v0.1`:** Linux y Windows (base preparada desde el día 1 para sumar sincronización LAN/Tailscale, Android, extensión de navegador y Passkeys en `0.2+`)

---

## 1. Nombre del proyecto: **ZeroVault** (elegido)

> **✅ Nombre elegido:** **ZeroVault** — comunica al instante *"cero nube, cero rastreo, cero suscripciones"*.  
> *(Se deja debajo el listado original de alternativas solo como referencia).*

### Cortos y modernos (estilo producto / GitHub, en línea con *SnapStream*)
| Nombre | Sensación / Enfoque |
| :--- | :--- |
| **KeyForge** | Fuerte, limpio y fácil de recordar (*"forja de llaves"*). Suena a herramienta seria de escritorio. |
| **VaultDock** | Evoca un puerto/estación personal donde guardas tus claves. Muy coherente con el ecosistema de apps de escritorio. |
| **LockBox** | Directo, clásico, universal y amigable para usuarios no técnicos. |
| **CipherDock** | Un toque más criptográfico/técnico, atractivo para público open source. |
| **PassForge** | Simple y descriptivo: genera y protege contraseñas. |
| **KeyLatch** | Minimalista y distinto (*"cerrojo de llaves"*), memorable y corto para CLI/AUR. |

### Sobrios y evocadores (una sola palabra con peso)
| Nombre | Sensación / Enfoque |
| :--- | :--- |
| **Sigil** | Elegante y distintivo (un sello que protege lo que hay detrás). |
| **Bastion** | Transmite fortaleza y defensa absoluta. Clásico de seguridad. |
| **Keepsake** | Más cálido y personal (*algo valioso que guardas con cuidado*). |
| **AegisVault** | Evoca escudo y bóveda; potente aunque ligeramente largo. |
| **Holdfast** | Muy original, significa *"mantener firme y seguro"*. |
| **IronVault** | Clásico, sólido, cero ambigüedad sobre su propósito. |

### Enfocados en privacidad / cero nube
| Nombre | Sensación / Enfoque |
| :--- | :--- |
| **ZeroVault** *(Elegido)* | Comunica al instante *"cero nube, cero rastreo, cero suscripciones"*. |
| **LocalKey** | La versión natural en inglés de *LlaveLocal*, mucho más fluida. |
| **OffGridKey** | Revela el espíritu independiente y 100% offline. |
| **ClaveCero** | Si prefieres mantener identidad en español: corto, serio y pegadizo. |

> ### Top 3 recomendados
> 1. **KeyForge** — El equilibrio ideal entre personalidad, facilidad de búsqueda en GitHub y sonido profesional (hace una gran pareja con *SnapStream*).
> 2. **Bastion** — Si buscas una sola palabra imponente, limpia e inolvidable.
> 3. **ClaveCero** — Si quieres un nombre potente en español que deje claro el espíritu *"cero nube, cero terceros"*.

*(Nota: antes de publicar el repositorio, conviene verificar disponibilidad rápida del nombre en GitHub y AUR).*

---

## 2. Resumen ejecutivo y visión del producto

### ¿De qué trata y para qué sirve? (en lenguaje claro)
Es tu **caja fuerte personal en la computadora**. Guarda en un solo lugar todas tus contraseñas, códigos temporales de 2 pasos (los de 6 dígitos que cambian cada 30 segundos), notas privadas (PINs, códigos de recuperación, licencias) y tarjetas bancarias.

Todo se protege con **una única contraseña maestra que solo tú conoces**. A diferencia de servicios comerciales en la nube:
- **No hay suscripciones** ni límites de dispositivos o funciones.
- **Tus claves nunca salen de tu PC** (en `v0.1` la aplicación no hace ni una sola conexión a internet).
- **Aunque alguien robe el archivo de tu bóveda**, no podrá leer nada sin tu contraseña maestra.

### Principios rectores
1. **Local-first / Zero-cloud en `v0.1`:** Sin cuentas, sin telemetría, sin servidores externos.
2. **Criptografía estándar y probada:** Jamás inventar algoritmos propios; usar exclusivamente primitivas modernas recomendadas por OWASP en bibliotecas Rust mantenidas.
3. **Mismo estándar visual y de ingeniería que *SnapStream*:** Interfaz oscura limpia (*Obsidian Studio*), respuestas instantáneas, arquitectura modular clara, atajos de teclado y empaquetado real para Linux y Windows.
4. **Preparado para crecer (`0.x` → `1.0`):** Aunque `v0.1` sea solo escritorio offline, cada registro llevará `id` UUID y marcas de tiempo (`updated_at`, `deleted_at`) para poder añadir sincronización directa por LAN/Tailscale y app Android en `v0.3` sin reescribir la base de datos.

---

## 3. Alcance de la `v0.1`

### Tipos de elementos incluidos
1. **Inicio de sesión (Login):**
   - Título, usuario/email, contraseña, una o varias URLs (con botón para abrir en el navegador).
   - Código 2FA (TOTP) opcional integrado.
   - Notas, carpeta, etiquetas, estado de favorito.
   - Historial automático de contraseñas anteriores (por si cambias una clave y necesitas recuperar la vieja).
   - Campos personalizados (texto visible o campo secreto oculto).
2. **Nota segura:**
   - Título, contenido en texto/Markdown (para códigos de recuperación, preguntas de seguridad, claves Wi-Fi o licencias de software).
   - Carpeta, etiquetas, favorito y campos personalizados.
3. **Tarjeta bancaria:**
   - Titular, número (formateado y con botón copiar sin espacios), fecha de vencimiento, CVV, PIN, notas, carpeta y etiquetas.

### Funcionalidades core de la `v0.1`
- **Creación y desbloqueo de bóveda:**
  - Asistente inicial para crear una bóveda nueva (elegir ubicación opcional, definir contraseña maestra con **medidor real de fortaleza** vía `zxcvbn` y confirmación).
  - Pantalla de desbloqueo rápida al abrir la app o volver del bloqueo.
  - Opción para abrir un archivo de bóveda existente (`.kdb`/`.vaultdb` o extensión propia) y recordar la ruta reciente.
- **Gestión completa (CRUD):**
  - Crear, editar, duplicar, marcar favorito, mover entre carpetas y etiquetar.
  - **Papelera (borrado lógico):** eliminar un ítem lo manda a la papelera con opción de restaurar o borrar definitivamente (y botón *Vaciar papelera*).
  - **Historial de contraseñas:** cada vez que se modifica la contraseña de un login, la anterior queda guardada con su fecha (límite configurable, ej. últimas 20).
- **Generador integrado:**
  - *Modo contraseña aleatoria:* longitud configurable (8–128), mayúsculas, minúsculas, números, símbolos y opción de excluir caracteres ambiguos (`0`, `O`, `1`, `l`, `I`).
  - *Modo frase de paso (passphrase):* combinación de palabras aleatorias (ej. `tigre-luz-nube-puente-42`) fácil de recordar y muy difícil de adivinar.
  - Muestra estimación clara de entropía / tiempo de ruptura y permite copiar o aplicar directo al formulario.
- **Autenticador 2FA (TOTP — RFC 6238):**
  - Códigos de 6 u 8 dígitos con actualización automática y anillo visual de tiempo restante (30 s / 60 s).
  - Alta pegando la clave secreta en Base32, un enlace `otpauth://...` o **cargando una imagen de código QR**.
  - Soporte para SHA-1, SHA-256 y SHA-512.
- **Búsqueda instantánea y atajos de teclado:**
  - Buscador global rápido (`Ctrl/Cmd+K`) que filtra por título, usuario, URL, etiquetas y notas.
  - Vistas de filtro en barra lateral: *Todos*, *Favoritos*, *Inicios de sesión*, *Notas seguras*, *Tarjetas*, *Con 2FA*, *Carpetas*, *Etiquetas* y *Papelera*.
  - Atajos esenciales: `Ctrl/Cmd+N` (nuevo ítem), `Ctrl/Cmd+G` (generador), `Ctrl/Cmd+L` (bloquear bóveda ahora), `Escape` (cerrar modal o limpiar búsqueda).
- **Auditoría de salud de contraseñas (100% offline):**
  - Puntaje global de salud (0–100) de tu bóveda sin enviar nada a internet.
  - Detecta: **contraseñas débiles**, **contraseñas reutilizadas** en dos o más sitios y **contraseñas antiguas** (más de 365 días sin cambiarse).
- **Importación y copias de seguridad (Backups):**
  - Importar desde **Bitwarden (JSON / CSV)** y **Chrome / Firefox / Brave (CSV)** con vista previa y detección de posibles duplicados antes de confirmar.
  - **Backup cifrado portable:** exporta un archivo único protegido con tu contraseña maestra (o una nueva frase de respaldo) listo para guardar en un pendrive o disco externo.
  - Exportación en JSON/CSV sin cifrar **solo tras re-ingresar la contraseña maestra** y con advertencia clara de seguridad.
- **Comodidad y protección diaria:**
  - **Bandeja del sistema (Tray):** minimizar al tray sin perder el acceso rápido y opción de bloquear desde el menú.
  - **Auto-bloqueo por inactividad:** configurable (1, 5, 15, 30 min o al minimizar) — cierra las claves en memoria y pide la contraseña maestra nuevamente.
  - **Limpieza automática del portapapeles:** al copiar una contraseña, CVV o código 2FA, se borra automáticamente tras 20–30 segundos **únicamente si el portapapeles sigue conteniendo ese mismo secreto** (para no pisarte algo distinto que hayas copiado después).
  - **Cambio de contraseña maestra:** operación rápida y segura gracias al cifrado por clave envuelta (*Envelope Encryption*).

### Explícitamente FUERA de la `v0.1` (ver Sección 10 para el plan detallado `v0.2` → `v1.0`)
- **`v0.2`:** Comodidad diaria — ventana flotante rápida (*Quick Access*), *Auto-Type* (escribir usuario/clave sin extensión), desbloqueo biométrico/SO, recordatorios y plantillas extra.
- **`v0.3`:** Sincronización directa entre dispositivos (**PC ↔ Laptop ↔ `--headless` ↔ Android**) por LAN / Tailscale + opción WebDAV/nube propia como "buzón cifrado" + app Android compañera.
- **`v0.4`:** Extensión de navegador (**Chrome / Brave / Firefox**) vía *Native Messaging* con autocompletado estilo 1Password + *Autofill* nativo en Android.
- **`v0.5`:** **Passkeys** (WebAuthn), archivos adjuntos cifrados y verificación opcional de filtraciones (privacidad *k-anonymity*).
- **`v1.0`:** Punto dulce — congelar formato de bóveda, auditoría/hardening integral, paridad multiplataforma y estabilidad probada en uso diario.

---

## 4. Diseño de Seguridad y Criptografía

> Cada mecanismo técnico incluye su explicación en lenguaje cotidiano para que cualquier colaborador (o tú mismo dentro de 6 meses) entienda *por qué* está ahí.

### 4.1. Derivación de clave maestra (`Argon2id`)
- **En palabras simples:** Cuando escribes tu contraseña maestra, la app la pasa por un "triturador lento y exigente en memoria". Para ti tarda ~0.3–0.5 segundos; para un atacante que intenta probar millones de contraseñas por segundo con tarjetas gráficas, se vuelve prohibitivamente caro.
- **Especificación exacta (base OWASP):**
  - Algoritmo: `Argon2id` (versión `0x13`).
  - Memoria: `64 MiB` (`m_cost = 65536 KiB`).
  - Iteraciones: `3` (`t_cost = 3`).
  - Paralelismo: `4` (`p_cost = 4`).
  - Salt aleatorio: `32 bytes` generados con CSPRNG (`OsRng`), guardado en claro en `vault_meta`.
  - Salida: `MasterKey` de `32 bytes` (256 bits).
  - Los parámetros (`m`, `t`, `p`) se guardan dentro del archivo de bóveda para permitir endurecerlos en versiones futuras sin romper bóvedas viejas.

### 4.2. Cifrado de clave envuelta (*Envelope Encryption*)
- **En palabras simples:** Tu contraseña maestra **no cifra directamente** cada registro. En su lugar, la bóveda tiene una "llave interna" aleatoria (`VaultKey`), y tu contraseña maestra solo guarda bajo llave a esa `VaultKey`. Así, si algún día cambias tu contraseña maestra, solo se vuelve a guardar esa única llave (tarda milisegundos y no toca tus cientos de registros ni rompe futuras sincronizaciones).
- **Especificación exacta:**
  - `VaultKey`: `32 bytes` aleatorios generados al crear la bóveda.
  - Se envuelve (*wrap*) cifrándola con `MasterKey` usando `XChaCha20-Poly1305` (nonce aleatorio de `24 bytes`, AAD = `format_version || vault_id || "vault_key"`).
  - El desbloqueo verifica automáticamente la etiqueta de autenticación (`Poly1305`): si la contraseña maestra es incorrecta, el descifrado falla de forma limpia sin filtrar información.

### 4.3. Cifrado de registros (`XChaCha20-Poly1305` — AEAD)
- **En palabras simples:** Cada ítem y carpeta se guarda en una caja sellada con un código único aleatorio. Si alguien abre el archivo de base de datos y altera un solo bit —o intenta copiar el contenido cifrado de un ítem sobre otro— la app lo detecta al instante y se niega a abrirlo.
- **Especificación exacta:**
  - Algoritmo: `XChaCha20-Poly1305` (inmune a problemas de timing por software, ideal en CPUs sin aceleración AES y rápido en móvil).
  - Nonce: `24 bytes` aleatorios únicos en **cada escritura/actualización** (el tamaño de 192 bits elimina prácticamente cualquier riesgo de colisión aleatoria).
  - AAD (*Additional Authenticated Data*): `format_version || vault_id || entity_id`. Evita ataques de sustitución o trasplante de filas entre registros o entre distintas bóvedas.

### 4.4. ¿Por qué SQLite estándar con filas cifradas (y NO SQLCipher)?
- **Compilación limpia y multiplataforma:** SQLCipher depende de librerías nativas de OpenSSL que complican seriamente los builds cruzados en Linux, Windows y Android con Tauri v2. Usar `rusqlite` con `bundled` + criptografía Pure-Rust evita esos dolores de cabeza.
- **Cifrado de grano fino:** Permite sincronizar ítem por ítem en `v0.3` sin enviar la base de datos entera cada vez que cambias una contraseña.
- **Atomicidad y archivo único:** El modo WAL de SQLite protege contra corrupción si se corta la luz mientras guardas un cambio, y respaldar tu bóveda sigue siendo copiar un solo archivo.

### 4.5. Seguridad en memoria, frontera Frontend/Backend y defensa activa
- **Claves solo en Rust:** Ni `MasterKey` ni `VaultKey` se envían jamás al frontend (Svelte/WebView).
- **Limpieza de RAM (`zeroize` + `secrecy`):** Todas las claves y buffers sensibles en Rust se envuelven en `SecretBox` / `Zeroizing<Vec<u8>>` para sobrescribir con ceros la memoria al bloquear o cerrar la app.
- **Limpieza del frontend al bloquear:** Cuando Rust bloquea la bóveda (manual o por inactividad), emite el evento `vault-locked`; el frontend purga inmediatamente todos los arrays/objetos descifrados de sus runes reactivos y vuelve a la pantalla de desbloqueo.
- **Cero secretos en logs ni errores:** Los mensajes de `AppError` jamás incluyen contraseñas, seeds TOTP ni payloads descifrados.
- **Backoff progresivo en desbloqueo:** Tras 3 intentos fallidos consecutivos, se aplica una espera creciente en backend (1s → 2s → 4s → 8s, tope 30s) para frenar fuerza bruta automatizada desde la UI.
- **Portapapeles inteligente:** Al copiar un secreto, el backend guarda solo un *hash* (`SHA-256` o `BLAKE3`) del texto copiado junto con un timer cancelable. Al cumplirse los N segundos, lee el portapapeles actual; si su hash coincide, lo limpia. Así no borra algo diferente que hayas copiado después.
- **CSP estricta y cero red en `v0.1`:** La política de seguridad de Tauri bloquea cualquier petición `fetch`/`XHR` externa (`connect-src 'self' ipc:`). *No hay fuga de red posible.*

---

## 5. Stack Tecnológico y Dependencias

Reutilizando exactamente el ecosistema que ya dominas en **SnapStream**:

### Frontend (`package.json`)
- **SvelteKit** (`@sveltejs/adapter-static`) + **Svelte 5** (runes `.svelte.ts`) + **TypeScript** estricto.
- **Tailwind CSS v4** + **lucide-svelte** (iconografía limpia y consistente).
- Plugins Tauri JS: `@tauri-apps/api`, `@tauri-apps/plugin-dialog`, `@tauri-apps/plugin-opener`, `@tauri-apps/plugin-process`, `@tauri-apps/plugin-clipboard-manager`.

### Backend (`src-tauri/Cargo.toml`)
| Crate | Para qué se usa |
| :--- | :--- |
| `tauri` v2 (`tray-icon`) | Shell de escritorio multiplataforma, IPC tipado y bandeja del sistema |
| `tauri-plugin-single-instance` | Evitar dos ventanas abiertas modificando la misma bóveda |
| `tauri-plugin-dialog` | Diálogos nativos para abrir/guardar bóveda, importar CSV/JSON y exportar backups |
| `tauri-plugin-clipboard-manager` | Lectura/escritura del portapapeles para auto-limpieza segura |
| `tauri-plugin-opener` | Abrir URLs de logins en el navegador predeterminado |
| `argon2` | Derivación de `MasterKey` con Argon2id |
| `chacha20poly1305` | Cifrado autenticado `XChaCha20-Poly1305` |
| `rand` | Generación de claves, salts, nonces y contraseñas seguras (`OsRng`) |
| `zeroize` / `secrecy` | Borrado seguro de claves y contraseñas de la memoria RAM |
| `subtle` | Comparaciones en tiempo constante |
| `blake3` (o `sha2`) | Hash del portapapeles para auto-limpieza y checksums de backups |
| `rusqlite` (`bundled`) | Base de datos local SQLite en un solo archivo sin dependencias del sistema |
| `totp-rs` | Generación y parseo de códigos 2FA (RFC 6238) y URIs `otpauth://` |
| `zxcvbn` | Evaluación real de fortaleza de contraseñas offline |
| `rqrr` + `image` | Lectura de imágenes de códigos QR para añadir 2FA sin escribir el secreto |
| `uuid` (`v4`) + `chrono` | IDs únicos y timestamps UTC preparados para futura sincronización |
| `serde` / `serde_json` / `csv` | Serialización de payloads e importación/exportación |
| `thiserror` | Errores tipados estructurados `{ code, message }` |
| `url` | Validación segura de URLs antes de abrirlas (`http`/`https` únicamente) |
| `tokio` (`sync`, `time`) | Temporizadores de auto-bloqueo y limpieza de portapapeles |

---

## 6. Arquitectura del Sistema y Estructura de Carpetas

```mermaid
flowchart LR
    subgraph UI["Frontend (Svelte 5 / TypeScript)"]
        Views["Vistas y Modales\n(Unlock, Vault, Generator,\nAudit, Import/Backup, Settings)"]
        State["Estado reactivo\n(.svelte.ts runes)"]
        IPC["Cliente IPC tipado\n(src/lib/ipc/client.ts)"]
        Views --> State --> IPC
    end

    subgraph Backend["Backend (Rust / Tauri v2)"]
        Cmds["commands/*\n(vault, items, folders,\ngenerator, totp, audit,\nimport_export, settings)"]
        Services["services/*\n(crypto, db, generator,\ntotp, audit, clipboard,\nimporter, backup)"]
        AppState["AppState en RAM\n(VaultKey zeroizable,\nindice descifrado en memoria,\nauto-lock & clipboard timers)"]
        Tray["platform/tray.rs\n(Tray + Single Instance)"]

        Cmds --> Services
        Services --> AppState
        Tray --> AppState
    end

    subgraph Disk["Almacenamiento Local"]
        DB["vault.db (SQLite WAL)\nSolo blobs cifrados\nXChaCha20-Poly1305"]
        Cfg["settings.json\n(preferencias no sensibles:\ntema, ruta reciente, auto-lock)"]
    end

    IPC <-->|"invoke / eventos:\nvault-locked, clipboard-cleared"| Cmds
    Services --> DB
    Services --> Cfg
```

### Estructura de archivos propuesta

```text
zerovault/
├── src/
│   ├── app.css
│   ├── routes/
│   │   ├── +layout.svelte
│   │   ├── +layout.ts
│   │   └── +page.svelte              # Orquesta UnlockScreen vs VaultShell y atajos globales
│   └── lib/
│       ├── types/                    # vault.ts, item.ts, totp.ts, audit.ts, settings.ts
│       ├── ipc/client.ts             # Wrappers tipados para comandos y eventos Tauri
│       ├── state/                    # vault.svelte.ts, ui.svelte.ts, toast.svelte.ts, settings.svelte.ts
│       ├── utils/                    # format.ts, password-color.ts, search.ts
│       └── components/
│           ├── unlock/               # CreateVaultView.svelte, UnlockView.svelte
│           ├── layout/               # Sidebar.svelte, ItemList.svelte, DetailPane.svelte
│           ├── items/                # ItemFormModal.svelte, TotpBadge.svelte, PasswordHistory.svelte
│           ├── generator/            # GeneratorModal.svelte
│           ├── audit/                # AuditView.svelte
│           ├── modals/               # ImportModal.svelte, BackupModal.svelte, SettingsModal.svelte, ConfirmDeleteModal.svelte
│           └── ui/                   # Button.svelte, Modal.svelte, Select.svelte, Toast.svelte, StrengthMeter.svelte
└── src-tauri/
    ├── Cargo.toml
    ├── tauri.conf.json               # CSP estricta (sin tráfico externo)
    └── src/
        ├── main.rs
        ├── lib.rs
        ├── error.rs                  # AppError -> { code, message }
        ├── config.rs                 # Constantes (Argon2id defaults, timeouts, límites)
        ├── state.rs                  # AppState (estado Locked/Unlocked, claves zeroizables, timers)
        ├── models/                   # vault.rs, item.rs, folder.rs, settings.rs, audit.rs
        ├── platform/
        │   └── tray.rs               # Bandeja del sistema y bloqueo rápido
        ├── services/
        │   ├── crypto.rs             # Argon2id, envelope encryption, XChaCha20-Poly1305 + AAD
        │   ├── db.rs                 # Esquema SQLite WAL, migraciones, CRUD atómico
        │   ├── generator.rs          # Contraseñas aleatorias, passphrases y entropía
        │   ├── totp.rs               # RFC 6238, parseo otpauth:// y decodificación de QR desde imagen
        │   ├── audit.rs              # Detección offline de débiles / reutilizadas / antiguas
        │   ├── clipboard.rs          # Copiar secreto + hash + timer de limpieza segura
        │   ├── importer.rs           # Parsers Bitwarden JSON/CSV y navegadores CSV
        │   └── backup.rs             # Export/Import de backup cifrado portable con checksum
        └── commands/
            ├── vault.rs              # create, open, unlock, lock, change_master_password, status
            ├── items.rs              # list, get, upsert, trash, restore, delete_forever, empty_trash
            ├── folders.rs            # list, upsert, delete
            ├── tools.rs              # generate_password, generate_passphrase, get_totp_code, parse_qr_image
            ├── audit.rs              # run_password_audit
            ├── clipboard.rs          # copy_secret, clear_clipboard_now
            ├── transfer.rs           # preview_import, execute_import, export_encrypted_backup, export_plaintext
            └── settings.rs           # get_settings, update_settings, report_user_activity
```

---

## 7. Modelo de Datos y Contrato IPC

### 7.1. Esquema SQLite (`vault.db`)
> **Decisión de privacidad máxima en reposo:** En las tablas SQLite **no se guardan títulos, ni tipos de ítem, ni nombres de carpetas, ni favoritos en texto plano**. Un observador que abra el archivo solo ve UUIDs, fechas y blobs cifrados. Mientras la bóveda está desbloqueada, Rust mantiene el índice descifrado en memoria RAM dentro de `AppState` (y lo borra al bloquear).

```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE vault_meta (
    id                 INTEGER PRIMARY KEY CHECK (id = 1),
    format_version     INTEGER NOT NULL,
    vault_id           TEXT    NOT NULL,        -- UUID v4 de la bóveda (usado en AAD)
    kdf_algorithm      TEXT    NOT NULL,        -- "argon2id"
    kdf_memory_kib     INTEGER NOT NULL,        -- 65536
    kdf_iterations     INTEGER NOT NULL,        -- 3
    kdf_parallelism    INTEGER NOT NULL,        -- 4
    kdf_salt           BLOB    NOT NULL,        -- 32 bytes
    wrapped_vault_key  BLOB    NOT NULL,        -- 32 + 16 bytes (XChaCha20-Poly1305)
    wrapped_key_nonce  BLOB    NOT NULL,        -- 24 bytes
    created_at         INTEGER NOT NULL,        -- Unix timestamp UTC (segundos)
    updated_at         INTEGER NOT NULL
);

CREATE TABLE items (
    id                 TEXT    PRIMARY KEY,     -- UUID v4 (también parte del AAD)
    encrypted_payload  BLOB    NOT NULL,        -- JSON VaultItemPayload cifrado + tag
    nonce              BLOB    NOT NULL,        -- 24 bytes aleatorios
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL,
    deleted_at         INTEGER                  -- NULL = activo; timestamp = en papelera
);

CREATE TABLE folders (
    id                 TEXT    PRIMARY KEY,     -- UUID v4
    encrypted_name     BLOB    NOT NULL,        -- JSON { name } cifrado + tag
    nonce              BLOB    NOT NULL,        -- 24 bytes aleatorios
    updated_at         INTEGER NOT NULL,
    deleted_at         INTEGER
);
```

### 7.2. Payload JSON descifrado (`VaultItemPayload`)
```ts
export type ItemKind = 'login' | 'note' | 'card';

export interface CustomField {
  id: string;
  label: string;
  value: string;
  hidden: boolean;
}

export interface PasswordHistoryEntry {
  password: string;
  changedAt: number;
}

export interface TotpConfig {
  secret: string;            // Base32 normalizado
  algorithm: 'SHA1' | 'SHA256' | 'SHA512';
  digits: 6 | 8;
  period: number;            // default: 30
  issuer?: string;
}

export interface VaultItemPayload {
  kind: ItemKind;
  title: string;
  favorite: boolean;
  folderId: string | null;
  tags: string[];
  notes: string;
  customFields: CustomField[];

  // Solo si kind === 'login'
  username?: string;
  password?: string;
  passwordUpdatedAt?: number;
  passwordHistory?: PasswordHistoryEntry[];
  urls?: string[];
  totp?: TotpConfig | null;

  // Solo si kind === 'card'
  cardholder?: string;
  cardNumber?: string;
  expMonth?: string;
  expYear?: string;
  cvv?: string;
  pin?: string;
}
```

### 7.3. Contrato IPC (Comandos Tauri y Eventos)
Todos los errores se devuelven estructurados como `{ code: string, message: string }`.

| Dominio | Comando | Propósito |
| :--- | :--- | :--- |
| **Bóveda** | `get_vault_status()` | Indica si existe bóveda reciente, ruta y si está bloqueada/desbloqueada |
| | `create_vault(path, master_password)` | Crea `vault.db`, genera `VaultKey` y deja la bóveda desbloqueada |
| | `unlock_vault(path, master_password)` | Deriva clave con `Argon2id`, aplica backoff si falla, carga índice en RAM |
| | `lock_vault()` | Cero en RAM, purga índice, cancela timers, emite `vault-locked` |
| | `change_master_password(current, next)` | Verifica la actual y re-envuelve `VaultKey` con nueva `MasterKey` |
| | `estimate_password_strength(password)` | Evalúa con `zxcvbn` (score 0–4 + feedback claro) |
| **Ítems** | `list_item_summaries(include_trashed)` | Lista liviana (sin contraseñas/CVVs) para sidebar y búsqueda instantánea |
| | `get_item_detail(id)` | Devuelve un ítem completo descifrado (solo al seleccionarlo/editarlo) |
| | `upsert_item(id?, payload)` | Valida, registra historial si cambió clave, cifra con nonce nuevo y guarda |
| | `trash_item(id)` / `restore_item(id)` | Borrado lógico / restauración |
| | `delete_item_forever(id)` / `empty_trash()` | Eliminación definitiva de SQLite |
| **Carpetas** | `list_folders()` / `upsert_folder(id?, name)` / `delete_folder(id)` | Gestión de carpetas cifradas |
| **Utilidades** | `generate_password(options)` | Genera contraseña aleatoria + bits de entropía |
| | `generate_passphrase(options)` | Genera frase de paso legible + bits de entropía |
| | `get_totp_code(item_id)` | Devuelve `{ code, remainingSeconds, period }` |
| | `parse_totp_input(raw_or_image_path)` | Interpreta Base32, `otpauth://` o imagen QR |
| | `copy_secret(value, kind)` | Copia al portapapeles, guarda hash y programa limpieza automática |
| **Auditoría** | `run_password_audit()` | Calcula puntaje y listas: débiles, reutilizadas y antiguas |
| **Transferencia** | `preview_import(format, path)` | Parsea archivo Bitwarden/navegador y reporta conteo + duplicados |
| | `execute_import(format, path, skip_duplicates)` | Inserta los ítems elegidos en una transacción atómica |
| | `export_encrypted_backup(dest_path, backup_password)` | Crea archivo portable cifrado con checksum |
| | `restore_encrypted_backup(src_path, backup_password, dest_path)` | Verifica integridad y restaura una bóveda |
| | `export_plaintext(format, dest_path, master_password)` | Requiere re-verificar contraseña maestra antes de escribir JSON/CSV |
| **Config** | `get_settings()` / `update_settings(patch)` | Preferencias locales no sensibles (auto-lock, tiempo portapapeles, etc.) |
| | `report_activity()` | Reinicia el temporizador de auto-bloqueo cuando el usuario interactúa |

**Eventos emitidos desde Rust al frontend:**
- `vault-locked` (`{ reason: "manual" | "inactivity" | "tray" }`) — ordena purgar todo dato sensible de la UI.
- `clipboard-cleared` — notifica discretamente al usuario que el secreto ya se limpió del portapapeles.

---

## 8. Diseño de Interfaz y Flujos de Usuario (UI/UX)

Estética oscura de precisión (*Obsidian Studio*, coherente con *SnapStream*): fondo oscuro de alto contraste suave, acentos sutiles (índigo/esmeralda para estados seguros, ámbar/rojo para alertas de auditoría), bordes finos y cero ruido visual.

### Vistas principales
1. **Primera vez / Crear bóveda:**
   - Pantalla centrada minimalista: bienvenida breve (*"Tus claves viven solo en tu PC"*), input de contraseña maestra con barra de fortaleza en tiempo real (`zxcvbn`), confirmación y advertencia clara: *"No existe recuperación mágica: si olvidas tu contraseña maestra, nadie puede abrir tu bóveda"*.
2. **Pantalla de desbloqueo:**
   - Icono de bóveda, nombre del archivo activo (y botón para abrir otro), campo de contraseña enfocado automáticamente, soporte para `Enter` y contador regresivo si se activa el backoff tras intentos fallidos.
3. **Espacio principal (3 paneles):**
   - **Izquierda (Sidebar):** filtros rápidos (*Todos, Favoritos, Logins, Notas, Tarjetas, Con 2FA*), carpetas, etiquetas, acceso a *Salud de claves*, *Generador* y *Papelera*; abajo: botón rápido **Bloquear** (`Ctrl+L`) y *Ajustes*.
   - **Centro (Lista + Búsqueda):** barra de búsqueda instantánea (`Ctrl+K`), botón `+ Nuevo`, lista scrolleable compacta con icono/inicial, título, usuario y badges pequeños (favorito, 2FA).
   - **Derecha (Detalle / Edición):** vista limpia con campos revelables/copiables en 1 clic, **código 2FA en vivo con barra circular**, historial desplegable de contraseñas y botón *Editar*.
4. **Generador rápido (modal):**
   - Selector de pestaña *Contraseña / Frase de paso*, sliders claros, checkboxes, **coloreado sutil de caracteres** (letras neutras, números en cian/azul, símbolos en ámbar) y botones *Regenerar* / *Copiar* / *Usar*.
5. **Salud de contraseñas (vista dedicada):**
   - Puntaje circular (0–100) y 3 pestañas accionables (*Débiles*, *Reutilizadas*, *Antiguas*). Hacer clic en cualquier ítem lo abre directamente para cambiarle la contraseña con el generador.
6. **Importar, Backup y Ajustes (modales):**
   - Asistente paso a paso para importar desde Bitwarden / Chrome / Firefox / Brave.
   - Sección de backup cifrado con explicación simple (*"Guarda una copia en un pendrive por si falla tu disco"*).
   - Controles de auto-bloqueo, tiempo de limpieza de portapapeles, cambio de contraseña maestra y exportación protegida.

### Detalles de calidad UX
- Feedback inmediato con toasts discretos (*"Contraseña copiada — se limpiará en 25 s"*).
- Tipografía monoespaciada con distinción clara entre `0/O` y `1/l/I` al mostrar contraseñas.
- Botón de revelar contraseña / CVV que vuelve a ocultarse automáticamente al cambiar de ítem o tras unos segundos.
- **No pedir contraseñas completas en la lista:** el panel central solo carga resúmenes (`list_item_summaries`); el secreto real se obtiene únicamente al abrir el detalle (`get_item_detail`).

---

## 9. Roadmap de Implementación de la `v0.1` (Fase 0 a Fase 5)

### Fase 0 — Scaffold y cimientos
- **Entregables:** Crear repo con el nombre elegido, inicializar Tauri v2 + SvelteKit (Svelte 5) + Tailwind CSS v4 + `lucide-svelte`, configurar `rustfmt.toml`, CSP estricta en `tauri.conf.json` y estructura vacía de módulos (`commands/`, `services/`, `models/`, `src/lib/`).
- **Listo cuando:** La ventana vacía arranca con `npm run tauri dev` y pasan `npm run check`, `cargo clippy --all-targets -- -D warnings` y `cargo test`.

### Fase 1 — Motor criptográfico + SQLite + Tests (sin UI)
- **Entregables:** `error.rs`, `config.rs`, `services/crypto.rs` (`Argon2id`, envelope encryption, `XChaCha20-Poly1305` + AAD, `zeroize`) y `services/db.rs` (esquema WAL, CRUD atómico).
- **Tests unitarios obligatorios:**
  - Crear y desbloquear bóveda con contraseña correcta.
  - Rechazo con contraseña incorrecta (sin panics ni leaks).
  - Tampering: alterar 1 byte del payload o trasplantar payload entre 2 filas distintas debe fallar siempre (verificación de AAD + Poly1305).
  - Cambio de contraseña maestra mantiene intactos todos los ítems.
  - Nonces únicos en actualizaciones consecutivas.
- **Listo cuando:** Todos los tests criptográficos y de base de datos pasan en verde.

### Fase 2 — Bóveda funcional end-to-end
- **Entregables:** `state.rs`, comandos de bóveda/ítems/carpetas, `CreateVaultView`, `UnlockView`, layout de 3 paneles, CRUD completo (login, nota, tarjeta), búsqueda `Ctrl+K`, favoritos, carpetas, etiquetas, historial de contraseñas, papelera, auto-bloqueo por inactividad y tray icon.
- **Listo cuando:** Puedes crear una bóveda, guardar y editar los 3 tipos de ítems, cerrar y volver a abrir la app sin perder datos, y el auto-bloqueo limpia el estado del frontend.

### Fase 3 — Generador, 2FA (TOTP) y portapapeles inteligente
- **Entregables:** `services/generator.rs`, `services/totp.rs` (Base32, `otpauth://`, QR desde imagen), `services/clipboard.rs` (hash + limpieza condicional), `GeneratorModal.svelte`, `TotpBadge.svelte` con anillo de tiempo y coloreado de caracteres.
- **Listo cuando:** Los códigos TOTP coinciden con Google Authenticator/Aegis para los mismos secretos de prueba (vectores RFC 6238) y el portapapeles se borra solo si aún contiene el secreto copiado.

### Fase 4 — Auditoría de salud, importadores y backups
- **Entregables:** `services/audit.rs`, `services/importer.rs` (Bitwarden JSON/CSV + Chrome/Firefox/Brave CSV), `services/backup.rs` (backup cifrado portable + restauración + exportación plaintext protegida), `AuditView.svelte`, `ImportModal.svelte`, `BackupModal.svelte`.
- **Listo cuando:** Puedes importar un archivo de ejemplo de Bitwarden/Chrome sin duplicar registros, detectar claves débiles/reutilizadas offline y restaurar un backup cifrado en una carpeta limpia.

### Fase 5 — Hardening, empaquetado y release `v0.1`
- **Entregables:** Revisión de CSP, revisión de que no queden logs con datos sensibles, icono final de la app, instaladores para **Linux** (`.AppImage`, `.deb`, `.rpm`, `PKGBUILD` AUR) y **Windows** (`.exe` / `.msi`), `README.md` con capturas reales y guía de seguridad.
- **Listo cuando:** Instaladores generados, checklist de seguridad completo y pruebas manuales hechas en Linux y Windows.

---

## 10. Planificación Detallada Post-`v0.1` (`v0.2` → `v0.5` → `v1.0`)

> **Filosofía de versionado:** Empezamos en **`v0.1`** porque la app recién nace. Cada versión `0.x` resuelve un bloque grande de valor real y se prueba en el día a día. No saltaremos a **`v1.0`** hasta encontrar el punto dulce de estabilidad, comodidad y seguridad.

```mermaid
flowchart LR
    V01["v0.1\nBóveda Local\n(PC Offline)"] --> V02["v0.2\nComodidad y\nAcceso Rápido"]
    V02 --> V03["v0.3\nSincronización +\nHeadless + Android"]
    V03 --> V04["v0.4\nExtensión Navegador\n+ Autofill Android"]
    V04 --> V05["v0.5\nPasskeys +\nAdjuntos Cifrados"]
    V05 --> V10["v1.0\nPunto Dulce\nEstable"]
```

---

### `v0.2` — Comodidad Diaria, Acceso Rápido y Desbloqueo Ágil

**En palabras simples:** Que usar ZeroVault todos los días se sienta rapidísimo y natural, incluso antes de tener extensión de navegador o celular.

#### Qué se agrega
1. **Ventana flotante de Acceso Rápido (*Quick Access*):**
   - Atajo global del sistema (ej. `Ctrl+Shift+Space` o `Alt+Space`) que abre una mini-barra tipo Spotlight/Raycast encima de cualquier programa.
   - Buscas *"github"*, copias usuario/clave/2FA con `Enter` / `Ctrl+Enter` / `Ctrl+T` y la ventanita se esconde sola.
2. **Auto-Type (estilo KeePass, sin extensión):**
   - Con un botón o atajo, ZeroVault "teclea" automáticamente `usuario` → `Tab` → `contraseña` → `Enter` en la ventana que tenías abierta (secuencia personalizable por ítem para logins de 2 pasos o bancos raros).
   - **Nota técnica:** Implementado por plataforma (`enigo` / `SendInput` en Windows, `ydotool` / X11-Wayland en Linux con advertencia si Wayland requiere permisos extra).
3. **Desbloqueo rápido del sistema operativo:**
   - **Windows Hello** (huella/rostro/PIN) y **Linux Keyring / Polkit** (opcional, desactivado por defecto).
   - *Cómo se mantiene seguro:* No guarda tu contraseña maestra en texto plano; guarda la `VaultKey` (o una llave derivada) protegida por el almacén seguro del SO, y exige volver a pedir la contraseña maestra cada N días o tras reiniciar la PC.
4. **Mejoras de calidad de vida en la bóveda:**
   - **Plantillas adicionales:** Identidad (nombre, DNI, dirección, teléfono), Clave Wi-Fi (con QR para compartir la red en casa), Licencia de software y Clave SSH (pública + privada).
   - **Recordatorios de vencimiento:** Aviso suave para tarjetas próximas a vencer o licencias/contraseñas con fecha programada.
   - **Iconos locales de sitios (sin rastreo):** Caché opcional y local de íconos/monogramas bonitos sin enviar automáticamente qué sitios tienes guardados a terceros.
   - **Múltiples bóvedas / perfiles:** Poder alternar fácilmente entre una bóveda *Personal* y otra *Trabajo*.

#### Criterio de salida (`v0.2` lista cuando...)
- Puedes copiar o auto-escribir cualquier login en menos de 3 segundos desde el atajo global sin abrir la ventana principal.
- El desbloqueo biométrico/SO funciona de forma opcional y bloquea limpiamente tras reiniciar.

---

### `v0.3` — Sincronización Directa (`PC ↔ Laptop ↔ Servidor ↔ Android`)

**En palabras simples:** Tus contraseñas viven completas en todos tus equipos (funcionan aunque no tengas internet), y cuando se ven por tu Wi-Fi o por Tailscale se ponen al día solas sin pasar por ninguna empresa.

#### Arquitectura de sincronización (reutilizando lo que ya dominas de *SnapStream*)
- **Protocolo delta (solo se envían cambios):**
  - Se añaden 2 columnas de control a `items` y `folders` en SQLite: `rev` (contador/reloj lógico incremental) y `last_modified_by` (`device_id`).
  - Nueva tabla local `sync_state` (guarda `device_id` propio, lista de pares emparejados y el último punto sincronizado con cada uno).
- **Servidor embebido + modo `--headless`:**
  - Servidor HTTPS asíncrono con **Hyper 1.x + `rustls`**, capaz de correr en segundo plano con la app o en un servidor/Raspberry Pi usando `zerovault --headless` (y unidad `systemd --user`).
  - **Emparejamiento por código QR:** El PC/servidor muestra un QR con su dirección (LAN o Tailscale), huella del certificado TLS (**pinning** contra ataques de suplantación) y un token de emparejamiento de un solo uso.
  - **Cifrado doble:** Todo viaja dentro de TLS *y además* cada registro sigue viajando ya cifrado con `XChaCha20-Poly1305` usando tu `VaultKey`. Tu contraseña maestra **nunca** cruza la red.
- **Resolución segura de conflictos:**
  - Si un ítem cambió solo en el dispositivo A → gana A automáticamente.
  - Si se borró en B (`deleted_at` más reciente) y no cambió en A → se propaga el borrado.
  - Si **ambos** editaron el mismo ítem mientras estaban desconectados → **cero pérdida de datos**: ZeroVault guarda ambas versiones, marca el ítem con un badge *"Conflicto"* y muestra una pantalla lado a lado para elegir cuál conservar (o fusionar).
- **Opción alternativa ("buzón tonto" en nube personal):**
  - Adaptador opcional **WebDAV / Nextcloud / carpeta sincronizada** (Google Drive, Dropbox, OneDrive) que sube/descarga archivos de cambios cifrados, para quienes no quieren dejar una PC encendida.
- **App Android compañera (Tauri v2 mobile):**
  - Misma base de código Svelte 5 + Rust compilada a APK (`arm64`).
  - Funciones iniciales en Android: emparejamiento por QR, desbloqueo con **huella/rostro (`BiometricPrompt`)**, consulta/edición de contraseñas, generador, **códigos 2FA (TOTP)** en vivo y bloqueo automático al pasar a segundo plano (con protección `FLAG_SECURE` para impedir capturas de pantalla).

#### Criterio de salida (`v0.3` lista cuando...)
- Creas, editas y borras ítems en PC, laptop y Android offline; al reconectarse vía Wi-Fi o Tailscale convergen exactamente al mismo estado.
- Un conflicto provocado a propósito se muestra limpio sin sobrescribir ni perder ninguna versión.
- `zerovault --headless` corre con bajo consumo de RAM en Linux y sirve como nodo central silencioso.

---

### `v0.4` — Extensión de Navegador (estilo 1Password) y *Autofill* Nativo en Android

**En palabras simples:** Entras a una web en Chrome/Firefox o a una app en tu celular y ZeroVault rellena usuario, contraseña y 2FA en un clic.

#### Arquitectura de la Extensión de Navegador (Chrome / Brave / Firefox / Edge)
1. **Canal privado local (*Native Messaging*):**
   - ZeroVault instala un pequeño binario puente (`zerovault-nmh`) registrado en el manifiesto del navegador.
   - El navegador abre el canal por `stdin`/`stdout` (cero puertos abiertos a la red, cero tráfico externo).
   - Handshake inicial autenticado por sesión: la app pide confirmación visual la primera vez que una extensión solicita conectarse.
2. **Coincidencia estricta de dominios (anti-phishing):**
   - Comparación por **eTLD+1** / origen exacto (ej. `https://github.com` coincide con `app.github.com` si se permite subdominio, pero **jamás** con `github.com.estafa.xyz` ni `mi-github.com`).
   - Soporte para reglas de coincidencia por ítem: *Solo dominio exacto*, *Incluir subdominios*, *Expresión regular* o *Nunca sugerir en este sitio*.
3. **Experiencia en el día a día:**
   - Ícono sutil de ZeroVault dentro de los campos de usuario/contraseña detectados.
   - Rellenado en 1 clic de usuario + clave (compatible con **logins de 2 pasos** como Google/Microsoft donde primero se pide email y luego contraseña).
   - **Auto-copia del código 2FA (TOTP)** al portapapeles justo después de rellenar la contraseña (con auto-limpieza).
   - Detector de **cuentas nuevas o cambios de contraseña** que pregunta *"¿Guardar en ZeroVault?"*.
   - Popup de la extensión con buscador rápido, generador integrado y botón de bloquear/abrir la app.
   - **Principio de mínimo privilegio:** la extensión jamás recibe la bóveda entera; solo pide los ítems que coinciden con la pestaña activa.
4. **Autofill nativo en Android:**
   - Integración con el **Autofill Framework** de Android (plugin nativo Kotlin ↔ Rust) para que ZeroVault aparezca directamente arriba del teclado en apps y navegadores móviles.
   - Validación de apps nativas por **package name + firma digital SHA-256** del APK (para que una app falsa no pueda hacerse pasar por la de tu banco).

#### Criterio de salida (`v0.4` lista cuando...)
- Funciona el autocompletado y la detección de guardado en Chrome/Brave y Firefox (incluyendo logins de 2 pasos y 2FA).
- Pruebas unitarias confirman rechazo total en dominios falsos/parecidos (phishing).
- El Autofill en Android ofrece y rellena logins en navegador y apps reales sin exponer datos con la bóveda bloqueada.

---

### `v0.5` — Passkeys (WebAuthn), Adjuntos Cifrados y Detección de Filtraciones

**En palabras simples:** ZeroVault se pone a la altura del estándar moderno de seguridad (llaves sin contraseña, documentos privados adjuntos y alertas de claves filtradas sin perder privacidad).

#### Qué se agrega
1. **Passkeys (WebAuthn / FIDO2):**
   - **En el núcleo Rust:** Generación y firma de pares de claves estándar (**ES256 / P-256** y **Ed25519**). La clave privada se guarda dentro del payload cifrado de la bóveda (por lo tanto se sincroniza automáticamente con `v0.3` y se respalda en tus backups).
   - **Integración en navegador:** La extensión de `v0.4` intercepta `navigator.credentials.create()` y `navigator.credentials.get()`, valida el `rpId` / origen contra phishing, pide confirmación explícita del usuario en ZeroVault y devuelve la respuesta firmada.
   - **En Android (opcional/avanzado):** Integración con **Credential Manager API** (Android 14+) para usar tus Passkeys también en apps móviles.
   - **Portabilidad:** Exportación e importación de Passkeys cuando el estándar abierto de intercambio (*FIDO Credential Exchange*) esté estable.
2. **Archivos adjuntos cifrados:**
   - Adjuntar PDFs, imágenes o claves (ej. certificados SSH/PGP, foto de documento, archivo `.ovpn`, códigos de recuperación en PDF) a cualquier ítem o nota segura.
   - **Diseño seguro y rápido:** Los archivos **no** inflan el JSON principal; se dividen en bloques (*chunks*) cifrados por separado con `XChaCha20-Poly1305` y se almacenan por hash (con deduplicación y límite configurable, ej. 25–50 MB por archivo).
   - Sincronización bajo demanda en `v0.3` (se descarga el adjunto solo cuando lo abres, para no gastar datos móviles).
3. **Verificación opcional de contraseñas filtradas (*Breach Check*):**
   - **Desactivada por defecto** para respetar la promesa de cero red.
   - Si el usuario la activa manualmente, usa el método de **k-anonimato** (API pública de *Have I Been Pwned*): tu PC solo envía los **primeros 5 caracteres** del hash SHA-1 de la clave. Es matemáticamente imposible que el servicio sepa cuál es tu contraseña o a qué sitio pertenece.
   - Se integra como una cuarta categoría dentro de *Salud de contraseñas*.

#### Criterio de salida (`v0.5` lista cuando...)
- Puedes crear e iniciar sesión con una Passkey real (ej. en GitHub o sitios de prueba WebAuthn) y sincronizarla a otro dispositivo.
- Puedes adjuntar, abrir (sin dejar archivos sin cifrar olvidados en `/tmp` tras cerrarse) y borrar un PDF cifrado.
- El chequeo de filtraciones sigue funcionando 100% opt-in sin romper la garantía offline.

---

### `v1.0` — Punto Dulce, Estabilidad y Auditoría Integral

**En palabras simples:** No es "una versión con más botones", sino el momento en que declaramos que ZeroVault es **confiable, maduro y digno de guardar tus claves de toda la vida**.

#### Criterios para graduar de `0.x` a `1.0`
- [ ] **Formato de bóveda congelado y versionado:** Especificación escrita (`docs/vault-format.md`) con migraciones automáticas probadas desde `v0.1` hasta `v1.0` (cero riesgo de perder datos al actualizar).
- [ ] **Revisión profunda de seguridad:** Threat model documentado, tests de regresión criptográfica, fuzzing básico en parsers (importadores CSV/JSON, `otpauth://`, mensajes de Native Messaging y sync), y auditoría de dependencias (`cargo audit` + `npm audit`).
- [ ] **Paridad sólida de plataformas:** Linux (AppImage, `.deb`, `.rpm`, AUR), Windows (`.exe`/`.msi`), Android (APK firmado) y extensión publicada/empaquetada para Chrome y Firefox.
- [ ] **Uso real prolongado (*dogfooding*):** Al menos varias semanas/meses usándola tú mismo como gestor principal sin bugs críticos de corrupción ni pérdidas de sincronización.
- [ ] **Recuperación verificada:** Simular desastre total (perder PC) y restaurar desde un backup cifrado en un equipo limpio en menos de 2 minutos.
- [ ] **Actualizaciones seguras y documentación completa:** Binarios/releases firmados, README con capturas actualizadas y guía clara de seguridad y uso diario.

---

### Resumen comparativo de versiones

| Versión | Tema principal | ¿Necesita internet? | Novedad estrella |
| :--- | :--- | :--- | :--- |
| **`v0.1`** | Bóveda local blindada | No (0 red) | Contraseñas, notas, tarjetas, 2FA, generador, auditoría offline, import/backup |
| **`v0.2`** | Comodidad diaria | No (0 red) | Ventana *Quick Access*, *Auto-Type*, desbloqueo biométrico/SO, nuevas plantillas |
| **`v0.3`** | Multi-dispositivo | Solo LAN / Tailscale / WebDAV propio | Sincronización delta con conflictos, `--headless` y **app Android** |
| **`v0.4`** | Experiencia navegador | No (canal local privado) | Extensión Chrome/Firefox estilo 1Password + *Autofill* nativo en Android |
| **`v0.5`** | Estándar moderno | Opt-in solo para *Breach Check* | **Passkeys (WebAuthn)** y archivos adjuntos cifrados |
| **`v1.0`** | Punto dulce estable | Igual que `v0.5` | Formato congelado, auditoría completa, releases firmados y uso real probado |

---

## 11. Verificación y Prompt de Arranque para Nuevo Chat

### Comandos de verificación (mismo estándar que *SnapStream*)
```bash
npm run check
npm run build
cargo fmt --manifest-path src-tauri/Cargo.toml --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml
```

### Checklist de seguridad obligatorio antes de `v0.1`
- [ ] Cero uso de algoritmos propios o cifrado sin autenticación (todo pasa por `Argon2id` + `XChaCha20-Poly1305`).
- [ ] Nonce aleatorio de 24 bytes nuevo en cada operación de escritura y AAD ligado a `vault_id` + `entity_id`.
- [ ] Ni `MasterKey` ni `VaultKey` salen jamás hacia el frontend.
- [ ] El frontend purga completamente sus stores reactivos al recibir `vault-locked`.
- [ ] El portapapeles se limpia únicamente si su contenido actual coincide con el hash del secreto copiado.
- [ ] Ningún comando `println!`, `dbg!` o `AppError` expone contraseñas, seeds TOTP o contenido de notas.
- [ ] CSP estricta activa y sin conexiones salientes en `v0.1`.
- [ ] URLs validadas (solo `http://` y `https://`) antes de abrirlas con `tauri-plugin-opener`.
- [ ] Exportación en texto plano requiere re-verificar la contraseña maestra.

### Prompt listo para copiar al abrir el nuevo chat
```text
Vamos a construir desde cero la v0.1 de ZeroVault, un gestor local de contraseñas, notas seguras, tarjetas y códigos 2FA (TOTP) 100% offline usando Tauri v2 (Rust), SvelteKit (Svelte 5 runes + TypeScript) y Tailwind CSS v4.

Sigue al pie de la letra la planificación técnica que ya dejamos lista en:
/home/rayoperonizador/Proyectos/ZeroVault/PLAN_ZEROVAULT.md

Antes de escribir código, lee ese archivo por completo.
Después, arranca únicamente por la **Fase 0** de la **v0.1** (scaffold, dependencias, CSP estricta, estructura de módulos y verificación inicial). Cuando la Fase 0 pase todas las verificaciones (`npm run check`, `cargo clippy`, `cargo test`), muéstrame el resultado antes de pasar a la Fase 1.
```
