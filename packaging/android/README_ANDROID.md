# Compilación de ZeroVault para Android (Tauri v2)

Esta guía documenta los requisitos y pasos verificados para compilar, endurecer, alinear y firmar la aplicación Android de **ZeroVault `v0.5.0`** con Tauri v2.

> **Estado en esta estación de trabajo (verificado):** APK ARM64 de release compilado, endurecido, alineado y firmado localmente en `dist-android/ZeroVault-v0.5.0-arm64.apk` (ignorado por `.gitignore`) usando **JDK 21** (`/usr/lib/jvm/java-21-openjdk`), **Android SDK** (`android-35` base; AGP/Gradle gestiona automáticamente `build-tools 36.0.0` / `android-36` / `android-37.0`) y **NDK `27.2.12479018`**.

---

## Qué ya está listo en `v0.5`

- **Separación escritorio/móvil (`#[cfg(desktop)]`):** los plugins y comportamientos exclusivos de escritorio (`tauri-plugin-single-instance`, `tauri-plugin-global-shortcut`, bandeja del sistema *Tray*, registro de atajos globales y eventos de cierre de ventana) están aislados en:
  - [`src-tauri/Cargo.toml`](../../src-tauri/Cargo.toml) mediante `[target.'cfg(not(any(target_os = "android", target_os = "ios")))'.dependencies]`
  - [`src-tauri/src/lib.rs`](../../src-tauri/src/lib.rs)
  - [`src-tauri/src/platform/mod.rs`](../../src-tauri/src/platform/mod.rs) (con *stubs* no-op en `#[cfg(not(desktop))]`)
- **Configuración Android de ventana única:** [`src-tauri/tauri.android.conf.json`](../../src-tauri/tauri.android.conf.json) restringe `app.windows` únicamente a `main` (omitiendo la ventana flotante `quick-access` de escritorio) sin modificar `src-tauri/tauri.conf.json`.
- **Áreas seguras en pantallas con *notch*:** [`src/app.html`](../../src/app.html) incluye `viewport-fit=cover` en el `<meta name="viewport">`.
- **Interfaz responsive (`< 768px`):** la barra lateral se transforma en un **cajón deslizable (*slide-over drawer*)** con botón de menú y fondo atenuado, la lista de elementos y el panel de detalle alternan a pantalla completa con botón para volver, y la vista **Sincronización** permite emparejar por QR y resolver conflictos en pantallas pequeñas.
- **Pantalla inicial de onboarding (2 botones) y clonado rápido desde PC:** al abrir ZeroVault sin bóveda local, la pantalla inicial ofrece **«Nueva bóveda»** (crear una bóveda desde cero en el teléfono) y **«Abrir bóveda existente»**. Esta última permite traer tu bóveda desde la PC mediante **QR o código `zerovault-pair://...`** (generado en **Sincronización** en escritorio) usando el endpoint cifrado `POST /api/v1/bootstrap` con pinning TLS `BLAKE3` y verificación 100 % local de la contraseña maestra, además de restaurar un backup cifrado (`.zvbak`) o abrir un archivo `.vaultdb` existente.
- **Sincronización multi-dispositivo:** protocolo delta cifrado por **LAN / Tailscale** (`hyper` 1.x + `rustls`), pinning TLS `BLAKE3` en tiempo constante y opción de carpeta compartida / WebDAV (`https://`).
- **Endurecimiento nativo aplicado en el proyecto generado:**
  - `FLAG_SECURE` en `MainActivity.onCreate` (`src-tauri/gen/android/app/src/main/java/com/zerovault/app/MainActivity.kt`) para bloquear capturas de pantalla, grabación y vistas previas en recientes.
  - `android:allowBackup="false"` y `android:fullBackupContent="false"` en `<application>` (`src-tauri/gen/android/app/src/main/AndroidManifest.xml`) para impedir que Android Auto Backup suba `.vaultdb` a la nube. Se conserva `android.permission.INTERNET` únicamente para sincronización opt-in por LAN/Tailscale.

---

## Requisitos previos

1. **Java JDK 21** instalado (nota: definir explícitamente `JAVA_HOME`, ya que un JDK más reciente por defecto rompe Gradle).
2. **Android SDK** (`platform-tools`, `build-tools/35.0.0`, `platforms/android-35`).
3. **Android NDK `27.2.12479018`** instalado en `$ANDROID_HOME/ndk/27.2.12479018`.
4. **Variables de entorno** configuradas en tu shell:

   ```bash
   export JAVA_HOME=/usr/lib/jvm/java-21-openjdk
   export ANDROID_HOME="$HOME/Android/Sdk"
   export ANDROID_SDK_ROOT="$ANDROID_HOME"
   export NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018"
   export PATH="$JAVA_HOME/bin:$ANDROID_HOME/platform-tools:$ANDROID_HOME/build-tools/35.0.0:$NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH"
   ```

5. **Targets de Rust para Android:**

   ```bash
   rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
   ```

   *(Para teléfonos físicos modernos basta como mínimo `aarch64-linux-android`.)*

6. **Dependencias del frontend instaladas:**

   ```bash
   npm install
   ```

---

## Inicialización, endurecimiento y compilación del APK

Ejecuta estos comandos desde la raíz del repositorio (con las variables de entorno anteriores exportadas):

```bash
# 1. Generar el proyecto Android (solo la primera vez)
npm run tauri android init -- --ci

# 2. Aplicar endurecimiento nativo en src-tauri/gen/android/ (no versionado):
#    - MainActivity.kt: window.setFlags(FLAG_SECURE, FLAG_SECURE) tras super.onCreate()
#    - AndroidManifest.xml: android:allowBackup="false" y android:fullBackupContent="false"

# 3. Compilar el APK release solo para ARM64 (usando config móvil sin quick-access)
npm run tauri android build -- --apk --target aarch64 --config src-tauri/tauri.android.conf.json
```

Para desarrollo interactivo en un emulador o dispositivo conectado por USB con depuración ADB:

```bash
npm run tauri android dev
```

El APK sin firmar generado por Gradle queda en:
`src-tauri/gen/android/app/build/outputs/apk/universal/release/app-universal-release-unsigned.apk`

---

## Alineado y firma de release (keystore fuera del repositorio)

> **Seguridad:** el keystore (`.jks`) y su contraseña **nunca** deben guardarse dentro del repositorio Git. Guárdalos en `~/.config/zerovault/` con permisos `0700` (directorio) y `0600` (archivos).

```bash
KS_DIR="$HOME/.config/zerovault"
KS="$KS_DIR/android-release.jks"
PASS_FILE="$KS_DIR/android-release.pass"
UNSIGNED="src-tauri/gen/android/app/build/outputs/apk/universal/release/app-universal-release-unsigned.apk"
OUT="dist-android/ZeroVault-v0.5.0-arm64.apk"

# 1. Crear keystore la primera vez (si aún no existe)
mkdir -p "$KS_DIR" && chmod 700 "$KS_DIR"
umask 077 && openssl rand -base64 32 | tr -d '\n' > "$PASS_FILE" && chmod 600 "$PASS_FILE"
keytool -genkeypair -v -keystore "$KS" -alias zerovault \
  -keyalg RSA -keysize 2048 -validity 10000 \
  -storepass:file "$PASS_FILE" -keypass:file "$PASS_FILE" \
  -dname "CN=ZeroVault, OU=Local, O=ZeroVault, L=Local, ST=Local, C=AR"
chmod 600 "$KS"

# 2. Alinear, firmar y verificar
mkdir -p dist-android
zipalign -f -p 4 "$UNSIGNED" /tmp/zerovault-aligned.apk
apksigner sign --ks "$KS" --ks-key-alias zerovault \
  --ks-pass "file:$PASS_FILE" \
  --out "$OUT" /tmp/zerovault-aligned.apk
rm -f /tmp/zerovault-aligned.apk

apksigner verify --verbose "$OUT"
```

---

## Endurecimiento nativo y Autofill Framework (Android / `v0.4`)

Esta carpeta incluye las plantillas nativas Kotlin/XML listas para integrar tras ejecutar `npx tauri android init`, respaldadas por el núcleo de verificación en Rust ([`src-tauri/src/services/android_autofill.rs`](../../src-tauri/src/services/android_autofill.rs)):

- [`autofill/ZeroVaultAutofillService.kt`](autofill/ZeroVaultAutofillService.kt): implementación de `android.service.autofill.AutofillService` (API 26+).
- [`autofill/AndroidManifest.autofill.xml`](autofill/AndroidManifest.autofill.xml): declaración `<service>` con `android.permission.BIND_AUTOFILL_SERVICE` e *intent-filter* de Autofill.
- [`autofill/autofill_service.xml`](autofill/autofill_service.xml): recurso `<autofill-service>` apuntando a `com.zerovault.app.MainActivity`.

### Pasos de integración de Android Autofill

1. Inicializa el proyecto nativo con `npx tauri android init` (requiere Android SDK/NDK).
2. Copia `ZeroVaultAutofillService.kt` en:
   `src-tauri/gen/android/app/src/main/java/com/zerovault/app/autofill/ZeroVaultAutofillService.kt`
3. Copia `autofill_service.xml` en:
   `src-tauri/gen/android/app/src/main/res/xml/autofill_service.xml`
4. Fusiona el bloque `<service>` de `AndroidManifest.autofill.xml` dentro de `<application>` en:
   `src-tauri/gen/android/app/src/main/AndroidManifest.xml`
   *(recomendado añadir `android:allowBackup="false"` en `<application>` y el string `zerovault_autofill_service_label` en `res/values/strings.xml`).*
5. En Android 11+ (API 30+), habilita visibilidad de paquetes (`<queries>` o `QUERY_ALL_PACKAGES` justificado para gestores de contraseñas) para que `PackageManager.getPackageInfo` pueda leer la firma de la aplicación llamante.
6. Conecta el objeto `VaultBridge` mediante JNI o plugin móvil de Tauri v2 para invocar:
   `zerovault_lib::services::android_autofill::query_autofill_candidates(unlocked, &items, &query)`
   usando el contrato JSON `camelCase` (`packageName`, `sha256CertFingerprint`, `webDomain`).

### Verificación de firma SHA-256 (defensa contra apps falsas)

En Android, comprobar únicamente el `packageName` es inseguro porque un APK malicioso puede suplantar el identificador de otra aplicación si no coincide el certificado de firma:

- `ZeroVaultAutofillService` obtiene el certificado real del paquete llamante mediante `PackageManager.GET_SIGNING_CERTIFICATES` en **API 28+** (`signingInfo.apkContentsSigners` / `signingCertificateHistory`) con respaldo `GET_SIGNATURES` en **API 26–27**.
- Calcula el hash con `MessageDigest.getInstance("SHA-256")` y lo envía como cadena hexadecimal en mayúsculas de **64 caracteres**.
- El núcleo Rust valida el formato y compara la huella en **tiempo constante** (`subtle::ConstantTimeEq`) contra el `AndroidAppBinding` guardado en el login. Si la firma no coincide, devuelve una lista vacía.
- Cuando la petición proviene de un navegador móvil con `webDomain` (preservando el esquema `http`/`https` en API 28+), Rust además aplica `domain_match::item_matches_url` para impedir *phishing* por subdominios falsos o degradación HTTPS→HTTP.
- Si la bóveda está bloqueada, el servicio verifica el estado **antes** de consultar credenciales y devuelve únicamente un *dataset* de autenticación para desbloquear ZeroVault (o `null`), con **cero credenciales expuestas**.

### `FLAG_SECURE` y `BiometricPrompt`

- **`FLAG_SECURE`:** añadir en `MainActivity.onCreate` (antes o justo después de `super.onCreate`) para bloquear capturas de pantalla, grabación y miniaturas en el selector de aplicaciones recientes cuando la bóveda esté visible:

  ```kotlin
  window.setFlags(
      android.view.WindowManager.LayoutParams.FLAG_SECURE,
      android.view.WindowManager.LayoutParams.FLAG_SECURE
  )
  ```

- **`BiometricPrompt`:** desbloqueo rápido del SO respaldado por *Android Keystore*. Cuando `ZeroVaultAutofillService` devuelve un `FillResponse` autenticado (`setAuthentication`) porque la bóveda está bloqueada, el `IntentSender` abre la pantalla de desbloqueo de ZeroVault para autenticar al usuario con `BiometricPrompt` (o contraseña maestra) antes de devolver `AutofillManager.EXTRA_AUTHENTICATION_RESULT`.
- **Escaneo QR en cámara *(planificado)*:** integración directa del escáner nativo para emparejamiento P2P y alta de 2FA (TOTP).

---

## Passkeys / Credential Manager API (Android 14+ / `v0.5`)

Para ofrecer **Passkeys** nativas en Android 14+ (API 34+), el repositorio incluye la plantilla:

- [`passkeys/ZeroVaultCredentialProviderService.kt`](passkeys/ZeroVaultCredentialProviderService.kt): implementación de `android.service.credentials.CredentialProviderService` que gestiona `onBeginCreateCredentialRequest`, `onBeginGetCredentialRequest` y `onClearCredentialStateRequest`.

### Pasos de integración de Credential Manager

1. Inicializa el proyecto nativo con `npx tauri android init` (requiere Android SDK API 34+ y NDK).
2. Copia `ZeroVaultCredentialProviderService.kt` en:
   `src-tauri/gen/android/app/src/main/java/com/zerovault/app/passkeys/ZeroVaultCredentialProviderService.kt`
3. Añade la dependencia `androidx.credentials:credentials-provider` en `build.gradle`.
4. Declara el servicio en `AndroidManifest.xml` dentro de `<application>`:

   ```xml
   <service
       android:name=".passkeys.ZeroVaultCredentialProviderService"
       android:exported="true"
       android:label="@string/zerovault_passkey_provider_label"
       android:permission="android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE">
       <intent-filter>
           <action android:name="android.service.credentials.CredentialProviderService" />
       </intent-filter>
       <meta-data
           android:name="android.credentials.provider"
           android:resource="@xml/credential_provider_service" />
   </service>
   ```

5. Conecta `PasskeyVaultBridge` mediante JNI / plugin móvil de Tauri v2 hacia `zerovault_lib::services::passkeys`:
   - `validate_rp_id_for_origin(rp_id, origin)`
   - `create_passkey(...)` (ES256 P-256 / Ed25519)
   - `sign_passkey_assertion(&mut cred, origin, challenge)`
6. **Seguridad y verificación de firma SHA-256:**
   - Si la bóveda está bloqueada, el servicio devuelve únicamente una acción de desbloqueo (`AuthenticationAction` / `CreateEntry`) con **cero Passkeys expuestas**.
   - Siempre se verifica el certificado de firma SHA-256 (`GET_SIGNING_CERTIFICATES`) de la aplicación llamante en formato hexadecimal de 64 caracteres.
   - Para navegadores que solicitan Passkeys en nombre de un sitio web, `callingAppInfo.getOrigin(privilegedAllowlistJson)` debe validarse estrictamente contra una allowlist de navegadores confiables (Digital Asset Links / `assetlinks.json`) antes de aceptar `origin`.
