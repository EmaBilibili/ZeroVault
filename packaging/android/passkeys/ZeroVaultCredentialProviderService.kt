package com.zerovault.app.passkeys

import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.service.credentials.BeginCreateCredentialRequest
import android.service.credentials.BeginCreateCredentialResponse
import android.service.credentials.BeginCreatePublicKeyCredentialRequest
import android.service.credentials.BeginGetCredentialRequest
import android.service.credentials.BeginGetCredentialResponse
import android.service.credentials.BeginGetPublicKeyCredentialOption
import android.service.credentials.ClearCredentialStateRequest
import android.service.credentials.CreateEntry
import android.service.credentials.CredentialEntry
import android.service.credentials.CredentialProviderService
import android.service.credentials.PublicKeyCredentialEntry
import android.service.credentials.RemoteEntry
import androidx.annotation.RequiresApi
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.CallingAppInfo
import java.security.MessageDigest

/**
 * Plantilla nativa de Credential Manager / Passkeys para ZeroVault (Android 14+, API 34+).
 *
 * Garantías de seguridad:
 * 1. Verifica el estado de bloqueo de la bóveda ANTES de leer o exponer metadatos de Passkeys.
 *    Mientras la bóveda está bloqueada, nunca se revelan cuentas, títulos ni `rpId` guardados.
 * 2. Extrae el `packageName` y la huella SHA-256 del certificado de firma del APK llamante
 *    mediante `PackageManager.GET_SIGNING_CERTIFICATES` (cadena hex mayúscula de 64 chars).
 *    Para navegadores privilegiados, `callingAppInfo.getOrigin(privilegedAllowlistJson)` debe
 *    validarse estrictamente contra una lista embebida de navegadores confiables (Digital Asset Links).
 * 3. Delega la validación anti-phishing de `rpId`/`origin` y toda la criptografía ES256/Ed25519
 *    al núcleo Rust:
 *    - `zerovault_lib::services::passkeys::validate_rp_id_for_origin`
 *    - `zerovault_lib::services::passkeys::create_passkey`
 *    - `zerovault_lib::services::passkeys::sign_passkey_assertion`
 * 4. Nunca registra claves privadas PKCS#8, retos (`challenge`), firmas ni `userHandle` en Logcat.
 *
 * Integración (tras `npx tauri android init`):
 * - Copiar en `src-tauri/gen/android/app/src/main/java/com/zerovault/app/passkeys/`.
 * - Declarar `<service>` en `AndroidManifest.xml` con permiso
 *   `android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE` y metadatos `android.credentials.provider`.
 * - Conectar [PasskeyVaultBridge] mediante JNI o plugin móvil de Tauri v2.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class ZeroVaultCredentialProviderService : CredentialProviderService() {

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, android.credentials.CreateCredentialException>
    ) {
        if (cancellationSignal.isCanceled) {
            callback.onResult(BeginCreateCredentialResponse.Builder().build())
            return
        }

        // Solo manejar creación de Passkeys (`PublicKeyCredential`).
        if (request !is BeginCreatePublicKeyCredentialRequest) {
            callback.onResult(BeginCreateCredentialResponse.Builder().build())
            return
        }

        val callingApp = extractCallingAppContext(request.callingAppInfo)
        if (callingApp == null) {
            // Fallar cerrado si no es posible identificar o verificar la firma SHA-256 de la app.
            callback.onResult(BeginCreateCredentialResponse.Builder().build())
            return
        }

        val responseBuilder = BeginCreateCredentialResponse.Builder()

        // Si la bóveda está bloqueada, exponer únicamente una entrada que abre ZeroVault
        // para desbloquear con BiometricPrompt / contraseña maestra antes de crear la Passkey.
        if (!PasskeyVaultBridge.isVaultUnlocked()) {
            val unlockPendingIntent = buildActionPendingIntent(
                action = ACTION_CREATE_PASSKEY,
                requestCode = REQUEST_CODE_CREATE_UNLOCK
            ) ?: run {
                callback.onResult(responseBuilder.build())
                return
            }

            val unlockEntry = CreateEntry.Builder(
                accountName = "ZeroVault bloqueado · Desbloquear para crear Passkey",
                pendingIntent = unlockPendingIntent
            ).build()
            responseBuilder.addCreateEntry(unlockEntry)
            callback.onResult(responseBuilder.build())
            return
        }

        val requestJson = request.requestJson
        val rpId = extractJsonStringField(requestJson, "rp", "id")
            ?: extractJsonStringField(requestJson, "rpId")
        val origin = callingApp.verifiedOrigin ?: rpId?.let { "https://$it" }

        if (rpId.isNullOrBlank() || origin.isNullOrBlank()) {
            callback.onResult(responseBuilder.build())
            return
        }

        // Validar `rpId` contra `origin` en Rust antes de ofrecer guardar la Passkey.
        if (!PasskeyVaultBridge.validateRpIdForOrigin(rpId, origin)) {
            callback.onResult(responseBuilder.build())
            return
        }

        val createPendingIntent = buildActionPendingIntent(
            action = ACTION_CREATE_PASSKEY,
            requestCode = REQUEST_CODE_CREATE_PASSKEY,
            rpId = rpId,
            origin = origin,
            packageName = callingApp.packageName,
            sha256Fingerprint = callingApp.sha256CertFingerprint
        ) ?: run {
            callback.onResult(responseBuilder.build())
            return
        }

        val entry = CreateEntry.Builder(
            accountName = "Guardar Passkey en ZeroVault ($rpId)",
            pendingIntent = createPendingIntent
        ).build()
        responseBuilder.addCreateEntry(entry)

        // Opcional: si no hay sesión local lista, no adjuntar RemoteEntry para evitar flujos externos.
        @Suppress("UNUSED_VARIABLE")
        val remoteEntryUnused: RemoteEntry? = null

        callback.onResult(responseBuilder.build())
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, android.credentials.GetCredentialException>
    ) {
        if (cancellationSignal.isCanceled) {
            callback.onResult(BeginGetCredentialResponse.Builder().build())
            return
        }

        val callingApp = extractCallingAppContext(request.callingAppInfo)
        if (callingApp == null) {
            callback.onResult(BeginGetCredentialResponse.Builder().build())
            return
        }

        val publicKeyOptions = request.beginGetCredentialOptions
            .filterIsInstance<BeginGetPublicKeyCredentialOption>()
        if (publicKeyOptions.isEmpty()) {
            callback.onResult(BeginGetCredentialResponse.Builder().build())
            return
        }

        val responseBuilder = BeginGetCredentialResponse.Builder()

        // 1. Verificar bloqueo ANTES de consultar Passkeys existentes.
        if (!PasskeyVaultBridge.isVaultUnlocked()) {
            val unlockIntent = buildActionPendingIntent(
                action = ACTION_UNLOCK_FOR_GET,
                requestCode = REQUEST_CODE_GET_UNLOCK
            ) ?: run {
                callback.onResult(responseBuilder.build())
                return
            }

            // En AndroidX CredentialProvider, usar AuthenticationAction para exigir desbloqueo
            // sin filtrar ninguna credencial mientras la bóveda está cerrada.
            val authAction = AuthenticationAction(
                title = "ZeroVault bloqueado · Desbloquear para ver Passkeys",
                pendingIntent = unlockIntent
            )
            responseBuilder.addAuthenticationAction(
                android.service.credentials.Action(authAction.title, authAction.pendingIntent)
            )
            callback.onResult(responseBuilder.build())
            return
        }

        // 2. Consultar Passkeys coincidentes en Rust por `rpId` + `origin` + firma SHA-256.
        for ((index, option) in publicKeyOptions.withIndex()) {
            val rpId = extractJsonStringField(option.requestJson, "rpId") ?: continue
            val origin = callingApp.verifiedOrigin ?: "https://$rpId"

            if (!PasskeyVaultBridge.validateRpIdForOrigin(rpId, origin)) {
                continue
            }

            val matches = try {
                PasskeyVaultBridge.queryPasskeys(
                    PasskeyLookupQuery(
                        rpId = rpId,
                        origin = origin,
                        packageName = callingApp.packageName,
                        sha256CertFingerprint = callingApp.sha256CertFingerprint
                    )
                )
            } catch (_: Exception) {
                emptyList()
            }

            for ((matchIdx, match) in matches.withIndex()) {
                val assertPendingIntent = buildActionPendingIntent(
                    action = ACTION_GET_PASSKEY,
                    requestCode = REQUEST_CODE_GET_BASE + (index * 100) + matchIdx,
                    rpId = match.rpId,
                    origin = origin,
                    packageName = callingApp.packageName,
                    sha256Fingerprint = callingApp.sha256CertFingerprint,
                    passkeyId = match.id
                ) ?: continue

                val entry: CredentialEntry = PublicKeyCredentialEntry.Builder(
                    context = this,
                    username = match.userName.ifBlank { match.itemTitle },
                    pendingIntent = assertPendingIntent,
                    beginGetPublicKeyCredentialOption = option
                )
                    .setDisplayName(match.itemTitle)
                    .build()

                responseBuilder.addCredentialEntry(entry)
            }
        }

        callback.onResult(responseBuilder.build())
    }

    override fun onClearCredentialStateRequest(
        request: ClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, android.credentials.ClearCredentialStateException>
    ) {
        // ZeroVault no mantiene caché de estado de sesión de Credential Manager en disco.
        // Notificamos a la capa puente para limpiar cualquier solicitud efímera en memoria.
        PasskeyVaultBridge.clearPendingPasskeyRequests()
        callback.onResult(null)
    }

    /**
     * Extrae el paquete llamante, su huella SHA-256 de firma y (si aplica a un navegador
     * privilegiado incluido en `PRIVILEGED_ALLOWLIST_JSON`) el origen web verificado.
     *
     * IMPORTANTE:
     * En Android 14+, validar únicamente `packageName` es inseguro porque un APK malicioso
     * podría suplantar un paquete. Siempre se calcula SHA-256 sobre el certificado de firma
     * activo (`GET_SIGNING_CERTIFICATES`) y se entrega al núcleo Rust.
     */
    private fun extractCallingAppContext(callingInfo: android.service.credentials.CallingAppInfo?): CallingAppContext? {
        if (callingInfo == null) return null
        val pkgName = callingInfo.packageName.takeIf { it.isNotBlank() } ?: return null
        val sha256 = extractApkSha256Fingerprint(pkgName) ?: return null

        val verifiedOrigin = try {
            val allowlist = PasskeyVaultBridge.privilegedBrowsersAllowlistJson()
            if (allowlist.isNotBlank()) {
                val compatInfo = CallingAppInfo.create(
                    packageName = pkgName,
                    signingInfo = callingInfo.signingInfo,
                    origin = callingInfo.getOrigin(allowlist)
                )
                compatInfo.getOrigin(allowlist)
            } else {
                null
            }
        } catch (_: IllegalArgumentException) {
            // La app no es un navegador privilegiado autorizado -> origen web no confiable.
            null
        } catch (_: SecurityException) {
            null
        }

        return CallingAppContext(
            packageName = pkgName,
            sha256CertFingerprint = sha256,
            verifiedOrigin = verifiedOrigin
        )
    }

    private fun extractApkSha256Fingerprint(packageName: String): String? {
        return try {
            val pkgInfo = packageManager.getPackageInfo(
                packageName,
                PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong())
            )
            val signingInfo = pkgInfo.signingInfo ?: return null
            val signatures = if (signingInfo.hasMultipleSigners()) {
                signingInfo.apkContentsSigners
            } else {
                signingInfo.signingCertificateHistory
            }
            val activeSignature = signatures?.lastOrNull() ?: return null
            val digest = MessageDigest.getInstance("SHA-256").digest(activeSignature.toByteArray())
            digest.joinToString(separator = "") { byte -> "%02X".format(byte) }
        } catch (_: Exception) {
            null
        }
    }

    private fun buildActionPendingIntent(
        action: String,
        requestCode: Int,
        rpId: String? = null,
        origin: String? = null,
        packageName: String? = null,
        sha256Fingerprint: String? = null,
        passkeyId: String? = null
    ): PendingIntent? {
        val intent = packageManager.getLaunchIntentForPackage(this.packageName) ?: return null
        intent.action = action
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (rpId != null) intent.putExtra(EXTRA_RP_ID, rpId)
        if (origin != null) intent.putExtra(EXTRA_ORIGIN, origin)
        if (packageName != null) intent.putExtra(EXTRA_CALLING_PACKAGE, packageName)
        if (sha256Fingerprint != null) intent.putExtra(EXTRA_CALLING_SHA256, sha256Fingerprint)
        if (passkeyId != null) intent.putExtra(EXTRA_PASSKEY_ID, passkeyId)

        val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
        return PendingIntent.getActivity(this, requestCode, intent, flags)
    }

    private fun extractJsonStringField(json: String, vararg path: String): String? {
        return try {
            var current = org.json.JSONObject(json)
            for (i in 0 until path.size - 1) {
                current = current.optJSONObject(path[i]) ?: return null
            }
            current.optString(path.last()).takeIf { it.isNotBlank() }
        } catch (_: Exception) {
            null
        }
    }

    private data class CallingAppContext(
        val packageName: String,
        val sha256CertFingerprint: String,
        val verifiedOrigin: String?
    )

    companion object {
        const val ACTION_CREATE_PASSKEY = "com.zerovault.app.ACTION_CREATE_PASSKEY"
        const val ACTION_GET_PASSKEY = "com.zerovault.app.ACTION_GET_PASSKEY"
        const val ACTION_UNLOCK_FOR_GET = "com.zerovault.app.ACTION_UNLOCK_FOR_GET"

        const val EXTRA_RP_ID = "com.zerovault.app.EXTRA_RP_ID"
        const val EXTRA_ORIGIN = "com.zerovault.app.EXTRA_ORIGIN"
        const val EXTRA_CALLING_PACKAGE = "com.zerovault.app.EXTRA_CALLING_PACKAGE"
        const val EXTRA_CALLING_SHA256 = "com.zerovault.app.EXTRA_CALLING_SHA256"
        const val EXTRA_PASSKEY_ID = "com.zerovault.app.EXTRA_PASSKEY_ID"

        private const val REQUEST_CODE_CREATE_UNLOCK = 0x5B01
        private const val REQUEST_CODE_CREATE_PASSKEY = 0x5B02
        private const val REQUEST_CODE_GET_UNLOCK = 0x5B03
        private const val REQUEST_CODE_GET_BASE = 0x5C00
    }
}

/**
 * Consulta segura de Passkeys hacia el puente Rust (`zerovault_lib::services::passkeys`).
 */
data class PasskeyLookupQuery(
    val rpId: String,
    val origin: String,
    val packageName: String,
    val sha256CertFingerprint: String
)

/**
 * Resumen seguro (sin clave privada) para mostrar en el selector nativo de Android 14+.
 */
data class PasskeyEntrySummary(
    val id: String,
    val itemId: String,
    val itemTitle: String,
    val rpId: String,
    val userName: String
)

/**
 * Contrato del puente JNI / plugin móvil de Tauri v2 hacia `zerovault_lib::services::passkeys`.
 *
 * Implementación esperada en Rust:
 * - `validate_rp_id_for_origin(rp_id, origin)`
 * - `create_passkey(rp_id, rp_name, origin, user_id, user_name, user_display_name, challenge, alg)`
 * - `sign_passkey_assertion(&mut cred, origin, challenge)`
 *
 * Seguridad: la plantilla falla cerrado (bóveda bloqueada, cero coincidencias) hasta que el
 * binding JNI de la app móvil esté conectado.
 */
object PasskeyVaultBridge {

    fun isVaultUnlocked(): Boolean {
        // TODO(v0.5-android-jni): conectar al estado de sesión en RAM de Tauri/Rust.
        return false
    }

    fun privilegedBrowsersAllowlistJson(): String {
        // TODO(v0.5-android-jni): devolver JSON allowlist de navegadores confiables (Digital Asset Links)
        // para permitir `callingAppInfo.getOrigin(allowlist)` de forma verificable.
        return ""
    }

    fun validateRpIdForOrigin(rpId: String, origin: String): Boolean {
        // TODO(v0.5-android-jni): delegar a `zerovault_lib::services::passkeys::validate_rp_id_for_origin`.
        return false
    }

    fun queryPasskeys(query: PasskeyLookupQuery): List<PasskeyEntrySummary> {
        // TODO(v0.5-android-jni): filtrar Passkeys en Rust por `rpId`, `origin` y firma SHA-256.
        // Nunca exponer `privateKeyPkcs8B64url` en el selector.
        return emptyList()
    }

    fun clearPendingPasskeyRequests() {
        // TODO(v0.5-android-jni): limpiar solicitudes efímeras en memoria si existen.
    }
}
