package com.zerovault.app.autofill

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Intent
import android.content.IntentSender
import android.content.pm.PackageManager
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.annotation.RequiresApi
import java.security.MessageDigest

/**
 * Plantilla nativa de Autofill Framework para ZeroVault (Android API 26+).
 *
 * Garantías de seguridad:
 * 1. Verifica el estado de bloqueo de la bóveda ANTES de consultar credenciales.
 *    Mientras la bóveda está bloqueada nunca se exponen títulos, usuarios ni contraseñas.
 * 2. Extrae el `packageName` real del `AssistStructure` junto con la huella SHA-256
 *    del certificado de firma del APK (`GET_SIGNING_CERTIFICATES` en API 28+, con
 *    respaldo `GET_SIGNATURES` en API 26-27) en formato hexadecimal mayúscula (64 chars).
 *    Esto evita que una app falsa con el mismo `packageName` robe credenciales.
 * 3. Delega la resolución y comparación en tiempo constante a Rust:
 *    `zerovault_lib::services::android_autofill::query_autofill_candidates`.
 * 4. Nunca registra contraseñas, usuarios, códigos 2FA ni huellas en Logcat.
 *
 * Integración:
 * - Copiar en `src-tauri/gen/android/app/src/main/java/com/zerovault/app/autofill/`.
 * - Fusionar `AndroidManifest.autofill.xml` en `AndroidManifest.xml`.
 * - Copiar `autofill_service.xml` en `res/xml/autofill_service.xml`.
 * - Conectar [VaultBridge] mediante JNI o plugin móvil de Tauri v2.
 */
@RequiresApi(Build.VERSION_CODES.O)
class ZeroVaultAutofillService : AutofillService() {

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback
    ) {
        if (cancellationSignal.isCanceled) {
            callback.onSuccess(null)
            return
        }

        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess(null)
            return
        }

        val parsed = parseAssistStructure(structure)
        val targetIds = parsed.targetAutofillIds()
        if (targetIds.isEmpty()) {
            callback.onSuccess(null)
            return
        }

        // 1. Verificar bloqueo ANTES de consultar la bóveda o extraer metadatos sensibles.
        if (!VaultBridge.isVaultUnlocked()) {
            val unlockSender = buildUnlockIntentSender()
            if (unlockSender == null) {
                // Sin IntentSender configurado: fallar cerrado con CERO credenciales expuestas.
                callback.onSuccess(null)
                return
            }

            val lockedPresentation = buildPresentation("ZeroVault bloqueado · Toca para desbloquear")
            val lockedResponse = FillResponse.Builder()
                .setAuthentication(targetIds, unlockSender, lockedPresentation)
                .build()
            callback.onSuccess(lockedResponse)
            return
        }

        // 2. Identificar aplicación llamante y su huella SHA-256 de firma.
        val packageName = parsed.packageName
        if (packageName.isNullOrBlank()) {
            callback.onSuccess(null)
            return
        }

        val sha256Fingerprint = extractApkSha256Fingerprint(packageName)
        if (sha256Fingerprint == null) {
            // Fallar cerrado: nunca omitir verificación de firma si no se puede leer el certificado.
            callback.onSuccess(null)
            return
        }

        // 3. Consultar candidatos en Rust (`query_autofill_candidates`).
        val query = AndroidAutofillQuery(
            packageName = packageName,
            sha256CertFingerprint = sha256Fingerprint,
            webDomain = parsed.normalizedWebOrigin()
        )
        val candidates = try {
            VaultBridge.queryCandidates(query)
        } catch (_: VaultLockedException) {
            callback.onSuccess(null)
            return
        } catch (_: Exception) {
            callback.onSuccess(null)
            return
        }

        val responseBuilder = FillResponse.Builder()
        var datasetCount = 0

        for (candidate in candidates) {
            val dataset = buildDataset(candidate, parsed) ?: continue
            responseBuilder.addDataset(dataset)
            datasetCount += 1
        }

        // Habilitar SaveInfo para flujos de alta/actualización cuando haya campos válidos.
        buildSaveInfo(parsed)?.let { responseBuilder.setSaveInfo(it) }

        if (datasetCount == 0 && !parsed.hasPasswordField()) {
            callback.onSuccess(null)
            return
        }

        callback.onSuccess(responseBuilder.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onFailure("No se encontró estructura del formulario para guardar.")
            return
        }

        // No persistir ni exponer credenciales mientras la bóveda esté bloqueada.
        if (!VaultBridge.isVaultUnlocked()) {
            callback.onFailure("Desbloquea ZeroVault antes de guardar credenciales.")
            return
        }

        val parsed = parseAssistStructure(structure)
        val packageName = parsed.packageName
        if (packageName.isNullOrBlank()) {
            callback.onFailure("No se pudo identificar la aplicación de origen.")
            return
        }

        val sha256Fingerprint = extractApkSha256Fingerprint(packageName)
        if (sha256Fingerprint == null) {
            callback.onFailure("No se pudo verificar la firma SHA-256 de la aplicación.")
            return
        }

        val password = parsed.passwordValue
        if (password.isNullOrEmpty()) {
            callback.onFailure("No se detectó contraseña en el formulario.")
            return
        }

        val pendingSave = PendingSaveCredential(
            packageName = packageName,
            sha256CertFingerprint = sha256Fingerprint,
            webDomain = parsed.normalizedWebOrigin(),
            username = parsed.usernameValue,
            password = password
        )

        // Hook seguro de confirmación: la app principal debe mostrar un diálogo explícito
        // (y preferentemente BiometricPrompt si se requiere) antes de escribir en la bóveda.
        val confirmed = VaultBridge.requestSaveConfirmation(this, pendingSave)
        if (confirmed) {
            callback.onSuccess()
        } else {
            callback.onFailure("Guardado cancelado o pendiente de confirmación en ZeroVault.")
        }
    }

    /**
     * Extrae la huella SHA-256 del certificado de firma del APK en 64 hexadecimales
     * en mayúsculas (sin separadores), compatible directamente con
     * `zerovault_lib::services::android_autofill::normalize_sha256_fingerprint`.
     *
     * Nota de Android 11+ (API 30+): debido al filtrado de visibilidad de paquetes,
     * el manifiesto debe declarar `<queries>` adecuado o `QUERY_ALL_PACKAGES` justificado
     * para que `getPackageInfo` pueda consultar la firma de la app llamante.
     */
    private fun extractApkSha256Fingerprint(packageName: String): String? {
        return try {
            val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val flags = PackageManager.GET_SIGNING_CERTIFICATES
                val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    packageManager.getPackageInfo(
                        packageName,
                        PackageManager.PackageInfoFlags.of(flags.toLong())
                    )
                } else {
                    @Suppress("DEPRECATION")
                    packageManager.getPackageInfo(packageName, flags)
                }
                val signingInfo = pkgInfo.signingInfo ?: return null
                if (signingInfo.hasMultipleSigners()) {
                    signingInfo.apkContentsSigners
                } else {
                    signingInfo.signingCertificateHistory
                }
            } else {
                @Suppress("DEPRECATION")
                val pkgInfo = packageManager.getPackageInfo(
                    packageName,
                    PackageManager.GET_SIGNATURES
                )
                @Suppress("DEPRECATION")
                pkgInfo.signatures
            }

            // En historiales de rotación de clave, el certificado activo más reciente es el último.
            val activeSignature = signatures?.lastOrNull() ?: return null
            val digest = MessageDigest.getInstance("SHA-256").digest(activeSignature.toByteArray())
            digest.joinToString(separator = "") { byte -> "%02X".format(byte) }
        } catch (_: Exception) {
            null
        }
    }

    private fun parseAssistStructure(structure: AssistStructure): ParsedStructure {
        val parsed = ParsedStructure(
            packageName = structure.activityComponent?.packageName
        )

        for (i in 0 until structure.windowNodeCount) {
            val rootNode = structure.getWindowNodeAt(i).rootViewNode
            traverseNode(rootNode, parsed)
        }

        return parsed
    }

    private fun traverseNode(node: AssistStructure.ViewNode, parsed: ParsedStructure) {
        if (parsed.webDomain == null && !node.webDomain.isNullOrBlank()) {
            parsed.webDomain = node.webDomain
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && !node.webScheme.isNullOrBlank()) {
                parsed.webScheme = node.webScheme
            }
        }

        val autofillId = node.autofillId
        if (autofillId != null) {
            val hints = node.autofillHints.orEmpty()
            val textValue = node.autofillValue?.takeIf { it.isText }?.textValue?.toString()

            val isUsernameOrEmail = hints.any {
                it == View.AUTOFILL_HINT_USERNAME || it == View.AUTOFILL_HINT_EMAIL_ADDRESS
            }
            val isPassword = hints.any { it == View.AUTOFILL_HINT_PASSWORD }

            if (isUsernameOrEmail && parsed.usernameId == null) {
                parsed.usernameId = autofillId
                if (!textValue.isNullOrEmpty()) {
                    parsed.usernameValue = textValue
                }
            } else if (isPassword && parsed.passwordId == null) {
                parsed.passwordId = autofillId
                if (!textValue.isNullOrEmpty()) {
                    parsed.passwordValue = textValue
                }
            }
        }

        for (i in 0 until node.childCount) {
            traverseNode(node.getChildAt(i), parsed)
        }
    }

    private fun buildDataset(
        candidate: AndroidAutofillCandidate,
        parsed: ParsedStructure
    ): Dataset? {
        val label = buildString {
            append(candidate.title)
            if (!candidate.username.isNullOrBlank()) {
                append(" · ")
                append(candidate.username)
            }
            if (candidate.hasTotp) {
                append(" · 2FA")
            }
        }
        val presentation = buildPresentation(label)
        val builder = Dataset.Builder(presentation)
        var attachedValue = false

        val usernameId = parsed.usernameId
        if (usernameId != null && candidate.username != null) {
            builder.setValue(usernameId, AutofillValue.forText(candidate.username), presentation)
            attachedValue = true
        }

        val passwordId = parsed.passwordId
        if (passwordId != null && candidate.password != null) {
            builder.setValue(passwordId, AutofillValue.forText(candidate.password), presentation)
            attachedValue = true
        }

        return if (attachedValue) builder.build() else null
    }

    private fun buildSaveInfo(parsed: ParsedStructure): SaveInfo? {
        val saveIds = parsed.targetAutofillIds()
        if (saveIds.isEmpty() || !parsed.hasPasswordField()) {
            return null
        }

        var saveType = SaveInfo.SAVE_DATA_TYPE_PASSWORD
        if (parsed.usernameId != null) {
            saveType = saveType or SaveInfo.SAVE_DATA_TYPE_USERNAME
        }
        return SaveInfo.Builder(saveType, saveIds).build()
    }

    private fun buildPresentation(text: String): RemoteViews {
        val views = RemoteViews(packageName, android.R.layout.simple_list_item_1)
        views.setTextViewText(android.R.id.text1, text)
        return views
    }

    /**
     * Construye el [IntentSender] que abre ZeroVault para desbloquear la bóveda
     * (mediante `BiometricPrompt` o contraseña maestra) cuando el usuario toca el
     * dataset de bóveda bloqueada.
     *
     * Reemplazar la acción/actividad destino si se utiliza una `UnlockActivity` dedicada
     * que devuelva `AutofillManager.EXTRA_AUTHENTICATION_RESULT`.
     */
    private fun buildUnlockIntentSender(): IntentSender? {
        val unlockIntent = packageManager.getLaunchIntentForPackage(packageName) ?: return null
        unlockIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        unlockIntent.putExtra(EXTRA_AUTOFILL_UNLOCK_REQUEST, true)

        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        return PendingIntent.getActivity(this, REQUEST_CODE_UNLOCK, unlockIntent, flags)
            .intentSender
    }

    private class ParsedStructure(
        val packageName: String?,
        var webDomain: String? = null,
        var webScheme: String? = null,
        var usernameId: AutofillId? = null,
        var passwordId: AutofillId? = null,
        var usernameValue: String? = null,
        var passwordValue: String? = null
    ) {
        fun hasPasswordField(): Boolean = passwordId != null

        fun targetAutofillIds(): Array<AutofillId> {
            return listOfNotNull(usernameId, passwordId).toTypedArray()
        }

        /**
         * Preserva el esquema real (`https://` / `http://`) cuando Android API 28+ lo provee,
         * permitiendo que Rust (`domain_match::item_matches_url`) bloquee degradaciones
         * de HTTPS a HTTP y ataques de phishing por subdominio o lookalike.
         */
        fun normalizedWebOrigin(): String? {
            val domain = webDomain?.trim()?.takeIf { it.isNotEmpty() } ?: return null
            if (domain.startsWith("http://", ignoreCase = true) ||
                domain.startsWith("https://", ignoreCase = true)
            ) {
                return domain
            }
            val scheme = webScheme?.trim()?.lowercase()?.takeIf { it == "http" || it == "https" }
                ?: "https"
            return "$scheme://$domain"
        }
    }

    companion object {
        const val EXTRA_AUTOFILL_UNLOCK_REQUEST = "com.zerovault.app.EXTRA_AUTOFILL_UNLOCK_REQUEST"
        private const val REQUEST_CODE_UNLOCK = 0x4A01
    }
}

/**
 * Excepción lanzada por [VaultBridge] cuando Rust responde `AppError::VaultLocked`.
 */
class VaultLockedException : RuntimeException("ZeroVault is locked")

/**
 * Espejo 1:1 en camelCase de `crate::models::AndroidAutofillQuery` (`src-tauri/src/models/browser.rs`).
 */
data class AndroidAutofillQuery(
    val packageName: String,
    val sha256CertFingerprint: String,
    val webDomain: String?
)

/**
 * Espejo 1:1 en camelCase de `crate::models::AndroidAutofillCandidate` (`src-tauri/src/models/browser.rs`).
 */
data class AndroidAutofillCandidate(
    val id: String,
    val title: String,
    val username: String?,
    val password: String?,
    val hasTotp: Boolean
)

/**
 * Datos capturados en `onSaveRequest` antes de la confirmación explícita del usuario.
 */
data class PendingSaveCredential(
    val packageName: String,
    val sha256CertFingerprint: String,
    val webDomain: String?,
    val username: String?,
    val password: String
)

/**
 * Contrato del puente JNI / plugin móvil de Tauri v2 hacia el núcleo Rust de ZeroVault.
 *
 * Implementación esperada en Rust (`#[no_mangle] pub extern "system" fn Java_...`):
 *
 * 1. `isVaultUnlocked()` -> verifica si la sesión en RAM está desbloqueada sin filtrar datos.
 * 2. `queryCandidates(query)` -> deserializa [AndroidAutofillQuery] (JSON camelCase) e invoca:
 *
 *    ```rust
 *    let candidates = zerovault_lib::services::android_autofill::query_autofill_candidates(
 *        unlocked,
 *        &items,
 *        &query,
 *    )?;
 *    ```
 *
 *    Invariantes aplicadas por Rust:
 *    - Si `!unlocked` -> devuelve `AppError::VaultLocked` (mapear a [VaultLockedException]).
 *    - Valida formato de `package_name` y `sha256_cert_fingerprint` (64 hex).
 *    - Compara la huella SHA-256 en tiempo constante (`subtle::ConstantTimeEq`).
 *    - Para navegadores móviles (`web_domain`), valida con `domain_match::item_matches_url`.
 *    - Excluye elementos eliminados o que no sean `ItemKind::Login`.
 *
 * 3. `requestSaveConfirmation(context, pending)` -> abre la pantalla de confirmación de ZeroVault
 *    para que el usuario verifique el dominio/app antes de cifrar y persistir el login.
 */
object VaultBridge {

    fun isVaultUnlocked(): Boolean {
        // TODO(v0.4-android-jni): conectar al estado de sesión de Tauri/Rust.
        // Por seguridad, la plantilla falla cerrado (bloqueado) por defecto.
        return false
    }

    @Throws(VaultLockedException::class)
    fun queryCandidates(query: AndroidAutofillQuery): List<AndroidAutofillCandidate> {
        // TODO(v0.4-android-jni): serializar `query` a JSON camelCase e invocar vía JNI a
        // `zerovault_lib::services::android_autofill::query_autofill_candidates`.
        // Ejemplo de payload enviado a Rust:
        // {
        //   "packageName": "ar.com.mybank.app",
        //   "sha256CertFingerprint": "AABB...8899",
        //   "webDomain": "https://login.mybank.com.ar"
        // }
        throw VaultLockedException()
    }

    fun requestSaveConfirmation(
        service: ZeroVaultAutofillService,
        pending: PendingSaveCredential
    ): Boolean {
        // TODO(v0.4-android-jni): lanzar actividad/hoja de confirmación en ZeroVault con los datos
        // cifrados en memoria de proceso (nunca en Intent Extras si no están protegidos) y persistir
        // solo tras confirmación explícita del usuario.
        return false
    }
}
