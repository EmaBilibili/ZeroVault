import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import type {
	AppError,
	AppSettings,
	AppSettingsPatch,
	AttachmentMeta,
	AuthorizedExtension,
	AutoTypeStatus,
	BreachCheckReport,
	ConflictResolution,
	CopySecretKind,
	CxfImportResult,
	ExpiringItem,
	ExportFormat,
	Folder,
	GeneratedSecret,
	ImportFormat,
	ImportPreview,
	ImportResult,
	LanFirewallStatus,
	NmhBridgeStatus,
	PairingInfo,
	ParsedTotpInput,
	PasskeyAlgorithm,
	PasskeyCredential,
	PasskeySummary,
	PassphraseOptions,
	PasswordAuditReport,
	PasswordOptions,
	PasswordStrength,
	PendingPairingRequest,
	PendingPasskeyRequest,
	QuickUnlockStatus,
	ShortcutStatus,
	SyncConflictDetail,
	SyncFolderConfig,
	SyncPeerInfo,
	SyncServerStatus,
	SyncSummary,
	TotpCode,
	UpdateCheckResult,
	UpdateInstallResult,
	VaultItemDetail,
	VaultItemPayload,
	VaultItemSummary,
	VaultLockedEvent,
	VaultProfile,
	VaultStatus,
	WifiQrSvg
} from '$lib/types';

export function isTauriRuntime(): boolean {
	return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export function isAppError(value: unknown): value is AppError {
	return (
		typeof value === 'object' &&
		value !== null &&
		'code' in value &&
		'message' in value &&
		typeof (value as AppError).code === 'string' &&
		typeof (value as AppError).message === 'string'
	);
}

// --- Vault ---
export function getVaultStatus(): Promise<VaultStatus> {
	return invoke<VaultStatus>('get_vault_status');
}

export function createVault(path: string, masterPassword: string): Promise<VaultStatus> {
	return invoke<VaultStatus>('create_vault', { path, masterPassword });
}

export function unlockVault(path: string, masterPassword: string): Promise<VaultStatus> {
	return invoke<VaultStatus>('unlock_vault', { path, masterPassword });
}

export function lockVault(): Promise<void> {
	return invoke<void>('lock_vault');
}

export function changeMasterPassword(current: string, next: string): Promise<void> {
	return invoke<void>('change_master_password', { current, next });
}

export function estimatePasswordStrength(password: string): Promise<PasswordStrength> {
	return invoke<PasswordStrength>('estimate_password_strength', { password });
}

// --- Items ---
export function listItemSummaries(includeTrashed = false): Promise<VaultItemSummary[]> {
	return invoke<VaultItemSummary[]>('list_item_summaries', { includeTrashed });
}

export function getItemDetail(id: string): Promise<VaultItemDetail> {
	return invoke<VaultItemDetail>('get_item_detail', { id });
}

export function upsertItem(id: string | null, payload: VaultItemPayload): Promise<VaultItemDetail> {
	return invoke<VaultItemDetail>('upsert_item', { id, payload });
}

export function trashItem(id: string): Promise<void> {
	return invoke<void>('trash_item', { id });
}

export function restoreItem(id: string): Promise<void> {
	return invoke<void>('restore_item', { id });
}

export function deleteItemForever(id: string): Promise<void> {
	return invoke<void>('delete_item_forever', { id });
}

export function emptyTrash(): Promise<number> {
	return invoke<number>('empty_trash');
}

// --- Folders ---
export function listFolders(): Promise<Folder[]> {
	return invoke<Folder[]>('list_folders');
}

export function upsertFolder(id: string | null, name: string): Promise<Folder> {
	return invoke<Folder>('upsert_folder', { id, name });
}

export function deleteFolder(id: string): Promise<void> {
	return invoke<void>('delete_folder', { id });
}

// --- Tools ---
export function generatePassword(options: PasswordOptions): Promise<GeneratedSecret> {
	return invoke<GeneratedSecret>('generate_password', { options });
}

export function generatePassphrase(options: PassphraseOptions): Promise<GeneratedSecret> {
	return invoke<GeneratedSecret>('generate_passphrase', { options });
}

export function getTotpCode(itemId: string): Promise<TotpCode> {
	return invoke<TotpCode>('get_totp_code', { itemId });
}

export function parseTotpInput(rawOrImagePath: string): Promise<ParsedTotpInput> {
	return invoke<ParsedTotpInput>('parse_totp_input', { rawOrImagePath });
}

export function copySecret(value: string, kind: CopySecretKind): Promise<void> {
	return invoke<void>('copy_secret', { value, kind });
}

export function clearClipboardNow(): Promise<void> {
	return invoke<void>('clear_clipboard_now');
}

// --- Audit ---
export function runPasswordAudit(): Promise<PasswordAuditReport> {
	return invoke<PasswordAuditReport>('run_password_audit');
}

// --- Transfer ---
export function previewImport(format: ImportFormat, path: string): Promise<ImportPreview> {
	return invoke<ImportPreview>('preview_import', { format, path });
}

export function executeImport(
	format: ImportFormat,
	path: string,
	skipDuplicates: boolean
): Promise<ImportResult> {
	return invoke<ImportResult>('execute_import', { format, path, skipDuplicates });
}

export function exportEncryptedBackup(destPath: string, backupPassword: string): Promise<void> {
	return invoke<void>('export_encrypted_backup', { destPath, backupPassword });
}

export function restoreEncryptedBackup(
	srcPath: string,
	backupPassword: string,
	destPath: string
): Promise<void> {
	return invoke<void>('restore_encrypted_backup', { srcPath, backupPassword, destPath });
}

export function restoreBackupAndOpen(params: {
	srcPath?: string | null;
	backupBase64?: string | null;
	backupPassword: string;
	masterPassword?: string | null;
}): Promise<VaultStatus> {
	return invoke<VaultStatus>('restore_backup_and_open', {
		srcPath: params.srcPath ?? null,
		backupBase64: params.backupBase64 ?? null,
		backupPassword: params.backupPassword,
		masterPassword: params.masterPassword ?? null
	});
}

export function exportPlaintext(
	format: ExportFormat,
	destPath: string,
	masterPassword: string
): Promise<void> {
	return invoke<void>('export_plaintext', { format, destPath, masterPassword });
}

// --- Settings ---
export function getSettings(): Promise<AppSettings> {
	return invoke<AppSettings>('get_settings');
}

export function updateSettings(patch: AppSettingsPatch): Promise<AppSettings> {
	return invoke<AppSettings>('update_settings', { patch });
}

export function reportActivity(): Promise<void> {
	return invoke<void>('report_activity');
}

// --- Quick Access & Shortcuts ---
export function toggleQuickAccess(): Promise<void> {
	return invoke<void>('toggle_quick_access');
}

export function hideQuickAccess(): Promise<void> {
	return invoke<void>('hide_quick_access');
}

export function showMainWindow(): Promise<void> {
	return invoke<void>('show_main_window');
}

export function getShortcutStatus(): Promise<ShortcutStatus> {
	return invoke<ShortcutStatus>('get_shortcut_status');
}

// --- Auto-Type ---
export function getAutoTypeStatus(): Promise<AutoTypeStatus> {
	return invoke<AutoTypeStatus>('get_auto_type_status');
}

export function installAutoTypeDeps(): Promise<AutoTypeStatus> {
	return invoke<AutoTypeStatus>('install_auto_type_deps');
}

export function executeAutoType(
	itemId: string,
	sequenceOverride?: string | null
): Promise<void> {
	return invoke<void>('execute_auto_type', {
		itemId,
		sequenceOverride: sequenceOverride ?? null
	});
}

export function validateAutoTypeSequence(sequence: string): Promise<string[]> {
	return invoke<string[]>('validate_auto_type_sequence', { sequence });
}

// --- Quick Unlock (OS Keyring / Hello) ---
export function getQuickUnlockStatus(): Promise<QuickUnlockStatus> {
	return invoke<QuickUnlockStatus>('get_quick_unlock_status');
}

export function enableQuickUnlock(maxDays?: number | null): Promise<QuickUnlockStatus> {
	return invoke<QuickUnlockStatus>('enable_quick_unlock', { maxDays: maxDays ?? null });
}

export function disableQuickUnlock(): Promise<void> {
	return invoke<void>('disable_quick_unlock');
}

export function unlockVaultWithOs(path: string): Promise<VaultStatus> {
	return invoke<VaultStatus>('unlock_vault_with_os', { path });
}

// --- Wi-Fi QR & Reminders ---
export function generateWifiQrSvg(itemId: string): Promise<WifiQrSvg> {
	return invoke<WifiQrSvg>('generate_wifi_qr_svg', { itemId });
}

export function getExpiringItems(daysAhead?: number): Promise<ExpiringItem[]> {
	return invoke<ExpiringItem[]>('get_expiring_items', { daysAhead: daysAhead ?? null });
}

// --- Vault Profiles ---
export function listVaultProfiles(): Promise<VaultProfile[]> {
	return invoke<VaultProfile[]>('list_vault_profiles');
}

export function upsertVaultProfile(
	id: string | null,
	name: string,
	path: string,
	color: string
): Promise<VaultProfile> {
	return invoke<VaultProfile>('upsert_vault_profile', { id, name, path, color });
}

export function removeVaultProfile(id: string): Promise<void> {
	return invoke<void>('remove_vault_profile', { id });
}

export function switchVaultProfile(profileId: string): Promise<VaultStatus> {
	return invoke<VaultStatus>('switch_vault_profile', { profileId });
}

// --- Direct Sync ---
export function getSyncServerStatus(): Promise<SyncServerStatus> {
	return invoke<SyncServerStatus>('get_sync_server_status');
}

export function startSyncServer(port?: number | null): Promise<SyncServerStatus> {
	return invoke<SyncServerStatus>('start_sync_server', { port: port ?? null });
}

export function stopSyncServer(): Promise<SyncServerStatus> {
	return invoke<SyncServerStatus>('stop_sync_server');
}

export function getLanFirewallStatus(port?: number): Promise<LanFirewallStatus> {
	return invoke<LanFirewallStatus>('get_lan_firewall_status', { port: port ?? null });
}

export function openLanFirewallPort(port?: number): Promise<string> {
	return invoke<string>('open_lan_firewall_port', { port: port ?? null });
}

export function createPairingQr(): Promise<PairingInfo> {
	return invoke<PairingInfo>('create_pairing_qr');
}

export function cloneVaultFromPeer(
	pairingInput: string,
	masterPassword: string,
	destPath?: string,
	deviceName?: string
): Promise<VaultStatus> {
	return invoke<VaultStatus>('clone_vault_from_peer', {
		pairingInput,
		masterPassword,
		destPath: destPath ?? null,
		deviceName: deviceName ?? null
	});
}

export function decodePairingQrBytes(imageBase64: string): Promise<string> {
	return invoke<string>('decode_pairing_qr_bytes', { imageBase64 });
}

export function pairWithPeer(
	pairingUriOrJson: string,
	name?: string | null
): Promise<SyncPeerInfo> {
	return invoke<SyncPeerInfo>('pair_with_peer', {
		pairingUriOrJson,
		name: name ?? null
	});
}

export function listSyncPeers(): Promise<SyncPeerInfo[]> {
	return invoke<SyncPeerInfo[]>('list_sync_peers');
}

export function removeSyncPeer(peerId: string): Promise<void> {
	return invoke<void>('remove_sync_peer', { peerId });
}

export function syncWithPeer(peerId: string): Promise<SyncSummary> {
	return invoke<SyncSummary>('sync_with_peer', { peerId });
}

export function syncAllPeers(): Promise<SyncSummary> {
	return invoke<SyncSummary>('sync_all_peers');
}

export function listSyncConflicts(): Promise<SyncConflictDetail[]> {
	return invoke<SyncConflictDetail[]>('list_sync_conflicts');
}

export function resolveSyncConflict(
	conflictId: string,
	resolution: ConflictResolution
): Promise<void> {
	return invoke<void>('resolve_sync_conflict', { conflictId, resolution });
}

export function getSyncFolderConfig(): Promise<SyncFolderConfig> {
	return invoke<SyncFolderConfig>('get_sync_folder_config');
}

export function updateSyncFolderConfig(
	config: SyncFolderConfig,
	webdavPassword?: string | null
): Promise<SyncFolderConfig> {
	return invoke<SyncFolderConfig>('update_sync_folder_config', {
		config,
		webdavPassword: webdavPassword ?? null
	});
}

export function syncWithFolder(): Promise<SyncSummary> {
	return invoke<SyncSummary>('sync_with_folder');
}

export function syncWithWebdav(webdavPassword?: string | null): Promise<SyncSummary> {
	return invoke<SyncSummary>('sync_with_webdav', {
		webdavPassword: webdavPassword ?? null
	});
}

// --- Browser Extension / Native Messaging Bridge ---
export function getNmhBridgeStatus(): Promise<NmhBridgeStatus> {
	return invoke<NmhBridgeStatus>('get_nmh_bridge_status');
}

export function installBrowserManifests(extraChromiumIds?: string[]): Promise<NmhBridgeStatus> {
	return invoke<NmhBridgeStatus>('install_browser_manifests', {
		extraChromiumIds: extraChromiumIds ?? null
	});
}

export function openExtensionFolder(browser: 'chromium' | 'firefox'): Promise<void> {
	return invoke<void>('open_extension_folder', { browser });
}

export function approveExtensionPairing(requestId: string): Promise<AuthorizedExtension> {
	return invoke<AuthorizedExtension>('approve_extension_pairing', { requestId });
}

export function rejectExtensionPairing(requestId: string): Promise<void> {
	return invoke<void>('reject_extension_pairing', { requestId });
}

export function revokeExtension(extensionId: string): Promise<void> {
	return invoke<void>('revoke_extension', { extensionId });
}

// --- Passkeys (WebAuthn) ---
export function listPasskeys(): Promise<PasskeySummary[]> {
	return invoke<PasskeySummary[]>('list_passkeys');
}

export function createPasskey(
	itemId: string,
	rpId: string,
	rpName: string,
	userName: string,
	algorithm?: PasskeyAlgorithm
): Promise<PasskeyCredential> {
	return invoke<PasskeyCredential>('create_passkey', {
		itemId,
		rpId,
		rpName,
		userName,
		algorithm: algorithm ?? null
	});
}

export function deletePasskey(itemId: string, passkeyId: string): Promise<void> {
	return invoke<void>('delete_passkey', { itemId, passkeyId });
}

export function exportPasskeysCxf(destPath: string, masterPassword: string): Promise<number> {
	return invoke<number>('export_passkeys_cxf', { destPath, masterPassword });
}

export function importPasskeysCxf(srcPath: string): Promise<CxfImportResult> {
	return invoke<CxfImportResult>('import_passkeys_cxf', { srcPath });
}

export function approvePasskeyRequest(
	requestId: string,
	selectedItemId?: string | null
): Promise<void> {
	return invoke<void>('approve_passkey_request', {
		requestId,
		selectedItemId: selectedItemId ?? null
	});
}

export function rejectPasskeyRequest(requestId: string): Promise<void> {
	return invoke<void>('reject_passkey_request', { requestId });
}

// --- Attachments ---
export function attachFile(itemId: string, sourcePath: string): Promise<AttachmentMeta> {
	return invoke<AttachmentMeta>('attach_file', { itemId, sourcePath });
}

export function exportAttachment(
	itemId: string,
	attachmentId: string,
	destPath: string
): Promise<void> {
	return invoke<void>('export_attachment', { itemId, attachmentId, destPath });
}

export function openAttachmentSafely(itemId: string, attachmentId: string): Promise<void> {
	return invoke<void>('open_attachment_safely', { itemId, attachmentId });
}

export function deleteAttachment(itemId: string, attachmentId: string): Promise<void> {
	return invoke<void>('delete_attachment', { itemId, attachmentId });
}

// --- Breach Check (opt-in k-anonymity) ---
export function runBreachCheck(): Promise<BreachCheckReport> {
	return invoke<BreachCheckReport>('run_breach_check');
}

// --- Signed Updates ---
export function checkForUpdates(repo?: string | null): Promise<UpdateCheckResult> {
	return invoke<UpdateCheckResult>('check_for_updates', { repo: repo ?? null });
}

export function downloadAndInstallUpdate(repo?: string | null): Promise<UpdateInstallResult> {
	return invoke<UpdateInstallResult>('download_and_install_update', { repo: repo ?? null });
}

// --- Android Biometric Unlock & Autofill ---
export interface BiometricAvailability {
	available: boolean;
	reason?: string | null;
}

export interface BiometricStatus {
	enabled: boolean;
	vaultId?: string | null;
}

export function biometricIsAvailable(): Promise<BiometricAvailability> {
	return invoke<BiometricAvailability>('biometric_is_available');
}

export function biometricIsEnabled(vaultId?: string | null): Promise<BiometricStatus> {
	return invoke<BiometricStatus>('biometric_is_enabled', { vaultId: vaultId ?? null });
}

export function biometricEnable(): Promise<void> {
	return invoke<void>('biometric_enable');
}

export function biometricUnlock(): Promise<VaultStatus> {
	return invoke<VaultStatus>('biometric_unlock');
}

export function biometricDisable(): Promise<void> {
	return invoke<void>('biometric_disable');
}

export function openAndroidAutofillSettings(): Promise<boolean> {
	return invoke<boolean>('open_android_autofill_settings');
}

export function getAndroidAllowScreenshots(): Promise<boolean> {
	return invoke<boolean>('get_android_allow_screenshots');
}

export function setAndroidAllowScreenshots(allow: boolean): Promise<boolean> {
	return invoke<boolean>('set_android_allow_screenshots', { allow });
}

export async function setAndroidSystemBars(light: boolean): Promise<boolean> {
	return invoke<boolean>('set_android_system_bars', { light });
}

export async function fetchSiteFavicon(urlOrDomain: string): Promise<string | null> {
	return invoke<string | null>('fetch_site_favicon', { urlOrDomain });
}

export async function clearFaviconCache(): Promise<number> {
	return invoke<number>('clear_favicon_cache');
}

// --- Backend events ---
export function onVaultLocked(handler: (event: VaultLockedEvent) => void): Promise<UnlistenFn> {
	return listen<VaultLockedEvent>('vault-locked', (event) => handler(event.payload));
}

export function onVaultUnlocked(handler: () => void): Promise<UnlistenFn> {
	return listen<void>('vault-unlocked', () => handler());
}

export function onVaultChanged(handler: () => void): Promise<UnlistenFn> {
	return listen<void>('vault-changed', () => handler());
}

export function onClipboardCleared(handler: () => void): Promise<UnlistenFn> {
	return listen<void>('clipboard-cleared', () => handler());
}

export function onSyncUpdated(handler: () => void): Promise<UnlistenFn> {
	return listen<void>('sync-updated', () => handler());
}

export function onNmhPairRequest(
	handler: (req: PendingPairingRequest) => void
): Promise<UnlistenFn> {
	return listen<PendingPairingRequest>('nmh-pair-request', (event) => handler(event.payload));
}

export function onNmhUpdated(handler: () => void): Promise<UnlistenFn> {
	return listen<void>('nmh-updated', () => handler());
}

export function onPasskeyConfirmRequest(
	handler: (req: PendingPasskeyRequest) => void
): Promise<UnlistenFn> {
	return listen<PendingPasskeyRequest>('passkey-confirm-request', (event) =>
		handler(event.payload)
	);
}

export function onPasskeyUpdated(handler: () => void): Promise<UnlistenFn> {
	return listen<void>('passkey-updated', () => handler());
}
