<script lang="ts">
	import { onDestroy } from 'svelte';
	import { open as openDialog, save as saveDialog } from '@tauri-apps/plugin-dialog';
	import {
		Check,
		CircleCheck,
		Copy,
		Database,
		Download,
		Eye,
		EyeOff,
		Fingerprint,
		FolderOpen,
		Keyboard,
		KeyRound,
		Monitor,
		Moon,
		Paperclip,
		Pencil,
		Plus,
		Puzzle,
		RefreshCw,
		Shield,
		ShieldAlert,
		ShieldCheck,
		Sun,
		Terminal,
		Trash2,
		TriangleAlert,
		Unlink,
		Upload,
		X
	} from 'lucide-svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import Modal from '$lib/components/ui/Modal.svelte';
	import Select from '$lib/components/ui/Select.svelte';
	import StrengthMeter from '$lib/components/ui/StrengthMeter.svelte';
	import {
		biometricDisable,
		biometricEnable,
		biometricIsAvailable,
		biometricIsEnabled,
		changeMasterPassword,
		checkForUpdates,
		disableQuickUnlock,
		downloadAndInstallUpdate,
		enableQuickUnlock,
		estimatePasswordStrength,
		exportPasskeysCxf,
		getAutoTypeStatus,
		getNmhBridgeStatus,
		getAndroidAllowScreenshots,
		getQuickUnlockStatus,
		getSettings,
		getShortcutStatus,
		importPasskeysCxf,
		installAutoTypeDeps,
		installBrowserManifests,
		isAppError,
		isTauriRuntime,
		listVaultProfiles,
		onNmhUpdated,
		openAndroidAutofillSettings,
		openExtensionFolder,
		removeVaultProfile,
		revokeExtension,
		setAndroidAllowScreenshots,
		updateSettings,
		upsertVaultProfile
	} from '$lib/ipc/client';
	import { settingsState } from '$lib/state/settings.svelte';
	import { themeState, type ThemePreference } from '$lib/state/theme.svelte';
	import { toastState } from '$lib/state/toast.svelte';
	import { vaultState } from '$lib/state/vault.svelte';
	import type {
		AutoTypeStatus,
		NmhBridgeStatus,
		PasswordStrength,
		QuickUnlockStatus,
		ShortcutStatus,
		UpdateCheckResult,
		VaultProfile
	} from '$lib/types';
	import type { UnlistenFn } from '@tauri-apps/api/event';

	let {
		open,
		onclose
	}: {
		open: boolean;
		onclose: () => void;
	} = $props();

	const autoLockOptions = [
		{ value: '1', label: '1 minuto' },
		{ value: '5', label: '5 minutos' },
		{ value: '15', label: '15 minutos' },
		{ value: '30', label: '30 minutos' },
		{ value: '60', label: '1 hora' },
		{ value: '0', label: 'Nunca' }
	];

	const clipboardOptions = [
		{ value: '10', label: '10 segundos' },
		{ value: '15', label: '15 segundos' },
		{ value: '20', label: '20 segundos' },
		{ value: '25', label: '25 segundos' },
		{ value: '30', label: '30 segundos' },
		{ value: '60', label: '60 segundos' },
		{ value: '0', label: 'No limpiar' }
	];

	const historyOptions = [
		{ value: '5', label: 'Últimas 5' },
		{ value: '10', label: 'Últimas 10' },
		{ value: '20', label: 'Últimas 20' },
		{ value: '50', label: 'Últimas 50' }
	];

	const quickUnlockDaysOptions = [
		{ value: '1', label: '1 día' },
		{ value: '3', label: '3 días' },
		{ value: '7', label: '7 días' },
		{ value: '14', label: '14 días' },
		{ value: '30', label: '30 días' }
	];

	const themeOptions: { value: ThemePreference; label: string }[] = [
		{ value: 'dark', label: 'Grafito' },
		{ value: 'light', label: 'Papel claro' },
		{ value: 'system', label: 'Sistema' }
	];

	const profileColors = [
		'#e0a43b',
		'#4ea87a',
		'#6d9dc5',
		'#d98a2b',
		'#d4554f',
		'#c46d8c',
		'#8c7aa9',
		'#4a9b94'
	];

	const isAndroid =
		typeof navigator !== 'undefined' && /Android/i.test(navigator.userAgent);
	const isMobile =
		typeof navigator !== 'undefined' && /Android|iPhone|iPad/i.test(navigator.userAgent);

	// Android Biometric Unlock & Autofill
	let biometricSupported = $state(false);
	let biometricUnavailableReason = $state<string | null>(null);
	let biometricEnabled = $state(false);
	let biometricLoading = $state(false);
	let biometricBusy = $state(false);
	let biometricError = $state<string | null>(null);
	let openingAutofill = $state(false);
	let autofillError = $state<string | null>(null);

	// v0.1 Security preferences
	let autoLockMinutes = $state('5');
	let lockOnMinimize = $state(false);
	let togglingLockOnMinimize = $state(false);
	let clipboardClearSeconds = $state('25');
	let passwordHistoryLimit = $state('20');
	let savingSettings = $state(false);
	let settingsError = $state<string | null>(null);

	// v0.2 Quick Access & Auto-Type
	let quickAccessShortcut = $state('');
	let savingShortcut = $state(false);
	let shortcutError = $state<string | null>(null);
	let shortcutStatus = $state<ShortcutStatus | null>(null);
	let autoTypeStatus = $state<AutoTypeStatus | null>(null);
	let loadingStatuses = $state(false);
	let installingAutoType = $state(false);
	let recheckingAutoType = $state(false);
	let autoTypeInstallError = $state<string | null>(null);
	let copiedInstallCmd = $state(false);
	let copiedInstallTimer: ReturnType<typeof setTimeout> | null = null;

	// v0.2 OS Quick Unlock
	let quickUnlockMaxDays = $state('7');
	let quickUnlockStatus = $state<QuickUnlockStatus | null>(null);
	let quickUnlockBusy = $state(false);
	let quickUnlockError = $state<string | null>(null);

	// v0.2 Vault Profiles
	let profiles = $state<VaultProfile[]>([]);
	let profilesLoading = $state(false);
	let profilesError = $state<string | null>(null);
	let newProfileName = $state('');
	let newProfilePath = $state('');
	let newProfileColor = $state(profileColors[0]);
	let addingProfile = $state(false);
	let editingProfileId = $state<string | null>(null);
	let editingProfileName = $state('');
	let editingProfileColor = $state(profileColors[0]);
	let savingProfileId = $state<string | null>(null);
	let removingProfileId = $state<string | null>(null);

	// v0.4 Browser Extension / NMH Bridge
	const DEFAULT_CHROMIUM_EXTENSION_ID = 'nefehhefamjaofahjmgknfjnjkbopnfe';
	let nmhStatus = $state<NmhBridgeStatus | null>(null);
	let nmhLoading = $state(false);
	let nmhInstalling = $state(false);
	let openingExtensionFolder = $state<'chromium' | 'firefox' | null>(null);
	let nmhError = $state<string | null>(null);
	let extraChromiumIdsInput = $state('');
	let revokingExtensionId = $state<string | null>(null);
	let unlistenNmh: UnlistenFn | null = null;

	// v0.5 Passkeys, Attachments & Breach Check
	let breachCheckEnabled = $state(false);
	let attachmentMaxMb = $state(10);
	let savingV05 = $state(false);
	let togglingBreach = $state(false);
	let v05Error = $state<string | null>(null);
	let showExportCxfForm = $state(false);
	let exportCxfPassword = $state('');
	let exportingCxf = $state(false);
	let importingCxf = $state(false);

	// Signed Updates (PC & Android)
	const APP_VERSION = '0.6.0';
	let allowScreenshots = $state(false);
	let togglingScreenshots = $state(false);
	let updateRepoInput = $state('');
	let savedUpdateRepo = $state<string | null>(null);
	let autoCheckUpdates = $state(false);
	let savingUpdateRepo = $state(false);
	let togglingAutoCheck = $state(false);
	let checkingUpdates = $state(false);
	let installingUpdate = $state(false);
	let updateError = $state<string | null>(null);
	let updateInstallMessage = $state<string | null>(null);
	let updateResult = $state<UpdateCheckResult | null>(null);

	const hasUnsavedRepoChanges = $derived(
		(updateRepoInput.trim() || null) !== (savedUpdateRepo?.trim() || null)
	);
	const displayedVersion = $derived(formatVersion(updateResult?.currentVersion ?? APP_VERSION));

	// Change master password
	let currentPassword = $state('');
	let nextPassword = $state('');
	let confirmPassword = $state('');
	let showPasswords = $state(false);
	let nextStrength = $state<PasswordStrength | null>(null);
	let changingPassword = $state(false);
	let passwordError = $state<string | null>(null);

	let wasOpen = false;
	let strengthTimer: ReturnType<typeof setTimeout> | null = null;
	let strengthVersion = 0;

	function clearPasswordFields(): void {
		currentPassword = '';
		nextPassword = '';
		confirmPassword = '';
		showPasswords = false;
		nextStrength = null;
		passwordError = null;
	}

	function clearV05Secrets(): void {
		showExportCxfForm = false;
		exportCxfPassword = '';
		v05Error = null;
	}

	function syncFromState(): void {
		const s = settingsState.current;
		autoLockMinutes = String(s.autoLockMinutes);
		lockOnMinimize = s.lockOnMinimize;
		clipboardClearSeconds = String(s.clipboardClearSeconds);
		passwordHistoryLimit = String(s.passwordHistoryLimit);
		quickAccessShortcut = s.quickAccessShortcut ?? '';
		quickUnlockMaxDays = String(Math.max(1, Math.min(30, s.quickUnlockMaxDays ?? 7)));
		profiles = Array.isArray(s.vaultProfiles) ? [...s.vaultProfiles] : [];
		breachCheckEnabled = Boolean(s.breachCheckEnabled);
		attachmentMaxMb = Math.max(1, Math.min(50, Math.round(s.attachmentMaxMb ?? 10)));
		const nextRepo = s.updateRepo?.trim() ? s.updateRepo.trim() : null;
		if (nextRepo !== savedUpdateRepo) {
			updateResult = null;
			updateInstallMessage = null;
		}
		savedUpdateRepo = nextRepo;
		updateRepoInput = nextRepo ?? '';
		autoCheckUpdates = Boolean(nextRepo && s.autoCheckUpdates);
		updateError = null;
		settingsError = null;
		shortcutError = null;
		quickUnlockError = null;
		profilesError = null;
		clearV05Secrets();
	}

	async function refreshBiometricStatus(): Promise<void> {
		if (!isAndroid || !isTauriRuntime()) return;
		biometricLoading = true;
		biometricError = null;
		const [availRes, enabledRes, screenshotsRes] = await Promise.allSettled([
			biometricIsAvailable(),
			biometricIsEnabled(),
			getAndroidAllowScreenshots()
		]);
		if (screenshotsRes.status === 'fulfilled') {
			allowScreenshots = Boolean(screenshotsRes.value);
		}
		if (availRes.status === 'fulfilled') {
			biometricSupported = Boolean(availRes.value.available);
			biometricUnavailableReason = availRes.value.reason ?? null;
		} else {
			biometricSupported = false;
			biometricUnavailableReason = 'No se pudo comprobar la biometría del dispositivo.';
		}
		if (enabledRes.status === 'fulfilled') {
			biometricEnabled = Boolean(enabledRes.value.enabled);
		}
		biometricLoading = false;
	}

	async function handleToggleBiometric(): Promise<void> {
		if (biometricBusy || biometricLoading) return;
		if (!biometricSupported && !biometricEnabled) return;
		biometricBusy = true;
		biometricError = null;
		try {
			if (biometricEnabled) {
				await biometricDisable();
				biometricEnabled = false;
				toastState.push('Desbloqueo con huella desactivado', 'info');
			} else {
				await biometricEnable();
				biometricEnabled = true;
				toastState.push('Desbloqueo con huella activado', 'success');
			}
		} catch (err) {
			const msg = isAppError(err)
				? err.message
				: err instanceof Error
					? err.message
					: 'No se pudo actualizar el desbloqueo con huella.';
			if (/cancel|dismiss|negative|abort|user.{0,12}cancel/i.test(msg)) {
				toastState.push('Operación cancelada', 'info');
			} else {
				biometricError = msg;
				toastState.push(msg, 'error');
				void refreshBiometricStatus();
			}
		} finally {
			biometricBusy = false;
		}
	}

	async function handleToggleAllowScreenshots(): Promise<void> {
		if (togglingScreenshots) return;
		togglingScreenshots = true;
		const next = !allowScreenshots;
		try {
			allowScreenshots = await setAndroidAllowScreenshots(next);
			toastState.push(
				allowScreenshots
					? 'Capturas y scrcpy permitidos (desactívalo al terminar)'
					: 'Protección de pantalla activada (FLAG_SECURE)',
				allowScreenshots ? 'warning' : 'success'
			);
		} catch (err) {
			toastState.push(
				isAppError(err) ? err.message : 'No se pudo cambiar la protección de pantalla.',
				'error'
			);
		} finally {
			togglingScreenshots = false;
		}
	}

	async function handleOpenAutofillSettings(): Promise<void> {
		if (openingAutofill) return;
		openingAutofill = true;
		autofillError = null;
		try {
			const opened = await openAndroidAutofillSettings();
			if (opened) {
				toastState.push('Selecciona ZeroVault en los ajustes de autocompletar', 'info');
			} else {
				autofillError =
					'No se pudo abrir la pantalla de autocompletar. Ábrela desde Ajustes de Android → Contraseñas y cuentas.';
				toastState.push(autofillError, 'warning');
			}
		} catch (err) {
			const msg = isAppError(err)
				? err.message
				: 'No se pudo abrir los ajustes de autocompletar de Android.';
			autofillError = msg;
			toastState.push(msg, 'error');
		} finally {
			openingAutofill = false;
		}
	}

	async function refreshV02Statuses(): Promise<void> {
		loadingStatuses = true;
		const [scRes, atRes, quRes] = await Promise.allSettled([
			getShortcutStatus(),
			getAutoTypeStatus(),
			getQuickUnlockStatus()
		]);
		if (scRes.status === 'fulfilled') shortcutStatus = scRes.value;
		if (atRes.status === 'fulfilled') autoTypeStatus = atRes.value;
		if (quRes.status === 'fulfilled') {
			quickUnlockStatus = quRes.value;
			if (quRes.value.maxDays >= 1 && quRes.value.maxDays <= 30) {
				quickUnlockMaxDays = String(quRes.value.maxDays);
			}
		}
		loadingStatuses = false;
	}

	async function refreshProfiles(): Promise<void> {
		profilesLoading = true;
		profilesError = null;
		try {
			profiles = await listVaultProfiles();
		} catch (err) {
			profilesError = isAppError(err) ? err.message : 'No se pudieron cargar los perfiles.';
		} finally {
			profilesLoading = false;
		}
	}

	async function refreshNmhStatus(): Promise<void> {
		nmhLoading = true;
		nmhError = null;
		try {
			nmhStatus = await getNmhBridgeStatus();
		} catch (err) {
			nmhError = isAppError(err)
				? err.message
				: 'No se pudo consultar el estado del puente de navegador.';
		} finally {
			nmhLoading = false;
		}
	}

	function cleanupNmhListener(): void {
		if (unlistenNmh) {
			unlistenNmh();
			unlistenNmh = null;
		}
	}

	async function attachNmhListener(): Promise<void> {
		cleanupNmhListener();
		if (!isTauriRuntime()) return;
		try {
			const unlisten = await onNmhUpdated(() => {
				if (open) {
					void refreshNmhStatus();
				}
			});
			if (!open) {
				unlisten();
				return;
			}
			unlistenNmh = unlisten;
		} catch {
			// Non-blocking event subscription
		}
	}

	function formatBrowserName(browser: string): string {
		const map: Record<string, string> = {
			chrome: 'Google Chrome',
			brave: 'Brave',
			chromium: 'Chromium',
			edge: 'Microsoft Edge',
			vivaldi: 'Vivaldi',
			firefox: 'Firefox'
		};
		return map[browser.toLowerCase()] ?? browser;
	}

	function formatUnixDate(ts: number | null): string {
		if (!ts) return '—';
		const ms = ts > 1_000_000_000_000 ? ts : ts * 1000;
		try {
			return new Date(ms).toLocaleString('es-ES', {
				dateStyle: 'medium',
				timeStyle: 'short'
			});
		} catch {
			return '—';
		}
	}

	async function handleInstallBrowserManifests(): Promise<void> {
		nmhInstalling = true;
		nmhError = null;
		try {
			const extraIds = extraChromiumIdsInput
				.split(',')
				.map((s) => s.trim())
				.filter(Boolean);
			const updated = await installBrowserManifests(
				extraIds.length > 0 ? extraIds : undefined
			);
			nmhStatus = updated;
			const configuredCount = updated.browsers.filter((b) => b.manifestWritten).length;
			if (configuredCount > 0) {
				toastState.push(
					`Puente configurado en ${configuredCount} ${configuredCount === 1 ? 'navegador' : 'navegadores'}`,
					'success'
				);
			} else {
				toastState.push(
					'No se encontraron navegadores compatibles para configurar el puente.',
					'info'
				);
			}
		} catch (err) {
			const msg = isAppError(err)
				? err.message
				: 'No se pudo instalar el puente para los navegadores.';
			nmhError = msg;
			toastState.push(msg, 'error');
		} finally {
			nmhInstalling = false;
		}
	}

	async function handleOpenExtensionFolder(browser: 'chromium' | 'firefox'): Promise<void> {
		openingExtensionFolder = browser;
		nmhError = null;
		try {
			await openExtensionFolder(browser);
		} catch (err) {
			const msg = isAppError(err)
				? err.message
				: 'No se pudo abrir la carpeta de la extensión.';
			nmhError = msg;
			toastState.push(msg, 'error');
		} finally {
			openingExtensionFolder = null;
		}
	}

	async function handleRevokeExtension(extensionId: string): Promise<void> {
		revokingExtensionId = extensionId;
		nmhError = null;
		try {
			await revokeExtension(extensionId);
			await refreshNmhStatus();
			toastState.push('Extensión revocada', 'info');
		} catch (err) {
			const msg = isAppError(err) ? err.message : 'No se pudo revocar la extensión.';
			nmhError = msg;
			toastState.push(msg, 'error');
		} finally {
			revokingExtensionId = null;
		}
	}

	async function syncGlobalSettings(): Promise<void> {
		try {
			const updated = await getSettings();
			settingsState.apply(updated);
		} catch {
			// Non-blocking refresh
		}
	}

	$effect(() => {
		if (open && !wasOpen) {
			syncFromState();
			clearPasswordFields();
			editingProfileId = null;
			newProfileName = '';
			newProfilePath = '';
			newProfileColor = profileColors[0];
			autoTypeInstallError = null;
			copiedInstallCmd = false;
			nmhError = null;
			openingExtensionFolder = null;
			if (!isMobile) {
				void refreshV02Statuses();
				void refreshNmhStatus();
				void attachNmhListener();
			}
			if (isAndroid) {
				biometricError = null;
				autofillError = null;
				void refreshBiometricStatus();
			}
			void refreshProfiles();
		} else if (!open && wasOpen) {
			clearPasswordFields();
			clearV05Secrets();
			editingProfileId = null;
			autoTypeInstallError = null;
			copiedInstallCmd = false;
			nmhError = null;
			openingExtensionFolder = null;
			updateError = null;
			biometricError = null;
			autofillError = null;
			cleanupNmhListener();
		}
		wasOpen = open;
	});

	$effect(() => {
		const pw = nextPassword;
		if (strengthTimer !== null) clearTimeout(strengthTimer);
		if (!open || !pw) {
			nextStrength = null;
			return;
		}
		const version = ++strengthVersion;
		strengthTimer = setTimeout(async () => {
			try {
				const res = await estimatePasswordStrength(pw);
				if (version === strengthVersion) {
					nextStrength = res;
				}
			} catch {
				// Ignore transient error
			}
		}, 160);
	});

	function isProfileActive(profile: VaultProfile): boolean {
		return (
			vaultState.status.activeProfileId === profile.id ||
			(vaultState.status.vaultPath !== null && vaultState.status.vaultPath === profile.path)
		);
	}

	function formatExpiryDate(unixSecs: number | null): string | null {
		if (!unixSecs) return null;
		try {
			return new Date(unixSecs * 1000).toLocaleString('es-ES', {
				dateStyle: 'medium',
				timeStyle: 'short'
			});
		} catch {
			return null;
		}
	}

	async function handleToggleLockOnMinimize(): Promise<void> {
		if (togglingLockOnMinimize || savingSettings) return;
		const next = !lockOnMinimize;
		togglingLockOnMinimize = true;
		settingsError = null;
		try {
			const updated = await updateSettings({ lockOnMinimize: next });
			settingsState.apply(updated);
			lockOnMinimize = Boolean(updated.lockOnMinimize);
			toastState.push(
				lockOnMinimize
					? isMobile
						? 'Bloqueo al salir de la app activado'
						: 'Bloqueo al minimizar activado'
					: isMobile
						? 'Bloqueo al salir de la app desactivado'
						: 'Bloqueo al minimizar desactivado',
				'info'
			);
		} catch (err) {
			settingsError = isAppError(err)
				? err.message
				: 'No se pudo actualizar la preferencia de bloqueo.';
			toastState.push(settingsError, 'error');
		} finally {
			togglingLockOnMinimize = false;
		}
	}

	async function handleSaveSettings(): Promise<void> {
		savingSettings = true;
		settingsError = null;
		try {
			const updated = await updateSettings({
				autoLockMinutes: Number(autoLockMinutes),
				lockOnMinimize,
				clipboardClearSeconds: Number(clipboardClearSeconds),
				passwordHistoryLimit: Number(passwordHistoryLimit)
			});
			settingsState.apply(updated);
			toastState.push('Ajustes guardados', 'success');
		} catch (err) {
			settingsError = isAppError(err) ? err.message : 'No se pudieron guardar los ajustes.';
		} finally {
			savingSettings = false;
		}
	}

	async function handleSaveShortcut(): Promise<void> {
		savingShortcut = true;
		shortcutError = null;
		try {
			const updated = await updateSettings({
				quickAccessShortcut: quickAccessShortcut.trim()
			});
			settingsState.apply(updated);
			quickAccessShortcut = updated.quickAccessShortcut ?? quickAccessShortcut.trim();
			try {
				shortcutStatus = await getShortcutStatus();
			} catch {
				// Ignore status refresh failure
			}
			toastState.push('Atajo de acceso rápido actualizado', 'success');
		} catch (err) {
			shortcutError = isAppError(err) ? err.message : 'No se pudo actualizar el atajo.';
		} finally {
			savingShortcut = false;
		}
	}

	async function handleRecheckAutoType(): Promise<void> {
		recheckingAutoType = true;
		autoTypeInstallError = null;
		try {
			const status = await getAutoTypeStatus();
			autoTypeStatus = status;
			if (status.available) {
				toastState.push(`Auto-Type disponible (${status.backend})`, 'success');
			} else {
				toastState.push('Auto-Type sigue sin estar disponible en esta sesión.', 'info');
			}
		} catch (err) {
			const msg = isAppError(err) ? err.message : 'No se pudo comprobar el estado de Auto-Type.';
			autoTypeInstallError = msg;
			toastState.push(msg, 'error');
		} finally {
			recheckingAutoType = false;
		}
	}

	async function handleInstallAutoTypeDeps(): Promise<void> {
		installingAutoType = true;
		autoTypeInstallError = null;
		try {
			const updated = await installAutoTypeDeps();
			autoTypeStatus = updated;
			if (updated.available) {
				toastState.push('Dependencias de Auto-Type instaladas y activas', 'success');
			} else {
				toastState.push(
					updated.warning ??
						'Instalación completada. Comprueba de nuevo o reinicia la sesión si es necesario.',
					'warning'
				);
			}
		} catch (err) {
			const msg = isAppError(err)
				? err.message
				: 'No se pudieron instalar las dependencias de Auto-Type.';
			autoTypeInstallError = msg;
			toastState.push(msg, 'error');
		} finally {
			installingAutoType = false;
		}
	}

	async function copyPublicCommand(text: string): Promise<void> {
		try {
			if (navigator.clipboard?.writeText) {
				await navigator.clipboard.writeText(text);
			} else {
				const textarea = document.createElement('textarea');
				textarea.value = text;
				textarea.setAttribute('readonly', '');
				textarea.style.position = 'fixed';
				textarea.style.opacity = '0';
				document.body.appendChild(textarea);
				textarea.select();
				const ok = document.execCommand('copy');
				document.body.removeChild(textarea);
				if (!ok) throw new Error('copy failed');
			}
			copiedInstallCmd = true;
			if (copiedInstallTimer !== null) clearTimeout(copiedInstallTimer);
			copiedInstallTimer = setTimeout(() => {
				copiedInstallCmd = false;
				copiedInstallTimer = null;
			}, 2000);
			toastState.push('Comando copiado al portapapeles', 'success');
		} catch {
			toastState.push('No se pudo copiar el comando', 'error');
		}
	}

	async function handleToggleQuickUnlock(): Promise<void> {
		if (!quickUnlockStatus?.supported && !quickUnlockStatus?.enabled) return;
		quickUnlockBusy = true;
		quickUnlockError = null;
		try {
			if (quickUnlockStatus?.enabled) {
				await disableQuickUnlock();
				const updated = await updateSettings({ quickUnlockEnabled: false });
				settingsState.apply(updated);
				quickUnlockStatus = await getQuickUnlockStatus();
				toastState.push('Desbloqueo rápido del SO desactivado', 'info');
			} else {
				const days = Math.max(1, Math.min(30, Number(quickUnlockMaxDays) || 7));
				const status = await enableQuickUnlock(days);
				quickUnlockStatus = status;
				await syncGlobalSettings();
				toastState.push('Desbloqueo rápido del SO activado', 'success');
			}
		} catch (err) {
			quickUnlockError = isAppError(err)
				? err.message
				: 'No se pudo cambiar el estado del desbloqueo rápido.';
		} finally {
			quickUnlockBusy = false;
		}
	}

	async function handleChangeQuickUnlockDays(): Promise<void> {
		const days = Math.max(1, Math.min(30, Number(quickUnlockMaxDays) || 7));
		quickUnlockBusy = true;
		quickUnlockError = null;
		try {
			if (quickUnlockStatus?.enabled) {
				quickUnlockStatus = await enableQuickUnlock(days);
				await syncGlobalSettings();
			} else {
				const updated = await updateSettings({ quickUnlockMaxDays: days });
				settingsState.apply(updated);
			}
			toastState.push(`Plazo actualizado a ${days} ${days === 1 ? 'día' : 'días'}`, 'success');
		} catch (err) {
			quickUnlockError = isAppError(err)
				? err.message
				: 'No se pudo actualizar el plazo de vencimiento.';
		} finally {
			quickUnlockBusy = false;
		}
	}

	async function handlePickProfilePath(): Promise<void> {
		profilesError = null;
		try {
			const selected = await openDialog({
				multiple: false,
				directory: false,
				title: 'Seleccionar bóveda (.vaultdb)',
				filters: [
					{
						name: 'Bóveda ZeroVault',
						extensions: ['vaultdb']
					}
				]
			});
			if (!selected || typeof selected !== 'string') return;
			newProfilePath = selected;
			if (!newProfileName.trim()) {
				const base = selected.split(/[\\/]/).pop() ?? '';
				newProfileName = base.replace(/\.vaultdb$/i, '');
			}
		} catch (err) {
			profilesError = isAppError(err)
				? err.message
				: 'No se pudo abrir el selector de archivos.';
		}
	}

	async function handleAddProfile(): Promise<void> {
		const name = newProfileName.trim();
		const path = newProfilePath.trim();
		if (!name) {
			profilesError = 'Indica un nombre para el perfil.';
			return;
		}
		if (!path) {
			profilesError = 'Selecciona un archivo .vaultdb.';
			return;
		}
		addingProfile = true;
		profilesError = null;
		try {
			await upsertVaultProfile(null, name, path, newProfileColor);
			newProfileName = '';
			newProfilePath = '';
			await refreshProfiles();
			await syncGlobalSettings();
			toastState.push('Perfil añadido', 'success');
		} catch (err) {
			profilesError = isAppError(err) ? err.message : 'No se pudo añadir el perfil.';
		} finally {
			addingProfile = false;
		}
	}

	function startEditProfile(profile: VaultProfile): void {
		editingProfileId = profile.id;
		editingProfileName = profile.name;
		editingProfileColor = profile.color || profileColors[0];
		profilesError = null;
	}

	function cancelEditProfile(): void {
		editingProfileId = null;
		editingProfileName = '';
	}

	async function handleSaveProfileEdit(profile: VaultProfile): Promise<void> {
		const name = editingProfileName.trim();
		if (!name) {
			profilesError = 'El nombre del perfil no puede estar vacío.';
			return;
		}
		savingProfileId = profile.id;
		profilesError = null;
		try {
			await upsertVaultProfile(profile.id, name, profile.path, editingProfileColor);
			editingProfileId = null;
			await refreshProfiles();
			await syncGlobalSettings();
			toastState.push('Perfil actualizado', 'success');
		} catch (err) {
			profilesError = isAppError(err) ? err.message : 'No se pudo renombrar el perfil.';
		} finally {
			savingProfileId = null;
		}
	}

	async function handleRemoveProfile(profile: VaultProfile): Promise<void> {
		removingProfileId = profile.id;
		profilesError = null;
		try {
			await removeVaultProfile(profile.id);
			if (editingProfileId === profile.id) editingProfileId = null;
			await refreshProfiles();
			await syncGlobalSettings();
			toastState.push('Perfil eliminado', 'info');
		} catch (err) {
			profilesError = isAppError(err) ? err.message : 'No se pudo eliminar el perfil.';
		} finally {
			removingProfileId = null;
		}
	}

	async function handleToggleBreachCheck(): Promise<void> {
		togglingBreach = true;
		v05Error = null;
		try {
			const next = !breachCheckEnabled;
			const updated = await updateSettings({ breachCheckEnabled: next });
			settingsState.apply(updated);
			breachCheckEnabled = Boolean(updated.breachCheckEnabled);
			toastState.push(
				breachCheckEnabled
					? 'Verificación de filtraciones activada'
					: 'Verificación de filtraciones desactivada',
				'info'
			);
		} catch (err) {
			v05Error = isAppError(err)
				? err.message
				: 'No se pudo actualizar la verificación de filtraciones.';
			toastState.push(v05Error, 'error');
		} finally {
			togglingBreach = false;
		}
	}

	async function handleSaveAttachmentMaxMb(): Promise<void> {
		const clamped = Math.max(1, Math.min(50, Math.round(Number(attachmentMaxMb) || 10)));
		attachmentMaxMb = clamped;
		savingV05 = true;
		v05Error = null;
		try {
			const updated = await updateSettings({ attachmentMaxMb: clamped });
			settingsState.apply(updated);
			attachmentMaxMb = Math.max(1, Math.min(50, Math.round(updated.attachmentMaxMb ?? clamped)));
			toastState.push(`Límite de adjuntos actualizado a ${attachmentMaxMb} MB`, 'success');
		} catch (err) {
			v05Error = isAppError(err)
				? err.message
				: 'No se pudo actualizar el límite de adjuntos.';
			toastState.push(v05Error, 'error');
		} finally {
			savingV05 = false;
		}
	}

	async function handleExportPasskeysCxf(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		v05Error = null;
		if (!exportCxfPassword) {
			v05Error = 'Introduce tu contraseña maestra para confirmar la exportación CXF.';
			return;
		}
		try {
			const destPath = await saveDialog({
				defaultPath: 'zerovault-passkeys.cxf',
				title: 'Exportar Passkeys (CXF)',
				filters: [{ name: 'Archivo CXF', extensions: ['cxf', 'json'] }]
			});
			if (!destPath || typeof destPath !== 'string') return;
			exportingCxf = true;
			const count = await exportPasskeysCxf(destPath, exportCxfPassword);
			exportCxfPassword = '';
			showExportCxfForm = false;
			toastState.push(
				`Se exportaron ${count} ${count === 1 ? 'Passkey' : 'Passkeys'} en formato CXF`,
				'success'
			);
		} catch (err) {
			v05Error = isAppError(err) ? err.message : 'No se pudieron exportar las Passkeys.';
			toastState.push(v05Error, 'error');
		} finally {
			exportingCxf = false;
		}
	}

	async function handleImportPasskeysCxf(): Promise<void> {
		v05Error = null;
		try {
			const srcPath = await openDialog({
				multiple: false,
				directory: false,
				title: 'Importar Passkeys (CXF)',
				filters: [{ name: 'Archivo CXF', extensions: ['cxf', 'json'] }]
			});
			if (!srcPath || typeof srcPath !== 'string') return;
			importingCxf = true;
			const result = await importPasskeysCxf(srcPath);
			toastState.push(
				`CXF importado: ${result.importedCount} añadidas, ${result.skippedCount} omitidas`,
				'success'
			);
		} catch (err) {
			v05Error = isAppError(err) ? err.message : 'No se pudieron importar las Passkeys.';
			toastState.push(v05Error, 'error');
		} finally {
			importingCxf = false;
		}
	}

	function formatVersion(version: string): string {
		const clean = version.trim().replace(/^v/i, '');
		return `v${clean || APP_VERSION}`;
	}

	function formatIsoDate(iso: string | null): string | null {
		if (!iso) return null;
		const parsed = new Date(iso);
		if (Number.isNaN(parsed.getTime())) return null;
		try {
			return parsed.toLocaleDateString('es-ES', { dateStyle: 'medium' });
		} catch {
			return null;
		}
	}

	async function handleSaveUpdateRepo(): Promise<void> {
		savingUpdateRepo = true;
		updateError = null;
		updateInstallMessage = null;
		const trimmed = updateRepoInput.trim();
		const nextRepo = trimmed.length > 0 ? trimmed : null;
		try {
			const updated = await updateSettings({
				updateRepo: nextRepo,
				...(nextRepo === null ? { autoCheckUpdates: false } : {})
			});
			settingsState.apply(updated);
			const appliedRepo = updated.updateRepo?.trim() ? updated.updateRepo.trim() : null;
			if (appliedRepo !== savedUpdateRepo) {
				updateResult = null;
			}
			savedUpdateRepo = appliedRepo;
			updateRepoInput = appliedRepo ?? '';
			autoCheckUpdates = Boolean(appliedRepo && updated.autoCheckUpdates);
			toastState.push(
				appliedRepo
					? 'Repositorio de actualizaciones guardado'
					: 'Repositorio de actualizaciones eliminado',
				'success'
			);
		} catch (err) {
			updateError = isAppError(err)
				? err.message
				: 'No se pudo guardar el repositorio de actualizaciones.';
			toastState.push(updateError, 'error');
		} finally {
			savingUpdateRepo = false;
		}
	}

	async function handleToggleAutoCheckUpdates(): Promise<void> {
		if (!savedUpdateRepo || togglingAutoCheck || savingUpdateRepo) return;
		togglingAutoCheck = true;
		updateError = null;
		const next = !autoCheckUpdates;
		try {
			const updated = await updateSettings({ autoCheckUpdates: next });
			settingsState.apply(updated);
			autoCheckUpdates = Boolean(savedUpdateRepo && updated.autoCheckUpdates);
			toastState.push(
				autoCheckUpdates
					? 'Comprobación automática de actualizaciones activada'
					: 'Comprobación automática de actualizaciones desactivada',
				'info'
			);
		} catch (err) {
			updateError = isAppError(err)
				? err.message
				: 'No se pudo actualizar la preferencia de actualizaciones.';
			toastState.push(updateError, 'error');
		} finally {
			togglingAutoCheck = false;
		}
	}

	async function handleCheckForUpdates(): Promise<void> {
		const repo = savedUpdateRepo;
		if (!repo || checkingUpdates || installingUpdate) return;
		checkingUpdates = true;
		updateError = null;
		updateInstallMessage = null;
		try {
			const result = await checkForUpdates(repo);
			updateResult = result;
			if (result.updateAvailable && result.latestVersion) {
				if (result.signatureValid) {
					toastState.push(
						`Nueva versión ${formatVersion(result.latestVersion)} verificada y disponible`,
						'info'
					);
				} else {
					toastState.push(
						`Se encontró ${formatVersion(result.latestVersion)}, pero la firma no pudo verificarse`,
						'warning'
					);
				}
			} else {
				toastState.push(
					`ZeroVault está al día (${formatVersion(result.currentVersion)})`,
					'success'
				);
			}
		} catch (err) {
			updateError = isAppError(err)
				? err.message
				: 'No se pudo comprobar si hay actualizaciones disponibles.';
			toastState.push(updateError, 'error');
		} finally {
			checkingUpdates = false;
		}
	}

	async function handleDownloadAndInstallUpdate(): Promise<void> {
		const repo = updateResult?.repo || savedUpdateRepo;
		if (!repo || !updateResult?.updateAvailable || !updateResult.signatureValid || installingUpdate) {
			return;
		}
		installingUpdate = true;
		updateError = null;
		updateInstallMessage = null;
		try {
			const res = await downloadAndInstallUpdate(repo);
			updateInstallMessage = res.message;
			toastState.push(
				res.message || `Actualización ${formatVersion(res.version)} procesada`,
				res.installed ? 'success' : 'info',
				6000
			);
		} catch (err) {
			updateError = isAppError(err)
				? err.message
				: 'No se pudo descargar o instalar la actualización.';
			toastState.push(updateError, 'error');
		} finally {
			installingUpdate = false;
		}
	}

	async function handleChangeMasterPassword(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		passwordError = null;
		if (!currentPassword) {
			passwordError = 'Introduce tu contraseña maestra actual.';
			return;
		}
		if (nextPassword.length < 8) {
			passwordError = 'La nueva contraseña debe tener al menos 8 caracteres.';
			return;
		}
		if (nextPassword !== confirmPassword) {
			passwordError = 'Las nuevas contraseñas no coinciden.';
			return;
		}
		if (nextPassword === currentPassword) {
			passwordError = 'La nueva contraseña debe ser diferente a la actual.';
			return;
		}

		changingPassword = true;
		try {
			await changeMasterPassword(currentPassword, nextPassword);
			clearPasswordFields();
			toastState.push('Contraseña maestra actualizada correctamente', 'success');
		} catch (err) {
			passwordError = isAppError(err) ? err.message : 'No se pudo cambiar la contraseña maestra.';
		} finally {
			changingPassword = false;
		}
	}

	onDestroy(() => {
		clearPasswordFields();
		clearV05Secrets();
		cleanupNmhListener();
		if (strengthTimer !== null) clearTimeout(strengthTimer);
		if (copiedInstallTimer !== null) clearTimeout(copiedInstallTimer);
	});
</script>

<Modal
	{open}
	title="Ajustes"
	subtitle={isMobile
		? 'Preferencias de seguridad, perfiles y contraseña maestra'
		: 'Preferencias de seguridad, acceso rápido, perfiles y contraseña maestra'}
	maxWidth="lg"
	{onclose}
>
	<div class="space-y-5">
		<!-- Appearance / Theme (PC & mobile) -->
		<section class="space-y-3 rounded-lg border border-border-subtle bg-surface/60 p-4">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<div class="flex items-center gap-2 text-sm font-semibold text-text-primary">
					{#if themeState.resolved === 'light'}
						<Sun class="size-4 text-accent" />
					{:else}
						<Moon class="size-4 text-accent" />
					{/if}
					<h3>Apariencia</h3>
				</div>
				<span class="rounded-md border border-border-subtle bg-canvas px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider text-text-muted">
					{themeState.resolved === 'light' ? 'Papel claro' : 'Grafito'}
				</span>
			</div>

			<div
				class="grid grid-cols-1 gap-1 rounded-lg border border-border-subtle bg-canvas p-1 sm:grid-cols-3"
				role="radiogroup"
				aria-label="Tema de la interfaz"
			>
				{#each themeOptions as opt (opt.value)}
					<button
						type="button"
						role="radio"
						aria-checked={themeState.preference === opt.value}
						onclick={() => themeState.setPreference(opt.value)}
						class="flex min-w-0 cursor-pointer items-center justify-center gap-1.5 rounded-md border px-2 py-2 text-xs font-medium transition-colors {themeState.preference === opt.value
							? 'border-accent bg-accent text-accent-ink'
							: 'border-transparent text-text-secondary hover:bg-surface-hover hover:text-text-primary'}"
					>
						{#if opt.value === 'dark'}
							<Moon class="size-3.5 shrink-0" />
						{:else if opt.value === 'light'}
							<Sun class="size-3.5 shrink-0" />
						{:else}
							<Monitor class="size-3.5 shrink-0" />
						{/if}
						<span class="truncate">{opt.label}</span>
					</button>
				{/each}
			</div>
		</section>

		<!-- Security preferences (v0.1) -->
		<section class="space-y-4 rounded-lg border border-border-subtle bg-surface/60 p-4">
			<div class="flex items-center gap-2 text-sm font-semibold text-text-primary">
				<Shield class="size-4 text-accent" />
				<h3>Seguridad y comodidad</h3>
			</div>

			{#if settingsError}
				<p class="rounded-md border border-danger/40 bg-danger-soft px-3 py-2 text-xs text-danger">
					{settingsError}
				</p>
			{/if}

			<div class="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
				<Select
					id="setting-autolock"
					label="Auto-bloqueo por inactividad"
					bind:value={autoLockMinutes}
					options={autoLockOptions}
					disabled={savingSettings}
				/>
				<Select
					id="setting-clipboard"
					label="Limpiar portapapeles tras"
					bind:value={clipboardClearSeconds}
					options={clipboardOptions}
					disabled={savingSettings}
				/>
			</div>

			<div class="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
				<Select
					id="setting-history"
					label="Límite de historial por login"
					bind:value={passwordHistoryLimit}
					options={historyOptions}
					disabled={savingSettings}
				/>
			</div>

			<div class="flex items-start justify-between gap-4 rounded-lg border border-border-subtle bg-canvas px-3.5 py-3">
				<div class="min-w-0 space-y-0.5">
					<span class="block text-xs font-medium text-text-primary">
						{isMobile ? 'Bloquear al salir de la app' : 'Bloquear al minimizar'}
					</span>
					{#if isMobile}
						<p class="text-[11px] leading-relaxed text-text-secondary">
							Si está desactivado, se respeta el tiempo de auto-bloqueo por inactividad al cambiar de app.
						</p>
					{/if}
				</div>
				<button
					type="button"
					role="switch"
					aria-checked={lockOnMinimize}
					aria-label={isMobile ? 'Bloquear al salir de la app' : 'Bloquear al minimizar'}
					disabled={togglingLockOnMinimize || savingSettings}
					onclick={handleToggleLockOnMinimize}
					class="relative mt-0.5 inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border border-transparent transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/50 disabled:cursor-not-allowed disabled:opacity-40 {lockOnMinimize
						? 'bg-secure'
						: 'bg-border-strong'}"
				>
					<span
						class="inline-block h-3.5 w-3.5 rounded-full bg-white transition-transform {lockOnMinimize
							? 'translate-x-4'
							: 'translate-x-0.5'}"
					></span>
				</button>
			</div>

			{#if isAndroid}
				<!-- Android Biometric Unlock -->
				<div class="space-y-2.5 rounded-lg border border-border-subtle bg-canvas px-3.5 py-3">
					<div class="flex items-start justify-between gap-4">
						<div class="min-w-0 space-y-0.5">
							<div class="flex items-center gap-1.5 text-xs font-medium text-text-primary">
								<Fingerprint class="size-3.5 shrink-0 text-secure" />
								<span>Desbloqueo con huella (biometría)</span>
							</div>
							<p class="text-[11px] leading-relaxed text-text-secondary">
								Protegido con el chip seguro de tu teléfono (Android Keystore). Si agregas una huella nueva, se desactiva automáticamente por seguridad.
							</p>
						</div>
						<button
							type="button"
							role="switch"
							aria-checked={biometricEnabled}
							aria-label="Alternar desbloqueo con huella"
							disabled={biometricBusy || biometricLoading || (!biometricSupported && !biometricEnabled)}
							onclick={handleToggleBiometric}
							class="relative mt-0.5 inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border border-transparent transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/50 disabled:cursor-not-allowed disabled:opacity-40 {biometricEnabled
								? 'bg-secure'
								: 'bg-border-strong'}"
						>
							<span
								class="inline-block h-3.5 w-3.5 rounded-full bg-white transition-transform {biometricEnabled
									? 'translate-x-4'
									: 'translate-x-0.5'}"
							></span>
						</button>
					</div>

					{#if !biometricLoading && !biometricSupported && !biometricEnabled}
						<p class="text-[11px] leading-relaxed text-text-muted">
							{biometricUnavailableReason ??
								'No hay biometría fuerte disponible o configurada en este dispositivo.'}
						</p>
					{/if}

					{#if biometricError}
						<p class="rounded-md border border-danger/40 bg-danger-soft px-2.5 py-2 text-[11px] text-danger">
							{biometricError}
						</p>
					{/if}
				</div>

				<!-- Android Autofill Service -->
				<div class="space-y-2.5 rounded-lg border border-border-subtle bg-canvas px-3.5 py-3">
					<div class="space-y-0.5">
						<div class="flex items-center gap-1.5 text-xs font-medium text-text-primary">
							<Keyboard class="size-3.5 shrink-0 text-accent" />
							<span>Autocompletar en apps y teclado</span>
						</div>
						<p class="text-[11px] leading-relaxed text-text-secondary">
							Actívalo en Ajustes de Android para ver tus contraseñas arriba del teclado (Gboard / Samsung Keyboard).
						</p>
					</div>

					{#if autofillError}
						<p class="rounded-md border border-danger/40 bg-danger-soft px-2.5 py-2 text-[11px] text-danger">
							{autofillError}
						</p>
					{/if}

					<div class="flex flex-wrap items-center">
						<Button
							variant="secondary"
							size="sm"
							loading={openingAutofill}
							onclick={handleOpenAutofillSettings}
						>
							{#if !openingAutofill}
								<Keyboard class="size-3.5" />
							{/if}
							Configurar ZeroVault como autocompletar
						</Button>
					</div>
				</div>

				<!-- Android Screenshot / scrcpy toggle (FLAG_SECURE default ON) -->
				<div class="flex items-start justify-between gap-3 rounded-lg border border-border-subtle bg-canvas px-3.5 py-3">
					<div class="space-y-0.5">
						<p class="text-xs font-medium text-text-primary">Permitir capturas y scrcpy</p>
						<p class="text-[11px] leading-relaxed text-text-secondary">
							Desactivado por defecto para proteger tus contraseñas de grabaciones y capturas. Actívalo solo mientras pruebas en tu PC.
						</p>
					</div>
					<button
						type="button"
						role="switch"
						aria-checked={allowScreenshots}
						aria-label="Permitir capturas y scrcpy"
						disabled={togglingScreenshots}
						onclick={handleToggleAllowScreenshots}
						class="relative mt-0.5 inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border transition-colors disabled:cursor-not-allowed disabled:opacity-50 {allowScreenshots
							? 'border-warning bg-warning'
							: 'border-border-strong bg-surface-hover'}"
					>
						<span
							class="inline-block size-4 transform rounded-full bg-white transition-transform {allowScreenshots
								? 'translate-x-6'
								: 'translate-x-1'}"
						></span>
					</button>
				</div>
			{/if}

			<div class="flex justify-end">
				<Button variant="primary" size="sm" loading={savingSettings} onclick={handleSaveSettings}>
					Guardar ajustes
				</Button>
			</div>
		</section>

		{#if !isMobile}
			<!-- Quick Access & Auto-Type (v0.2) -->
			<section class="space-y-4 rounded-lg border border-border-subtle bg-surface/60 p-4">
			<div class="flex items-center justify-between gap-2">
				<div class="flex items-center gap-2 text-sm font-semibold text-text-primary">
					<Keyboard class="size-4 text-info" />
					<h3>Acceso rápido y Auto-Type</h3>
				</div>
				<button
					type="button"
					onclick={refreshV02Statuses}
					disabled={loadingStatuses}
					class="inline-flex cursor-pointer items-center gap-1 rounded-md px-2 py-1 text-[11px] text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary disabled:opacity-50"
				>
					<RefreshCw class="size-3 {loadingStatuses ? 'animate-spin' : ''}" />
					Comprobar
				</button>
			</div>

			{#if shortcutError}
				<p class="rounded-md border border-danger/40 bg-danger-soft px-3 py-2 text-xs text-danger">
					{shortcutError}
				</p>
			{/if}

			<div class="space-y-2">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<label for="setting-shortcut" class="text-xs font-medium text-text-secondary">
						Atajo global de acceso rápido
					</label>
					{#if shortcutStatus}
						<span
							class="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[10px] font-medium {shortcutStatus.registered
								? 'border-secure/30 bg-secure-soft text-secure'
								: 'border-warning/30 bg-warning-soft text-warning'}"
						>
							{#if shortcutStatus.registered}
								<CircleCheck class="size-3" />
								Registrado
							{:else}
								<TriangleAlert class="size-3" />
								No registrado
							{/if}
						</span>
					{/if}
				</div>
				<div class="flex flex-col gap-2 sm:flex-row">
					<input
						id="setting-shortcut"
						type="text"
						bind:value={quickAccessShortcut}
						disabled={savingShortcut}
						placeholder="Ctrl+Shift+Space"
						class="flex-1 rounded-lg border border-border-subtle bg-canvas px-3 py-1.5 font-mono text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none disabled:opacity-50"
					/>
					<Button
						variant="secondary"
						size="sm"
						loading={savingShortcut}
						onclick={handleSaveShortcut}
					>
						Guardar atajo
					</Button>
				</div>
				{#if shortcutStatus?.warning}
					<p class="flex items-start gap-1.5 rounded-md border border-warning/30 bg-warning-soft px-2.5 py-2 text-[11px] leading-snug text-warning">
						<TriangleAlert class="mt-0.5 size-3.5 shrink-0" />
						<span>{shortcutStatus.warning}</span>
					</p>
				{/if}
			</div>

			<!-- Auto-Type Status Card -->
			<div class="space-y-2 rounded-lg border border-border-subtle bg-canvas/80 p-3">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<div class="space-y-0.5">
						<p class="text-xs font-medium text-text-primary">Estado de Auto-Type</p>
						{#if autoTypeStatus}
							<p class="text-[11px] text-text-secondary">
								Sesión: <span class="font-mono text-text-primary">{autoTypeStatus.sessionType}</span>
								· Backend: <span class="font-mono text-text-primary">{autoTypeStatus.backend}</span>
							</p>
						{:else}
							<p class="text-[11px] text-text-muted">Consultando soporte del sistema...</p>
						{/if}
					</div>
					{#if autoTypeStatus}
						<span
							class="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[10px] font-medium {autoTypeStatus.available
								? 'border-secure/30 bg-secure-soft text-secure'
								: 'border-warning/30 bg-warning-soft text-warning'}"
						>
							{#if autoTypeStatus.available}
								<CircleCheck class="size-3" />
								Disponible
							{:else}
								<TriangleAlert class="size-3" />
								Limitado
							{/if}
						</span>
					{/if}
				</div>

				{#if autoTypeStatus?.warning}
					<p class="flex items-start gap-1.5 rounded-md border border-warning/30 bg-warning-soft px-2.5 py-2 text-[11px] leading-snug text-warning">
						<TriangleAlert class="mt-0.5 size-3.5 shrink-0" />
						<span>{autoTypeStatus.warning}</span>
					</p>
				{:else if autoTypeStatus && !autoTypeStatus.available}
					<p class="flex items-start gap-1.5 rounded-md border border-warning/30 bg-warning-soft px-2.5 py-2 text-[11px] leading-snug text-warning">
						<TriangleAlert class="mt-0.5 size-3.5 shrink-0" />
						<span>Auto-Type no está disponible en esta sesión. En Wayland instala <code>ydotool</code> o <code>wtype</code>, o usa los botones de copiar.</span>
					</p>
				{/if}

				{#if autoTypeStatus && !autoTypeStatus.available}
					<div class="space-y-2.5 border-t border-border-subtle/80 pt-2.5">
						{#if autoTypeStatus.distroFamily}
							<div class="flex flex-wrap items-center gap-2 text-[11px] text-text-secondary">
								<span class="inline-flex items-center gap-1 rounded-md border border-border-subtle bg-surface px-2 py-0.5 font-mono text-[10px] font-medium text-text-primary">
									<Terminal class="size-3 text-info" />
									Distro detectada: {autoTypeStatus.distroFamily}
								</span>
							</div>
						{/if}

						{#if autoTypeStatus.installCommand}
							<div class="space-y-1">
								<p class="text-[11px] font-medium text-text-secondary">
									Comando de instalación recomendado
								</p>
								<div class="overflow-x-auto rounded-md border border-border-subtle bg-surface px-3 py-2 font-mono text-[11px] leading-relaxed text-text-primary select-all">
									<code>{autoTypeStatus.installCommand}</code>
								</div>
							</div>
						{/if}

						{#if autoTypeInstallError}
							<p class="rounded-md border border-danger/40 bg-danger-soft px-2.5 py-2 text-[11px] leading-snug text-danger">
								{autoTypeInstallError}
							</p>
						{/if}

						<div class="flex flex-wrap items-center gap-2 pt-0.5">
							{#if autoTypeStatus.canAutoInstall}
								<Button
									variant="primary"
									size="sm"
									loading={installingAutoType}
									disabled={recheckingAutoType}
									onclick={handleInstallAutoTypeDeps}
								>
									{#if !installingAutoType}
										<Download class="size-3.5" />
									{/if}
									{installingAutoType ? 'Instalando...' : 'Instalar dependencias'}
								</Button>
							{/if}

							{#if autoTypeStatus.installCommand}
								<Button
									variant="secondary"
									size="sm"
									disabled={installingAutoType}
									onclick={() => copyPublicCommand(autoTypeStatus!.installCommand!)}
								>
									{#if copiedInstallCmd}
										<Check class="size-3.5 text-secure" />
										Copiado
									{:else}
										<Copy class="size-3.5" />
										Copiar comando
									{/if}
								</Button>
							{/if}

							<Button
								variant="ghost"
								size="sm"
								loading={recheckingAutoType}
								disabled={installingAutoType}
								onclick={handleRecheckAutoType}
							>
								{#if !recheckingAutoType}
									<RefreshCw class="size-3.5" />
								{/if}
								Volver a comprobar
							</Button>
						</div>
					</div>
				{/if}
			</div>
		</section>

		<!-- OS Quick Unlock (v0.2) -->
		<section class="space-y-4 rounded-lg border border-border-subtle bg-surface/60 p-4">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<div class="flex items-center gap-2 text-sm font-semibold text-text-primary">
					<Fingerprint class="size-4 text-secure" />
					<h3>Desbloqueo rápido del SO</h3>
				</div>
				{#if quickUnlockStatus}
						<span
							class="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[10px] font-medium {!quickUnlockStatus.supported
								? 'border-border-strong bg-surface-elevated text-text-muted'
								: quickUnlockStatus.enabled
									? 'border-secure/30 bg-secure-soft text-secure'
									: 'border-border-subtle bg-canvas text-text-secondary'}"
						>
						{#if !quickUnlockStatus.supported}
							No compatible
						{:else if quickUnlockStatus.enabled}
							<CircleCheck class="size-3" />
							Activado
						{:else}
							Desactivado
						{/if}
					</span>
				{/if}
			</div>

			<p class="text-xs leading-relaxed text-text-secondary">
				Guarda solo la llave interna en el almacén seguro del SO; exige tu contraseña maestra tras reiniciar o vencer el plazo.
			</p>

			{#if quickUnlockError}
				<p class="rounded-md border border-danger/40 bg-danger-soft px-3 py-2 text-xs text-danger">
					{quickUnlockError}
				</p>
			{/if}

			{#if quickUnlockStatus?.warning}
				<p class="flex items-start gap-1.5 rounded-md border border-warning/30 bg-warning-soft px-2.5 py-2 text-[11px] leading-snug text-warning">
					<TriangleAlert class="mt-0.5 size-3.5 shrink-0" />
					<span>{quickUnlockStatus.warning}</span>
				</p>
			{/if}

			<div class="grid grid-cols-1 gap-3.5 sm:grid-cols-2 sm:items-end">
				<div class="flex items-end gap-2">
					<div class="flex-1">
						<Select
							id="setting-quick-unlock-days"
							label="Exigir contraseña maestra cada"
							bind:value={quickUnlockMaxDays}
							options={quickUnlockDaysOptions}
							disabled={quickUnlockBusy || (quickUnlockStatus !== null && !quickUnlockStatus.supported)}
						/>
					</div>
					<Button
						variant="secondary"
						size="sm"
						disabled={quickUnlockBusy || (quickUnlockStatus !== null && !quickUnlockStatus.supported)}
						onclick={handleChangeQuickUnlockDays}
					>
						Aplicar
					</Button>
				</div>

				<div class="flex items-center justify-between gap-3 rounded-lg border border-border-subtle bg-canvas px-3 py-2">
					<span class="text-xs font-medium text-text-primary">
						{quickUnlockStatus?.enabled ? 'Activo en este equipo' : 'Habilitar (opcional)'}
					</span>
					<button
						type="button"
						role="switch"
						aria-checked={Boolean(quickUnlockStatus?.enabled)}
						aria-label="Alternar desbloqueo rápido del SO"
						disabled={quickUnlockBusy || quickUnlockStatus === null || (!quickUnlockStatus.supported && !quickUnlockStatus.enabled)}
						onclick={handleToggleQuickUnlock}
						class="relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border border-transparent transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/50 disabled:cursor-not-allowed disabled:opacity-40 {quickUnlockStatus?.enabled
							? 'bg-secure'
							: 'bg-border-strong'}"
					>
						<span
							class="inline-block h-3.5 w-3.5 rounded-full bg-white transition-transform {quickUnlockStatus?.enabled
								? 'translate-x-4'
								: 'translate-x-0.5'}"
						></span>
					</button>
				</div>
			</div>

			{#if quickUnlockStatus?.enabled}
				<div class="flex flex-wrap items-center justify-between gap-2 text-[11px] text-text-secondary">
					<span>
						{quickUnlockStatus.availableForCurrentVault
							? 'Disponible para la bóveda actual.'
							: 'Pendiente de sellar para la bóveda actual.'}
					</span>
					{#if quickUnlockStatus.expiresAtUnix}
						<span>Vence: {formatExpiryDate(quickUnlockStatus.expiresAtUnix)}</span>
					{/if}
				</div>
			{/if}
		</section>
		{/if}

		<!-- Vault Profiles (v0.2) -->
		<section class="space-y-4 rounded-lg border border-border-subtle bg-surface/60 p-4">
			<div class="flex items-center justify-between gap-2">
				<div class="flex items-center gap-2 text-sm font-semibold text-text-primary">
					<Database class="size-4 text-accent" />
					<h3>Bóvedas / Perfiles</h3>
				</div>
				<span class="font-mono text-[11px] tabular-nums text-text-muted">
					{profiles.length} {profiles.length === 1 ? 'perfil' : 'perfiles'}
				</span>
			</div>

			{#if profilesError}
				<p class="rounded-md border border-danger/40 bg-danger-soft px-3 py-2 text-xs text-danger">
					{profilesError}
				</p>
			{/if}

			{#if profilesLoading && profiles.length === 0}
				<p class="text-xs text-text-muted">Cargando perfiles...</p>
			{:else if profiles.length === 0}
				<p class="rounded-lg border border-dashed border-border-subtle bg-canvas/50 px-3 py-3 text-xs text-text-muted">
					No hay perfiles registrados todavía. Añade una bóveda existente para cambiar entre ellas rápidamente.
				</p>
			{:else}
				<ul class="space-y-2">
					{#each profiles as profile (profile.id)}
						<li class="rounded-lg border border-border-subtle bg-canvas px-3 py-2.5">
							{#if editingProfileId === profile.id}
								<div class="space-y-2.5">
									<div class="flex flex-col gap-2 sm:flex-row sm:items-center">
										<input
											type="text"
											bind:value={editingProfileName}
											placeholder="Nombre del perfil"
											aria-label="Nuevo nombre del perfil"
											class="flex-1 rounded-md border border-border-subtle bg-surface px-2.5 py-1.5 text-xs text-text-primary focus:border-accent focus:outline-none"
										/>
										<div class="flex items-center gap-1">
											{#each profileColors as color (color)}
												<button
													type="button"
													onclick={() => (editingProfileColor = color)}
													aria-label={`Color ${color}`}
													class="size-5 cursor-pointer rounded-full border-2 transition-transform hover:scale-110 {editingProfileColor === color
														? 'border-text-primary ring-2 ring-canvas scale-110'
														: 'border-transparent'}"
													style="background-color: {color}"
												></button>
											{/each}
										</div>
									</div>
									<div class="flex items-center justify-end gap-1.5">
										<Button
											variant="ghost"
											size="sm"
											onclick={cancelEditProfile}
											disabled={savingProfileId === profile.id}
										>
											<X class="size-3.5" />
											Cancelar
										</Button>
										<Button
											variant="primary"
											size="sm"
											loading={savingProfileId === profile.id}
											onclick={() => handleSaveProfileEdit(profile)}
										>
											<Check class="size-3.5" />
											Guardar
										</Button>
									</div>
								</div>
							{:else}
								<div class="flex items-center gap-2.5">
									<span
										class="size-3 shrink-0 rounded-full ring-1 ring-border-strong"
										style="background-color: {profile.color || profileColors[0]}"
									></span>
									<div class="min-w-0 flex-1">
										<div class="flex items-center gap-2">
											<p class="truncate text-xs font-semibold text-text-primary">
												{profile.name}
											</p>
											{#if isProfileActive(profile)}
												<span class="shrink-0 rounded-md border border-accent/35 bg-accent-soft px-1.5 py-0.5 font-mono text-[10px] font-medium text-accent">
													Activa
												</span>
											{/if}
										</div>
										<p class="truncate font-mono text-[11px] text-text-muted" title={profile.path}>
											{profile.path}
										</p>
									</div>
									<div class="flex shrink-0 items-center gap-1">
										<button
											type="button"
											onclick={() => startEditProfile(profile)}
											class="rounded-md p-1.5 text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary"
											title="Renombrar perfil"
											aria-label={`Renombrar perfil ${profile.name}`}
										>
											<Pencil class="size-3.5" />
										</button>
										<button
											type="button"
											onclick={() => handleRemoveProfile(profile)}
											disabled={removingProfileId === profile.id}
											class="rounded-md p-1.5 text-text-muted transition-colors hover:bg-danger-soft hover:text-danger disabled:opacity-40"
											title="Eliminar perfil"
											aria-label={`Eliminar perfil ${profile.name}`}
										>
											<Trash2 class="size-3.5" />
										</button>
									</div>
								</div>
							{/if}
						</li>
					{/each}
				</ul>
			{/if}

			<!-- Add new profile -->
			<div class="space-y-2.5 border-t border-border-subtle pt-3">
				<p class="text-xs font-medium text-text-secondary">Añadir perfil</p>
				<div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
					<input
						type="text"
						bind:value={newProfileName}
						placeholder="Nombre (ej. Trabajo, Personal)"
						aria-label="Nombre del nuevo perfil"
						class="rounded-lg border border-border-subtle bg-canvas px-3 py-1.5 text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
					/>
					<div class="flex items-center gap-1.5">
						<input
							type="text"
							bind:value={newProfilePath}
							placeholder="Ruta al archivo .vaultdb"
							aria-label="Ruta del archivo de bóveda"
							class="min-w-0 flex-1 rounded-lg border border-border-subtle bg-canvas px-3 py-1.5 font-mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
						/>
						<Button variant="secondary" size="sm" onclick={handlePickProfilePath}>
							<FolderOpen class="size-3.5" />
							Elegir
						</Button>
					</div>
				</div>

				<div class="flex flex-wrap items-center justify-between gap-2">
					<div class="flex items-center gap-1.5">
						<span class="mr-1 text-[11px] text-text-muted">Color:</span>
						{#each profileColors as color (color)}
							<button
								type="button"
								onclick={() => (newProfileColor = color)}
								aria-label={`Seleccionar color ${color}`}
								class="size-5 cursor-pointer rounded-full border-2 transition-transform hover:scale-110 {newProfileColor === color
									? 'border-text-primary ring-2 ring-canvas scale-110'
									: 'border-transparent'}"
								style="background-color: {color}"
							></button>
						{/each}
					</div>
					<Button
						variant="secondary"
						size="sm"
						loading={addingProfile}
						onclick={handleAddProfile}
					>
						<Plus class="size-3.5" />
						Añadir perfil
					</Button>
				</div>
			</div>
		</section>

		{#if !isMobile}
			<!-- Browser Extension / NMH Bridge (v0.4) -->
			<section class="space-y-4 rounded-lg border border-border-subtle bg-surface/60 p-4">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<div class="flex items-center gap-2 text-sm font-semibold text-text-primary">
					<Puzzle class="size-4 text-accent" />
					<h3>Extensión de navegador</h3>
				</div>
				<button
					type="button"
					onclick={refreshNmhStatus}
					disabled={nmhLoading || nmhInstalling}
					class="inline-flex cursor-pointer items-center gap-1 rounded-md px-2 py-1 text-[11px] text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary disabled:opacity-50"
				>
					<RefreshCw class="size-3 {nmhLoading ? 'animate-spin' : ''}" />
					Comprobar
				</button>
			</div>

			{#if nmhError}
				<p class="rounded-md border border-danger/40 bg-danger-soft px-3 py-2 text-xs text-danger">
					{nmhError}
				</p>
			{/if}

			<!-- Live bridge status card -->
			<div class="space-y-3 rounded-lg border border-border-subtle bg-canvas/80 p-3">
				<div class="flex flex-wrap items-center gap-2">
					{#if nmhStatus}
						<span
							class="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[10px] font-medium {nmhStatus.running
								? 'border-secure/30 bg-secure-soft text-secure'
								: 'border-warning/30 bg-warning-soft text-warning'}"
						>
							{#if nmhStatus.running}
								<CircleCheck class="size-3" />
								Socket activo
							{:else}
								<TriangleAlert class="size-3" />
								Socket inactivo
							{/if}
						</span>
						<span
							class="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[10px] font-medium {nmhStatus.nmhBinaryExists
								? 'border-secure/30 bg-secure-soft text-secure'
								: 'border-warning/30 bg-warning-soft text-warning'}"
						>
							{#if nmhStatus.nmhBinaryExists}
								<CircleCheck class="size-3" />
								zerovault-nmh listo
							{:else}
								<TriangleAlert class="size-3" />
								zerovault-nmh ausente
							{/if}
						</span>
						{#if nmhStatus.pendingRequests.length > 0}
							<span class="inline-flex items-center gap-1 rounded-md border border-accent/40 bg-accent-soft px-2 py-0.5 font-mono text-[10px] font-medium tabular-nums text-accent">
								{nmhStatus.pendingRequests.length}
								{nmhStatus.pendingRequests.length === 1 ? 'solicitud pendiente' : 'solicitudes pendientes'}
							</span>
						{/if}
					{:else}
						<span class="text-[11px] text-text-muted">Consultando estado del puente...</span>
					{/if}
				</div>

				{#if nmhStatus}
					<div class="space-y-1 text-[11px] text-text-muted">
						<p class="truncate font-mono" title={nmhStatus.socketPath}>
							Socket: <span class="text-text-secondary">{nmhStatus.socketPath}</span>
						</p>
						<p class="truncate font-mono" title={nmhStatus.nmhBinaryPath}>
							Binario: <span class="text-text-secondary">{nmhStatus.nmhBinaryPath}</span>
						</p>
					</div>

					<!-- Detected browsers -->
					{#if nmhStatus.browsers.length > 0}
						<div class="space-y-1.5 border-t border-border-subtle/80 pt-2.5">
							<p class="text-[11px] font-medium text-text-secondary">Navegadores detectados</p>
							<ul class="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
								{#each nmhStatus.browsers as target (target.browser)}
									<li class="flex items-center justify-between gap-2 rounded-md border border-border-subtle bg-surface px-2.5 py-1.5 text-xs">
										<span class="truncate font-medium text-text-primary">
											{formatBrowserName(target.browser)}
										</span>
										<div class="flex shrink-0 items-center gap-1">
											{#if target.installed}
												<span class="rounded-md border border-border-strong bg-surface-elevated px-1.5 py-0.5 font-mono text-[10px] font-medium text-text-secondary">
													Instalado
												</span>
											{/if}
											{#if target.manifestWritten}
												<span class="inline-flex items-center gap-0.5 rounded-md border border-secure/30 bg-secure-soft px-1.5 py-0.5 font-mono text-[10px] font-medium text-secure">
													<CircleCheck class="size-2.5" />
													Puente configurado
												</span>
											{:else if target.installed}
												<span class="rounded-md border border-warning/30 bg-warning-soft px-1.5 py-0.5 font-mono text-[10px] font-medium text-warning">
													Pendiente
												</span>
											{:else}
												<span class="text-[10px] text-text-muted">No detectado</span>
											{/if}
										</div>
									</li>
								{/each}
							</ul>
						</div>
					{/if}
				{/if}
			</div>

			<!-- Auto-bridge status & quick actions -->
			<div class="space-y-3 border-t border-border-subtle pt-3">
				<div class="flex items-start gap-2 rounded-lg border border-secure/30 bg-secure-soft px-3 py-2 text-xs leading-relaxed text-secure">
					<CircleCheck class="mt-0.5 size-3.5 shrink-0" />
					<p>
						Puente automático listo — ID fijo
						<code class="rounded bg-canvas/60 px-1 py-0.5 font-mono text-[11px]">
							{DEFAULT_CHROMIUM_EXTENSION_ID}
						</code>
						(no necesitás copiar ningún ID)
					</p>
				</div>

				<div class="flex flex-wrap items-center gap-2">
					<Button
						variant="primary"
						size="sm"
						loading={nmhInstalling}
						disabled={nmhLoading || openingExtensionFolder !== null}
						onclick={handleInstallBrowserManifests}
					>
						{#if !nmhInstalling}
							<RefreshCw class="size-3.5" />
						{/if}
						Reinstalar puente
					</Button>
					<Button
						variant="secondary"
						size="sm"
						loading={openingExtensionFolder === 'chromium'}
						disabled={nmhInstalling || openingExtensionFolder !== null}
						onclick={() => handleOpenExtensionFolder('chromium')}
					>
						{#if openingExtensionFolder !== 'chromium'}
							<FolderOpen class="size-3.5" />
						{/if}
						Abrir carpeta Chrome / Brave
					</Button>
					<Button
						variant="secondary"
						size="sm"
						loading={openingExtensionFolder === 'firefox'}
						disabled={nmhInstalling || openingExtensionFolder !== null}
						onclick={() => handleOpenExtensionFolder('firefox')}
					>
						{#if openingExtensionFolder !== 'firefox'}
							<FolderOpen class="size-3.5" />
						{/if}
						Abrir carpeta Firefox
					</Button>
				</div>

				<details class="rounded-lg border border-border-subtle bg-canvas/50 px-3 py-2">
					<summary class="cursor-pointer select-none text-xs font-medium text-text-secondary hover:text-text-primary">
						Opciones avanzadas: IDs adicionales
					</summary>
					<div class="mt-2.5 space-y-1.5">
						<label
							for="nmh-extra-chromium-ids"
							class="block text-[11px] font-medium text-text-secondary"
						>
							IDs de extensión Chromium adicionales (opcional)
						</label>
						<input
							id="nmh-extra-chromium-ids"
							type="text"
							bind:value={extraChromiumIdsInput}
							disabled={nmhInstalling}
							placeholder="abcdefghijklmnopabcdefghijklmnop, ..."
							class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-1.5 font-mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none disabled:opacity-50"
						/>
						<p class="text-[11px] leading-relaxed text-text-muted">
							Separá múltiples IDs con comas solo si usás un build sin la clave fija. Guardá los cambios con <span class="text-text-secondary">Reinstalar puente</span>.
						</p>
					</div>
				</details>
			</div>

			<!-- Authorized extensions list -->
			<div class="space-y-2 border-t border-border-subtle pt-3">
				<div class="flex items-center justify-between gap-2">
					<p class="text-xs font-medium text-text-secondary">Extensiones autorizadas</p>
					{#if nmhStatus}
						<span class="text-[11px] text-text-muted">
							{nmhStatus.authorizedExtensions.length}
							{nmhStatus.authorizedExtensions.length === 1 ? 'autorizada' : 'autorizadas'}
						</span>
					{/if}
				</div>

				{#if !nmhStatus || nmhStatus.authorizedExtensions.length === 0}
					<p class="rounded-lg border border-dashed border-border-subtle bg-canvas/50 px-3 py-3 text-xs text-text-muted">
						Aún no hay extensiones autorizadas. Cuando vincules una desde tu navegador aparecerá una confirmación con código de 6 dígitos.
					</p>
				{:else}
					<ul class="space-y-2">
						{#each nmhStatus.authorizedExtensions as ext (ext.id)}
							<li class="flex flex-col gap-2 rounded-lg border border-border-subtle bg-canvas px-3 py-2.5 sm:flex-row sm:items-center sm:justify-between">
								<div class="min-w-0 flex-1 space-y-0.5">
									<p class="truncate text-xs font-semibold text-text-primary">
										{ext.browserName}
									</p>
									<p
										class="truncate font-mono text-[11px] text-text-muted"
										title={ext.extensionId}
									>
										{ext.extensionId}
									</p>
									<p class="text-[11px] text-text-secondary">
										Aprobada: {formatUnixDate(ext.approvedAt)}
										· Último uso: {ext.lastUsedAt ? formatUnixDate(ext.lastUsedAt) : 'Sin usar aún'}
									</p>
								</div>
								<Button
									variant="danger"
									size="sm"
									loading={revokingExtensionId === ext.extensionId}
									disabled={revokingExtensionId !== null}
									onclick={() => handleRevokeExtension(ext.extensionId)}
								>
									{#if revokingExtensionId !== ext.extensionId}
										<Unlink class="size-3.5" />
									{/if}
									Revocar
								</Button>
							</li>
						{/each}
					</ul>
				{/if}
			</div>
		</section>
		{/if}

		<!-- Passkeys, Attachments & Breach Check (v0.5) -->
		<section class="space-y-4 rounded-lg border border-border-subtle bg-surface/60 p-4">
			<div class="flex items-center gap-2 text-sm font-semibold text-text-primary">
				<Fingerprint class="size-4 text-accent" />
				<h3>Passkeys, Adjuntos y Filtraciones (v0.5)</h3>
			</div>

			{#if v05Error}
				<p class="rounded-md border border-danger/40 bg-danger-soft px-3 py-2 text-xs text-danger">
					{v05Error}
				</p>
			{/if}

			<!-- Breach check opt-in toggle -->
			<div class="flex items-start justify-between gap-4 rounded-lg border border-border-subtle bg-canvas px-3.5 py-3">
				<div class="min-w-0 space-y-0.5">
					<div class="flex items-center gap-1.5 text-xs font-medium text-text-primary">
						<ShieldAlert class="size-3.5 text-danger" />
						<span>Verificación de filtraciones opt-in (k-anonimato)</span>
					</div>
					<p class="text-[11px] leading-relaxed text-text-secondary">
						Desactivado por defecto. Solo se envían los primeros 5 caracteres del hash SHA-1 — tu contraseña jamás sale de tu PC.
					</p>
				</div>
				<button
					type="button"
					role="switch"
					aria-checked={breachCheckEnabled}
					aria-label="Alternar verificación de filtraciones por k-anonimato"
					disabled={togglingBreach}
					onclick={handleToggleBreachCheck}
					class="relative mt-0.5 inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border border-transparent transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/50 disabled:cursor-not-allowed disabled:opacity-40 {breachCheckEnabled
						? 'bg-secure'
						: 'bg-border-strong'}"
				>
					<span
						class="inline-block h-3.5 w-3.5 rounded-full bg-white transition-transform {breachCheckEnabled
							? 'translate-x-4'
							: 'translate-x-0.5'}"
					></span>
				</button>
			</div>

			<!-- Attachment max size -->
			<div class="flex flex-wrap items-end justify-between gap-3 rounded-lg border border-border-subtle bg-canvas px-3.5 py-3">
				<div class="min-w-0 flex-1 space-y-1">
					<label
						for="setting-attachment-max-mb"
						class="flex items-center gap-1.5 text-xs font-medium text-text-primary"
					>
						<Paperclip class="size-3.5 text-text-muted" />
						<span>Tamaño máximo por archivo adjunto (MB)</span>
					</label>
					<p class="text-[11px] text-text-muted">Rango permitido: 1 a 50 MB por archivo cifrado.</p>
				</div>
				<div class="flex items-center gap-2">
					<input
						id="setting-attachment-max-mb"
						type="number"
						min="1"
						max="50"
						step="1"
						bind:value={attachmentMaxMb}
						disabled={savingV05}
						class="h-8 w-20 rounded-lg border border-border-subtle bg-surface px-2.5 text-center text-xs tabular-nums text-text-primary focus:border-accent focus:outline-none disabled:opacity-50"
					/>
					<Button
						variant="secondary"
						size="sm"
						loading={savingV05}
						onclick={handleSaveAttachmentMaxMb}
					>
						Guardar
					</Button>
				</div>
			</div>

			<!-- Passkeys CXF import / export -->
			<div class="space-y-3 border-t border-border-subtle pt-3">
				<div class="space-y-0.5">
					<p class="text-xs font-medium text-text-secondary">Intercambio de Passkeys (CXF)</p>
					<p class="text-[11px] text-text-muted">
						Exporta o importa tus Passkeys en formato estándar Credential Exchange Format (CXF).
					</p>
				</div>

				<div class="flex flex-wrap items-center gap-2">
					<Button
						variant="secondary"
						size="sm"
						disabled={exportingCxf || importingCxf}
						onclick={() => {
							showExportCxfForm = !showExportCxfForm;
							exportCxfPassword = '';
							v05Error = null;
						}}
					>
						<Download class="size-3.5" />
						Exportar Passkeys (CXF)
					</Button>
					<Button
						variant="secondary"
						size="sm"
						loading={importingCxf}
						disabled={exportingCxf}
						onclick={handleImportPasskeysCxf}
					>
						{#if !importingCxf}
							<Upload class="size-3.5" />
						{/if}
						Importar Passkeys (CXF)
					</Button>
				</div>

				{#if showExportCxfForm}
					<form
						onsubmit={handleExportPasskeysCxf}
						class="space-y-2.5 rounded-lg border border-warning/35 bg-canvas p-3"
					>
						<label for="cxf-export-mp" class="block text-xs font-medium text-text-secondary">
							Confirma tu contraseña maestra para exportar las Passkeys
						</label>
						<div class="flex flex-col gap-2 sm:flex-row">
							<input
								id="cxf-export-mp"
								type="password"
								bind:value={exportCxfPassword}
								disabled={exportingCxf}
								autocomplete="current-password"
								placeholder="Contraseña maestra"
								class="flex-1 rounded-lg border border-border-subtle bg-surface px-3 py-1.5 font-mono text-xs text-text-primary focus:border-accent focus:outline-none disabled:opacity-50"
							/>
							<div class="flex items-center gap-1.5">
								<Button
									variant="ghost"
									size="sm"
									disabled={exportingCxf}
									onclick={() => {
										showExportCxfForm = false;
										exportCxfPassword = '';
									}}
								>
									Cancelar
								</Button>
								<Button variant="primary" size="sm" type="submit" loading={exportingCxf}>
									Confirmar y guardar
								</Button>
							</div>
						</div>
					</form>
				{/if}
			</div>
		</section>

		<!-- Signed Updates (PC & Android) -->
		<section class="space-y-4 rounded-lg border border-border-subtle bg-surface/60 p-4">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<div class="flex items-center gap-2 text-sm font-semibold text-text-primary">
					<RefreshCw class="size-4 text-accent" />
					<h3>Actualizaciones</h3>
				</div>
				<span class="rounded-md border border-border-subtle bg-canvas px-2 py-0.5 font-mono text-[10px] font-medium tabular-nums text-text-secondary">
					Versión actual: {displayedVersion}
				</span>
			</div>

			{#if updateError}
				<p class="rounded-md border border-danger/40 bg-danger-soft px-3 py-2 text-xs text-danger">
					{updateError}
				</p>
			{/if}

			{#if updateInstallMessage}
				<p class="flex items-start gap-1.5 rounded-md border border-secure/30 bg-secure-soft px-3 py-2 text-xs leading-relaxed text-secure">
					<CircleCheck class="mt-0.5 size-3.5 shrink-0" />
					<span>{updateInstallMessage}</span>
				</p>
			{/if}

			<!-- GitHub repo configuration -->
			<div class="space-y-1.5">
				<label for="setting-update-repo" class="block text-xs font-medium text-text-secondary">
					Repositorio de GitHub
				</label>
				<div class="flex flex-col gap-2 sm:flex-row">
					<input
						id="setting-update-repo"
						type="text"
						bind:value={updateRepoInput}
						disabled={savingUpdateRepo || checkingUpdates || installingUpdate}
						placeholder="tu-usuario/ZeroVault"
						autocomplete="off"
						spellcheck="false"
						class="flex-1 rounded-lg border border-border-subtle bg-canvas px-3 py-1.5 font-mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none disabled:opacity-50"
					/>
					<Button
						variant="secondary"
						size="sm"
						loading={savingUpdateRepo}
						disabled={checkingUpdates || installingUpdate}
						onclick={handleSaveUpdateRepo}
					>
						Guardar
					</Button>
				</div>
				{#if hasUnsavedRepoChanges}
					<p class="text-[11px] text-warning">
						Guardá el cambio antes de buscar actualizaciones.
					</p>
				{/if}
			</div>

			<!-- Opt-in auto-check toggle -->
			<div class="flex items-start justify-between gap-4 rounded-lg border border-border-subtle bg-canvas px-3.5 py-3">
				<div class="min-w-0 space-y-0.5">
					<span class="block text-xs font-medium text-text-primary">
						Buscar actualizaciones al abrir
					</span>
					<p class="text-[11px] leading-relaxed text-text-secondary">
						Desactivado por defecto. Solo consulta tu repositorio de GitHub por HTTPS cuando lo activás.
					</p>
				</div>
				<button
					type="button"
					role="switch"
					aria-checked={autoCheckUpdates}
					aria-label="Buscar actualizaciones al abrir"
					disabled={!savedUpdateRepo || togglingAutoCheck || savingUpdateRepo}
					onclick={handleToggleAutoCheckUpdates}
					class="relative mt-0.5 inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border border-transparent transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/50 disabled:cursor-not-allowed disabled:opacity-40 {autoCheckUpdates
						? 'bg-secure'
						: 'bg-border-strong'}"
				>
					<span
						class="inline-block h-3.5 w-3.5 rounded-full bg-white transition-transform {autoCheckUpdates
							? 'translate-x-4'
							: 'translate-x-0.5'}"
					></span>
				</button>
			</div>

			<!-- Check status & actions -->
			{#if !savedUpdateRepo}
				<p class="rounded-lg border border-dashed border-border-subtle bg-canvas/50 px-3 py-2.5 text-xs text-text-muted">
					Configurá un repositorio con formato <code class="font-mono text-text-secondary">usuario/repositorio</code> para comprobar actualizaciones firmadas.
				</p>
			{:else if updateResult && !updateResult.updateAvailable}
				<div class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-secure/30 bg-secure-soft px-3 py-2.5">
					<span class="inline-flex items-center gap-1.5 text-xs font-medium text-secure">
						<CircleCheck class="size-3.5 shrink-0" />
						ZeroVault está al día ({formatVersion(updateResult.currentVersion)})
					</span>
					<span class="font-mono text-[11px] text-secure/80">{updateResult.repo}</span>
				</div>
			{:else if updateResult && updateResult.updateAvailable}
				<div class="space-y-3 rounded-lg border {updateResult.signatureValid ? 'border-accent/40' : 'border-warning/40'} bg-canvas p-3.5">
					<div class="flex flex-wrap items-start justify-between gap-2">
						<div class="space-y-0.5">
							<p class="text-xs font-semibold text-text-primary">
								Nueva versión disponible: {updateResult.latestVersion ? formatVersion(updateResult.latestVersion) : 'Desconocida'}
							</p>
							{#if formatIsoDate(updateResult.pubDate)}
								<p class="text-[11px] text-text-muted">
									Publicada: {formatIsoDate(updateResult.pubDate)}
								</p>
							{/if}
						</div>

						{#if updateResult.signatureValid}
							<span class="inline-flex items-center gap-1 rounded-md border border-secure/30 bg-secure-soft px-2 py-0.5 font-mono text-[10px] font-medium text-secure">
								<ShieldCheck class="size-3 shrink-0" />
								Firma Ed25519 + SHA-256 verificadas
							</span>
						{:else}
							<span class="inline-flex items-center gap-1 rounded-md border border-warning/30 bg-warning-soft px-2 py-0.5 font-mono text-[10px] font-medium text-warning">
								<TriangleAlert class="size-3 shrink-0" />
								Firma no verificada
							</span>
						{/if}
					</div>

					{#if updateResult.notes}
						<div class="max-h-36 overflow-y-auto rounded-md border border-border-subtle bg-surface px-3 py-2 text-[11px] leading-relaxed whitespace-pre-wrap text-text-secondary">
							{updateResult.notes}
						</div>
					{/if}

					{#if !updateResult.signatureValid}
						<p class="text-[11px] leading-relaxed text-warning">
							La descarga automática está bloqueada porque no se pudo verificar la firma Ed25519 y el hash SHA-256 de esta versión.
						</p>
					{:else}
						<div class="flex flex-wrap items-center justify-end gap-2">
							<Button
								variant="primary"
								size="sm"
								loading={installingUpdate}
								disabled={checkingUpdates}
								onclick={handleDownloadAndInstallUpdate}
							>
								{#if !installingUpdate}
									<Download class="size-3.5" />
								{/if}
								{installingUpdate ? 'Descargando e instalando...' : 'Descargar e instalar'}
							</Button>
						</div>
					{/if}
				</div>
			{/if}

			<div class="flex flex-wrap items-center justify-end gap-2">
				<Button
					variant="secondary"
					size="sm"
					loading={checkingUpdates}
					disabled={!savedUpdateRepo || savingUpdateRepo || installingUpdate || hasUnsavedRepoChanges}
					onclick={handleCheckForUpdates}
				>
					{#if !checkingUpdates}
						<RefreshCw class="size-3.5" />
					{/if}
					Buscar ahora
				</Button>
			</div>
		</section>

		<!-- Change master password (v0.1) -->
		<section class="space-y-4 rounded-lg border border-border-subtle bg-surface/60 p-4">
			<div class="flex items-center justify-between gap-2">
				<div class="flex items-center gap-2 text-sm font-semibold text-text-primary">
					<KeyRound class="size-4 text-warning" />
					<h3>Cambiar contraseña maestra</h3>
				</div>
				<button
					type="button"
					onclick={() => (showPasswords = !showPasswords)}
					class="inline-flex cursor-pointer items-center gap-1 text-xs text-text-muted hover:text-text-primary"
				>
					{#if showPasswords}
						<EyeOff class="size-3.5" />
						Ocultar
					{:else}
						<Eye class="size-3.5" />
						Mostrar
					{/if}
				</button>
			</div>

			<p class="text-xs text-text-secondary">
				Gracias al cifrado de clave envuelta, cambiar tu contraseña maestra vuelve a sellar la llave principal en milisegundos sin modificar tus registros.
			</p>

			{#if passwordError}
				<p class="rounded-md border border-danger/40 bg-danger-soft px-3 py-2 text-xs text-danger">
					{passwordError}
				</p>
			{/if}

			<form onsubmit={handleChangeMasterPassword} class="space-y-3">
				<div>
					<label for="mp-current" class="mb-1 block text-xs font-medium text-text-secondary">
						Contraseña maestra actual
					</label>
					<input
						id="mp-current"
						type={showPasswords ? 'text' : 'password'}
						bind:value={currentPassword}
						autocomplete="current-password"
						class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 font-mono text-sm text-text-primary focus:border-accent focus:outline-none"
					/>
				</div>

				<div class="space-y-2">
					<label for="mp-next" class="block text-xs font-medium text-text-secondary">
						Nueva contraseña maestra
					</label>
					<input
						id="mp-next"
						type={showPasswords ? 'text' : 'password'}
						bind:value={nextPassword}
						autocomplete="new-password"
						class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 font-mono text-sm text-text-primary focus:border-accent focus:outline-none"
					/>
					{#if nextPassword}
						<StrengthMeter password={nextPassword} strength={nextStrength} />
					{/if}
				</div>

				<div>
					<label for="mp-confirm" class="mb-1 block text-xs font-medium text-text-secondary">
						Confirmar nueva contraseña maestra
					</label>
					<input
						id="mp-confirm"
						type={showPasswords ? 'text' : 'password'}
						bind:value={confirmPassword}
						autocomplete="new-password"
						class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 font-mono text-sm text-text-primary focus:border-accent focus:outline-none"
					/>
				</div>

				<div class="flex justify-end pt-1">
					<Button variant="secondary" size="sm" type="submit" loading={changingPassword}>
						Actualizar contraseña maestra
					</Button>
				</div>
			</form>
		</section>
	</div>

	{#snippet footer()}
		<Button variant="secondary" onclick={onclose}>
			Cerrar
		</Button>
	{/snippet}
</Modal>
