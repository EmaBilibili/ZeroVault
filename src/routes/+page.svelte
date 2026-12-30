<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import type { UnlistenFn } from '@tauri-apps/api/event';
	import { open as openDialog } from '@tauri-apps/plugin-dialog';
	import { ArrowLeft, Dices, KeyRound, RefreshCw, Settings } from 'lucide-svelte';
	import AuditView from '$lib/components/audit/AuditView.svelte';
	import ExpiringView from '$lib/components/audit/ExpiringView.svelte';
	import GeneratorModal from '$lib/components/generator/GeneratorModal.svelte';
	import ItemFormModal from '$lib/components/items/ItemFormModal.svelte';
	import DetailPane from '$lib/components/layout/DetailPane.svelte';
	import ItemList from '$lib/components/layout/ItemList.svelte';
	import Sidebar from '$lib/components/layout/Sidebar.svelte';
	import BackupModal from '$lib/components/modals/BackupModal.svelte';
	import ConfirmDeleteModal from '$lib/components/modals/ConfirmDeleteModal.svelte';
	import ExtensionApprovalModal from '$lib/components/modals/ExtensionApprovalModal.svelte';
	import ImportModal from '$lib/components/modals/ImportModal.svelte';
	import PasskeyConfirmModal from '$lib/components/modals/PasskeyConfirmModal.svelte';
	import SettingsModal from '$lib/components/modals/SettingsModal.svelte';
	import QuickAccessView from '$lib/components/quick-access/QuickAccessView.svelte';
	import SyncView from '$lib/components/sync/SyncView.svelte';
	import BrandMark from '$lib/components/ui/BrandMark.svelte';
	import Toast from '$lib/components/ui/Toast.svelte';
	import CreateVaultView from '$lib/components/unlock/CreateVaultView.svelte';
	import OpenExistingVaultView from '$lib/components/unlock/OpenExistingVaultView.svelte';
	import UnlockView from '$lib/components/unlock/UnlockView.svelte';
	import WelcomeView from '$lib/components/unlock/WelcomeView.svelte';
	import SimpleShell from '$lib/components/simple/SimpleShell.svelte';
	import { IS_SIMPLE_MODE } from '$lib/state/appMode';
	import {
		checkForUpdates,
		deleteItemForever,
		emptyTrash,
		getExpiringItems,
		getItemDetail,
		getSettings,
		getVaultStatus,
		isTauriRuntime,
		listFolders,
		listItemSummaries,
		listSyncConflicts,
		listVaultProfiles,
		lockVault,
		onClipboardCleared,
		onNmhPairRequest,
		onPasskeyConfirmRequest,
		onPasskeyUpdated,
		onSyncUpdated,
		onVaultChanged,
		onVaultLocked,
		onVaultUnlocked,
		reportActivity,
		restoreItem,
		toggleQuickAccess,
		trashItem,
		upsertItem
	} from '$lib/ipc/client';
	import { settingsState } from '$lib/state/settings.svelte';
	import { toastState } from '$lib/state/toast.svelte';
	import { uiState } from '$lib/state/ui.svelte';
	import { vaultState } from '$lib/state/vault.svelte';
	import type {
		ItemKind,
		PendingPairingRequest,
		PendingPasskeyRequest,
		VaultItemDetail,
		VaultLockReason,
		VaultStatus
	} from '$lib/types';
	import { getErrorMessage } from '$lib/utils/format';
	import { filterSummaries } from '$lib/utils/search';

	let initializing = $state(true);
	let isQuickAccessWindow = $state(false);
	let onboardingScreen = $state<'welcome' | 'create' | 'open'>('welcome');
	let forceOnboarding = $state(false);
	let itemListRef = $state<ItemList | null>(null);

	// Modal states
	let itemFormOpen = $state(false);
	let itemFormMode = $state<'create' | 'edit'>('create');
	let itemFormInitialKind = $state<ItemKind>('login');
	let itemFormTarget = $state<VaultItemDetail | null>(null);

	let generatorOpen = $state(false);
	let generatorApply = $state<((secret: string) => void) | null>(null);

	let importOpen = $state(false);
	let backupOpen = $state(false);
	let settingsOpen = $state(false);

	let confirmOpen = $state(false);
	let confirmTitle = $state('');
	let confirmMessage = $state('');
	let confirmLabel = $state('Eliminar');
	let confirmBusy = $state(false);
	let confirmAction = $state<(() => Promise<void>) | null>(null);

	let pendingExtensionRequest = $state<PendingPairingRequest | null>(null);
	let pendingPasskeyRequest = $state<PendingPasskeyRequest | null>(null);

	let unlistenLocked: UnlistenFn | null = null;
	let unlistenUnlocked: UnlistenFn | null = null;
	let unlistenChanged: UnlistenFn | null = null;
	let unlistenClipboard: UnlistenFn | null = null;
	let unlistenSyncUpdated: UnlistenFn | null = null;
	let unlistenNmhPairRequest: UnlistenFn | null = null;
	let unlistenPasskeyConfirmRequest: UnlistenFn | null = null;
	let unlistenPasskeyUpdated: UnlistenFn | null = null;
	let lastActivitySentAt = 0;
	let detailRequestSeq = 0;
	let disposed = false;

	const filteredItems = $derived(
		filterSummaries(
			vaultState.summaries,
			uiState.activeFilter,
			uiState.selectedFolderId,
			uiState.selectedTag,
			uiState.searchQuery
		)
	);

	const isSpecialView = $derived(
		uiState.activeFilter === 'audit' ||
			uiState.activeFilter === 'expiring' ||
			uiState.activeFilter === 'sync'
	);

	const isMobileDetailOpen = $derived(vaultState.selectedItemId !== null && !isSpecialView);

	const listHeading = $derived.by(() => {
		if (uiState.selectedFolderId) {
			return (
				vaultState.folders.find((f) => f.id === uiState.selectedFolderId)?.name ?? 'Carpeta'
			);
		}
		if (uiState.selectedTag) {
			return `#${uiState.selectedTag}`;
		}
		switch (uiState.activeFilter) {
			case 'favorites':
				return 'Favoritos';
			case 'login':
				return 'Inicios de sesión';
			case 'note':
				return 'Notas seguras';
			case 'card':
				return 'Tarjetas bancarias';
			case 'identity':
				return 'Identidades';
			case 'wifi':
				return 'Redes Wi-Fi';
			case 'license':
				return 'Licencias';
			case 'sshKey':
				return 'Claves SSH';
			case 'expiring':
				return 'Por vencer';
			case 'totp':
				return 'Con 2FA';
			case 'trash':
				return 'Papelera';
			case 'audit':
				return 'Salud de claves';
			case 'sync':
				return 'Sincronización';
			default:
				return 'Todos los elementos';
		}
	});

	function resetModalsOnLock(): void {
		itemFormOpen = false;
		itemFormTarget = null;
		generatorOpen = false;
		generatorApply = null;
		importOpen = false;
		backupOpen = false;
		settingsOpen = false;
		confirmOpen = false;
		confirmAction = null;
		confirmBusy = false;
		pendingPasskeyRequest = null;
	}

	function handleLocked(reason: VaultLockReason): void {
		vaultState.purgeSensitiveData();
		uiState.resetOnLock();
		resetModalsOnLock();
		forceOnboarding = false;
		onboardingScreen = 'welcome';
		uiState.authScreen = 'unlock';

		const messages: Record<VaultLockReason, string> = {
			manual: 'Bóveda bloqueada.',
			inactivity: 'Bóveda bloqueada por inactividad.',
			tray: 'Bóveda bloqueada desde la bandeja del sistema.'
		};
		toastState.push(messages[reason] ?? 'Bóveda bloqueada.', 'info', 3000);
	}

	async function loadExpiringCountSafe(): Promise<void> {
		if (!isTauriRuntime() || !vaultState.status.unlocked) {
			vaultState.setExpiringCount(0);
			return;
		}
		try {
			const expiring = await getExpiringItems(30);
			vaultState.setExpiringCount(expiring.length);
		} catch {
			// Keep previous count if unavailable
		}
	}

	async function loadProfilesSafe(): Promise<void> {
		if (!isTauriRuntime()) return;
		try {
			const profiles = await listVaultProfiles();
			vaultState.setProfiles(profiles);
		} catch {
			// Keep existing profiles if unavailable
		}
	}

	async function refreshConflicts(): Promise<void> {
		if (!isTauriRuntime() || !vaultState.status.unlocked) {
			vaultState.conflictCount = 0;
			vaultState.conflictItemIds = [];
			return;
		}
		try {
			const conflicts = await listSyncConflicts();
			vaultState.conflictCount = conflicts.length;
			vaultState.conflictItemIds = Array.from(
				new Set(conflicts.filter((c) => c.entityType === 'item').map((c) => c.entityId))
			);
		} catch {
			// Silently ignore when locked or in browser fallback
		}
	}

	async function loadVaultData(): Promise<void> {
		vaultState.loading = true;
		try {
			const [summaries, folders] = await Promise.all([
				listItemSummaries(true),
				listFolders()
			]);
			vaultState.setSummaries(summaries);
			vaultState.setFolders(folders);

			// Keep selection valid
			if (
				vaultState.selectedItemId &&
				!summaries.some((s) => s.id === vaultState.selectedItemId)
			) {
				vaultState.selectItem(null);
			}
			void loadExpiringCountSafe();
			void refreshConflicts();
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo cargar la bóveda.'), 'error');
		} finally {
			vaultState.loading = false;
		}
	}

	async function refreshAllVaultData(): Promise<void> {
		if (!vaultState.status.unlocked) return;
		await loadVaultData();
		const activeId = vaultState.selectedItemId;
		if (activeId) {
			const req = ++detailRequestSeq;
			try {
				const detail = await getItemDetail(activeId);
				if (req === detailRequestSeq && vaultState.selectedItemId === activeId) {
					vaultState.selectedItemDetail = detail;
				}
			} catch {
				if (req === detailRequestSeq && vaultState.selectedItemId === activeId) {
					vaultState.selectItem(null);
				}
			}
		}
	}

	async function loadSettingsSafe(): Promise<void> {
		if (!isTauriRuntime()) return;
		try {
			const settings = await getSettings();
			settingsState.apply(settings);
			if (Array.isArray(settings.vaultProfiles)) {
				vaultState.setProfiles(settings.vaultProfiles);
			}
		} catch {
			// Keep default settings if unavailable
		}
	}

	async function handleAuthenticated(status: VaultStatus): Promise<void> {
		forceOnboarding = false;
		onboardingScreen = 'welcome';
		vaultState.setStatus(status);
		uiState.resetOnLock();
		await Promise.all([loadVaultData(), loadSettingsSafe(), loadProfilesSafe()]);
	}

	function handleVaultSelected(status: VaultStatus): void {
		forceOnboarding = false;
		onboardingScreen = 'welcome';
		vaultState.setStatus(status);
		uiState.authScreen = 'unlock';
		toastState.push(
			'Bóveda lista. Introduce tu contraseña maestra para abrirla.',
			'info',
			4000
		);
	}

	async function handlePickVaultFile(): Promise<void> {
		if (!isTauriRuntime()) {
			toastState.push('Selecciona un archivo .vaultdb desde la aplicación nativa.', 'info');
			return;
		}
		const selected = await openDialog({
			title: 'Abrir bóveda existente',
			multiple: false,
			directory: false,
			filters: [{ name: 'Bóveda ZeroVault', extensions: ['vaultdb', 'db', 'kdb'] }]
		});
		if (typeof selected === 'string' && selected.trim()) {
			vaultState.setVaultPath(selected, true);
			forceOnboarding = false;
			onboardingScreen = 'welcome';
			uiState.authScreen = 'unlock';
		}
	}

	function handleOnboardingBack(): void {
		if (forceOnboarding && vaultState.status.hasVault) {
			forceOnboarding = false;
			onboardingScreen = 'welcome';
			return;
		}
		onboardingScreen = 'welcome';
	}

	async function handleProfileSwitched(status: VaultStatus): Promise<void> {
		vaultState.setStatus(status);
		uiState.resetOnLock();
		resetModalsOnLock();
		await loadProfilesSafe();
		if (status.unlocked) {
			forceOnboarding = false;
			onboardingScreen = 'welcome';
			await Promise.all([loadVaultData(), loadSettingsSafe()]);
		} else {
			forceOnboarding = false;
			onboardingScreen = 'welcome';
			uiState.authScreen = status.hasVault ? 'unlock' : 'create';
		}
	}

	async function selectItemById(id: string): Promise<void> {
		if (
			uiState.activeFilter === 'audit' ||
			uiState.activeFilter === 'expiring' ||
			uiState.activeFilter === 'sync'
		) {
			uiState.setFilter('all');
		}
		vaultState.selectItem(id);
		vaultState.detailLoading = true;
		const req = ++detailRequestSeq;
		try {
			const detail = await getItemDetail(id);
			if (req === detailRequestSeq && vaultState.selectedItemId === id) {
				vaultState.selectedItemDetail = detail;
			}
		} catch (err) {
			if (req === detailRequestSeq) {
				toastState.push(getErrorMessage(err, 'No se pudo descifrar el elemento.'), 'error');
				vaultState.selectItem(null);
			}
		} finally {
			if (req === detailRequestSeq) {
				vaultState.detailLoading = false;
			}
		}
	}

	async function handleLockNow(): Promise<void> {
		if (!vaultState.status.unlocked) return;
		if (!isTauriRuntime()) {
			handleLocked('manual');
			return;
		}
		try {
			await lockVault();
			// Fallback in case the event arrives slightly later
			if (vaultState.status.unlocked) {
				handleLocked('manual');
			}
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo bloquear la bóveda.'), 'error');
		}
	}

	function openCreateItem(kind: ItemKind = 'login'): void {
		itemFormMode = 'create';
		itemFormInitialKind = kind;
		itemFormTarget = null;
		itemFormOpen = true;
	}

	function openEditItem(detail: VaultItemDetail): void {
		itemFormMode = 'edit';
		itemFormInitialKind = detail.payload.kind;
		itemFormTarget = detail;
		itemFormOpen = true;
	}

	function openGeneratorModal(apply: ((secret: string) => void) | null = null): void {
		generatorApply = apply;
		generatorOpen = true;
	}

	function closeGeneratorModal(): void {
		generatorOpen = false;
		generatorApply = null;
	}

	function handleItemSaved(detail: VaultItemDetail): void {
		itemFormOpen = false;
		itemFormTarget = null;
		vaultState.upsertSummaryFromDetail(detail);
		vaultState.selectedItemId = detail.id;
		vaultState.selectedItemDetail = detail;
		if (
			uiState.activeFilter === 'trash' ||
			uiState.activeFilter === 'audit' ||
			uiState.activeFilter === 'expiring' ||
			uiState.activeFilter === 'sync'
		) {
			uiState.setFilter('all');
		}
		void loadExpiringCountSafe();
		toastState.push(
			itemFormMode === 'create' ? 'Elemento guardado.' : 'Cambios guardados.',
			'success'
		);
	}

	async function handleDuplicateItem(detail: VaultItemDetail): Promise<void> {
		const copyPayload = {
			...detail.payload,
			title: `${detail.payload.title} (copia)`,
			tags: [...detail.payload.tags],
			customFields: detail.payload.customFields.map((cf) => ({ ...cf })),
			urls: detail.payload.urls ? [...detail.payload.urls] : undefined,
			passwordHistory: []
		};
		try {
			const created = await upsertItem(null, copyPayload);
			vaultState.upsertSummaryFromDetail(created);
			vaultState.selectedItemId = created.id;
			vaultState.selectedItemDetail = created;
			void loadExpiringCountSafe();
			toastState.push('Elemento duplicado.', 'success');
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo duplicar el elemento.'), 'error');
		}
	}

	async function handleToggleFavorite(detail: VaultItemDetail): Promise<void> {
		try {
			const updated = await upsertItem(detail.id, {
				...detail.payload,
				favorite: !detail.payload.favorite
			});
			vaultState.upsertSummaryFromDetail(updated);
			if (vaultState.selectedItemId === updated.id) {
				vaultState.selectedItemDetail = updated;
			}
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo actualizar favorito.'), 'error');
		}
	}

	async function handleTrashItem(detail: VaultItemDetail): Promise<void> {
		try {
			await trashItem(detail.id);
			await loadVaultData();
			vaultState.selectItem(null);
			toastState.push(`«${detail.payload.title}» enviado a la papelera.`, 'info');
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo mover a la papelera.'), 'error');
		}
	}

	async function handleRestoreItem(detail: VaultItemDetail): Promise<void> {
		try {
			await restoreItem(detail.id);
			await loadVaultData();
			vaultState.selectItem(null);
			toastState.push(`«${detail.payload.title}» restaurado.`, 'success');
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo restaurar el elemento.'), 'error');
		}
	}

	function requestDeleteForever(detail: VaultItemDetail): void {
		confirmTitle = 'Eliminar definitivamente';
		confirmMessage = `¿Eliminar «${detail.payload.title}» de forma permanente? Esta acción no se puede deshacer.`;
		confirmLabel = 'Eliminar definitivamente';
		confirmAction = async () => {
			await deleteItemForever(detail.id);
			await loadVaultData();
			vaultState.selectItem(null);
			toastState.push('Elemento eliminado definitivamente.', 'info');
		};
		confirmOpen = true;
	}

	function requestEmptyTrash(): void {
		confirmTitle = 'Vaciar papelera';
		confirmMessage = `Se eliminarán permanentemente ${vaultState.trashedCount} elemento(s) de la papelera. Esta acción no se puede deshacer.`;
		confirmLabel = 'Vaciar papelera';
		confirmAction = async () => {
			const count = await emptyTrash();
			await loadVaultData();
			vaultState.selectItem(null);
			toastState.push(`Papelera vaciada (${count} eliminado(s)).`, 'info');
		};
		confirmOpen = true;
	}

	async function runConfirmAction(): Promise<void> {
		if (!confirmAction || confirmBusy) return;
		confirmBusy = true;
		try {
			await confirmAction();
			confirmOpen = false;
			confirmAction = null;
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo completar la acción.'), 'error');
		} finally {
			confirmBusy = false;
		}
	}

	function notifyActivity(): void {
		if (IS_SIMPLE_MODE || isQuickAccessWindow || !vaultState.status.unlocked || !isTauriRuntime()) return;
		const now = Date.now();
		if (now - lastActivitySentAt < 5000) return;
		lastActivitySentAt = now;
		void reportActivity().catch(() => {});
	}

	function hasOpenModal(): boolean {
		return (
			itemFormOpen ||
			generatorOpen ||
			importOpen ||
			backupOpen ||
			settingsOpen ||
			confirmOpen ||
			pendingExtensionRequest !== null ||
			pendingPasskeyRequest !== null
		);
	}

	function handleGlobalKeydown(e: KeyboardEvent): void {
		if (IS_SIMPLE_MODE || isQuickAccessWindow) return;
		notifyActivity();

		const mod = e.ctrlKey || e.metaKey;
		// In-app Quick Access fallback (works both locked and unlocked)
		if (mod && e.shiftKey && (e.code === 'Space' || e.key === ' ')) {
			e.preventDefault();
			if (isTauriRuntime()) {
				void toggleQuickAccess().catch((err) => {
					toastState.push(getErrorMessage(err, 'No se pudo abrir el acceso rápido.'), 'error');
				});
			}
			return;
		}

		if (!vaultState.status.unlocked) return;

		if (mod) {
			const key = e.key.toLowerCase();
			if (key === 'l') {
				e.preventDefault();
				void handleLockNow();
				return;
			}
			if (key === 'k') {
				e.preventDefault();
				if (hasOpenModal()) return;
				if (
					uiState.activeFilter === 'audit' ||
					uiState.activeFilter === 'expiring' ||
					uiState.activeFilter === 'sync'
				) {
					uiState.setFilter('all');
					setTimeout(() => itemListRef?.focusSearch(), 0);
				} else {
					itemListRef?.focusSearch();
				}
				return;
			}
			if (key === 'n') {
				e.preventDefault();
				if (!hasOpenModal()) {
					openCreateItem('login');
				}
				return;
			}
			if (key === 'g') {
				e.preventDefault();
				if (!generatorOpen) {
					openGeneratorModal(null);
				}
				return;
			}
		}

		if (e.key === 'Escape' && !hasOpenModal()) {
			if (uiState.mobileSidebarOpen) {
				uiState.mobileSidebarOpen = false;
				return;
			}
			if (uiState.searchQuery) {
				uiState.searchQuery = '';
			}
		}
	}

	function handleSelectFromAudit(id: string): void {
		void selectItemById(id);
	}

	function isMobileDevice(): boolean {
		return (
			typeof navigator !== 'undefined' && /Android|iPhone|iPad/i.test(navigator.userAgent)
		);
	}

	function handleVisibilityChange(): void {
		if (!settingsState.current.lockOnMinimize) return;
		if (
			isQuickAccessWindow ||
			!isMobileDevice() ||
			document.visibilityState !== 'hidden' ||
			!vaultState.status.unlocked ||
			uiState.isBackgroundLockSuspended()
		) {
			return;
		}
		if (!isTauriRuntime()) {
			handleLocked('manual');
			return;
		}
		void lockVault()
			.then(() => {
				if (vaultState.status.unlocked) {
					handleLocked('manual');
				}
			})
			.catch(() => {
				// Ignore transient lock errors while transitioning to background
			});
	}

	function handleAndroidBack(): boolean {
		if (isQuickAccessWindow || initializing) return false;

		if (confirmOpen) {
			if (!confirmBusy) {
				confirmOpen = false;
				confirmAction = null;
			}
			return true;
		}
		if (pendingPasskeyRequest !== null) {
			pendingPasskeyRequest = null;
			return true;
		}
		if (pendingExtensionRequest !== null) {
			pendingExtensionRequest = null;
			return true;
		}
		if (itemFormOpen) {
			itemFormOpen = false;
			itemFormTarget = null;
			return true;
		}
		if (generatorOpen) {
			closeGeneratorModal();
			return true;
		}
		if (importOpen) {
			importOpen = false;
			return true;
		}
		if (backupOpen) {
			backupOpen = false;
			return true;
		}
		if (settingsOpen) {
			settingsOpen = false;
			void loadProfilesSafe();
			return true;
		}
		if (uiState.mobileSidebarOpen) {
			uiState.mobileSidebarOpen = false;
			return true;
		}

		if (!vaultState.status.unlocked || uiState.unlockAnimationActive) {
			if ((!vaultState.status.hasVault || forceOnboarding) && onboardingScreen !== 'welcome') {
				handleOnboardingBack();
				return true;
			}
			return false;
		}

		if (isSpecialView) {
			uiState.setFilter('all');
			vaultState.selectItem(null);
			return true;
		}
		if (vaultState.selectedItemId !== null && typeof window !== 'undefined' && window.innerWidth < 768) {
			vaultState.selectItem(null);
			return true;
		}
		if (uiState.searchQuery.trim().length > 0) {
			uiState.searchQuery = '';
			return true;
		}

		return false;
	}

	onMount(async () => {
		if (IS_SIMPLE_MODE) {
			initializing = false;
			return;
		}
		if (typeof window !== 'undefined') {
			(window as Window & { __zvHandleAndroidBack?: () => boolean }).__zvHandleAndroidBack =
				handleAndroidBack;
		}
		if (typeof document !== 'undefined') {
			document.addEventListener('visibilitychange', handleVisibilityChange);
		}
		try {
			if (!isTauriRuntime()) {
				onboardingScreen = 'welcome';
				forceOnboarding = false;
				return;
			}

			// Detect secondary Quick Access window safely inside Tauri runtime
			try {
				const { getCurrentWebviewWindow } = await import('@tauri-apps/api/webviewWindow');
				if (getCurrentWebviewWindow().label === 'quick-access') {
					isQuickAccessWindow = true;
					return;
				}
			} catch {
				// Fall through to main window if webviewWindow API unavailable
			}

			const [status] = await Promise.all([
				getVaultStatus(),
				loadSettingsSafe(),
				loadProfilesSafe()
			]);
			vaultState.setStatus(status);

			if (
				!disposed &&
				settingsState.current.autoCheckUpdates &&
				settingsState.current.updateRepo
			) {
				void checkForUpdates(settingsState.current.updateRepo)
					.then((res) => {
						if (!disposed && res.updateAvailable && res.signatureValid && res.latestVersion) {
							const cleanVer = res.latestVersion.trim().replace(/^v/i, '');
							toastState.push(
								`Nueva versión v${cleanVer} disponible en Ajustes → Actualizaciones`,
								'info',
								6000
							);
						}
					})
					.catch(() => {
						// Silent background check when offline or unreachable
					});
			}

			if (status.unlocked) {
				forceOnboarding = false;
				onboardingScreen = 'welcome';
				await loadVaultData();
			} else {
				forceOnboarding = false;
				onboardingScreen = 'welcome';
				uiState.authScreen = status.hasVault ? 'unlock' : 'create';
			}

			const lockedFn = await onVaultLocked((event) => {
				handleLocked(event.reason);
			});
			const unlockedFn = await onVaultUnlocked(async () => {
				if (disposed) return;
				try {
					const latest = await getVaultStatus();
					if (uiState.unlockAnimationActive) {
						// Preload vault data silently while UnlockView finishes the door-open animation
						if (latest.unlocked) {
							await Promise.all([loadVaultData(), loadSettingsSafe(), loadProfilesSafe()]);
						}
						return;
					}
					vaultState.setStatus(latest);
					if (latest.unlocked) {
						forceOnboarding = false;
						onboardingScreen = 'welcome';
						await Promise.all([loadVaultData(), loadSettingsSafe(), loadProfilesSafe()]);
					}
				} catch {
					// Ignore sync failure if window is tearing down
				}
			});
			const changedFn = await onVaultChanged(async () => {
				if (disposed) return;
				await loadProfilesSafe();
				if (vaultState.status.unlocked) {
					await loadVaultData();
				}
			});
			const clipboardFn = await onClipboardCleared(() => {
				toastState.push('Portapapeles limpiado por seguridad.', 'info', 2500);
			});
			const syncUpdatedFn = await onSyncUpdated(() => {
				if (disposed) return;
				if (vaultState.status.unlocked) {
					void refreshAllVaultData();
				}
			});
			const nmhPairFn = await onNmhPairRequest((req) => {
				if (disposed) return;
				pendingExtensionRequest = req;
			});
			const passkeyConfirmFn = await onPasskeyConfirmRequest((req) => {
				if (disposed) return;
				pendingPasskeyRequest = req;
			});
			const passkeyUpdatedFn = await onPasskeyUpdated(() => {
				if (disposed) return;
				if (vaultState.status.unlocked) {
					void refreshAllVaultData();
				}
			});

			if (disposed) {
				lockedFn();
				unlockedFn();
				changedFn();
				clipboardFn();
				syncUpdatedFn();
				nmhPairFn();
				passkeyConfirmFn();
				passkeyUpdatedFn();
			} else {
				unlistenLocked = lockedFn;
				unlistenUnlocked = unlockedFn;
				unlistenChanged = changedFn;
				unlistenClipboard = clipboardFn;
				unlistenSyncUpdated = syncUpdatedFn;
				unlistenNmhPairRequest = nmhPairFn;
				unlistenPasskeyConfirmRequest = passkeyConfirmFn;
				unlistenPasskeyUpdated = passkeyUpdatedFn;
			}
		} catch (err) {
			toastState.push(getErrorMessage(err, 'Error al iniciar ZeroVault.'), 'error');
			onboardingScreen = 'welcome';
			forceOnboarding = false;
		} finally {
			initializing = false;
		}
	});

	onDestroy(() => {
		disposed = true;
		if (IS_SIMPLE_MODE) return;
		if (typeof window !== 'undefined') {
			const win = window as Window & { __zvHandleAndroidBack?: () => boolean };
			if (win.__zvHandleAndroidBack === handleAndroidBack) {
				delete win.__zvHandleAndroidBack;
			}
		}
		if (typeof document !== 'undefined') {
			document.removeEventListener('visibilitychange', handleVisibilityChange);
		}
		unlistenLocked?.();
		unlistenUnlocked?.();
		unlistenChanged?.();
		unlistenClipboard?.();
		unlistenSyncUpdated?.();
		unlistenNmhPairRequest?.();
		unlistenPasskeyConfirmRequest?.();
		unlistenPasskeyUpdated?.();
	});
</script>

<svelte:window
	onkeydown={handleGlobalKeydown}
	onpointerdown={notifyActivity}
	onpointermove={notifyActivity}
/>

{#if IS_SIMPLE_MODE}
	<SimpleShell />
{:else if isQuickAccessWindow}
	<QuickAccessView />
{:else if initializing}
	<main class="flex min-h-full flex-col items-center justify-center bg-canvas px-6 text-text-secondary">
		<div class="flex flex-col items-center gap-4">
			<BrandMark size={40} class="text-text-primary" />
			<div class="flex flex-col items-center gap-2">
				<p class="font-mono text-xs font-semibold tracking-[0.22em] text-text-primary uppercase">
					ZeroVault
				</p>
				<div class="h-px w-44 overflow-hidden bg-border-subtle" aria-hidden="true">
					<div class="h-full w-1/2 animate-pulse bg-accent"></div>
				</div>
				<p class="font-mono text-xs tracking-[0.14em] text-text-muted uppercase tabular-nums md:text-[10px]">
					Iniciando bóveda…
				</p>
			</div>
		</div>
	</main>
{:else if !vaultState.status.unlocked || uiState.unlockAnimationActive}
	{#if !vaultState.status.hasVault || forceOnboarding}
		{#if onboardingScreen === 'welcome'}
			<WelcomeView
				oncreateNew={() => {
					onboardingScreen = 'create';
				}}
				onopenExisting={() => {
					onboardingScreen = 'open';
				}}
			/>
		{:else if onboardingScreen === 'create'}
			<CreateVaultView
				onback={handleOnboardingBack}
				oncreated={handleAuthenticated}
				onswitchToUnlock={(path) => {
					if (path) {
						vaultState.setVaultPath(path, true);
					}
					forceOnboarding = false;
					onboardingScreen = 'welcome';
					uiState.authScreen = 'unlock';
				}}
			/>
		{:else}
			<OpenExistingVaultView
				onback={handleOnboardingBack}
				onunlocked={handleAuthenticated}
				onvaultSelected={handleVaultSelected}
				onpickVaultFile={handlePickVaultFile}
			/>
		{/if}
	{:else}
		<UnlockView
			vaultPath={vaultState.status.vaultPath}
			initialRetryAfterSecs={vaultState.status.retryAfterSecs}
			onunlocked={handleAuthenticated}
			onpathChange={(path) => vaultState.setVaultPath(path, true)}
			onswitchToCreate={() => {
				onboardingScreen = 'create';
				forceOnboarding = true;
			}}
			onopenExisting={() => {
				onboardingScreen = 'open';
				forceOnboarding = true;
			}}
		/>
	{/if}
	<Toast />
{:else}
	<div class="flex h-full w-full flex-col overflow-hidden bg-canvas text-text-primary md:flex-row">
		<Sidebar
			onlock={() => void handleLockNow()}
			onopenGenerator={() => openGeneratorModal(null)}
			onopenImport={() => (importOpen = true)}
			onopenBackup={() => (backupOpen = true)}
			onopenSettings={() => (settingsOpen = true)}
			onprofileSwitch={(status) => void handleProfileSwitched(status)}
			onfilterChange={() => {
				vaultState.selectItem(null);
			}}
		/>

		<div class="flex min-h-0 min-w-0 flex-1 overflow-hidden">
			{#snippet mobileSpecialHeader(title: string)}
				<header
					class="sticky top-0 z-10 flex shrink-0 items-center gap-2 border-b border-border-subtle bg-surface px-4 pt-3 pb-3 md:hidden"
				>
					<button
						type="button"
						onclick={() => {
							uiState.setFilter('all');
							vaultState.selectItem(null);
						}}
						aria-label="Volver a la bóveda"
						class="zv-touch-target -ml-2 inline-flex min-h-[44px] shrink-0 cursor-pointer items-center gap-1.5 rounded-md px-2.5 text-[14px] font-semibold text-accent transition-colors hover:bg-surface-hover active:bg-surface-hover"
					>
						<ArrowLeft class="h-4 w-4 shrink-0" />
						<span>Bóveda</span>
					</button>
					<h1 class="min-w-0 flex-1 truncate text-[17px] font-semibold tracking-tight text-text-primary">
						{title}
					</h1>
				</header>
			{/snippet}

			{#if uiState.activeFilter === 'audit'}
				<main
					class="flex h-full min-w-0 flex-1 flex-col overflow-y-auto bg-canvas pb-[calc(var(--zv-mobile-nav-height)+1.5rem)] md:pb-0"
				>
					{@render mobileSpecialHeader('Salud de claves')}
					<AuditView onselectItem={handleSelectFromAudit} />
				</main>
			{:else if uiState.activeFilter === 'expiring'}
				<main
					class="flex h-full min-w-0 flex-1 flex-col overflow-y-auto bg-canvas pb-[calc(var(--zv-mobile-nav-height)+1.5rem)] md:pb-0"
				>
					{@render mobileSpecialHeader('Por vencer')}
					<ExpiringView onselectItem={handleSelectFromAudit} />
				</main>
			{:else if uiState.activeFilter === 'sync'}
				<main
					class="flex h-full min-w-0 flex-1 flex-col overflow-y-auto bg-canvas pb-[calc(var(--zv-mobile-nav-height)+1.5rem)] md:pb-0"
				>
					{@render mobileSpecialHeader('Sincronización')}
					<SyncView onsynced={() => void refreshAllVaultData()} />
				</main>
			{:else}
				<div
					class="{vaultState.selectedItemId
						? 'hidden md:flex'
						: 'flex w-full md:w-auto'} h-full min-h-0 shrink-0"
				>
					<ItemList
						bind:this={itemListRef}
						items={filteredItems}
						heading={listHeading}
						selectedId={vaultState.selectedItemId}
						isTrashView={uiState.activeFilter === 'trash'}
						loading={vaultState.loading}
						onselect={(id) => void selectItemById(id)}
						oncreate={openCreateItem}
						onemptyTrash={requestEmptyTrash}
						onlock={() => void handleLockNow()}
					/>
				</div>

				<div
					class="{vaultState.selectedItemId
						? 'flex'
						: 'hidden md:flex'} h-full min-h-0 min-w-0 flex-1 flex-col"
				>
					<DetailPane
						detail={vaultState.selectedItemDetail}
						loading={vaultState.detailLoading}
						hasConflict={vaultState.selectedItemId
							? vaultState.conflictItemIds.includes(vaultState.selectedItemId)
							: false}
						backLabel={listHeading}
						onback={() => vaultState.selectItem(null)}
						onopenSync={() => uiState.setFilter('sync')}
						onedit={openEditItem}
						onduplicate={(d) => void handleDuplicateItem(d)}
						ontoggleFavorite={(d) => void handleToggleFavorite(d)}
						ontrash={(d) => void handleTrashItem(d)}
						onrestore={(d) => void handleRestoreItem(d)}
						ondeleteForever={requestDeleteForever}
						onitemchanged={() => void refreshAllVaultData()}
					/>
				</div>
			{/if}
		</div>

		<!-- Clean mobile bottom navigation bar (hidden in detail view and on desktop >= 768px) -->
		{#if !isMobileDetailOpen}
			<nav
				aria-label="Navegación rápida móvil"
				class="fixed inset-x-0 bottom-0 z-20 border-t border-border-subtle bg-surface/95 backdrop-blur-sm md:hidden"
				style="padding-bottom: env(safe-area-inset-bottom, 0px);"
			>
				<div class="grid h-16 grid-cols-4">
					<button
						type="button"
						onclick={() => {
							uiState.setFilter('all');
							vaultState.selectItem(null);
						}}
						aria-current={!isSpecialView && !generatorOpen && !settingsOpen ? 'page' : undefined}
						class="zv-touch-target relative flex min-h-[44px] min-w-0 cursor-pointer flex-col items-center justify-center gap-1 px-1 text-[11.5px] font-medium transition-colors active:bg-surface-hover {!isSpecialView &&
						!generatorOpen &&
						!settingsOpen
							? 'text-accent'
							: 'text-text-secondary hover:text-text-primary'}"
					>
						{#if !isSpecialView && !generatorOpen && !settingsOpen}
							<span class="absolute inset-x-0 top-0 h-[2px] bg-accent" aria-hidden="true"></span>
						{/if}
						<KeyRound class="h-5 w-5 shrink-0" />
						<span class="whitespace-nowrap leading-none">Bóveda</span>
					</button>

					<button
						type="button"
						onclick={() => openGeneratorModal(null)}
						aria-pressed={generatorOpen}
						class="zv-touch-target relative flex min-h-[44px] min-w-0 cursor-pointer flex-col items-center justify-center gap-1 px-1 text-[11.5px] font-medium transition-colors active:bg-surface-hover {generatorOpen
							? 'text-accent'
							: 'text-text-secondary hover:text-text-primary'}"
					>
						{#if generatorOpen}
							<span class="absolute inset-x-0 top-0 h-[2px] bg-accent" aria-hidden="true"></span>
						{/if}
						<Dices class="h-5 w-5 shrink-0" />
						<span class="whitespace-nowrap leading-none">Generar</span>
					</button>

					<button
						type="button"
						onclick={() => {
							uiState.setFilter('sync');
							vaultState.selectItem(null);
						}}
						aria-current={uiState.activeFilter === 'sync' && !generatorOpen && !settingsOpen
							? 'page'
							: undefined}
						aria-label="Sincronización"
						class="zv-touch-target relative flex min-h-[44px] min-w-0 cursor-pointer flex-col items-center justify-center gap-1 px-1 text-[11.5px] font-medium transition-colors active:bg-surface-hover {uiState.activeFilter ===
							'sync' &&
						!generatorOpen &&
						!settingsOpen
							? 'text-accent'
							: 'text-text-secondary hover:text-text-primary'}"
					>
						{#if uiState.activeFilter === 'sync' && !generatorOpen && !settingsOpen}
							<span class="absolute inset-x-0 top-0 h-[2px] bg-accent" aria-hidden="true"></span>
						{/if}
						<span class="relative">
							<RefreshCw
								class="h-5 w-5 shrink-0 {vaultState.conflictCount > 0 && uiState.activeFilter !== 'sync'
									? 'text-warning'
									: ''}"
							/>
							{#if vaultState.conflictCount > 0}
								<span
									class="absolute -right-2.5 -top-1.5 flex h-4 min-w-[16px] items-center justify-center rounded-[4px] bg-warning px-1 font-mono text-[11px] font-bold leading-none text-canvas tabular-nums"
								>
									{vaultState.conflictCount}
								</span>
							{/if}
						</span>
						<span class="whitespace-nowrap leading-none">Sync</span>
					</button>

					<button
						type="button"
						onclick={() => (settingsOpen = true)}
						aria-pressed={settingsOpen}
						class="zv-touch-target relative flex min-h-[44px] min-w-0 cursor-pointer flex-col items-center justify-center gap-1 px-1 text-[11.5px] font-medium transition-colors active:bg-surface-hover {settingsOpen
							? 'text-accent'
							: 'text-text-secondary hover:text-text-primary'}"
					>
						{#if settingsOpen}
							<span class="absolute inset-x-0 top-0 h-[2px] bg-accent" aria-hidden="true"></span>
						{/if}
						<Settings class="h-5 w-5 shrink-0" />
						<span class="whitespace-nowrap leading-none">Ajustes</span>
					</button>
				</div>
			</nav>
		{/if}
	</div>

	<!-- Modals -->
	<ItemFormModal
		open={itemFormOpen}
		mode={itemFormMode}
		initialKind={itemFormInitialKind}
		item={itemFormTarget}
		onclose={() => {
			itemFormOpen = false;
			itemFormTarget = null;
		}}
		onsaved={handleItemSaved}
		onopenGenerator={(apply) => openGeneratorModal(apply)}
	/>

	<GeneratorModal
		open={generatorOpen}
		onclose={closeGeneratorModal}
		onuse={generatorApply}
	/>

	<ImportModal
		open={importOpen}
		onclose={() => (importOpen = false)}
		onimported={() => {
			void loadVaultData();
		}}
	/>

	<BackupModal open={backupOpen} onclose={() => (backupOpen = false)} />

	<SettingsModal
		open={settingsOpen}
		onclose={() => {
			settingsOpen = false;
			void loadProfilesSafe();
		}}
	/>

	<ConfirmDeleteModal
		open={confirmOpen}
		title={confirmTitle}
		message={confirmMessage}
		confirmLabel={confirmLabel}
		loading={confirmBusy}
		onconfirm={() => void runConfirmAction()}
		onclose={() => {
			if (!confirmBusy) {
				confirmOpen = false;
				confirmAction = null;
			}
		}}
	/>

	<Toast />
{/if}

{#if !IS_SIMPLE_MODE && !isQuickAccessWindow && !initializing}
	<ExtensionApprovalModal
		request={pendingExtensionRequest}
		onclose={() => (pendingExtensionRequest = null)}
		onresolved={() => (pendingExtensionRequest = null)}
	/>
	<PasskeyConfirmModal
		request={pendingPasskeyRequest}
		onclose={() => (pendingPasskeyRequest = null)}
		onresolved={() => (pendingPasskeyRequest = null)}
	/>
{/if}
