<script lang="ts">
	import { onDestroy, onMount, tick } from 'svelte';
	import type { UnlistenFn } from '@tauri-apps/api/event';
	import { open as openDialog } from '@tauri-apps/plugin-dialog';
	import { ChevronLeft } from 'lucide-svelte';
	import GeneratorModal from '$lib/components/generator/GeneratorModal.svelte';
	import ItemFormModal from '$lib/components/items/ItemFormModal.svelte';
	import DetailPane from '$lib/components/layout/DetailPane.svelte';
	import BackupModal from '$lib/components/modals/BackupModal.svelte';
	import ConfirmDeleteModal from '$lib/components/modals/ConfirmDeleteModal.svelte';
	import ExtensionApprovalModal from '$lib/components/modals/ExtensionApprovalModal.svelte';
	import ImportModal from '$lib/components/modals/ImportModal.svelte';
	import PasskeyConfirmModal from '$lib/components/modals/PasskeyConfirmModal.svelte';
	import SettingsModal from '$lib/components/modals/SettingsModal.svelte';
	import SyncView from '$lib/components/sync/SyncView.svelte';
	import BrandMark from '$lib/components/ui/BrandMark.svelte';
	import Toast from '$lib/components/ui/Toast.svelte';
	import OpenExistingVaultView from '$lib/components/unlock/OpenExistingVaultView.svelte';
	import SimpleHomeView, { type SimpleCategory } from '$lib/components/simple/SimpleHomeView.svelte';
	import SimpleItemView from '$lib/components/simple/SimpleItemView.svelte';
	import SimpleSettingsSheet from '$lib/components/simple/SimpleSettingsSheet.svelte';
	import SimpleToolsSheet from '$lib/components/simple/SimpleToolsSheet.svelte';
	import SimpleWelcomeUnlock from '$lib/components/simple/SimpleWelcomeUnlock.svelte';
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
	import { advancedMode, simpleFontScale } from '$lib/state/appMode';
	import { settingsState } from '$lib/state/settings.svelte';
	import { themeState } from '$lib/state/theme.svelte';
	import { toastState } from '$lib/state/toast.svelte';
	import { uiState } from '$lib/state/ui.svelte';
	import { vaultState } from '$lib/state/vault.svelte';
	import type {
		ItemKind,
		PendingPairingRequest,
		PendingPasskeyRequest,
		VaultItemDetail,
		VaultItemSummary,
		VaultLockReason,
		VaultStatus
	} from '$lib/types';
	import { getErrorMessage } from '$lib/utils/format';

	type ShellScreen =
		| 'loading'
		| 'welcome'
		| 'create'
		| 'openExisting'
		| 'unlock'
		| 'home'
		| 'viewItem'
		| 'editItem'
		| 'settings'
		| 'tools'
		| 'sync';

	const isAndroid =
		typeof navigator !== 'undefined' && /Android/i.test(navigator.userAgent);

	function isMobileDevice(): boolean {
		return (
			typeof navigator !== 'undefined' && /Android|iPhone|iPad/i.test(navigator.userAgent)
		);
	}

	type NavDirection = 'forward' | 'back' | 'fade';

	let screen = $state<ShellScreen>('loading');
	let navDir = $state<NavDirection>('fade');
	let isDesktop = $state(false);
	let bootError = $state<string | null>(null);
	let searchQuery = $state('');
	let activeCategory = $state<SimpleCategory>('all');
	let selectedDetail = $state<VaultItemDetail | null>(null);
	let detailLoading = $state(false);
	let itemMode = $state<'view' | 'create' | 'edit'>('view');
	let fullDetailMode = $state(false);

	// Component refs
	let homeViewRef = $state<{ focusSearch: () => void } | null>(null);
	let itemViewRef = $state<{ handleBack: () => boolean } | null>(null);
	let toolsRef = $state<{ handleBack: () => boolean } | null>(null);
	let openExistingScrollEl = $state<HTMLDivElement | null>(null);
	let syncScrollEl = $state<HTMLDivElement | null>(null);

	// Modal states (advanced + confirmation + desktop extension/passkey)
	let itemFormOpen = $state(false);
	let itemFormMode = $state<'create' | 'edit'>('create');
	let itemFormInitialKind = $state<ItemKind>('login');
	let itemFormTarget = $state<VaultItemDetail | null>(null);

	let generatorOpen = $state(false);
	let generatorApply = $state<((secret: string) => void) | null>(null);

	let importOpen = $state(false);
	let backupOpen = $state(false);
	let fullSettingsOpen = $state(false);

	let confirmOpen = $state(false);
	let confirmTitle = $state('');
	let confirmMessage = $state('');
	let confirmLabel = $state('Eliminar');
	let confirmBusy = $state(false);
	let confirmAction = $state<(() => Promise<void>) | null>(null);

	let pendingExtensionRequest = $state<PendingPairingRequest | null>(null);
	let pendingPasskeyRequest = $state<PendingPasskeyRequest | null>(null);

	// Listeners & sequencing
	let unlistenLocked: UnlistenFn | null = null;
	let unlistenUnlocked: UnlistenFn | null = null;
	let unlistenChanged: UnlistenFn | null = null;
	let unlistenClipboard: UnlistenFn | null = null;
	let unlistenSyncUpdated: UnlistenFn | null = null;
	let unlistenNmhPairRequest: UnlistenFn | null = null;
	let unlistenPasskeyConfirmRequest: UnlistenFn | null = null;
	let unlistenPasskeyUpdated: UnlistenFn | null = null;
	let cleanupTheme: (() => void) | null = null;
	let cleanupDesktopMql: (() => void) | null = null;
	let lastActivitySentAt = 0;
	let detailRequestSeq = 0;
	let disposed = false;

	const trashedItems = $derived(vaultState.summaries.filter((item) => item.deletedAt !== null));

	const isUnlockedScreen = $derived(
		screen === 'home' ||
			screen === 'viewItem' ||
			screen === 'editItem' ||
			screen === 'settings' ||
			screen === 'tools' ||
			screen === 'sync'
	);

	const navAnimClass = $derived(
		navDir === 'forward'
			? 'zv-view-forward'
			: navDir === 'back'
				? 'zv-view-back'
				: 'zv-view-fade'
	);

	const itemPaneKey = $derived(
		screen === 'viewItem'
			? fullDetailMode && advancedMode.enabled
				? `full:${selectedDetail?.id ?? ''}`
				: `view:${selectedDetail?.id ?? ''}`
			: screen === 'editItem'
				? `edit:${selectedDetail?.id ?? 'new'}`
				: screen
	);

	function navigateTo(next: ShellScreen, dir: NavDirection = 'fade'): void {
		navDir = dir;
		screen = next;
	}

	function resetModalsOnLock(): void {
		itemFormOpen = false;
		itemFormTarget = null;
		generatorOpen = false;
		generatorApply = null;
		importOpen = false;
		backupOpen = false;
		fullSettingsOpen = false;
		fullDetailMode = false;
		confirmOpen = false;
		confirmAction = null;
		confirmBusy = false;
		pendingPasskeyRequest = null;
	}

	function hasOpenModal(): boolean {
		return (
			itemFormOpen ||
			generatorOpen ||
			importOpen ||
			backupOpen ||
			fullSettingsOpen ||
			confirmOpen ||
			pendingExtensionRequest !== null ||
			pendingPasskeyRequest !== null
		);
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

	async function loadSettingsSafe(): Promise<void> {
		if (!isTauriRuntime()) return;
		try {
			const settings = await getSettings();
			settingsState.apply(settings);
			if (Array.isArray(settings.vaultProfiles)) {
				vaultState.setProfiles(settings.vaultProfiles);
			}
		} catch {
			// Keep existing settings if unavailable
		}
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

	async function refreshConflictsSafe(): Promise<void> {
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
			// Silently ignore when locked or unavailable
		}
	}

	async function loadVaultData(): Promise<void> {
		if (!isTauriRuntime()) return;
		vaultState.loading = true;
		try {
			const [summaries, folders] = await Promise.all([
				listItemSummaries(true),
				listFolders()
			]);
			vaultState.setSummaries(summaries);
			vaultState.setFolders(folders);

			if (selectedDetail && !summaries.some((s) => s.id === selectedDetail?.id)) {
				selectedDetail = null;
				fullDetailMode = false;
				vaultState.selectItem(null);
				if (screen === 'viewItem' || screen === 'editItem') {
					navigateTo('home', 'back');
				}
			}
			void loadExpiringCountSafe();
			void refreshConflictsSafe();
		} catch (err) {
			toastState.push(
				getErrorMessage(err, 'No pudimos cargar tus contraseñas.'),
				'error',
				4000
			);
		} finally {
			vaultState.loading = false;
		}
	}

	async function refreshAllVaultData(): Promise<void> {
		if (!vaultState.status.unlocked) return;
		await loadVaultData();
		const activeId = selectedDetail?.id ?? vaultState.selectedItemId;
		if (activeId) {
			const req = ++detailRequestSeq;
			try {
				const detail = await getItemDetail(activeId);
				if (req === detailRequestSeq && (selectedDetail?.id === activeId || vaultState.selectedItemId === activeId)) {
					selectedDetail = detail;
					vaultState.selectedItemDetail = detail;
				}
			} catch {
				if (req === detailRequestSeq) {
					selectedDetail = null;
					fullDetailMode = false;
					vaultState.selectItem(null);
					if (screen === 'viewItem') {
						navigateTo('home', 'back');
					}
				}
			}
		}
	}

	async function handleAuthenticated(status: VaultStatus): Promise<void> {
		vaultState.setStatus(status);
		selectedDetail = null;
		fullDetailMode = false;
		itemMode = 'view';
		await Promise.all([loadVaultData(), loadSettingsSafe(), loadProfilesSafe()]);
		navigateTo('home', 'fade');
	}

	function handleLocked(reason: VaultLockReason): void {
		vaultState.purgeSensitiveData();
		uiState.resetOnLock();
		resetModalsOnLock();
		selectedDetail = null;
		itemMode = 'view';
		searchQuery = '';
		activeCategory = 'all';
		navigateTo(vaultState.status.hasVault ? 'unlock' : 'welcome', 'fade');

		const msg =
			reason === 'inactivity'
				? 'Cerramos tus contraseñas por seguridad después de un rato sin uso.'
				: reason === 'tray'
					? 'Bóveda bloqueada desde la bandeja del sistema.'
					: 'Tus contraseñas quedaron guardadas con llave.';
		toastState.push(msg, 'info', 3000);
	}

	async function handleLockNow(): Promise<void> {
		if (!isTauriRuntime()) {
			handleLocked('manual');
			return;
		}
		try {
			await lockVault();
			if (vaultState.status.unlocked) {
				handleLocked('manual');
			}
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo bloquear. Probá de nuevo.'), 'error');
		}
	}

	function notifyActivity(): void {
		if (!isTauriRuntime() || !vaultState.status.unlocked) return;
		const now = Date.now();
		if (now - lastActivitySentAt < 5000) return;
		lastActivitySentAt = now;
		void reportActivity().catch(() => {});
	}

	async function selectItemById(id: string): Promise<void> {
		if (!isTauriRuntime()) return;
		vaultState.selectItem(id);
		detailLoading = true;
		fullDetailMode = false;
		const req = ++detailRequestSeq;
		try {
			const detail = await getItemDetail(id);
			if (req === detailRequestSeq) {
				selectedDetail = detail;
				vaultState.selectedItemDetail = detail;
				itemMode = 'view';
				navigateTo('viewItem', 'forward');
			}
		} catch (err) {
			if (req === detailRequestSeq) {
				toastState.push(
					getErrorMessage(err, 'No pudimos abrir este elemento. Probá de nuevo.'),
					'error'
				);
				vaultState.selectItem(null);
			}
		} finally {
			if (req === detailRequestSeq) {
				detailLoading = false;
			}
		}
	}

	function handleCreateNew(): void {
		selectedDetail = null;
		fullDetailMode = false;
		vaultState.selectItem(null);
		itemMode = 'create';
		navigateTo('editItem', 'forward');
	}

	function openFullCreate(kind: ItemKind = 'login'): void {
		itemFormMode = 'create';
		itemFormInitialKind = kind;
		itemFormTarget = null;
		itemFormOpen = true;
	}

	function openFullEdit(detail: VaultItemDetail): void {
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

	function handleStartEdit(): void {
		if (!selectedDetail) return;
		fullDetailMode = false;
		itemMode = 'edit';
		navigateTo('editItem', 'forward');
	}

	function handleItemSaved(detail: VaultItemDetail): void {
		itemFormOpen = false;
		itemFormTarget = null;
		vaultState.upsertSummaryFromDetail(detail);
		vaultState.selectedItemId = detail.id;
		vaultState.selectedItemDetail = detail;
		selectedDetail = detail;
		itemMode = 'view';
		navigateTo('viewItem', 'fade');
		void loadExpiringCountSafe();
		void loadVaultData();
	}

	function handleFullFormSaved(detail: VaultItemDetail): void {
		const isCreate = itemFormMode === 'create';
		handleItemSaved(detail);
		toastState.push(isCreate ? 'Elemento guardado.' : 'Cambios guardados.', 'success');
	}

	function handleItemDeleted(id: string): void {
		vaultState.setSummaries(
			vaultState.summaries.map((item) =>
				item.id === id ? { ...item, deletedAt: Date.now() } : item
			)
		);
		selectedDetail = null;
		fullDetailMode = false;
		vaultState.selectItem(null);
		itemMode = 'view';
		navigateTo('home', 'back');
		void loadVaultData();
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
			selectedDetail = created;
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
			if (selectedDetail?.id === updated.id) {
				selectedDetail = updated;
			}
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
			handleItemDeleted(detail.id);
			toastState.push(`«${detail.payload.title}» enviado a la papelera.`, 'info');
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo mover a la papelera.'), 'error');
		}
	}

	async function handleRestoreItemById(id: string, title: string): Promise<void> {
		try {
			await restoreItem(id);
			await loadVaultData();
			if (selectedDetail?.id === id) {
				const detail = await getItemDetail(id);
				selectedDetail = detail;
				vaultState.selectedItemDetail = detail;
			}
			toastState.push(`«${title || 'Elemento'}» restaurado.`, 'success');
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo restaurar el elemento.'), 'error');
		}
	}

	function requestDeleteForever(target: { id: string; title: string }): void {
		confirmTitle = 'Eliminar definitivamente';
		confirmMessage = `¿Eliminar «${target.title || 'Sin nombre'}» de forma permanente? Esta acción no se puede deshacer.`;
		confirmLabel = 'Eliminar definitivamente';
		confirmAction = async () => {
			await deleteItemForever(target.id);
			if (selectedDetail?.id === target.id) {
				selectedDetail = null;
				fullDetailMode = false;
				vaultState.selectItem(null);
			}
			await loadVaultData();
			toastState.push('Elemento eliminado definitivamente.', 'info');
		};
		confirmOpen = true;
	}

	function requestEmptyTrash(): void {
		const count = trashedItems.length;
		confirmTitle = 'Vaciar papelera';
		confirmMessage = `Se eliminarán permanentemente ${count} elemento(s) de la papelera. Esta acción no se puede deshacer.`;
		confirmLabel = 'Vaciar papelera';
		confirmAction = async () => {
			const deleted = await emptyTrash();
			if (selectedDetail && selectedDetail.deletedAt !== null) {
				selectedDetail = null;
				fullDetailMode = false;
				vaultState.selectItem(null);
			}
			await loadVaultData();
			toastState.push(`Papelera vaciada (${deleted} eliminado(s)).`, 'info');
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

	async function handlePickVaultFile(): Promise<void> {
		if (!isTauriRuntime()) {
			toastState.push('Elegí el archivo desde la aplicación en tu teléfono o compu.', 'info');
			return;
		}
		try {
			const selected = await openDialog({
				title: 'Elegir archivo de contraseñas',
				multiple: false,
				directory: false,
				filters: [{ name: 'Archivo ZeroVault', extensions: ['vaultdb', 'db', 'kdb'] }]
			});
			if (typeof selected === 'string' && selected.trim()) {
				vaultState.setVaultPath(selected, true);
				navigateTo('unlock', 'forward');
			}
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo abrir el archivo.'), 'error');
		}
	}

	function handleVaultSelected(status: VaultStatus): void {
		vaultState.setStatus(status);
		navigateTo(status.unlocked ? 'home' : 'unlock', 'fade');
		if (status.unlocked) {
			void loadVaultData();
		}
	}

	async function handleCheckUpdates(): Promise<void> {
		if (!isTauriRuntime()) {
			toastState.push('Las actualizaciones están disponibles en la app instalada.', 'info');
			return;
		}
		const repo = settingsState.current.updateRepo;
		if (!repo) {
			toastState.push('Configurá el repositorio de actualizaciones en Ajustes avanzados.', 'info');
			return;
		}
		try {
			const res = await checkForUpdates(repo);
			if (res.updateAvailable && res.signatureValid && res.latestVersion) {
				const cleanVer = res.latestVersion.trim().replace(/^v/i, '');
				toastState.push(
					`Nueva versión v${cleanVer} disponible en Ajustes avanzados → Actualizaciones.`,
					'info',
					6000
				);
			} else {
				toastState.push('Ya tenés la última versión de ZeroVault.', 'success');
			}
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo buscar actualizaciones.'), 'error');
		}
	}

	function handleVisibilityChange(): void {
		if (!settingsState.current.lockOnMinimize) return;
		if (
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
				// Ignore transient errors while entering background
			});
	}

	function handleGlobalKeydown(e: KeyboardEvent): void {
		notifyActivity();

		const mod = e.ctrlKey || e.metaKey;
		if (!isAndroid && mod && e.shiftKey && (e.code === 'Space' || e.key === ' ')) {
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
			if (key === 'k' && !hasOpenModal()) {
				e.preventDefault();
				if (!isDesktop && screen !== 'home') {
					navigateTo('home', 'back');
					void tick().then(() => homeViewRef?.focusSearch());
				} else {
					homeViewRef?.focusSearch();
				}
				return;
			}
			if (key === 'n' && !hasOpenModal()) {
				e.preventDefault();
				handleCreateNew();
				return;
			}
			if (key === 'g' && advancedMode.enabled && !generatorOpen) {
				e.preventDefault();
				openGeneratorModal(null);
				return;
			}
		}

		if (e.key === 'Escape' && !hasOpenModal() && searchQuery.trim().length > 0) {
			searchQuery = '';
		}
	}

	function handleAndroidBack(): boolean {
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
		if (fullSettingsOpen) {
			fullSettingsOpen = false;
			void loadProfilesSafe();
			return true;
		}
		if (fullDetailMode) {
			navDir = 'back';
			fullDetailMode = false;
			return true;
		}
		if (screen === 'tools') {
			if (toolsRef?.handleBack()) {
				return true;
			}
			navigateTo('home', 'back');
			return true;
		}
		if (screen === 'sync') {
			navigateTo('settings', 'back');
			return true;
		}
		if (screen === 'settings') {
			navigateTo('home', 'back');
			return true;
		}
		if (screen === 'editItem') {
			if (selectedDetail) {
				itemMode = 'view';
				navigateTo('viewItem', 'back');
			} else {
				navigateTo('home', 'back');
			}
			return true;
		}
		if (screen === 'viewItem') {
			if (itemViewRef?.handleBack()) {
				return true;
			}
			selectedDetail = null;
			vaultState.selectItem(null);
			itemMode = 'view';
			navigateTo('home', 'back');
			return true;
		}
		if (screen === 'create' || screen === 'openExisting') {
			navigateTo(vaultState.status.hasVault ? 'unlock' : 'welcome', 'back');
			return true;
		}
		if (screen === 'home' && searchQuery.trim().length > 0) {
			searchQuery = '';
			return true;
		}
		return false;
	}

	async function initialize(): Promise<void> {
		bootError = null;
		if (!isTauriRuntime()) {
			navigateTo('welcome', 'fade');
			return;
		}
		try {
			const [statusResult, profilesResult, settingsResult] = await Promise.allSettled([
				getVaultStatus(),
				listVaultProfiles(),
				getSettings()
			]);

			if (profilesResult.status === 'fulfilled') {
				vaultState.setProfiles(profilesResult.value);
			}
			if (settingsResult.status === 'fulfilled') {
				settingsState.apply(settingsResult.value);
			}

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
								`Nueva versión v${cleanVer} disponible en Ajustes`,
								'info',
								6000
							);
						}
					})
					.catch(() => {
						// Silent background check when offline or unreachable
					});
			}

			if (statusResult.status === 'rejected') {
				bootError = getErrorMessage(
					statusResult.reason,
					'No pudimos abrir ZeroVault. Probá cerrar y volver a abrir la app.'
				);
				navigateTo('welcome', 'fade');
				return;
			}

			const status = statusResult.value;
			vaultState.setStatus(status);

			if (status.unlocked) {
				await loadVaultData();
				navigateTo('home', 'fade');
			} else if (status.hasVault) {
				navigateTo('unlock', 'fade');
			} else {
				navigateTo('welcome', 'fade');
			}
		} catch (err) {
			bootError = getErrorMessage(
				err,
				'No pudimos abrir ZeroVault. Probá cerrar y volver a abrir la app.'
			);
			screen = 'welcome';
		}
	}

	// Keep UI consistent if the user disables advanced mode while viewing an advanced screen
	$effect(() => {
		if (!advancedMode.enabled) {
			if (fullDetailMode) fullDetailMode = false;
			if (screen === 'tools') navigateTo('home', 'back');
			if (fullSettingsOpen) fullSettingsOpen = false;
			if (generatorOpen) closeGeneratorModal();
			if (importOpen) importOpen = false;
			if (backupOpen) backupOpen = false;
			if (itemFormOpen) {
				itemFormOpen = false;
				itemFormTarget = null;
			}
			if (
				activeCategory !== 'all' &&
				activeCategory !== 'login' &&
				activeCategory !== 'card' &&
				activeCategory !== 'note'
			) {
				activeCategory = 'all';
			}
		}
	});

	$effect(() => {
		const activeScreen = screen;
		void tick().then(() => {
			if (activeScreen === 'openExisting' && openExistingScrollEl) {
				openExistingScrollEl.scrollTop = 0;
			}
			if (activeScreen === 'sync' && syncScrollEl) {
				syncScrollEl.scrollTop = 0;
			}
		});
	});

	onMount(() => {
		cleanupTheme = themeState.init();
		simpleFontScale.init();
		advancedMode.init();

		if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
			const mql = window.matchMedia('(min-width: 1024px)');
			isDesktop = mql.matches;
			const onMqlChange = (e: MediaQueryListEvent): void => {
				isDesktop = e.matches;
			};
			if (typeof mql.addEventListener === 'function') {
				mql.addEventListener('change', onMqlChange);
				cleanupDesktopMql = () => mql.removeEventListener('change', onMqlChange);
			} else {
				mql.addListener(onMqlChange);
				cleanupDesktopMql = () => mql.removeListener(onMqlChange);
			}
		}

		const win = window as Window & { __zvHandleAndroidBack?: () => boolean };
		win.__zvHandleAndroidBack = handleAndroidBack;

		if (typeof document !== 'undefined') {
			document.addEventListener('visibilitychange', handleVisibilityChange);
		}

		void initialize();

		if (isTauriRuntime()) {
			void (async () => {
				try {
					const [
						locked,
						unlocked,
						changed,
						clipboard,
						syncUpdated,
						nmhPair,
						passkeyConfirm,
						passkeyUpdated
					] = await Promise.all([
						onVaultLocked((event) => handleLocked(event.reason)),
						onVaultUnlocked(async () => {
							if (disposed) return;
							try {
								const status = await getVaultStatus();
								if (uiState.unlockAnimationActive) {
									if (status.unlocked) {
										await Promise.all([
											loadVaultData(),
											loadSettingsSafe(),
											loadProfilesSafe()
										]);
									}
									return;
								}
								if (
									status.unlocked &&
									!isUnlockedScreen
								) {
									await handleAuthenticated(status);
								}
							} catch {
								// Ignore transient status fetch failures
							}
						}),
						onVaultChanged(async () => {
							if (disposed) return;
							await loadProfilesSafe();
							if (!vaultState.status.unlocked) return;
							await refreshAllVaultData();
						}),
						onClipboardCleared(() => {
							toastState.push(
								'Por seguridad, borramos lo que habías copiado.',
								'info',
								2500
							);
						}),
						onSyncUpdated(() => {
							if (disposed || !vaultState.status.unlocked) return;
							void refreshAllVaultData();
						}),
						onNmhPairRequest((req) => {
							if (disposed) return;
							pendingExtensionRequest = req;
						}),
						onPasskeyConfirmRequest((req) => {
							if (disposed) return;
							pendingPasskeyRequest = req;
						}),
						onPasskeyUpdated(() => {
							if (disposed || !vaultState.status.unlocked) return;
							void refreshAllVaultData();
						})
					]);
					if (disposed) {
						locked();
						unlocked();
						changed();
						clipboard();
						syncUpdated();
						nmhPair();
						passkeyConfirm();
						passkeyUpdated();
						return;
					}
					unlistenLocked = locked;
					unlistenUnlocked = unlocked;
					unlistenChanged = changed;
					unlistenClipboard = clipboard;
					unlistenSyncUpdated = syncUpdated;
					unlistenNmhPairRequest = nmhPair;
					unlistenPasskeyConfirmRequest = passkeyConfirm;
					unlistenPasskeyUpdated = passkeyUpdated;
				} catch {
					// Event listeners unavailable outside native runtime
				}
			})();
		}
	});

	onDestroy(() => {
		disposed = true;
		cleanupTheme?.();
		cleanupDesktopMql?.();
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

{#snippet syncPanel(embedded: boolean)}
	<div class="flex min-h-0 flex-1 flex-col overflow-hidden bg-canvas text-text-primary">
		<header
			class="shrink-0 border-b border-border-subtle bg-canvas px-4 pb-3"
			style={embedded
				? 'padding-top: 14px;'
				: 'padding-top: max(14px, env(safe-area-inset-top, 0px));'}
		>
			<div class="mx-auto flex w-full max-w-2xl items-center justify-between gap-3">
				<button
					type="button"
					onclick={() => navigateTo('settings', 'back')}
					class="zv-press flex min-h-[52px] shrink-0 cursor-pointer items-center gap-1.5 rounded-xl px-3 text-base font-semibold text-text-primary hover:bg-surface-hover"
				>
					<ChevronLeft class="h-6 w-6 shrink-0" />
					<span>Volver</span>
				</button>
				<h1 class="truncate text-xl font-bold text-text-primary">Sincronizar</h1>
			</div>
		</header>
		<div
			bind:this={syncScrollEl}
			class="min-h-0 flex-1 overflow-y-auto"
			style={embedded
				? 'padding-bottom: 24px;'
				: 'padding-bottom: max(14px, env(safe-area-inset-bottom, 0px));'}
		>
			<SyncView
				simple={!advancedMode.enabled}
				onsynced={() => {
					void refreshAllVaultData();
				}}
			/>
		</div>
	</div>
{/snippet}

{#snippet fullDetailPanel(embedded: boolean)}
	<div class="flex min-h-0 flex-1 flex-col overflow-hidden bg-canvas text-text-primary">
		<header
			class="shrink-0 border-b border-border-subtle bg-canvas px-4 pb-3"
			style={embedded
				? 'padding-top: 14px;'
				: 'padding-top: max(14px, env(safe-area-inset-top, 0px));'}
		>
			<div class="flex items-center justify-between gap-3">
				<button
					type="button"
					onclick={() => {
						navDir = 'back';
						fullDetailMode = false;
					}}
					class="zv-press flex min-h-[48px] shrink-0 cursor-pointer items-center gap-1.5 rounded-xl px-3 text-base font-semibold text-text-primary hover:bg-surface-hover"
				>
					<ChevronLeft class="h-5 w-5 shrink-0" />
					<span>Volver a vista simple</span>
				</button>
				<span class="truncate text-sm font-medium text-text-muted">Vista técnica</span>
			</div>
		</header>
		<div class="flex min-h-0 flex-1 flex-col overflow-hidden">
			<DetailPane
				detail={selectedDetail}
				loading={detailLoading}
				hasConflict={selectedDetail
					? vaultState.conflictItemIds.includes(selectedDetail.id)
					: false}
				backLabel="Vista simple"
				onback={() => {
					navDir = 'back';
					fullDetailMode = false;
				}}
				onopenSync={() => {
					fullDetailMode = false;
					navigateTo('sync', 'forward');
				}}
				onedit={openFullEdit}
				onduplicate={(d) => void handleDuplicateItem(d)}
				ontoggleFavorite={(d) => void handleToggleFavorite(d)}
				ontrash={(d) => void handleTrashItem(d)}
				onrestore={(d) => void handleRestoreItemById(d.id, d.payload.title)}
				ondeleteForever={(d) => requestDeleteForever({ id: d.id, title: d.payload.title })}
				onitemchanged={() => void refreshAllVaultData()}
			/>
		</div>
	</div>
{/snippet}

{#snippet toolsPanel(embedded: boolean)}
	<SimpleToolsSheet
		bind:this={toolsRef}
		{embedded}
		{trashedItems}
		onback={() => navigateTo('home', 'back')}
		onopenGenerator={() => openGeneratorModal(null)}
		onopenImport={() => (importOpen = true)}
		onopenBackup={() => (backupOpen = true)}
		onselectItem={(id) => void selectItemById(id)}
		onrestoreItem={(item) => handleRestoreItemById(item.id, item.title)}
		ondeleteForever={(item) => requestDeleteForever({ id: item.id, title: item.title })}
		onemptyTrash={requestEmptyTrash}
	/>
{/snippet}

{#snippet settingsPanel(embedded: boolean)}
	<SimpleSettingsSheet
		{embedded}
		onback={() => navigateTo('home', 'back')}
		onlock={handleLockNow}
		onopenSync={() => navigateTo('sync', 'forward')}
		onopenAdvancedSettings={() => (fullSettingsOpen = true)}
		oncheckUpdates={() => void handleCheckUpdates()}
	/>
{/snippet}

<div class="fixed inset-0 flex h-dvh flex-col overflow-hidden bg-canvas text-text-primary">
	{#if screen === 'loading'}
		<main
			class="flex min-h-0 flex-1 flex-col items-center justify-center gap-5 overflow-y-auto bg-canvas px-6"
			style="padding-top: max(24px, env(safe-area-inset-top, 0px)); padding-bottom: max(24px, env(safe-area-inset-bottom, 0px));"
		>
			<BrandMark size={84} />
			<p class="text-lg font-medium text-text-secondary">Abriendo ZeroVault...</p>
		</main>
	{:else if screen === 'welcome' || screen === 'create' || screen === 'unlock'}
		{#key screen}
			<div class="flex min-h-0 flex-1 flex-col overflow-hidden {navAnimClass}">
				{#if bootError && screen === 'welcome'}
					<div
						role="alert"
						class="shrink-0 bg-canvas px-6 pb-2"
						style="padding-top: max(14px, env(safe-area-inset-top, 0px));"
					>
						<div class="mx-auto max-w-md rounded-xl border border-danger bg-danger-soft px-4 py-3 text-base text-danger">
							{bootError}
						</div>
					</div>
				{/if}
				<SimpleWelcomeUnlock
					mode={screen}
					vaultPath={vaultState.status.vaultPath}
					initialRetryAfterSecs={vaultState.status.retryAfterSecs}
					onstartCreate={() => navigateTo('create', 'forward')}
					onopenExisting={() => navigateTo('openExisting', 'forward')}
					onbackToWelcome={() => navigateTo('welcome', 'back')}
					onauthenticated={handleAuthenticated}
				/>
			</div>
		{/key}
	{:else if screen === 'openExisting'}
		<div class="flex min-h-0 flex-1 flex-col overflow-hidden bg-canvas text-text-primary {navAnimClass}">
			<header
				class="shrink-0 border-b border-border-subtle bg-canvas px-4 pb-3"
				style="padding-top: max(14px, env(safe-area-inset-top, 0px));"
			>
				<div class="mx-auto flex w-full max-w-2xl items-center justify-between gap-3">
					<button
						type="button"
						onclick={() => navigateTo(vaultState.status.hasVault ? 'unlock' : 'welcome', 'back')}
						class="zv-press flex min-h-[56px] shrink-0 cursor-pointer items-center gap-1.5 rounded-xl px-3 text-base font-semibold text-text-primary hover:bg-surface-hover"
					>
						<ChevronLeft class="h-6 w-6 shrink-0" />
						<span>Volver</span>
					</button>
					<h1 class="truncate text-xl font-bold text-text-primary">Abrir existente</h1>
				</div>
			</header>
			<div
				bind:this={openExistingScrollEl}
				class="min-h-0 flex-1 overflow-y-auto"
				style="padding-bottom: max(14px, env(safe-area-inset-bottom, 0px));"
			>
				<OpenExistingVaultView
					onback={() => navigateTo(vaultState.status.hasVault ? 'unlock' : 'welcome', 'back')}
					onunlocked={handleAuthenticated}
					onvaultSelected={handleVaultSelected}
					onpickVaultFile={handlePickVaultFile}
				/>
			</div>
		</div>
	{:else if isDesktop}
		<!-- Calm 2-column Desktop PC layout (>= 1024px) -->
		<div class="flex min-h-0 flex-1 overflow-hidden zv-view-fade">
			<div class="flex w-[390px] shrink-0 flex-col min-h-0 border-r border-border-subtle xl:w-[430px]">
				<SimpleHomeView
					bind:this={homeViewRef}
					items={vaultState.summaries}
					{searchQuery}
					{activeCategory}
					selectedItemId={selectedDetail?.id ?? null}
					onsearchChange={(value) => (searchQuery = value)}
					oncategoryChange={(category) => (activeCategory = category)}
					onselectItem={(item) => void selectItemById(item.id)}
					oncreateNew={handleCreateNew}
					oncreateAdvanced={(kind) => openFullCreate(kind ?? 'login')}
					onopenSettings={() => navigateTo('settings', 'fade')}
					onopenTools={() => navigateTo('tools', 'fade')}
				/>
			</div>

			<div class="flex min-h-0 min-w-0 flex-1 flex-col bg-canvas overflow-hidden">
				{#key itemPaneKey}
					<div class="flex min-h-0 flex-1 flex-col overflow-hidden {navAnimClass}">
						{#if screen === 'settings'}
							{@render settingsPanel(true)}
						{:else if screen === 'tools'}
							{@render toolsPanel(true)}
						{:else if screen === 'sync'}
							{@render syncPanel(true)}
						{:else if screen === 'viewItem' && selectedDetail}
							{#if fullDetailMode && advancedMode.enabled}
								{@render fullDetailPanel(true)}
							{:else}
								<SimpleItemView
									bind:this={itemViewRef}
									embedded={true}
									mode="view"
									detail={selectedDetail}
									onback={() => {
										selectedDetail = null;
										vaultState.selectItem(null);
										itemMode = 'view';
										navigateTo('home', 'back');
									}}
									onstartEdit={handleStartEdit}
									oncancelEdit={() => {
										itemMode = 'view';
										navigateTo('viewItem', 'back');
									}}
									onsaved={handleItemSaved}
									ondeleted={handleItemDeleted}
									onopenFullEdit={openFullEdit}
									onopenFullDetail={() => {
										navDir = 'forward';
										fullDetailMode = true;
									}}
									ontoggleFavorite={handleToggleFavorite}
								/>
							{/if}
						{:else if screen === 'editItem'}
							<SimpleItemView
								bind:this={itemViewRef}
								embedded={true}
								mode={itemMode}
								detail={selectedDetail}
								onback={() => {
									selectedDetail = null;
									vaultState.selectItem(null);
									itemMode = 'view';
									navigateTo('home', 'back');
								}}
								onstartEdit={handleStartEdit}
								oncancelEdit={() => {
									if (selectedDetail) {
										itemMode = 'view';
										navigateTo('viewItem', 'back');
									} else {
										navigateTo('home', 'back');
									}
								}}
								onsaved={handleItemSaved}
								ondeleted={handleItemDeleted}
								onopenFullEdit={openFullEdit}
								onopenFullDetail={() => {
									navDir = 'forward';
									fullDetailMode = true;
								}}
								ontoggleFavorite={handleToggleFavorite}
							/>
						{:else}
							<div class="flex min-h-0 flex-1 flex-col items-center justify-center gap-5 px-8 text-center">
								<div class="opacity-70">
									<BrandMark size={64} />
								</div>
								<p class="max-w-sm text-lg leading-relaxed text-text-secondary">
									Elegí una contraseña de la lista o tocá «Guardar una nueva».
								</p>
							</div>
						{/if}
					</div>
				{/key}
			</div>
		</div>
	{:else if screen === 'home'}
		<div class="flex min-h-0 flex-1 flex-col overflow-hidden {navAnimClass}">
			<SimpleHomeView
				bind:this={homeViewRef}
				items={vaultState.summaries}
				{searchQuery}
				{activeCategory}
				onsearchChange={(value) => (searchQuery = value)}
				oncategoryChange={(category) => (activeCategory = category)}
				onselectItem={(item) => void selectItemById(item.id)}
				oncreateNew={handleCreateNew}
				oncreateAdvanced={(kind) => openFullCreate(kind ?? 'login')}
				onopenSettings={() => navigateTo('settings', 'forward')}
				onopenTools={() => navigateTo('tools', 'forward')}
			/>
		</div>
	{:else if screen === 'viewItem' && selectedDetail && fullDetailMode && advancedMode.enabled}
		{#key itemPaneKey}
			<div class="flex min-h-0 flex-1 flex-col overflow-hidden {navAnimClass}">
				{@render fullDetailPanel(false)}
			</div>
		{/key}
	{:else if screen === 'viewItem' || screen === 'editItem'}
		{#key itemPaneKey}
			<div class="flex min-h-0 flex-1 flex-col overflow-hidden {navAnimClass}">
				<SimpleItemView
					bind:this={itemViewRef}
					mode={itemMode}
					detail={selectedDetail}
					onback={() => {
						selectedDetail = null;
						fullDetailMode = false;
						vaultState.selectItem(null);
						itemMode = 'view';
						navigateTo('home', 'back');
					}}
					onstartEdit={handleStartEdit}
					oncancelEdit={() => {
						if (selectedDetail) {
							itemMode = 'view';
							navigateTo('viewItem', 'back');
						} else {
							navigateTo('home', 'back');
						}
					}}
					onsaved={handleItemSaved}
					ondeleted={handleItemDeleted}
					onopenFullEdit={openFullEdit}
					onopenFullDetail={() => {
						navDir = 'forward';
						fullDetailMode = true;
					}}
					ontoggleFavorite={handleToggleFavorite}
				/>
			</div>
		{/key}
	{:else if screen === 'settings'}
		{@render settingsPanel(false)}
	{:else if screen === 'tools'}
		{@render toolsPanel(false)}
	{:else if screen === 'sync'}
		<div class="flex min-h-0 flex-1 flex-col overflow-hidden {navAnimClass}">
			{@render syncPanel(false)}
		</div>
	{/if}

	<Toast />
</div>

{#if isUnlockedScreen}
	<ItemFormModal
		open={itemFormOpen}
		mode={itemFormMode}
		initialKind={itemFormInitialKind}
		item={itemFormTarget}
		onclose={() => {
			itemFormOpen = false;
			itemFormTarget = null;
		}}
		onsaved={handleFullFormSaved}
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
		open={fullSettingsOpen}
		onclose={() => {
			fullSettingsOpen = false;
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
{/if}

{#if !isAndroid && screen !== 'loading'}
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
