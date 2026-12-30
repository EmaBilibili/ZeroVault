<script lang="ts">
	import { onDestroy, onMount, tick } from 'svelte';
	import type { UnlistenFn } from '@tauri-apps/api/event';
	import { open as openDialog } from '@tauri-apps/plugin-dialog';
	import { ChevronLeft } from 'lucide-svelte';
	import SyncView from '$lib/components/sync/SyncView.svelte';
	import BrandMark from '$lib/components/ui/BrandMark.svelte';
	import Toast from '$lib/components/ui/Toast.svelte';
	import OpenExistingVaultView from '$lib/components/unlock/OpenExistingVaultView.svelte';
	import SimpleHomeView, { type SimpleCategory } from '$lib/components/simple/SimpleHomeView.svelte';
	import SimpleItemView from '$lib/components/simple/SimpleItemView.svelte';
	import SimpleSettingsSheet from '$lib/components/simple/SimpleSettingsSheet.svelte';
	import SimpleWelcomeUnlock from '$lib/components/simple/SimpleWelcomeUnlock.svelte';
	import {
		getItemDetail,
		getSettings,
		getVaultStatus,
		isTauriRuntime,
		listItemSummaries,
		listVaultProfiles,
		lockVault,
		onClipboardCleared,
		onVaultChanged,
		onVaultLocked,
		onVaultUnlocked,
		reportActivity
	} from '$lib/ipc/client';
	import { applySimpleDefaultTheme, simpleFontScale } from '$lib/state/appMode';
	import { settingsState } from '$lib/state/settings.svelte';
	import { toastState } from '$lib/state/toast.svelte';
	import { uiState } from '$lib/state/ui.svelte';
	import { vaultState } from '$lib/state/vault.svelte';
	import type { VaultItemDetail, VaultItemSummary, VaultLockReason, VaultStatus } from '$lib/types';
	import { getErrorMessage } from '$lib/utils/format';

	type SimpleScreen =
		| 'loading'
		| 'welcome'
		| 'create'
		| 'openExisting'
		| 'unlock'
		| 'home'
		| 'viewItem'
		| 'editItem'
		| 'settings'
		| 'sync';

	let screen = $state<SimpleScreen>('loading');
	let bootError = $state<string | null>(null);
	let searchQuery = $state('');
	let activeCategory = $state<SimpleCategory>('all');
	let selectedDetail = $state<VaultItemDetail | null>(null);
	let itemMode = $state<'view' | 'create' | 'edit'>('view');
	let itemViewRef = $state<{ handleBack: () => boolean } | null>(null);
	let openExistingScrollEl = $state<HTMLDivElement | null>(null);
	let syncScrollEl = $state<HTMLDivElement | null>(null);

	let unlistenLocked: UnlistenFn | null = null;
	let unlistenUnlocked: UnlistenFn | null = null;
	let unlistenChanged: UnlistenFn | null = null;
	let unlistenClipboard: UnlistenFn | null = null;
	let lastActivitySentAt = 0;
	let disposed = false;

	async function loadProfilesAndSettingsSafe(): Promise<void> {
		if (!isTauriRuntime()) return;
		const [profilesResult, settingsResult] = await Promise.allSettled([
			listVaultProfiles(),
			getSettings()
		]);
		if (profilesResult.status === 'fulfilled') {
			vaultState.setProfiles(profilesResult.value);
		}
		if (settingsResult.status === 'fulfilled') {
			settingsState.apply(settingsResult.value);
		}
	}

	async function loadSummariesSafe(): Promise<void> {
		if (!isTauriRuntime()) return;
		try {
			const summaries = await listItemSummaries(false);
			vaultState.setSummaries(summaries);
		} catch (err) {
			toastState.push(
				getErrorMessage(err, 'No pudimos cargar tus contraseñas.'),
				'error',
				4000
			);
		}
	}

	async function handleAuthenticated(status: VaultStatus): Promise<void> {
		vaultState.setStatus(status);
		selectedDetail = null;
		itemMode = 'view';
		await loadProfilesAndSettingsSafe();
		await loadSummariesSafe();
		screen = 'home';
	}

	function handleLocked(reason: VaultLockReason): void {
		vaultState.purgeSensitiveData();
		uiState.resetOnLock();
		selectedDetail = null;
		itemMode = 'view';
		searchQuery = '';
		activeCategory = 'all';
		screen = vaultState.status.hasVault ? 'unlock' : 'welcome';

		const msg =
			reason === 'inactivity'
				? 'Cerramos tus contraseñas por seguridad después de un rato sin uso.'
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
			// Backend emits vault-locked; ensure transition even if event is delayed
			if (screen !== 'unlock' && screen !== 'welcome') {
				handleLocked('manual');
			}
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo bloquear. Probá de nuevo.'), 'error');
		}
	}

	function notifyActivity(): void {
		if (!isTauriRuntime() || !vaultState.status.unlocked) return;
		const now = Date.now();
		if (now - lastActivitySentAt < 30_000) return;
		lastActivitySentAt = now;
		void reportActivity().catch(() => {});
	}

	async function handleSelectItem(item: VaultItemSummary): Promise<void> {
		if (!isTauriRuntime()) return;
		try {
			const detail = await getItemDetail(item.id);
			selectedDetail = detail;
			itemMode = 'view';
			screen = 'viewItem';
		} catch (err) {
			toastState.push(
				getErrorMessage(err, 'No pudimos abrir este elemento. Probá de nuevo.'),
				'error'
			);
		}
	}

	function handleCreateNew(): void {
		selectedDetail = null;
		itemMode = 'create';
		screen = 'editItem';
	}

	function handleStartEdit(): void {
		if (!selectedDetail) return;
		itemMode = 'edit';
		screen = 'editItem';
	}

	function handleItemSaved(detail: VaultItemDetail): void {
		vaultState.upsertSummaryFromDetail(detail);
		selectedDetail = detail;
		itemMode = 'view';
		screen = 'viewItem';
		void loadSummariesSafe();
	}

	function handleItemDeleted(id: string): void {
		vaultState.setSummaries(vaultState.summaries.filter((item) => item.id !== id));
		selectedDetail = null;
		itemMode = 'view';
		screen = 'home';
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
				screen = 'unlock';
			}
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo abrir el archivo.'), 'error');
		}
	}

	function handleVaultSelected(status: VaultStatus): void {
		vaultState.setStatus(status);
		screen = status.unlocked ? 'home' : 'unlock';
		if (status.unlocked) {
			void loadSummariesSafe();
		}
	}

	async function initialize(): Promise<void> {
		bootError = null;
		if (!isTauriRuntime()) {
			screen = 'welcome';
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

			if (statusResult.status === 'rejected') {
				bootError = getErrorMessage(
					statusResult.reason,
					'No pudimos abrir ZeroVault Fácil. Probá cerrar y volver a abrir la app.'
				);
				screen = 'welcome';
				return;
			}

			const status = statusResult.value;
			vaultState.setStatus(status);

			if (status.unlocked) {
				await loadSummariesSafe();
				screen = 'home';
			} else if (status.hasVault) {
				screen = 'unlock';
			} else {
				screen = 'welcome';
			}
		} catch (err) {
			bootError = getErrorMessage(
				err,
				'No pudimos abrir ZeroVault Fácil. Probá cerrar y volver a abrir la app.'
			);
			screen = 'welcome';
		}
	}

	function handleAndroidBack(): boolean {
		if (screen === 'editItem') {
			if (selectedDetail) {
				itemMode = 'view';
				screen = 'viewItem';
			} else {
				screen = 'home';
			}
			return true;
		}
		if (screen === 'viewItem') {
			if (itemViewRef?.handleBack()) {
				return true;
			}
			selectedDetail = null;
			itemMode = 'view';
			screen = 'home';
			return true;
		}
		if (screen === 'sync') {
			screen = 'settings';
			return true;
		}
		if (screen === 'settings') {
			screen = 'home';
			return true;
		}
		if (screen === 'create' || screen === 'openExisting') {
			screen = vaultState.status.hasVault ? 'unlock' : 'welcome';
			return true;
		}
		if (screen === 'home' && searchQuery.trim().length > 0) {
			searchQuery = '';
			return true;
		}
		return false;
	}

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
		applySimpleDefaultTheme();
		simpleFontScale.init();

		const win = window as Window & { __zvHandleAndroidBack?: () => boolean };
		win.__zvHandleAndroidBack = handleAndroidBack;

		void initialize();

		if (isTauriRuntime()) {
			void (async () => {
				try {
					const [locked, unlocked, changed, clipboard] = await Promise.all([
						onVaultLocked((event) => handleLocked(event.reason)),
						onVaultUnlocked(async () => {
							if (uiState.unlockAnimationActive) return;
							try {
								const status = await getVaultStatus();
								if (status.unlocked && screen !== 'home' && screen !== 'viewItem' && screen !== 'editItem' && screen !== 'settings' && screen !== 'sync') {
									await handleAuthenticated(status);
								}
							} catch {
								// Ignore transient status fetch failures
							}
						}),
						onVaultChanged(async () => {
							if (!vaultState.status.unlocked) return;
							await loadSummariesSafe();
							if (screen === 'viewItem' && selectedDetail) {
								try {
									selectedDetail = await getItemDetail(selectedDetail.id);
								} catch {
									selectedDetail = null;
									screen = 'home';
								}
							}
						}),
						onClipboardCleared(() => {
							toastState.push(
								'Por seguridad, borramos lo que habías copiado.',
								'info',
								2500
							);
						})
					]);
					if (disposed) {
						locked();
						unlocked();
						changed();
						clipboard();
						return;
					}
					unlistenLocked = locked;
					unlistenUnlocked = unlocked;
					unlistenChanged = changed;
					unlistenClipboard = clipboard;
				} catch {
					// Event listeners unavailable outside native runtime
				}
			})();
		}
	});

	onDestroy(() => {
		disposed = true;
		const win = window as Window & { __zvHandleAndroidBack?: () => boolean };
		if (win.__zvHandleAndroidBack === handleAndroidBack) {
			delete win.__zvHandleAndroidBack;
		}
		unlistenLocked?.();
		unlistenUnlocked?.();
		unlistenChanged?.();
		unlistenClipboard?.();
	});
</script>

<svelte:window onpointerdown={notifyActivity} onkeydown={notifyActivity} />

<div class="fixed inset-0 flex h-dvh flex-col overflow-hidden bg-canvas text-text-primary">
	{#if screen === 'loading'}
		<main
			class="flex min-h-0 flex-1 flex-col items-center justify-center gap-5 overflow-y-auto bg-canvas px-6"
			style="padding-top: max(24px, env(safe-area-inset-top, 0px)); padding-bottom: max(24px, env(safe-area-inset-bottom, 0px));"
		>
			<BrandMark size={84} />
			<p class="text-lg font-medium text-text-secondary">Abriendo ZeroVault Fácil...</p>
		</main>
	{:else if screen === 'welcome' || screen === 'create' || screen === 'unlock'}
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
			onstartCreate={() => (screen = 'create')}
			onopenExisting={() => (screen = 'openExisting')}
			onbackToWelcome={() => (screen = 'welcome')}
			onauthenticated={handleAuthenticated}
		/>
	{:else if screen === 'openExisting'}
		<div class="flex min-h-0 flex-1 flex-col overflow-hidden bg-canvas text-text-primary">
			<header
				class="shrink-0 border-b border-border-subtle bg-canvas px-4 pb-3"
				style="padding-top: max(14px, env(safe-area-inset-top, 0px));"
			>
				<div class="mx-auto flex w-full max-w-2xl items-center justify-between gap-3">
					<button
						type="button"
						onclick={() => (screen = vaultState.status.hasVault ? 'unlock' : 'welcome')}
						class="flex min-h-[56px] shrink-0 cursor-pointer items-center gap-1.5 rounded-xl px-3 text-base font-semibold text-text-primary transition-colors hover:bg-surface-hover"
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
					onback={() => (screen = vaultState.status.hasVault ? 'unlock' : 'welcome')}
					onunlocked={handleAuthenticated}
					onvaultSelected={handleVaultSelected}
					onpickVaultFile={handlePickVaultFile}
				/>
			</div>
		</div>
	{:else if screen === 'home'}
		<SimpleHomeView
			items={vaultState.summaries}
			{searchQuery}
			{activeCategory}
			onsearchChange={(value) => (searchQuery = value)}
			oncategoryChange={(category) => (activeCategory = category)}
			onselectItem={handleSelectItem}
			oncreateNew={handleCreateNew}
			onopenSettings={() => (screen = 'settings')}
		/>
	{:else if screen === 'viewItem' || screen === 'editItem'}
		<SimpleItemView
			bind:this={itemViewRef}
			mode={itemMode}
			detail={selectedDetail}
			onback={() => {
				selectedDetail = null;
				itemMode = 'view';
				screen = 'home';
			}}
			onstartEdit={handleStartEdit}
			oncancelEdit={() => {
				if (selectedDetail) {
					itemMode = 'view';
					screen = 'viewItem';
				} else {
					screen = 'home';
				}
			}}
			onsaved={handleItemSaved}
			ondeleted={handleItemDeleted}
		/>
	{:else if screen === 'settings'}
		<SimpleSettingsSheet
			onback={() => (screen = 'home')}
			onlock={handleLockNow}
			onopenSync={() => (screen = 'sync')}
		/>
	{:else if screen === 'sync'}
		<div class="flex min-h-0 flex-1 flex-col overflow-hidden bg-canvas text-text-primary">
			<header
				class="shrink-0 border-b border-border-subtle bg-canvas px-4 pb-3"
				style="padding-top: max(14px, env(safe-area-inset-top, 0px));"
			>
				<div class="mx-auto flex w-full max-w-2xl items-center justify-between gap-3">
					<button
						type="button"
						onclick={() => (screen = 'settings')}
						class="flex min-h-[56px] shrink-0 cursor-pointer items-center gap-1.5 rounded-xl px-3 text-base font-semibold text-text-primary transition-colors hover:bg-surface-hover"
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
				style="padding-bottom: max(14px, env(safe-area-inset-bottom, 0px));"
			>
				<SyncView
					simple={true}
					onsynced={() => {
						void loadSummariesSafe();
					}}
				/>
			</div>
		</div>
	{/if}

	<Toast />
</div>
