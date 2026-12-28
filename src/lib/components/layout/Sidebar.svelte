<script lang="ts">
	import {
		Archive,
		BadgeCheck,
		CalendarClock,
		Check,
		ChevronDown,
		CreditCard,
		Download,
		FileText,
		Folder,
		FolderPlus,
		IdCard,
		KeyRound,
		LayoutGrid,
		Lock,
		Pencil,
		RefreshCw,
		Search,
		Settings,
		ShieldAlert,
		Smartphone,
		Sparkles,
		Star,
		Tag,
		Terminal,
		Trash2,
		Upload,
		Wifi,
		X
	} from 'lucide-svelte';
	import BrandMark from '$lib/components/ui/BrandMark.svelte';
	import {
		deleteFolder,
		isTauriRuntime,
		switchVaultProfile,
		toggleQuickAccess,
		upsertFolder
	} from '$lib/ipc/client';
	import { toastState } from '$lib/state/toast.svelte';
	import { uiState, type SidebarFilter } from '$lib/state/ui.svelte';
	import { vaultState } from '$lib/state/vault.svelte';
	import type { VaultStatus } from '$lib/types';
	import { basename, formatExpiryBadge, getErrorMessage } from '$lib/utils/format';
	import { collectTags } from '$lib/utils/search';

	interface Props {
		onlock: () => void;
		onopenGenerator: () => void;
		onopenImport: () => void;
		onopenBackup: () => void;
		onopenSettings: () => void;
		onfilterChange?: () => void;
		onprofileSwitch?: (status: VaultStatus) => void;
	}

	let {
		onlock,
		onopenGenerator,
		onopenImport,
		onopenBackup,
		onopenSettings,
		onfilterChange,
		onprofileSwitch
	}: Props = $props();

	let addingFolder = $state(false);
	let newFolderName = $state('');
	let editingFolderId = $state<string | null>(null);
	let editingFolderName = $state('');
	let confirmingDeleteFolderId = $state<string | null>(null);
	let folderBusy = $state(false);

	let profileMenuOpen = $state(false);
	let switchingProfileId = $state<string | null>(null);
	let profileMenuContainer = $state<HTMLDivElement | null>(null);

	let showMoreTypes = $state(false);
	let showMoreTools = $state(false);

	let newFolderInput = $state<HTMLInputElement | null>(null);
	let editFolderInput = $state<HTMLInputElement | null>(null);

	function safeHexColor(raw: string | null | undefined): string {
		return raw && /^#[0-9a-fA-F]{3,8}$/.test(raw.trim()) ? raw.trim() : '#e0a43b';
	}

	const activeProfile = $derived(vaultState.activeProfile);
	const profileMenuItems = $derived(
		vaultState.profiles.map((profile) => ({
			profile,
			isCurrent:
				activeProfile?.id === profile.id ||
				(vaultState.status.vaultPath !== null && profile.path === vaultState.status.vaultPath)
		}))
	);
	const activeSummaries = $derived(vaultState.summaries.filter((s) => s.deletedAt === null));
	const trashedCount = $derived(vaultState.summaries.length - activeSummaries.length);

	const hasExpiredItem = $derived(
		activeSummaries.some((s) => formatExpiryBadge(s.expiresAt, 30)?.urgency === 'expired')
	);

	const counts = $derived({
		all: activeSummaries.length,
		favorites: activeSummaries.filter((s) => s.favorite).length,
		login: activeSummaries.filter((s) => s.kind === 'login').length,
		note: activeSummaries.filter((s) => s.kind === 'note').length,
		card: activeSummaries.filter((s) => s.kind === 'card').length,
		identity: activeSummaries.filter((s) => s.kind === 'identity').length,
		wifi: activeSummaries.filter((s) => s.kind === 'wifi').length,
		license: activeSummaries.filter((s) => s.kind === 'license').length,
		sshKey: activeSummaries.filter((s) => s.kind === 'sshKey').length,
		totp: activeSummaries.filter((s) => s.hasTotp).length
	});

	const folderCounts = $derived.by(() => {
		const map = new Map<string, number>();
		for (const item of activeSummaries) {
			if (!item.folderId) continue;
			map.set(item.folderId, (map.get(item.folderId) ?? 0) + 1);
		}
		return map;
	});

	const tags = $derived(collectTags(vaultState.summaries));

	const primaryFilters: {
		id: SidebarFilter;
		label: string;
		icon: typeof LayoutGrid;
		count: number;
	}[] = $derived([
		{ id: 'all', label: 'Todos', icon: LayoutGrid, count: counts.all },
		{ id: 'favorites', label: 'Favoritos', icon: Star, count: counts.favorites },
		{ id: 'login', label: 'Logins', icon: KeyRound, count: counts.login },
		{ id: 'note', label: 'Notas', icon: FileText, count: counts.note },
		{ id: 'card', label: 'Tarjetas', icon: CreditCard, count: counts.card },
		{ id: 'identity', label: 'Identidades', icon: IdCard, count: counts.identity },
		{ id: 'wifi', label: 'Wi-Fi', icon: Wifi, count: counts.wifi },
		{ id: 'license', label: 'Licencias', icon: BadgeCheck, count: counts.license },
		{ id: 'sshKey', label: 'Claves SSH', icon: Terminal, count: counts.sshKey },
		{ id: 'totp', label: 'Con 2FA', icon: Smartphone, count: counts.totp }
	]);

	const ESSENTIAL_FILTERS = new Set<SidebarFilter>(['all', 'favorites', 'login']);

	const visibleFilters = $derived(
		primaryFilters.filter(
			(item) => ESSENTIAL_FILTERS.has(item.id) || item.count > 0 || uiState.activeFilter === item.id
		)
	);
	const hiddenFilters = $derived(
		primaryFilters.filter(
			(item) =>
				!ESSENTIAL_FILTERS.has(item.id) && item.count === 0 && uiState.activeFilter !== item.id
		)
	);
	const showExpiringPrimary = $derived(
		vaultState.expiringCount > 0 || uiState.activeFilter === 'expiring'
	);
	const hiddenTypeCount = $derived(hiddenFilters.length + (showExpiringPrimary ? 0 : 1));

	$effect(() => {
		if (isFilterActive('trash')) {
			showMoreTools = true;
		}
	});

	function handleWindowClick(e: MouseEvent): void {
		if (
			profileMenuOpen &&
			profileMenuContainer &&
			!profileMenuContainer.contains(e.target as Node)
		) {
			profileMenuOpen = false;
		}
	}

	async function handleSelectProfile(profileId: string): Promise<void> {
		if (switchingProfileId) return;
		const isCurrent =
			activeProfile?.id === profileId ||
			vaultState.profiles.find((p) => p.id === profileId)?.path === vaultState.status.vaultPath;
		if (isCurrent) {
			profileMenuOpen = false;
			return;
		}

		switchingProfileId = profileId;
		try {
			const status = await switchVaultProfile(profileId);
			profileMenuOpen = false;
			if (onprofileSwitch) {
				onprofileSwitch(status);
			} else {
				vaultState.setStatus(status);
				vaultState.setActiveProfileId(status.activeProfileId ?? profileId);
			}
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo cambiar de bóveda.'), 'error');
		} finally {
			switchingProfileId = null;
		}
	}

	async function handleToggleQuickAccess(): Promise<void> {
		uiState.mobileSidebarOpen = false;
		if (!isTauriRuntime()) {
			toastState.push('El acceso rápido solo está disponible en la app de escritorio.', 'info');
			return;
		}
		try {
			await toggleQuickAccess();
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo abrir el acceso rápido.'), 'error');
		}
	}

	function runSidebarAction(action: () => void): void {
		uiState.mobileSidebarOpen = false;
		action();
	}

	function selectFilter(filter: SidebarFilter): void {
		uiState.setFilter(filter);
		onfilterChange?.();
	}

	function selectFolder(id: string): void {
		uiState.selectFolder(id);
		onfilterChange?.();
	}

	function selectTag(tag: string): void {
		uiState.selectTag(tag);
		onfilterChange?.();
	}

	function startAddFolder(): void {
		addingFolder = true;
		newFolderName = '';
		editingFolderId = null;
		confirmingDeleteFolderId = null;
		setTimeout(() => newFolderInput?.focus(), 0);
	}

	function cancelAddFolder(): void {
		addingFolder = false;
		newFolderName = '';
	}

	async function submitNewFolder(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		const name = newFolderName.trim();
		if (!name || folderBusy) return;
		folderBusy = true;
		try {
			const folder = await upsertFolder(null, name);
			vaultState.upsertFolderLocal(folder);
			addingFolder = false;
			newFolderName = '';
			toastState.push(`Carpeta «${folder.name}» creada.`, 'success');
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo crear la carpeta.'), 'error');
		} finally {
			folderBusy = false;
		}
	}

	function startRenameFolder(id: string, currentName: string): void {
		editingFolderId = id;
		editingFolderName = currentName;
		addingFolder = false;
		confirmingDeleteFolderId = null;
		setTimeout(() => editFolderInput?.focus(), 0);
	}

	function cancelRenameFolder(): void {
		editingFolderId = null;
		editingFolderName = '';
	}

	async function submitRenameFolder(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (!editingFolderId || folderBusy) return;
		const name = editingFolderName.trim();
		if (!name) return;
		folderBusy = true;
		try {
			const updated = await upsertFolder(editingFolderId, name);
			vaultState.upsertFolderLocal(updated);
			editingFolderId = null;
			editingFolderName = '';
			toastState.push('Carpeta actualizada.', 'success');
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo renombrar la carpeta.'), 'error');
		} finally {
			folderBusy = false;
		}
	}

	async function confirmDeleteFolder(id: string, name: string): Promise<void> {
		if (folderBusy) return;
		folderBusy = true;
		try {
			await deleteFolder(id);
			vaultState.removeFolderLocal(id);
			if (uiState.selectedFolderId === id) {
				uiState.setFilter('all');
			}
			confirmingDeleteFolderId = null;
			toastState.push(`Carpeta «${name}» eliminada.`, 'info');
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo eliminar la carpeta.'), 'error');
		} finally {
			folderBusy = false;
		}
	}

	function isFilterActive(filter: SidebarFilter): boolean {
		return (
			uiState.activeFilter === filter &&
			uiState.selectedFolderId === null &&
			uiState.selectedTag === null
		);
	}
</script>

<svelte:window onclick={handleWindowClick} />

{#if uiState.mobileSidebarOpen}
	<button
		type="button"
		aria-label="Cerrar menú lateral"
		onclick={() => (uiState.mobileSidebarOpen = false)}
		class="fixed inset-0 z-30 cursor-default bg-black/60 md:hidden"
	></button>
{/if}

<aside
	class="{uiState.mobileSidebarOpen
		? 'fixed inset-y-0 left-0 z-40 flex border-r border-border-strong'
		: 'hidden'} h-full w-60 shrink-0 flex-col border-r border-border-subtle bg-surface select-none md:static md:z-auto md:flex"
>
	<!-- Brand & Vault Profile Switcher -->
	<div class="relative flex items-center gap-1 border-b border-border-subtle p-2.5" bind:this={profileMenuContainer}>
		<button
			type="button"
			onclick={() => (profileMenuOpen = !profileMenuOpen)}
			aria-expanded={profileMenuOpen}
			aria-haspopup="menu"
			title={vaultState.status.vaultPath ?? 'Cambiar perfil de bóveda'}
			class="flex min-w-0 flex-1 cursor-pointer items-center justify-between gap-2 rounded-md border border-transparent px-1.5 py-1.5 text-left transition-colors hover:border-border-subtle hover:bg-surface-hover"
		>
			<div class="flex min-w-0 items-center gap-2.5">
				<div
					class="relative flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-border-strong bg-canvas"
				>
					<BrandMark size={22} class="text-text-primary" />
					<span
						class="absolute -bottom-0.5 -right-0.5 h-2.5 w-2.5 rounded-[2px] border border-surface"
						style="background-color: {safeHexColor(activeProfile?.color)}"
						aria-hidden="true"
					></span>
				</div>
				<div class="min-w-0">
					<p class="truncate text-[13px] font-semibold leading-tight tracking-tight text-text-primary">
						{activeProfile?.name ?? 'ZeroVault'}
					</p>
					<p class="truncate font-mono text-[10px] text-text-muted tabular-nums">
						{basename(vaultState.status.vaultPath)}
					</p>
				</div>
			</div>
			<ChevronDown
				class="h-3.5 w-3.5 shrink-0 text-text-muted transition-transform {profileMenuOpen
					? 'rotate-180'
					: ''}"
			/>
		</button>
		<button
			type="button"
			onclick={() => (uiState.mobileSidebarOpen = false)}
			aria-label="Cerrar menú"
			class="flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-md border border-transparent text-text-muted transition-colors hover:border-border-subtle hover:bg-surface-hover hover:text-text-primary md:hidden"
		>
			<X class="h-4 w-4" />
		</button>

		{#if profileMenuOpen}
			<div
				role="menu"
				class="absolute left-2.5 right-2.5 top-[calc(100%-2px)] z-30 overflow-hidden rounded-lg border border-border-strong bg-surface-elevated p-1"
			>
				{#if vaultState.profiles.length > 0}
					<p class="px-2 py-1 font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-text-muted">
						Perfiles
					</p>
					<div class="max-h-44 overflow-y-auto">
						{#each profileMenuItems as { profile, isCurrent } (profile.id)}
							<button
								type="button"
								role="menuitem"
								disabled={switchingProfileId !== null}
								onclick={() => void handleSelectProfile(profile.id)}
								class="flex w-full cursor-pointer items-center justify-between gap-2 rounded-md px-2 py-2.5 md:py-1.5 text-left text-xs transition-colors hover:bg-surface-hover disabled:opacity-60 {isCurrent
									? 'bg-accent-soft text-text-primary'
									: 'text-text-secondary'}"
							>
								<span class="flex min-w-0 items-center gap-2">
									<span
										class="h-2.5 w-2.5 shrink-0 rounded-[2px]"
										style="background-color: {safeHexColor(profile.color)}"
										aria-hidden="true"
									></span>
									<span class="min-w-0">
										<span class="block truncate font-medium text-text-primary">{profile.name}</span>
										<span class="block truncate font-mono text-[10px] text-text-muted">
											{basename(profile.path)}
										</span>
									</span>
								</span>
								{#if isCurrent}
									<Check class="h-3.5 w-3.5 shrink-0 text-accent" />
								{/if}
							</button>
						{/each}
					</div>
					<div class="my-1 h-px bg-border-subtle"></div>
				{/if}
				<button
					type="button"
					role="menuitem"
					onclick={() => {
						profileMenuOpen = false;
						runSidebarAction(onopenSettings);
					}}
					class="flex w-full cursor-pointer items-center gap-2 rounded-md px-2 py-2.5 md:py-1.5 text-left text-xs text-text-secondary transition-colors hover:bg-surface-hover hover:text-text-primary"
				>
					<Settings class="h-3.5 w-3.5 text-text-muted" />
					Administrar perfiles
				</button>
			</div>
		{/if}
	</div>

{#snippet filterButton(item: (typeof primaryFilters)[number])}
	<button
		type="button"
		onclick={() => selectFilter(item.id)}
		class="flex w-full cursor-pointer items-center justify-between gap-2 rounded-md border-l-2 px-2.5 py-2.5 md:py-1.5 text-[13px] transition-colors {isFilterActive(item.id)
			? 'border-l-accent rounded-l-none bg-accent-soft font-medium text-accent'
			: 'border-l-transparent text-text-secondary hover:bg-surface-hover hover:text-text-primary'}"
	>
		<span class="flex min-w-0 items-center gap-2.5">
			<item.icon
				class="h-4 w-4 shrink-0 {isFilterActive(item.id) ? 'text-accent' : 'text-text-muted'}"
			/>
			<span class="truncate">{item.label}</span>
		</span>
		{#if item.count > 0}
			<span
				class="rounded-[4px] px-1.5 py-0.5 font-mono text-[10px] tabular-nums {isFilterActive(item.id)
					? 'bg-accent/15 text-accent'
					: 'text-text-muted'}"
			>
				{item.count}
			</span>
		{/if}
	</button>
{/snippet}

{#snippet expiringButton()}
	<button
		type="button"
		onclick={() => selectFilter('expiring')}
		class="flex w-full cursor-pointer items-center justify-between gap-2 rounded-md border-l-2 px-2.5 py-2.5 md:py-1.5 text-[13px] transition-colors {isFilterActive('expiring')
			? hasExpiredItem
				? 'border-l-danger rounded-l-none bg-danger-soft font-medium text-danger'
				: 'border-l-warning rounded-l-none bg-warning-soft font-medium text-warning'
			: 'border-l-transparent text-text-secondary hover:bg-surface-hover hover:text-text-primary'}"
	>
		<span class="flex min-w-0 items-center gap-2.5">
			<CalendarClock
				class="h-4 w-4 shrink-0 {isFilterActive('expiring')
					? hasExpiredItem
						? 'text-danger'
						: 'text-warning'
					: vaultState.expiringCount > 0
						? hasExpiredItem
							? 'text-danger'
							: 'text-warning'
						: 'text-text-muted'}"
			/>
			<span class="truncate">Por vencer</span>
		</span>
		{#if vaultState.expiringCount > 0}
			<span
				class="rounded-[4px] border px-1.5 py-0.5 font-mono text-[10px] font-medium tabular-nums {hasExpiredItem
					? 'border-danger/35 bg-danger-soft text-danger'
					: 'border-warning/35 bg-warning-soft text-warning'}"
			>
				{vaultState.expiringCount}
			</span>
		{/if}
	</button>
{/snippet}

	<!-- Scrollable navigation -->
	<nav class="flex-1 overflow-y-auto px-2 py-3 space-y-4" aria-label="Navegación de la bóveda">
		<!-- Primary Filters -->
		<div class="space-y-0.5">
			{#each visibleFilters as item (item.id)}
				{@render filterButton(item)}
			{/each}

			{#if showExpiringPrimary}
				{@render expiringButton()}
			{/if}

			{#if hiddenTypeCount > 0}
				<button
					type="button"
					onclick={() => (showMoreTypes = !showMoreTypes)}
					aria-expanded={showMoreTypes}
					aria-controls="sidebar-more-types"
					class="flex w-full cursor-pointer items-center justify-between gap-2 rounded-md border-l-2 border-l-transparent px-2.5 py-2.5 md:py-1.5 text-[12px] text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary"
				>
					<span class="truncate">Más tipos (<span class="font-mono tabular-nums">{hiddenTypeCount}</span>)</span>
					<ChevronDown
						class="h-3.5 w-3.5 shrink-0 transition-transform {showMoreTypes ? 'rotate-180' : ''}"
					/>
				</button>

				{#if showMoreTypes}
					<div id="sidebar-more-types" class="space-y-0.5 pl-1">
						{#each hiddenFilters as item (item.id)}
							{@render filterButton(item)}
						{/each}
						{#if !showExpiringPrimary}
							{@render expiringButton()}
						{/if}
					</div>
				{/if}
			{/if}
		</div>

		<!-- Folders -->
		<div class="space-y-1 border-t border-border-subtle pt-3">
			<div class="flex items-center justify-between px-2.5">
				<span class="font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-text-muted">
					Carpetas
				</span>
				<button
					type="button"
					onclick={startAddFolder}
					title="Nueva carpeta"
					aria-label="Nueva carpeta"
					class="flex h-7 w-7 md:h-5 md:w-5 cursor-pointer items-center justify-center rounded-md text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary"
				>
					<FolderPlus class="h-3.5 w-3.5" />
				</button>
			</div>

			{#if addingFolder}
				<form onsubmit={submitNewFolder} class="flex items-center gap-1 px-1.5 py-1">
					<input
						bind:this={newFolderInput}
						bind:value={newFolderName}
						onkeydown={(e) => {
							if (e.key === 'Escape') {
								e.stopPropagation();
								cancelAddFolder();
							}
						}}
						placeholder="Nombre…"
						class="h-7 min-w-0 flex-1 rounded-md border border-accent bg-canvas px-2 text-xs text-text-primary placeholder:text-text-muted focus:outline-none"
					/>
					<button
						type="submit"
						disabled={!newFolderName.trim() || folderBusy}
						aria-label="Guardar carpeta"
						class="flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded-md text-secure hover:bg-secure-soft disabled:opacity-40"
					>
						<Check class="h-3.5 w-3.5" />
					</button>
					<button
						type="button"
						onclick={cancelAddFolder}
						aria-label="Cancelar"
						class="flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded-md text-text-muted hover:bg-surface-hover hover:text-text-primary"
					>
						<X class="h-3.5 w-3.5" />
					</button>
				</form>
			{/if}

			{#if vaultState.folders.length > 0}
				<div class="space-y-0.5">
					{#each vaultState.folders as folder (folder.id)}
						{#if editingFolderId === folder.id}
							<form onsubmit={submitRenameFolder} class="flex items-center gap-1 px-1.5 py-0.5">
								<input
									bind:this={editFolderInput}
									bind:value={editingFolderName}
									onkeydown={(e) => {
										if (e.key === 'Escape') {
											e.stopPropagation();
											cancelRenameFolder();
										}
									}}
									class="h-7 min-w-0 flex-1 rounded-md border border-accent bg-canvas px-2 text-xs text-text-primary focus:outline-none"
								/>
								<button
									type="submit"
									disabled={!editingFolderName.trim() || folderBusy}
									aria-label="Confirmar nombre"
									class="flex h-6 w-6 shrink-0 cursor-pointer items-center justify-center rounded-md text-secure hover:bg-secure-soft disabled:opacity-40"
								>
									<Check class="h-3.5 w-3.5" />
								</button>
								<button
									type="button"
									onclick={cancelRenameFolder}
									aria-label="Cancelar edición"
									class="flex h-6 w-6 shrink-0 cursor-pointer items-center justify-center rounded-md text-text-muted hover:bg-surface-hover hover:text-text-primary"
								>
									<X class="h-3.5 w-3.5" />
								</button>
							</form>
						{:else if confirmingDeleteFolderId === folder.id}
							<div
								class="flex items-center justify-between gap-1 rounded-md border border-danger/35 bg-danger-soft px-2 py-1 text-[11px]"
							>
								<span class="truncate text-danger">¿Borrar?</span>
								<div class="flex shrink-0 items-center gap-0.5">
									<button
										type="button"
										onclick={() => confirmDeleteFolder(folder.id, folder.name)}
										disabled={folderBusy}
										aria-label="Confirmar borrado de carpeta"
										class="cursor-pointer rounded-[4px] px-1.5 py-0.5 font-medium text-danger hover:bg-danger hover:text-white"
									>
										Sí
									</button>
									<button
										type="button"
										onclick={() => (confirmingDeleteFolderId = null)}
										aria-label="Cancelar borrado"
										class="cursor-pointer rounded-[4px] px-1.5 py-0.5 text-text-secondary hover:bg-surface-hover"
									>
										No
									</button>
								</div>
							</div>
						{:else}
							<div
								class="group flex items-center gap-1 rounded-md border-l-2 px-1.5 transition-colors {uiState.selectedFolderId === folder.id
									? 'border-l-accent rounded-l-none bg-accent-soft text-accent'
									: 'border-l-transparent text-text-secondary hover:bg-surface-hover hover:text-text-primary'}"
							>
								<button
									type="button"
									onclick={() => selectFolder(folder.id)}
									class="flex min-w-0 flex-1 cursor-pointer items-center gap-2 py-2.5 md:py-1.5 pl-1 text-left text-[13px]"
								>
									<Folder
										class="h-3.5 w-3.5 shrink-0 {uiState.selectedFolderId === folder.id
											? 'text-accent'
											: 'text-text-muted'}"
									/>
									<span
										class="truncate {uiState.selectedFolderId === folder.id ? 'font-medium' : ''}"
									>
										{folder.name}
									</span>
								</button>
								<div class="hidden shrink-0 items-center gap-0.5 group-hover:flex">
									<button
										type="button"
										onclick={() => startRenameFolder(folder.id, folder.name)}
										title="Renombrar carpeta"
										aria-label="Renombrar carpeta"
										class="flex h-5 w-5 cursor-pointer items-center justify-center rounded-[4px] text-text-muted hover:bg-surface-elevated hover:text-text-primary"
									>
										<Pencil class="h-3 w-3" />
									</button>
									<button
										type="button"
										onclick={() => (confirmingDeleteFolderId = folder.id)}
										title="Eliminar carpeta"
										aria-label="Eliminar carpeta"
										class="flex h-5 w-5 cursor-pointer items-center justify-center rounded-[4px] text-text-muted hover:bg-danger-soft hover:text-danger"
									>
										<Trash2 class="h-3 w-3" />
									</button>
								</div>
								{#if (folderCounts.get(folder.id) ?? 0) > 0}
									<span class="pr-1 font-mono text-[10px] tabular-nums text-text-muted group-hover:hidden">
										{folderCounts.get(folder.id) ?? 0}
									</span>
								{/if}
							</div>
						{/if}
					{/each}
				</div>
			{/if}
		</div>

		<!-- Tags -->
		{#if tags.length > 0}
			<div class="space-y-1.5 border-t border-border-subtle pt-3">
				<p class="px-2.5 font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-text-muted">
					Etiquetas
				</p>
				<div class="flex flex-wrap gap-1 px-2">
					{#each tags as tag (tag.name)}
						<button
							type="button"
							onclick={() => selectTag(tag.name)}
							class="inline-flex cursor-pointer items-center gap-1 rounded-[4px] border px-2 py-1 md:py-0.5 text-[11px] transition-colors {uiState.selectedTag === tag.name
								? 'border-accent/50 bg-accent-soft text-accent'
								: 'border-border-subtle bg-canvas text-text-secondary hover:border-border-strong hover:text-text-primary'}"
						>
							<Tag class="h-2.5 w-2.5" />
							<span class="max-w-[110px] truncate">{tag.name}</span>
							<span class="font-mono text-[9px] tabular-nums text-text-muted">{tag.count}</span>
						</button>
					{/each}
				</div>
			</div>
		{/if}

		<!-- Tools -->
		<div class="space-y-0.5 border-t border-border-subtle pt-3">
			<p class="mb-1 px-2.5 font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-text-muted">
				Herramientas
			</p>
			<button
				type="button"
				onclick={() => void handleToggleQuickAccess()}
				class="hidden md:flex w-full cursor-pointer items-center justify-between gap-2 rounded-md border-l-2 border-l-transparent px-2.5 py-2.5 md:py-1.5 text-[13px] text-text-secondary transition-colors hover:bg-surface-hover hover:text-text-primary"
			>
				<span class="flex items-center gap-2.5">
					<Search class="h-4 w-4 shrink-0 text-text-muted" />
					<span class="truncate">Acceso rápido</span>
				</span>
			</button>

			<button
				type="button"
				onclick={() => selectFilter('audit')}
				class="flex w-full cursor-pointer items-center gap-2.5 rounded-md border-l-2 px-2.5 py-2.5 md:py-1.5 text-[13px] transition-colors {isFilterActive('audit')
					? 'border-l-accent rounded-l-none bg-accent-soft font-medium text-accent'
					: 'border-l-transparent text-text-secondary hover:bg-surface-hover hover:text-text-primary'}"
			>
				<ShieldAlert
					class="h-4 w-4 shrink-0 {isFilterActive('audit') ? 'text-accent' : 'text-text-muted'}"
				/>
				<span class="truncate">Salud de claves</span>
			</button>

			<button
				type="button"
				onclick={() => selectFilter('sync')}
				class="hidden md:flex w-full cursor-pointer items-center justify-between gap-2 rounded-md border-l-2 px-2.5 py-2.5 md:py-1.5 text-[13px] transition-colors {isFilterActive('sync')
					? 'border-l-accent rounded-l-none bg-accent-soft font-medium text-accent'
					: 'border-l-transparent text-text-secondary hover:bg-surface-hover hover:text-text-primary'}"
			>
				<span class="flex min-w-0 items-center gap-2.5">
					<RefreshCw
						class="h-4 w-4 shrink-0 {isFilterActive('sync')
							? 'text-accent'
							: vaultState.conflictCount > 0
								? 'text-warning'
								: 'text-text-muted'}"
					/>
					<span class="truncate">Sincronización</span>
				</span>
				{#if vaultState.conflictCount > 0}
					<span
						class="rounded-[4px] border border-warning/35 bg-warning-soft px-1.5 py-0.5 font-mono text-[10px] font-medium tabular-nums text-warning"
					>
						{vaultState.conflictCount}
					</span>
				{/if}
			</button>

			<button
				type="button"
				onclick={() => runSidebarAction(onopenGenerator)}
				class="hidden md:flex w-full cursor-pointer items-center justify-between gap-2 rounded-md border-l-2 border-l-transparent px-2.5 py-2.5 md:py-1.5 text-[13px] text-text-secondary transition-colors hover:bg-surface-hover hover:text-text-primary"
			>
				<span class="flex items-center gap-2.5">
					<Sparkles class="h-4 w-4 shrink-0 text-text-muted" />
					<span class="truncate">Generador</span>
				</span>
				<kbd class="rounded-[3px] border border-border-subtle bg-canvas px-1 py-0.5 font-mono text-[9px] text-text-muted">Ctrl+G</kbd>
			</button>

			<button
				type="button"
				onclick={() => (showMoreTools = !showMoreTools)}
				aria-expanded={showMoreTools}
				aria-controls="sidebar-more-tools"
				class="flex w-full cursor-pointer items-center justify-between gap-2 rounded-md border-l-2 border-l-transparent px-2.5 py-2.5 md:py-1.5 text-[12px] text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary"
			>
				<span class="truncate">Más herramientas</span>
				<span class="flex shrink-0 items-center gap-1.5">
					{#if trashedCount > 0 && !showMoreTools}
						<span class="h-1.5 w-1.5 rounded-full bg-danger/80" aria-hidden="true"></span>
						<span
							class="rounded-[4px] border border-border-subtle bg-canvas px-1.5 py-0.5 font-mono text-[10px] text-text-muted tabular-nums"
						>
							{trashedCount}
						</span>
					{/if}
					<ChevronDown
						class="h-3.5 w-3.5 shrink-0 transition-transform {showMoreTools ? 'rotate-180' : ''}"
					/>
				</span>
			</button>

			{#if showMoreTools}
				<div id="sidebar-more-tools" class="space-y-0.5 pl-1">
					<button
						type="button"
						onclick={() => runSidebarAction(onopenImport)}
						class="flex w-full cursor-pointer items-center gap-2.5 rounded-md border-l-2 border-l-transparent px-2.5 py-2.5 md:py-1.5 text-[13px] text-text-secondary transition-colors hover:bg-surface-hover hover:text-text-primary"
					>
						<Upload class="h-4 w-4 shrink-0 text-text-muted" />
						<span class="truncate">Importar</span>
					</button>

					<button
						type="button"
						onclick={() => runSidebarAction(onopenBackup)}
						class="flex w-full cursor-pointer items-center gap-2.5 rounded-md border-l-2 border-l-transparent px-2.5 py-2.5 md:py-1.5 text-[13px] text-text-secondary transition-colors hover:bg-surface-hover hover:text-text-primary"
					>
						<Download class="h-4 w-4 shrink-0 text-text-muted" />
						<span class="truncate">Backup</span>
					</button>

					<button
						type="button"
						onclick={() => selectFilter('trash')}
						class="flex w-full cursor-pointer items-center justify-between gap-2 rounded-md border-l-2 px-2.5 py-2.5 md:py-1.5 text-[13px] transition-colors {isFilterActive('trash')
							? 'border-l-danger rounded-l-none bg-danger-soft font-medium text-danger'
							: 'border-l-transparent text-text-secondary hover:bg-surface-hover hover:text-text-primary'}"
					>
						<span class="flex items-center gap-2.5">
							<Archive
								class="h-4 w-4 shrink-0 {isFilterActive('trash')
									? 'text-danger'
									: 'text-text-muted'}"
							/>
							<span class="truncate">Papelera</span>
						</span>
						{#if trashedCount > 0}
							<span
								class="rounded-[4px] px-1.5 py-0.5 font-mono text-[10px] tabular-nums {isFilterActive('trash')
									? 'bg-danger/20 text-danger'
									: 'text-text-muted'}"
							>
								{trashedCount}
							</span>
						{/if}
					</button>
				</div>
			{/if}
		</div>
	</nav>

	<!-- Bottom bar -->
	<div class="flex items-center gap-1.5 border-t border-border-subtle p-2.5">
		<button
			type="button"
			onclick={() => runSidebarAction(onlock)}
			title="Bloquear bóveda (Ctrl+L)"
			class="flex flex-1 cursor-pointer items-center justify-center gap-2 rounded-md border border-border-strong bg-surface-elevated px-3 py-2 text-xs font-medium text-text-primary transition-colors hover:border-accent/60 hover:bg-surface-hover"
		>
			<Lock class="h-3.5 w-3.5 text-accent" />
			Bloquear
		</button>
		<button
			type="button"
			onclick={() => runSidebarAction(onopenSettings)}
			title="Ajustes"
			aria-label="Ajustes"
			class="flex h-[34px] w-[34px] shrink-0 cursor-pointer items-center justify-center rounded-md border border-border-subtle bg-surface-elevated text-text-secondary transition-colors hover:border-border-strong hover:bg-surface-hover hover:text-text-primary"
		>
			<Settings class="h-4 w-4" />
		</button>
	</div>
</aside>
