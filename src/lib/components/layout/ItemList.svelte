<script lang="ts">
	import {
		BadgeCheck,
		CalendarClock,
		ChevronRight,
		CreditCard,
		FileText,
		Folder,
		IdCard,
		KeyRound,
		LayoutGrid,
		Lock,
		Plus,
		Search,
		ShieldAlert,
		Smartphone,
		Star,
		Terminal,
		Trash2,
		Wifi,
		X
	} from 'lucide-svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import SiteIcon from '$lib/components/ui/SiteIcon.svelte';
	import { uiState, type SidebarFilter } from '$lib/state/ui.svelte';
	import { vaultState } from '$lib/state/vault.svelte';
	import type { ItemKind, VaultItemSummary } from '$lib/types';
	import { formatExpiryBadge, itemKindLabel } from '$lib/utils/format';

	interface Props {
		items: VaultItemSummary[];
		heading: string;
		selectedId: string | null;
		isTrashView?: boolean;
		loading?: boolean;
		onselect: (id: string) => void;
		oncreate: (kind: ItemKind) => void;
		onemptyTrash: () => void;
		onlock?: () => void;
	}

	let {
		items,
		heading,
		selectedId,
		isTrashView = false,
		loading = false,
		onselect,
		oncreate,
		onemptyTrash,
		onlock
	}: Props = $props();

	let searchInput = $state<HTMLInputElement | null>(null);
	let mobileSearchInput = $state<HTMLInputElement | null>(null);
	let menuOpen = $state(false);
	let mobileMenuOpen = $state(false);
	let menuContainer = $state<HTMLDivElement | null>(null);

	const createOptions: {
		kind: ItemKind;
		label: string;
		icon: typeof KeyRound;
		iconClass: string;
	}[] = [
		{ kind: 'login', label: 'Inicio de sesión', icon: KeyRound, iconClass: 'text-accent' },
		{ kind: 'wifi', label: 'Red Wi-Fi', icon: Wifi, iconClass: 'text-info' },
		{ kind: 'card', label: 'Tarjeta bancaria', icon: CreditCard, iconClass: 'text-secure' },
		{ kind: 'note', label: 'Nota segura', icon: FileText, iconClass: 'text-warning' },
		{ kind: 'identity', label: 'Identidad', icon: IdCard, iconClass: 'text-info' },
		{ kind: 'license', label: 'Licencia', icon: BadgeCheck, iconClass: 'text-accent' },
		{ kind: 'sshKey', label: 'Clave SSH', icon: Terminal, iconClass: 'text-text-secondary' }
	];

	const conflictIdSet = $derived(new Set(vaultState.conflictItemIds));

	const itemRows = $derived(
		items.map((item) => ({
			item,
			expiry: formatExpiryBadge(item.expiresAt, 30),
			hasConflict: conflictIdSet.has(item.id)
		}))
	);

	const activeSummaries = $derived(vaultState.summaries.filter((s) => s.deletedAt === null));

	const categoryCounts = $derived({
		all: activeSummaries.length,
		favorites: activeSummaries.filter((s) => s.favorite).length,
		login: activeSummaries.filter((s) => s.kind === 'login').length,
		wifi: activeSummaries.filter((s) => s.kind === 'wifi').length,
		card: activeSummaries.filter((s) => s.kind === 'card').length,
		note: activeSummaries.filter((s) => s.kind === 'note').length,
		identity: activeSummaries.filter((s) => s.kind === 'identity').length,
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

	interface MobileChip {
		key: string;
		label: string;
		kind: 'filter' | 'folder';
		filter?: SidebarFilter;
		folderId?: string;
		icon: typeof KeyRound;
		count?: number;
		active: boolean;
		danger?: boolean;
	}

	function isFilterChipActive(filter: SidebarFilter): boolean {
		return (
			uiState.activeFilter === filter &&
			uiState.selectedFolderId === null &&
			uiState.selectedTag === null
		);
	}

	const mobileChips = $derived.by<MobileChip[]>(() => {
		const chips: MobileChip[] = [
			{
				key: 'all',
				label: 'Todos',
				kind: 'filter',
				filter: 'all',
				icon: LayoutGrid,
				count: categoryCounts.all,
				active: isFilterChipActive('all')
			},
			{
				key: 'favorites',
				label: 'Favoritos',
				kind: 'filter',
				filter: 'favorites',
				icon: Star,
				count: categoryCounts.favorites,
				active: isFilterChipActive('favorites')
			},
			{
				key: 'login',
				label: 'Logins',
				kind: 'filter',
				filter: 'login',
				icon: KeyRound,
				count: categoryCounts.login,
				active: isFilterChipActive('login')
			},
			{
				key: 'wifi',
				label: 'Wi-Fi',
				kind: 'filter',
				filter: 'wifi',
				icon: Wifi,
				count: categoryCounts.wifi,
				active: isFilterChipActive('wifi')
			},
			{
				key: 'card',
				label: 'Tarjetas',
				kind: 'filter',
				filter: 'card',
				icon: CreditCard,
				count: categoryCounts.card,
				active: isFilterChipActive('card')
			},
			{
				key: 'note',
				label: 'Notas',
				kind: 'filter',
				filter: 'note',
				icon: FileText,
				count: categoryCounts.note,
				active: isFilterChipActive('note')
			},
			{
				key: 'audit',
				label: 'Salud',
				kind: 'filter',
				filter: 'audit',
				icon: ShieldAlert,
				active: isFilterChipActive('audit')
			}
		];

		const optionalFilters: { filter: SidebarFilter; label: string; icon: typeof KeyRound; count: number }[] = [
			{ filter: 'identity', label: 'Identidades', icon: IdCard, count: categoryCounts.identity },
			{ filter: 'license', label: 'Licencias', icon: BadgeCheck, count: categoryCounts.license },
			{ filter: 'sshKey', label: 'Claves SSH', icon: Terminal, count: categoryCounts.sshKey },
			{ filter: 'totp', label: '2FA', icon: Smartphone, count: categoryCounts.totp },
			{ filter: 'expiring', label: 'Por vencer', icon: CalendarClock, count: vaultState.expiringCount }
		];

		for (const opt of optionalFilters) {
			if (opt.count > 0 || isFilterChipActive(opt.filter)) {
				chips.push({
					key: opt.filter,
					label: opt.label,
					kind: 'filter',
					filter: opt.filter,
					icon: opt.icon,
					count: opt.count,
					active: isFilterChipActive(opt.filter)
				});
			}
		}

		for (const folder of vaultState.folders) {
			chips.push({
				key: `folder-${folder.id}`,
				label: folder.name,
				kind: 'folder',
				folderId: folder.id,
				icon: Folder,
				count: folderCounts.get(folder.id) ?? 0,
				active: uiState.selectedFolderId === folder.id
			});
		}

		if (vaultState.trashedCount > 0 || isFilterChipActive('trash')) {
			chips.push({
				key: 'trash',
				label: 'Papelera',
				kind: 'filter',
				filter: 'trash',
				icon: Trash2,
				count: vaultState.trashedCount,
				active: isFilterChipActive('trash'),
				danger: true
			});
		}

		return chips;
	});

	const isDefaultAllView = $derived(
		uiState.activeFilter === 'all' &&
			uiState.selectedFolderId === null &&
			uiState.selectedTag === null &&
			!uiState.searchQuery.trim()
	);

	const favoriteRows = $derived(isDefaultAllView ? itemRows.filter((r) => r.item.favorite) : []);
	const regularRows = $derived(
		favoriteRows.length > 0 ? itemRows.filter((r) => !r.item.favorite) : itemRows
	);

	export function focusSearch(): void {
		const isMobile = typeof window !== 'undefined' && window.innerWidth < 768;
		const target = isMobile ? mobileSearchInput : searchInput;
		target?.focus();
		target?.select();
	}

	function handleCreate(kind: ItemKind): void {
		menuOpen = false;
		mobileMenuOpen = false;
		oncreate(kind);
	}

	function handleChipClick(chip: MobileChip): void {
		if (chip.kind === 'folder' && chip.folderId) {
			uiState.selectFolder(chip.folderId);
		} else if (chip.filter) {
			uiState.setFilter(chip.filter);
		}
	}

	function handleWindowClick(e: MouseEvent): void {
		if (menuOpen && menuContainer && !menuContainer.contains(e.target as Node)) {
			menuOpen = false;
		}
	}

	function handleWindowKeydown(e: KeyboardEvent): void {
		if (e.key === 'Escape') {
			if (mobileMenuOpen) {
				e.stopPropagation();
				mobileMenuOpen = false;
			} else if (menuOpen) {
				e.stopPropagation();
				menuOpen = false;
			}
		}
	}

	function handleSearchKeydown(e: KeyboardEvent): void {
		if (e.key === 'Escape' && uiState.searchQuery) {
			e.stopPropagation();
			uiState.searchQuery = '';
		}
	}
</script>

<svelte:window onclick={handleWindowClick} onkeydown={handleWindowKeydown} />

{#snippet mobileItemRow(entry: (typeof itemRows)[number], hideStar = false)}
	<li>
		<button
			type="button"
			role="option"
			aria-selected={selectedId === entry.item.id}
			onclick={() => onselect(entry.item.id)}
			class="flex min-h-[64px] w-full cursor-pointer items-center gap-3.5 px-4 py-3 text-left transition-colors active:bg-surface-elevated {selectedId ===
			entry.item.id
				? 'bg-surface-elevated'
				: 'bg-surface hover:bg-surface-hover/50'}"
		>
			<SiteIcon
				kind={entry.item.kind}
				title={entry.item.title}
				url={entry.item.primaryUrl}
				size="lg"
				class="h-10! w-10! rounded-lg"
			/>

			<div class="min-w-0 flex-1">
				<div class="flex items-center justify-between gap-2">
					<p class="truncate text-[15px] font-semibold leading-snug tracking-tight text-text-primary">
						{entry.item.title || 'Sin título'}
					</p>
					<div class="flex shrink-0 items-center gap-1.5">
						{#if entry.item.hasTotp}
							<span
								title="Tiene código 2FA (TOTP)"
								class="flex h-5 w-5 items-center justify-center rounded-[4px] border border-secure/30 bg-secure-soft text-secure"
							>
								<Smartphone class="h-3 w-3" />
							</span>
						{/if}
						{#if entry.item.favorite && !hideStar}
							<Star class="h-3.5 w-3.5 fill-accent text-accent" />
						{/if}
					</div>
				</div>
				<div class="mt-0.5 flex items-center justify-between gap-2">
					<p class="truncate text-[13px] text-text-secondary">
						{entry.item.subtitle || itemKindLabel(entry.item.kind)}
					</p>
					<div class="flex shrink-0 items-center gap-1.5">
						{#if entry.hasConflict}
							<span
								title="Conflicto de sincronización"
								class="shrink-0 rounded-[4px] border border-warning/35 bg-warning-soft px-1.5 py-0.5 text-[11px] font-medium leading-none text-warning"
							>
								Conflicto
							</span>
						{/if}
						{#if entry.expiry && entry.expiry.urgency !== 'ok'}
							<span
								class="shrink-0 rounded-[4px] border px-1.5 py-0.5 text-[11px] font-medium leading-none tabular-nums {entry.expiry.urgency ===
								'expired'
									? 'border-danger/35 bg-danger-soft text-danger'
									: 'border-warning/35 bg-warning-soft text-warning'}"
							>
								{entry.expiry.urgency === 'expired' ? 'Vencido' : `${entry.expiry.daysRemaining}d`}
							</span>
						{/if}
					</div>
				</div>
			</div>

			<ChevronRight class="h-4 w-4 shrink-0 text-text-muted/60" aria-hidden="true" />
		</button>
	</li>
{/snippet}

<section
	class="flex h-full min-h-0 w-full shrink-0 flex-col bg-canvas md:w-80 md:border-r md:border-border-subtle"
>
	<!-- Mobile top search + lock + horizontal filter chips (no hamburger!) -->
	<div class="shrink-0 bg-canvas md:hidden">
		<div class="flex items-center gap-2.5 px-4 pt-3 pb-2.5">
			<div class="relative min-w-0 flex-1">
				<Search
					class="pointer-events-none absolute left-3.5 top-1/2 h-[18px] w-[18px] -translate-y-1/2 text-text-muted"
				/>
				<input
					bind:this={mobileSearchInput}
					type="search"
					bind:value={uiState.searchQuery}
					onkeydown={handleSearchKeydown}
					placeholder="Buscar en la bóveda…"
					aria-label="Buscar en la bóveda"
					class="h-11 w-full rounded-lg border border-border-subtle bg-surface pl-10 pr-10 text-base text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
				/>
				{#if uiState.searchQuery}
					<button
						type="button"
						onclick={() => (uiState.searchQuery = '')}
						aria-label="Limpiar búsqueda"
						class="absolute right-1 top-1/2 flex h-9 w-9 -translate-y-1/2 cursor-pointer items-center justify-center rounded-md text-text-muted hover:bg-surface-hover hover:text-text-primary"
					>
						<X class="h-4 w-4" />
					</button>
				{/if}
			</div>

			{#if onlock}
				<button
					type="button"
					onclick={onlock}
					aria-label="Bloquear bóveda"
					title="Bloquear bóveda"
					class="zv-touch-target flex h-11 w-11 shrink-0 cursor-pointer items-center justify-center rounded-lg border border-border-subtle bg-surface text-text-secondary transition-colors hover:border-border-strong hover:text-accent active:bg-surface-elevated"
				>
					<Lock class="h-[18px] w-[18px]" />
				</button>
			{/if}
		</div>

		<!-- Horizontal scrollable filter chips -->
		<div
			class="no-scrollbar flex items-center gap-2 overflow-x-auto px-4 pb-3"
			role="tablist"
			aria-label="Filtros rápidos"
		>
			{#each mobileChips as chip (chip.key)}
				<button
					type="button"
					role="tab"
					aria-selected={chip.active}
					onclick={() => handleChipClick(chip)}
					class="inline-flex min-h-[40px] shrink-0 cursor-pointer items-center gap-1.5 rounded-lg border px-3 text-[13px] font-medium whitespace-nowrap transition-colors active:scale-[0.98] {chip.active
						? chip.danger
							? 'border-danger/50 bg-danger-soft text-danger'
							: 'border-accent/50 bg-accent-soft text-accent'
						: 'border-border-subtle bg-surface text-text-secondary hover:border-border-strong hover:text-text-primary'}"
				>
					<chip.icon class="h-3.5 w-3.5 shrink-0" />
					<span>{chip.label}</span>
					{#if chip.count !== undefined && chip.count > 0 && chip.key !== 'all'}
						<span
							class="font-mono text-[11.5px] tabular-nums {chip.active
								? chip.danger
									? 'text-danger/85'
									: 'text-accent/85'
								: 'text-text-muted'}"
						>
							{chip.count}
						</span>
					{/if}
				</button>
			{/each}
		</div>

		{#if uiState.selectedTag}
			<div class="flex items-center justify-between gap-2 px-4 pb-2.5">
				<span class="truncate text-[13px] font-medium text-text-secondary">
					Etiqueta <span class="font-semibold text-accent">#{uiState.selectedTag}</span>
				</span>
				<button
					type="button"
					onclick={() => uiState.setFilter('all')}
					class="inline-flex min-h-[36px] cursor-pointer items-center gap-1 rounded-md px-2 text-[12px] font-medium text-text-muted hover:text-text-primary"
				>
					<X class="h-3.5 w-3.5" />
					Quitar
				</button>
			</div>
		{/if}

		{#if isTrashView && vaultState.trashedCount > 0}
			<div class="flex items-center justify-between gap-2 px-4 pb-3">
				<span class="text-[13px] text-text-secondary">
					{items.length} en la papelera
				</span>
				<button
					type="button"
					onclick={onemptyTrash}
					class="zv-touch-target inline-flex min-h-[44px] shrink-0 cursor-pointer items-center gap-1.5 rounded-lg border border-danger/35 bg-danger-soft px-3.5 text-[13px] font-medium text-danger transition-colors active:bg-danger active:text-white"
				>
					<Trash2 class="h-4 w-4" />
					Vaciar papelera
				</button>
			</div>
		{/if}
	</div>

	<!-- Desktop header (preserved intact) -->
	<div class="hidden space-y-2.5 border-b border-border-subtle bg-surface p-3 md:block">
		<div class="flex items-center gap-2">
			<div class="relative min-w-0 flex-1">
				<Search
					class="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-text-muted"
				/>
				<input
					bind:this={searchInput}
					type="search"
					bind:value={uiState.searchQuery}
					onkeydown={handleSearchKeydown}
					placeholder="Buscar…"
					aria-label="Buscar en la bóveda"
					class="h-8 w-full rounded-md border border-border-strong bg-canvas pl-8 pr-14 text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
				/>
				{#if uiState.searchQuery}
					<button
						type="button"
						onclick={() => (uiState.searchQuery = '')}
						aria-label="Limpiar búsqueda"
						class="absolute right-1.5 top-1/2 flex h-5 w-5 -translate-y-1/2 cursor-pointer items-center justify-center rounded-[4px] text-text-muted hover:bg-surface-hover hover:text-text-primary"
					>
						<X class="h-3 w-3" />
					</button>
				{:else}
					<kbd
						aria-hidden="true"
						class="pointer-events-none absolute right-2 top-1/2 inline-flex -translate-y-1/2 rounded-[3px] border border-border-subtle bg-surface-elevated px-1.5 py-0.5 font-mono text-[9px] text-text-muted"
					>
						Ctrl+K
					</kbd>
				{/if}
			</div>

			{#if !isTrashView}
				<div class="relative shrink-0" bind:this={menuContainer}>
					<Button
						variant="primary"
						size="sm"
						onclick={() => (menuOpen = !menuOpen)}
						title="Nuevo elemento (Ctrl+N)"
						class="rounded-md px-2.5 text-xs"
					>
						<Plus class="h-3.5 w-3.5" />
						Nuevo
					</Button>

					{#if menuOpen}
						<div
							role="menu"
							class="absolute right-0 top-10 z-30 w-52 overflow-hidden rounded-lg border border-border-strong bg-surface-elevated p-1"
						>
							{#each createOptions as opt (opt.kind)}
								<button
									type="button"
									role="menuitem"
									onclick={() => handleCreate(opt.kind)}
									class="flex w-full cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-xs text-text-primary transition-colors hover:bg-surface-hover"
								>
									<opt.icon class="h-3.5 w-3.5 shrink-0 {opt.iconClass}" />
									{opt.label}
								</button>
							{/each}
						</div>
					{/if}
				</div>
			{/if}
		</div>

		<div class="flex items-center justify-between gap-2 px-0.5">
			<div class="flex min-w-0 items-center gap-2">
				<h2 class="truncate text-[11px] font-semibold uppercase tracking-[0.08em] text-text-secondary">
					{heading}
				</h2>
				<span
					class="rounded-[4px] border border-border-subtle bg-canvas px-1.5 py-0.5 font-mono text-[10px] leading-none text-text-muted tabular-nums"
				>
					{items.length}
				</span>
			</div>
			{#if isTrashView && vaultState.trashedCount > 0}
				<button
					type="button"
					onclick={onemptyTrash}
					class="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded-md border border-danger/30 bg-danger-soft px-2 py-0.5 text-[11px] font-medium text-danger transition-colors hover:bg-danger hover:text-white"
				>
					<Trash2 class="h-3 w-3" />
					Vaciar papelera
				</button>
			{/if}
		</div>
	</div>

	<!-- List -->
	<div class="flex-1 overflow-y-auto overflow-x-hidden">
		{#if loading}
			<!-- Mobile skeleton -->
			<div class="px-4 pt-1 pb-24 md:hidden">
				<div class="divide-y divide-border-subtle overflow-hidden rounded-lg border border-border-subtle bg-surface">
					{#each [1, 2, 3, 4, 5] as row (row)}
						<div class="flex min-h-[64px] items-center gap-3.5 px-4 py-3">
							<div class="h-10 w-10 shrink-0 animate-pulse rounded-lg bg-surface-elevated"></div>
							<div class="min-w-0 flex-1 space-y-2">
								<div class="h-3.5 w-2/3 animate-pulse rounded bg-surface-elevated"></div>
								<div class="h-3 w-1/2 animate-pulse rounded bg-surface-elevated"></div>
							</div>
						</div>
					{/each}
				</div>
			</div>
			<!-- Desktop skeleton -->
			<div class="hidden divide-y divide-border-subtle md:block">
				{#each [1, 2, 3, 4, 5, 6] as row (row)}
					<div class="flex min-h-[56px] items-center gap-3 px-3 py-2.5">
						<div class="h-9 w-9 shrink-0 animate-pulse rounded-md bg-surface"></div>
						<div class="min-w-0 flex-1 space-y-2">
							<div class="h-3.5 w-2/3 animate-pulse rounded-[3px] bg-surface"></div>
							<div class="h-2.5 w-1/2 animate-pulse rounded-[3px] bg-surface"></div>
						</div>
					</div>
				{/each}
			</div>
		{:else if items.length === 0}
			<div
				class="flex h-full flex-col items-center justify-center px-6 pb-[calc(var(--zv-mobile-nav-height)+48px)] text-center md:pb-0"
			>
				<div
					class="mb-3 flex h-12 w-12 items-center justify-center rounded-lg border border-border-subtle bg-surface text-text-muted md:h-10 md:w-10"
				>
					{#if isTrashView}
						<Trash2 class="h-5 w-5 md:h-4 md:w-4" />
					{:else}
						<Search class="h-5 w-5 md:h-4 md:w-4" />
					{/if}
				</div>
				<p class="text-[15px] font-medium text-text-secondary md:text-xs">
					{#if uiState.searchQuery.trim()}
						Sin resultados para «{uiState.searchQuery.trim()}»
					{:else if isTrashView}
						La papelera está vacía
					{:else}
						No hay elementos aquí
					{/if}
				</p>
				<p class="mt-1.5 text-[13px] text-text-muted md:mt-1 md:text-[11px]">
					{#if uiState.searchQuery.trim()}
						Prueba con otro término o limpia el filtro.
					{:else if !isTrashView}
						<span class="md:hidden">Toca «+ Nuevo» para añadir tu primer elemento.</span>
						<span class="hidden md:inline">Crea un nuevo elemento con el botón «Nuevo» o Ctrl+N.</span>
					{/if}
				</p>
			</div>
		{:else}
			<!-- Mobile grouped card list -->
			<div
				class="space-y-5 px-4 pt-1 pb-[calc(var(--zv-mobile-nav-height)+88px+env(safe-area-inset-bottom,0px))] md:hidden"
			>
				{#if favoriteRows.length > 0}
					<section aria-label="Favoritos">
						<div class="mb-2 flex items-center justify-between px-1">
							<h2 class="text-[12px] font-semibold uppercase tracking-[0.08em] text-text-secondary">
								Favoritos
							</h2>
							<span class="font-mono text-[12px] text-text-muted tabular-nums">
								{favoriteRows.length}
							</span>
						</div>
						<ul
							class="divide-y divide-border-subtle overflow-hidden rounded-lg border border-border-subtle bg-surface"
							role="listbox"
							aria-label="Elementos favoritos"
						>
							{#each favoriteRows as entry (entry.item.id)}
								{@render mobileItemRow(entry, true)}
							{/each}
						</ul>
					</section>

					{#if regularRows.length > 0}
						<section aria-label="Todos los elementos">
							<div class="mb-2 flex items-center justify-between px-1">
								<h2 class="text-[12px] font-semibold uppercase tracking-[0.08em] text-text-secondary">
									Todos
								</h2>
								<span class="font-mono text-[12px] text-text-muted tabular-nums">
									{regularRows.length}
								</span>
							</div>
							<ul
								class="divide-y divide-border-subtle overflow-hidden rounded-lg border border-border-subtle bg-surface"
								role="listbox"
								aria-label="Todos los elementos"
							>
								{#each regularRows as entry (entry.item.id)}
									{@render mobileItemRow(entry)}
								{/each}
							</ul>
						</section>
					{/if}
				{:else}
					<section aria-label={heading}>
						<div class="mb-2 flex items-center justify-between px-1">
							<h2 class="truncate text-[12px] font-semibold uppercase tracking-[0.08em] text-text-secondary">
								{isDefaultAllView ? 'Todos' : heading}
							</h2>
							<span class="font-mono text-[12px] text-text-muted tabular-nums">
								{itemRows.length}
							</span>
						</div>
						<ul
							class="divide-y divide-border-subtle overflow-hidden rounded-lg border border-border-subtle bg-surface"
							role="listbox"
							aria-label="Elementos de la bóveda"
						>
							{#each itemRows as entry (entry.item.id)}
								{@render mobileItemRow(entry)}
							{/each}
						</ul>
					</section>
				{/if}
			</div>

			<!-- Desktop list (preserved intact) -->
			<ul
				class="hidden divide-y divide-border-subtle border-b border-border-subtle md:block"
				role="listbox"
				aria-label="Elementos de la bóveda"
			>
				{#each itemRows as { item, expiry, hasConflict } (item.id)}
					<li>
						<button
							type="button"
							role="option"
							aria-selected={selectedId === item.id}
							onclick={() => onselect(item.id)}
							class="flex min-h-[58px] w-full cursor-pointer items-center gap-2.5 border-l-2 px-3 py-2.5 text-left transition-colors {selectedId ===
							item.id
								? 'border-l-accent bg-surface-elevated'
								: 'border-l-transparent bg-canvas hover:bg-surface active:bg-surface-elevated'}"
						>
							<span class="inline-flex shrink-0">
								<SiteIcon
									kind={item.kind}
									title={item.title}
									url={item.primaryUrl}
									size="md"
								/>
							</span>

							<div class="min-w-0 flex-1">
								<div class="flex items-center justify-between gap-1.5">
									<p class="truncate text-[13px] font-medium tracking-tight text-text-primary">
										{item.title || 'Sin título'}
									</p>
									<div class="flex shrink-0 items-center gap-1">
										{#if expiry && expiry.urgency !== 'ok'}
											<span
												title={expiry.label}
												aria-label={expiry.label}
												class="inline-flex h-2 w-2 rounded-[2px] {expiry.urgency === 'expired'
													? 'bg-danger'
													: 'bg-warning'}"
											></span>
										{/if}
										{#if item.hasTotp}
											<span
												title="Tiene código 2FA (TOTP)"
												class="flex h-4 w-4 items-center justify-center rounded-[4px] border border-secure/30 bg-secure-soft text-secure"
											>
												<Smartphone class="h-2.5 w-2.5" />
											</span>
										{/if}
										{#if item.favorite}
											<Star class="h-3 w-3 fill-accent text-accent" />
										{/if}
									</div>
								</div>
								<div class="mt-0.5 flex items-center justify-between gap-2">
									<p class="truncate font-mono text-[11px] text-text-muted">
										{item.subtitle || itemKindLabel(item.kind)}
									</p>
									<div class="flex shrink-0 items-center gap-1">
										{#if hasConflict}
											<span
												title="Conflicto de sincronización"
												class="shrink-0 rounded-[4px] border border-warning/35 bg-warning-soft px-1.5 py-0.5 font-mono text-[9px] font-medium uppercase leading-none tracking-wide text-warning"
											>
												Conflicto
											</span>
										{/if}
										{#if expiry && expiry.urgency !== 'ok'}
											<span
												class="shrink-0 rounded-[4px] border px-1.5 py-0.5 font-mono text-[9px] font-medium leading-none tabular-nums {expiry.urgency ===
												'expired'
													? 'border-danger/35 bg-danger-soft text-danger'
													: 'border-warning/35 bg-warning-soft text-warning'}"
											>
												{expiry.urgency === 'expired' ? 'Vencido' : `${expiry.daysRemaining}d`}
											</span>
										{/if}
									</div>
								</div>
							</div>
						</button>
					</li>
				{/each}
			</ul>
		{/if}
	</div>

	<!-- Mobile Floating Action Button (+ Nuevo) -->
	{#if !isTrashView}
		{#if mobileMenuOpen}
			<button
				type="button"
				aria-label="Cerrar menú de creación"
				onclick={() => (mobileMenuOpen = false)}
				class="fixed inset-0 z-20 cursor-default bg-black/50 backdrop-blur-[1px] md:hidden"
			></button>

			<div
				role="menu"
				aria-label="Crear nuevo elemento"
				class="fixed right-4 z-30 w-60 overflow-hidden rounded-lg border border-border-strong bg-surface-elevated p-1.5 shadow-2xl shadow-black/50 md:hidden"
				style="bottom: calc(var(--zv-mobile-nav-height) + 70px + env(safe-area-inset-bottom, 0px));"
			>
				{#each createOptions as opt (opt.kind)}
					<button
						type="button"
						role="menuitem"
						onclick={() => handleCreate(opt.kind)}
						class="flex min-h-[46px] w-full cursor-pointer items-center gap-3 rounded-md px-3.5 py-2.5 text-left text-[15px] font-medium text-text-primary transition-colors hover:bg-surface-hover active:bg-surface-hover"
					>
						<opt.icon class="h-[18px] w-[18px] shrink-0 {opt.iconClass}" />
						<span>{opt.label}</span>
					</button>
				{/each}
			</div>
		{/if}

		<button
			type="button"
			onclick={() => (mobileMenuOpen = !mobileMenuOpen)}
			aria-expanded={mobileMenuOpen}
			aria-haspopup="menu"
			aria-label="Crear nuevo elemento"
			class="fixed right-4 z-20 inline-flex h-12 cursor-pointer items-center gap-2 rounded-lg bg-accent px-4 text-[15px] font-semibold text-accent-ink shadow-lg shadow-black/40 transition-all hover:bg-accent-hover active:scale-[0.97] md:hidden"
			style="bottom: calc(var(--zv-mobile-nav-height) + 14px + env(safe-area-inset-bottom, 0px));"
		>
			{#if mobileMenuOpen}
				<X class="h-[18px] w-[18px] shrink-0" />
				<span>Cerrar</span>
			{:else}
				<Plus class="h-[18px] w-[18px] shrink-0" />
				<span>Nuevo</span>
			{/if}
		</button>
	{/if}
</section>
