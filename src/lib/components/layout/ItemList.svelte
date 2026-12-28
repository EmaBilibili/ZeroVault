<script lang="ts">
	import {
		BadgeCheck,
		ChevronRight,
		CreditCard,
		FileText,
		IdCard,
		KeyRound,
		Menu,
		Plus,
		Search,
		Smartphone,
		Star,
		Terminal,
		Trash2,
		Wifi,
		X
	} from 'lucide-svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import SiteIcon from '$lib/components/ui/SiteIcon.svelte';
	import { uiState } from '$lib/state/ui.svelte';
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
	}

	let {
		items,
		heading,
		selectedId,
		isTrashView = false,
		loading = false,
		onselect,
		oncreate,
		onemptyTrash
	}: Props = $props();

	let searchInput = $state<HTMLInputElement | null>(null);
	let menuOpen = $state(false);
	let menuContainer = $state<HTMLDivElement | null>(null);

	const createOptions: {
		kind: ItemKind;
		label: string;
		icon: typeof KeyRound;
		iconClass: string;
	}[] = [
		{ kind: 'login', label: 'Inicio de sesión', icon: KeyRound, iconClass: 'text-accent' },
		{ kind: 'note', label: 'Nota segura', icon: FileText, iconClass: 'text-warning' },
		{ kind: 'card', label: 'Tarjeta bancaria', icon: CreditCard, iconClass: 'text-secure' },
		{ kind: 'identity', label: 'Identidad', icon: IdCard, iconClass: 'text-info' },
		{ kind: 'wifi', label: 'Red Wi-Fi', icon: Wifi, iconClass: 'text-info' },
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

	export function focusSearch(): void {
		searchInput?.focus();
		searchInput?.select();
	}

	function handleCreate(kind: ItemKind): void {
		menuOpen = false;
		oncreate(kind);
	}

	function handleWindowClick(e: MouseEvent): void {
		if (menuOpen && menuContainer && !menuContainer.contains(e.target as Node)) {
			menuOpen = false;
		}
	}

	function handleSearchKeydown(e: KeyboardEvent): void {
		if (e.key === 'Escape' && uiState.searchQuery) {
			e.stopPropagation();
			uiState.searchQuery = '';
		}
	}
</script>

<svelte:window onclick={handleWindowClick} />

<section
	class="flex h-full min-h-0 w-full shrink-0 flex-col bg-canvas md:w-80 md:border-r md:border-border-subtle"
>
	<!-- Search & New -->
	<div class="space-y-2.5 border-b border-border-subtle bg-surface px-3 py-3 md:p-3">
		<div class="flex items-center gap-2">
			<button
				type="button"
				onclick={() => (uiState.mobileSidebarOpen = !uiState.mobileSidebarOpen)}
				aria-label="Abrir menú de navegación"
				aria-expanded={uiState.mobileSidebarOpen}
				class="zv-touch-target flex h-11 w-11 shrink-0 cursor-pointer items-center justify-center rounded-md border border-border-strong bg-surface-elevated text-text-secondary transition-colors hover:bg-surface-hover hover:text-text-primary active:bg-surface-hover md:hidden"
			>
				<Menu class="h-5 w-5" />
			</button>
			<div class="relative min-w-0 flex-1">
				<Search
					class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-text-muted md:left-2.5 md:h-3.5 md:w-3.5"
				/>
				<input
					bind:this={searchInput}
					type="search"
					bind:value={uiState.searchQuery}
					onkeydown={handleSearchKeydown}
					placeholder="Buscar…"
					aria-label="Buscar en la bóveda"
					class="h-11 w-full rounded-md border border-border-strong bg-canvas pl-9 pr-9 text-base text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none md:h-8 md:pl-8 md:pr-14 md:text-xs"
				/>
				{#if uiState.searchQuery}
					<button
						type="button"
						onclick={() => (uiState.searchQuery = '')}
						aria-label="Limpiar búsqueda"
						class="absolute right-1.5 top-1/2 flex h-8 w-8 -translate-y-1/2 cursor-pointer items-center justify-center rounded-[4px] text-text-muted hover:bg-surface-hover hover:text-text-primary md:h-5 md:w-5"
					>
						<X class="h-4 w-4 md:h-3 md:w-3" />
					</button>
				{:else}
					<kbd
						aria-hidden="true"
						class="pointer-events-none absolute right-2 top-1/2 hidden -translate-y-1/2 rounded-[3px] border border-border-subtle bg-surface-elevated px-1.5 py-0.5 font-mono text-[9px] text-text-muted md:inline-flex"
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
						class="zv-touch-target min-h-[44px] rounded-md px-3 text-sm md:min-h-0 md:px-2.5 md:text-xs"
					>
						<Plus class="h-4 w-4 md:h-3.5 md:w-3.5" />
						Nuevo
					</Button>

					{#if menuOpen}
						<div
							role="menu"
							class="absolute right-0 top-12 z-30 w-56 overflow-hidden rounded-lg border border-border-strong bg-surface-elevated p-1 md:top-10 md:w-52"
						>
							{#each createOptions as opt (opt.kind)}
								<button
									type="button"
									role="menuitem"
									onclick={() => handleCreate(opt.kind)}
									class="flex min-h-[44px] w-full cursor-pointer items-center gap-3 rounded-md px-3 py-2.5 text-left text-sm text-text-primary transition-colors hover:bg-surface-hover active:bg-surface-hover md:min-h-0 md:gap-2.5 md:px-2.5 md:py-2 md:text-xs"
								>
									<opt.icon class="h-4 w-4 shrink-0 md:h-3.5 md:w-3.5 {opt.iconClass}" />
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
				<h2 class="truncate text-xs font-semibold uppercase tracking-[0.08em] text-text-secondary md:text-[11px]">{heading}</h2>
				<span class="rounded-[4px] border border-border-subtle bg-canvas px-1.5 py-0.5 font-mono text-[10px] leading-none text-text-muted tabular-nums">{items.length}</span>
			</div>
			{#if isTrashView && vaultState.trashedCount > 0}
				<button
					type="button"
					onclick={onemptyTrash}
					class="zv-touch-target inline-flex min-h-[44px] shrink-0 cursor-pointer items-center gap-1.5 rounded-md border border-danger/30 bg-danger-soft px-3 py-1.5 text-xs font-medium text-danger transition-colors hover:bg-danger hover:text-white md:min-h-0 md:gap-1 md:px-2 md:py-0.5 md:text-[11px]"
				>
					<Trash2 class="h-3.5 w-3.5 md:h-3 md:w-3" />
					Vaciar papelera
				</button>
			{/if}
		</div>
	</div>

	<!-- List -->
	<div class="flex-1 overflow-y-auto overflow-x-hidden">
		{#if loading}
			<div class="divide-y divide-border-subtle">
				{#each [1, 2, 3, 4, 5, 6] as row (row)}
					<div class="flex min-h-[68px] items-center gap-3 px-3.5 py-3 md:min-h-[56px] md:px-3 md:py-2.5">
						<div class="h-10 w-10 shrink-0 animate-pulse rounded-md bg-surface md:h-9 md:w-9"></div>
						<div class="min-w-0 flex-1 space-y-2">
							<div class="h-3.5 w-2/3 animate-pulse rounded-[3px] bg-surface"></div>
							<div class="h-2.5 w-1/2 animate-pulse rounded-[3px] bg-surface"></div>
						</div>
					</div>
				{/each}
			</div>
		{:else if items.length === 0}
			<div class="flex h-full flex-col items-center justify-center px-6 text-center">
				<div
					class="mb-3 flex h-11 w-11 items-center justify-center rounded-lg border border-border-subtle bg-surface text-text-muted md:h-10 md:w-10"
				>
					{#if isTrashView}
						<Trash2 class="h-5 w-5 md:h-4 md:w-4" />
					{:else}
						<Search class="h-5 w-5 md:h-4 md:w-4" />
					{/if}
				</div>
				<p class="text-sm font-medium text-text-secondary md:text-xs">
					{#if uiState.searchQuery.trim()}
						Sin resultados para «{uiState.searchQuery.trim()}»
					{:else if isTrashView}
						La papelera está vacía
					{:else}
						No hay elementos aquí
					{/if}
				</p>
				<p class="mt-1 text-xs text-text-muted md:text-[11px]">
					{#if uiState.searchQuery.trim()}
						Prueba con otro término o limpia el filtro.
					{:else if !isTrashView}
						Crea un nuevo elemento con el botón «Nuevo» o Ctrl+N.
					{/if}
				</p>
			</div>
		{:else}
			<ul class="divide-y divide-border-subtle border-b border-border-subtle" role="listbox" aria-label="Elementos de la bóveda">
				{#each itemRows as { item, expiry, hasConflict } (item.id)}
					<li>
						<button
							type="button"
							role="option"
							aria-selected={selectedId === item.id}
							onclick={() => onselect(item.id)}
							class="flex min-h-[68px] w-full cursor-pointer items-center gap-3 border-l-2 px-3 py-3 text-left transition-colors md:min-h-[58px] md:gap-2.5 md:px-3 md:py-2.5 {selectedId === item.id
								? 'border-l-accent bg-surface-elevated'
								: 'border-l-transparent bg-canvas hover:bg-surface active:bg-surface-elevated'}"
						>
							<span class="inline-flex shrink-0 md:hidden">
								<SiteIcon
									kind={item.kind}
									title={item.title}
									url={item.primaryUrl}
									size="lg"
								/>
							</span>
							<span class="hidden shrink-0 md:inline-flex">
								<SiteIcon
									kind={item.kind}
									title={item.title}
									url={item.primaryUrl}
									size="md"
								/>
							</span>

							<div class="min-w-0 flex-1">
								<div class="flex items-center justify-between gap-2 md:gap-1.5">
									<p class="truncate text-[15px] font-semibold tracking-tight text-text-primary md:text-[13px] md:font-medium">
										{item.title || 'Sin título'}
									</p>
									<div class="flex shrink-0 items-center gap-1.5 md:gap-1">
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
												class="flex h-5 w-5 items-center justify-center rounded-[4px] border border-secure/30 bg-secure-soft text-secure md:h-4 md:w-4"
											>
												<Smartphone class="h-3 w-3 md:h-2.5 md:w-2.5" />
											</span>
										{/if}
										{#if item.favorite}
											<Star class="h-3.5 w-3.5 fill-accent text-accent md:h-3 md:w-3" />
										{/if}
									</div>
								</div>
								<div class="mt-1 flex items-center justify-between gap-2 md:mt-0.5">
									<p class="truncate font-mono text-[12px] text-text-secondary md:text-[11px] md:text-text-muted">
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

							<ChevronRight class="h-4 w-4 shrink-0 text-text-muted/70 md:hidden" aria-hidden="true" />
						</button>
					</li>
				{/each}
			</ul>
		{/if}
	</div>
</section>
