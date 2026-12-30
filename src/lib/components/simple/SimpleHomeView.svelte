<script lang="ts">
	import {
		Award,
		ChevronLeft,
		ChevronRight,
		CreditCard,
		FileText,
		IdCard,
		Plus,
		Search,
		Settings,
		Star,
		Terminal,
		Wifi,
		Wrench,
		X
	} from 'lucide-svelte';
	import { advancedMode } from '$lib/state/appMode';
	import type { ItemKind, VaultItemSummary } from '$lib/types';
	import { getInitials } from '$lib/utils/format';

	export type SimpleCategory =
		| 'all'
		| 'login'
		| 'card'
		| 'note'
		| 'favorites'
		| 'wifi'
		| 'license'
		| 'sshKey'
		| 'identity';

	interface Props {
		items: VaultItemSummary[];
		searchQuery: string;
		activeCategory: SimpleCategory;
		selectedItemId?: string | null;
		onsearchChange: (value: string) => void;
		oncategoryChange: (category: SimpleCategory) => void;
		onselectItem: (item: VaultItemSummary) => void;
		oncreateNew: () => void;
		oncreateAdvanced?: (kind?: ItemKind) => void;
		onopenSettings: () => void;
		onopenTools?: () => void;
	}

	let {
		items,
		searchQuery,
		activeCategory,
		selectedItemId = null,
		onsearchChange,
		oncategoryChange,
		onselectItem,
		oncreateNew,
		oncreateAdvanced,
		onopenSettings,
		onopenTools
	}: Props = $props();

	const basicCategories: { id: SimpleCategory; label: string }[] = [
		{ id: 'all', label: 'Todas' },
		{ id: 'login', label: 'Cuentas' },
		{ id: 'card', label: 'Tarjetas' },
		{ id: 'note', label: 'Notas' }
	];

	const advancedCategories: { id: SimpleCategory; label: string }[] = [
		{ id: 'favorites', label: 'Favoritos' },
		{ id: 'wifi', label: 'Wi-Fi' },
		{ id: 'license', label: 'Licencias' },
		{ id: 'sshKey', label: 'SSH' },
		{ id: 'identity', label: 'Identidades' }
	];

	const categories = $derived(
		advancedMode.enabled ? [...basicCategories, ...advancedCategories] : basicCategories
	);

	const activeItems = $derived(items.filter((item) => item.deletedAt === null));

	const filteredItems = $derived.by(() => {
		const q = searchQuery.trim().toLowerCase();
		return activeItems
			.filter((item) => {
				if (activeCategory === 'favorites') {
					if (!item.favorite) return false;
				} else if (activeCategory !== 'all' && item.kind !== activeCategory) {
					return false;
				}
				if (!q) return true;
				const parts = [item.title, item.subtitle ?? '', item.primaryUrl ?? ''];
				if (advancedMode.enabled && item.tags.length > 0) {
					parts.push(...item.tags);
				}
				return parts.join(' ').toLowerCase().includes(q);
			})
			.sort((a, b) => a.title.localeCompare(b.title, 'es', { sensitivity: 'base' }));
	});

	let scrollEl = $state<HTMLDivElement | null>(null);
	let searchInputEl = $state<HTMLInputElement | null>(null);
	let tabsEl = $state<HTMLDivElement | null>(null);
	let canScrollTabsLeft = $state(false);
	let canScrollTabsRight = $state(false);

	function updateTabsScrollState(): void {
		const el = tabsEl;
		if (!el) {
			canScrollTabsLeft = false;
			canScrollTabsRight = false;
			return;
		}
		canScrollTabsLeft = el.scrollLeft > 4;
		canScrollTabsRight = el.scrollLeft + el.clientWidth < el.scrollWidth - 4;
	}

	function scrollTabsBy(delta: number): void {
		tabsEl?.scrollBy({ left: delta, behavior: 'smooth' });
	}

	function handleTabsWheel(e: WheelEvent): void {
		const el = tabsEl;
		if (!el || el.scrollWidth <= el.clientWidth) return;
		if (Math.abs(e.deltaY) > Math.abs(e.deltaX)) {
			e.preventDefault();
			el.scrollLeft += e.deltaY;
			updateTabsScrollState();
		}
	}

	export function focusSearch(): void {
		searchInputEl?.focus();
	}

	$effect(() => {
		void categories.length;
		const el = tabsEl;
		if (!el) return;
		updateTabsScrollState();
		const frame = requestAnimationFrame(updateTabsScrollState);
		const ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(updateTabsScrollState) : null;
		ro?.observe(el);
		return () => {
			cancelAnimationFrame(frame);
			ro?.disconnect();
		};
	});

	$effect(() => {
		void activeCategory;
		if (scrollEl) {
			scrollEl.scrollTop = 0;
		}
	});

	function friendlySubtitle(item: VaultItemSummary): string {
		if (item.subtitle && item.subtitle.trim()) {
			return item.subtitle.trim();
		}
		if (item.kind === 'login') return 'Cuenta';
		if (item.kind === 'card') return 'Tarjeta';
		if (item.kind === 'note') return 'Nota';
		if (item.kind === 'wifi') return 'Wi-Fi';
		if (item.kind === 'license') return 'Licencia';
		if (item.kind === 'sshKey') return 'Clave SSH';
		if (item.kind === 'identity') return 'Identidad';
		return 'Guardado';
	}

	function preferredAdvancedKind(): ItemKind {
		if (
			activeCategory === 'wifi' ||
			activeCategory === 'license' ||
			activeCategory === 'sshKey' ||
			activeCategory === 'identity' ||
			activeCategory === 'card' ||
			activeCategory === 'note' ||
			activeCategory === 'login'
		) {
			return activeCategory;
		}
		return 'login';
	}
</script>

<div class="flex min-h-0 flex-1 flex-col overflow-hidden bg-canvas text-text-primary">
	<header
		class="shrink-0 border-b border-border-subtle bg-canvas px-4 pb-3"
		style="padding-top: max(14px, env(safe-area-inset-top, 0px));"
	>
		<div class="mx-auto flex w-full max-w-2xl flex-col gap-3">
			<div class="flex items-center justify-between gap-2">
				<h1 class="min-w-0 flex-1 truncate text-xl font-bold tracking-tight text-text-primary sm:text-2xl lg:text-xl">
					Mis contraseñas
				</h1>
				<div class="flex shrink-0 items-center gap-2">
					{#if advancedMode.enabled && onopenTools}
						<button
							type="button"
							onclick={onopenTools}
							aria-label="Herramientas"
							title="Herramientas"
							class="flex min-h-[48px] shrink-0 cursor-pointer items-center justify-center gap-2 rounded-xl border border-border-strong bg-surface px-3 text-sm font-semibold text-text-primary transition-colors hover:bg-surface-hover"
						>
							<Wrench class="h-5 w-5 shrink-0" />
							<span class="hidden min-[460px]:inline lg:hidden">Herramientas</span>
						</button>
					{/if}
					<button
						type="button"
						onclick={onopenSettings}
						aria-label="Ajustes"
						title="Ajustes"
						class="flex min-h-[48px] shrink-0 cursor-pointer items-center justify-center gap-2 rounded-xl border border-border-strong bg-surface px-3.5 text-base font-semibold text-text-primary transition-colors hover:bg-surface-hover"
					>
						<Settings class="h-5 w-5 shrink-0" />
						<span class={advancedMode.enabled ? 'hidden min-[460px]:inline lg:hidden' : ''}>
							Ajustes
						</span>
					</button>
				</div>
			</div>

			<div class="flex gap-2">
				<div class="relative min-w-0 flex-1">
					<Search
						class="pointer-events-none absolute top-1/2 left-4 h-5 w-5 -translate-y-1/2 text-text-muted"
						aria-hidden="true"
					/>
					<input
						bind:this={searchInputEl}
						type="search"
						value={searchQuery}
						oninput={(e) => onsearchChange((e.currentTarget as HTMLInputElement).value)}
						placeholder="Buscar banco, correo, Facebook..."
						aria-label="Buscar contraseñas"
						class="min-h-[50px] w-full rounded-xl border border-border-strong bg-surface py-2 pr-4 pl-12 text-base text-text-primary placeholder:text-text-muted focus:border-accent focus:ring-2 focus:ring-accent-soft focus:outline-none"
					/>
				</div>
				{#if searchQuery.trim().length > 0}
					<button
						type="button"
						onclick={() => onsearchChange('')}
						class="flex min-h-[50px] shrink-0 cursor-pointer items-center gap-1.5 rounded-xl border border-border-strong bg-surface px-3.5 text-base font-semibold text-text-primary transition-colors hover:bg-surface-hover"
					>
						<X class="h-5 w-5 shrink-0" />
						<span class="hidden sm:inline lg:hidden">Borrar</span>
					</button>
				{/if}
			</div>

			<div class="relative flex items-center">
				{#if canScrollTabsLeft}
					<div
						class="pointer-events-none absolute inset-y-0 left-0 z-10 flex items-center bg-gradient-to-r from-canvas via-canvas/90 to-transparent pr-3"
					>
						<button
							type="button"
							onclick={() => scrollTabsBy(-180)}
							aria-label="Ver categorías anteriores"
							class="pointer-events-auto flex h-9 w-9 cursor-pointer items-center justify-center rounded-lg border border-border-strong bg-surface text-text-primary shadow-sm transition-colors hover:bg-surface-hover"
						>
							<ChevronLeft class="h-4 w-4" />
						</button>
					</div>
				{/if}

				<div
					bind:this={tabsEl}
					onscroll={updateTabsScrollState}
					onwheel={handleTabsWheel}
					class="no-scrollbar flex w-full gap-2 overflow-x-auto py-0.5"
					role="tablist"
					aria-label="Filtrar por tipo"
				>
					{#each categories as cat (cat.id)}
						<button
							type="button"
							role="tab"
							aria-selected={activeCategory === cat.id}
							onclick={(e) => {
								oncategoryChange(cat.id);
								(e.currentTarget as HTMLButtonElement).scrollIntoView({
									behavior: 'smooth',
									inline: 'nearest',
									block: 'nearest'
								});
							}}
							class="flex min-h-[44px] min-w-fit shrink-0 cursor-pointer items-center justify-center rounded-xl border px-3.5 text-[14px] font-semibold whitespace-nowrap transition-colors {advancedMode.enabled
								? ''
								: 'flex-1'} {activeCategory === cat.id
								? 'border-accent bg-accent text-accent-ink shadow-sm'
								: 'border-border-subtle bg-surface text-text-primary hover:bg-surface-hover'}"
						>
							{cat.label}
						</button>
					{/each}
				</div>

				{#if canScrollTabsRight}
					<div
						class="pointer-events-none absolute inset-y-0 right-0 z-10 flex items-center bg-gradient-to-l from-canvas via-canvas/90 to-transparent pl-3"
					>
						<button
							type="button"
							onclick={() => scrollTabsBy(180)}
							aria-label="Ver más categorías"
							class="pointer-events-auto flex h-9 w-9 cursor-pointer items-center justify-center rounded-lg border border-border-strong bg-surface text-text-primary shadow-sm transition-colors hover:bg-surface-hover"
						>
							<ChevronRight class="h-4 w-4" />
						</button>
					</div>
				{/if}
			</div>
		</div>
	</header>

	<div bind:this={scrollEl} class="min-h-0 flex-1 overflow-y-auto px-4 py-4">
		<div class="mx-auto w-full max-w-2xl">
			{#if activeItems.length === 0}
				<div
					class="mt-8 rounded-2xl border border-border-subtle bg-surface px-6 py-10 text-center"
				>
					<p class="text-lg leading-relaxed font-medium text-text-primary">
						Todavía no guardaste ninguna contraseña.
					</p>
					<p class="mt-2 text-base leading-relaxed text-text-secondary">
						Tocá el botón de abajo para agregar la primera.
					</p>
				</div>
			{:else if filteredItems.length === 0}
				<div
					class="mt-8 rounded-2xl border border-border-subtle bg-surface px-6 py-10 text-center"
				>
					<p class="text-lg font-medium text-text-primary">No encontramos nada con esa búsqueda.</p>
					<p class="mt-2 text-base text-text-secondary">
						Probá con otra palabra o tocá «Todas».
					</p>
					<button
						type="button"
						onclick={() => {
							onsearchChange('');
							oncategoryChange('all');
						}}
						class="mt-5 inline-flex min-h-[52px] cursor-pointer items-center justify-center rounded-xl border border-border-strong bg-surface-elevated px-6 text-base font-semibold text-text-primary transition-colors hover:bg-surface-hover"
					>
						Ver todas
					</button>
				</div>
			{:else}
				<ul class="flex flex-col gap-2.5">
					{#each filteredItems as item (item.id)}
						<li>
							<button
								type="button"
								aria-current={selectedItemId === item.id ? 'true' : undefined}
								onclick={() => onselectItem(item)}
								class="flex min-h-[74px] w-full cursor-pointer items-center gap-3.5 rounded-2xl border p-3.5 text-left transition-colors active:scale-[0.99] {selectedItemId === item.id
									? 'border-accent bg-accent-soft/60 shadow-xs'
									: 'border-border-subtle bg-surface shadow-xs hover:border-border-strong hover:bg-surface-hover'}"
							>
								<div
									class="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-accent-soft text-lg font-bold text-accent"
									aria-hidden="true"
								>
									{#if item.kind === 'card'}
										<CreditCard class="h-6 w-6" />
									{:else if item.kind === 'note'}
										<FileText class="h-6 w-6" />
									{:else if item.kind === 'wifi'}
										<Wifi class="h-6 w-6" />
									{:else if item.kind === 'license'}
										<Award class="h-6 w-6" />
									{:else if item.kind === 'sshKey'}
										<Terminal class="h-6 w-6" />
									{:else if item.kind === 'identity'}
										<IdCard class="h-6 w-6" />
									{:else}
										{getInitials(item.title)}
									{/if}
								</div>

								<div class="min-w-0 flex-1">
									<div class="flex items-center gap-1.5">
										<p class="truncate text-[17px] font-bold text-text-primary">
											{item.title || 'Sin nombre'}
										</p>
										{#if advancedMode.enabled && item.favorite}
											<Star class="h-4 w-4 shrink-0 fill-warning text-warning" aria-label="Favorito" />
										{/if}
									</div>
									<p class="mt-0.5 truncate text-[15px] text-text-secondary">
										{friendlySubtitle(item)}
									</p>
								</div>

								<ChevronRight class="h-5 w-5 shrink-0 text-text-muted" aria-hidden="true" />
							</button>
						</li>
					{/each}
				</ul>
			{/if}
		</div>
	</div>

	<div
		class="shrink-0 border-t border-border-subtle bg-canvas px-4 pt-3"
		style="padding-bottom: max(14px, env(safe-area-inset-bottom, 0px));"
	>
		<div class="mx-auto flex w-full max-w-2xl flex-col gap-1.5">
			<button
				type="button"
				onclick={oncreateNew}
				class="flex min-h-[56px] w-full cursor-pointer items-center justify-center gap-2.5 rounded-xl bg-accent px-6 text-lg font-bold text-accent-ink shadow-md transition-colors hover:bg-accent-hover active:scale-[0.99]"
			>
				<Plus class="h-6 w-6 shrink-0" />
				<span>Guardar una nueva</span>
			</button>
			{#if advancedMode.enabled && oncreateAdvanced}
				<button
					type="button"
					onclick={() => oncreateAdvanced(preferredAdvancedKind())}
					class="cursor-pointer rounded-lg py-1.5 text-center text-[13px] font-medium text-text-secondary transition-colors hover:bg-surface-hover hover:text-accent"
				>
					Otro tipo o edición completa (2FA, Wi-Fi, SSH…)
				</button>
			{/if}
		</div>
	</div>
</div>
