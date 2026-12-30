<script lang="ts">
	import {
		ChevronRight,
		CreditCard,
		FileText,
		Plus,
		Search,
		Settings,
		X
	} from 'lucide-svelte';
	import type { VaultItemSummary } from '$lib/types';
	import { getInitials } from '$lib/utils/format';

	export type SimpleCategory = 'all' | 'login' | 'card' | 'note';

	interface Props {
		items: VaultItemSummary[];
		searchQuery: string;
		activeCategory: SimpleCategory;
		onsearchChange: (value: string) => void;
		oncategoryChange: (category: SimpleCategory) => void;
		onselectItem: (item: VaultItemSummary) => void;
		oncreateNew: () => void;
		onopenSettings: () => void;
	}

	let {
		items,
		searchQuery,
		activeCategory,
		onsearchChange,
		oncategoryChange,
		onselectItem,
		oncreateNew,
		onopenSettings
	}: Props = $props();

	const categories: { id: SimpleCategory; label: string }[] = [
		{ id: 'all', label: 'Todas' },
		{ id: 'login', label: 'Cuentas' },
		{ id: 'card', label: 'Tarjetas' },
		{ id: 'note', label: 'Notas' }
	];

	const activeItems = $derived(items.filter((item) => item.deletedAt === null));

	const filteredItems = $derived.by(() => {
		const q = searchQuery.trim().toLowerCase();
		return activeItems
			.filter((item) => {
				if (activeCategory !== 'all' && item.kind !== activeCategory) {
					return false;
				}
				if (!q) return true;
				const haystack = [item.title, item.subtitle ?? '', item.primaryUrl ?? '']
					.join(' ')
					.toLowerCase();
				return haystack.includes(q);
			})
			.sort((a, b) => a.title.localeCompare(b.title, 'es', { sensitivity: 'base' }));
	});

	let scrollEl = $state<HTMLDivElement | null>(null);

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
		return 'Guardado';
	}
</script>

<div class="flex min-h-0 flex-1 flex-col overflow-hidden bg-canvas text-text-primary">
	<header
		class="shrink-0 border-b border-border-subtle bg-canvas px-4 pb-3"
		style="padding-top: max(14px, env(safe-area-inset-top, 0px));"
	>
		<div class="mx-auto flex w-full max-w-2xl flex-col gap-3">
			<div class="flex items-center justify-between gap-3">
				<h1 class="min-w-0 flex-1 text-2xl font-bold tracking-tight text-text-primary">
					Mis contraseñas
				</h1>
				<button
					type="button"
					onclick={onopenSettings}
					class="flex min-h-[52px] shrink-0 cursor-pointer items-center gap-2 rounded-xl border border-border-strong bg-surface px-4 text-base font-semibold text-text-primary transition-colors hover:bg-surface-hover"
				>
					<Settings class="h-5 w-5 shrink-0" />
					<span>Ajustes</span>
				</button>
			</div>

			<div class="flex gap-2">
				<div class="relative min-w-0 flex-1">
					<Search
						class="pointer-events-none absolute top-1/2 left-4 h-5 w-5 -translate-y-1/2 text-text-muted"
						aria-hidden="true"
					/>
					<input
						type="search"
						value={searchQuery}
						oninput={(e) => onsearchChange((e.currentTarget as HTMLInputElement).value)}
						placeholder="Buscar banco, correo, Facebook..."
						aria-label="Buscar contraseñas"
						class="min-h-[52px] w-full rounded-xl border border-border-strong bg-surface py-2 pr-4 pl-12 text-base text-text-primary placeholder:text-text-muted focus:border-accent focus:ring-2 focus:ring-accent-soft focus:outline-none"
					/>
				</div>
				{#if searchQuery.trim().length > 0}
					<button
						type="button"
						onclick={() => onsearchChange('')}
						class="flex min-h-[52px] shrink-0 cursor-pointer items-center gap-1.5 rounded-xl border border-border-strong bg-surface px-4 text-base font-semibold text-text-primary transition-colors hover:bg-surface-hover"
					>
						<X class="h-5 w-5 shrink-0" />
						<span>Borrar</span>
					</button>
				{/if}
			</div>

			<div
				class="no-scrollbar flex gap-2 overflow-x-auto py-0.5"
				role="tablist"
				aria-label="Filtrar por tipo"
			>
				{#each categories as cat (cat.id)}
					<button
						type="button"
						role="tab"
						aria-selected={activeCategory === cat.id}
						onclick={() => oncategoryChange(cat.id)}
						class="flex min-h-[46px] min-w-fit flex-1 shrink-0 cursor-pointer items-center justify-center rounded-xl border px-3.5 text-[14px] font-semibold whitespace-nowrap transition-colors {activeCategory === cat.id
							? 'border-accent bg-accent text-accent-ink shadow-sm'
							: 'border-border-subtle bg-surface text-text-primary hover:bg-surface-hover'}"
					>
						{cat.label}
					</button>
				{/each}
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
						class="mt-5 inline-flex min-h-[56px] cursor-pointer items-center justify-center rounded-xl border border-border-strong bg-surface-elevated px-6 text-base font-semibold text-text-primary transition-colors hover:bg-surface-hover"
					>
						Ver todas
					</button>
				</div>
			{:else}
				<ul class="flex flex-col gap-3">
					{#each filteredItems as item (item.id)}
						<li>
							<button
								type="button"
								onclick={() => onselectItem(item)}
								class="flex min-h-[78px] w-full cursor-pointer items-center gap-4 rounded-2xl border border-border-subtle bg-surface p-4 text-left shadow-xs transition-colors hover:border-border-strong hover:bg-surface-hover active:scale-[0.99]"
							>
								<div
									class="flex h-14 w-14 shrink-0 items-center justify-center rounded-xl bg-accent-soft text-xl font-bold text-accent"
									aria-hidden="true"
								>
									{#if item.kind === 'card'}
										<CreditCard class="h-7 w-7" />
									{:else if item.kind === 'note'}
										<FileText class="h-7 w-7" />
									{:else}
										{getInitials(item.title)}
									{/if}
								</div>

								<div class="min-w-0 flex-1">
									<p class="truncate text-lg font-bold text-text-primary">
										{item.title || 'Sin nombre'}
									</p>
									<p class="mt-0.5 truncate text-base text-text-secondary">
										{friendlySubtitle(item)}
									</p>
								</div>

								<ChevronRight class="h-6 w-6 shrink-0 text-text-muted" aria-hidden="true" />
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
		<div class="mx-auto w-full max-w-2xl">
			<button
				type="button"
				onclick={oncreateNew}
				class="flex min-h-[60px] w-full cursor-pointer items-center justify-center gap-2.5 rounded-xl bg-accent px-6 text-lg font-bold text-accent-ink shadow-md transition-colors hover:bg-accent-hover active:scale-[0.99]"
			>
				<Plus class="h-6 w-6 shrink-0" />
				<span>Guardar una nueva</span>
			</button>
		</div>
	</div>
</div>
