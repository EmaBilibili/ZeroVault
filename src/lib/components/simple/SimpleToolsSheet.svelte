<script lang="ts">
	import { tick } from 'svelte';
	import {
		Archive,
		Award,
		CalendarClock,
		ChevronLeft,
		ChevronRight,
		CreditCard,
		Dices,
		FileText,
		IdCard,
		RotateCcw,
		ShieldCheck,
		Terminal,
		Trash2,
		Upload,
		Wifi
	} from 'lucide-svelte';
	import AuditView from '$lib/components/audit/AuditView.svelte';
	import ExpiringView from '$lib/components/audit/ExpiringView.svelte';
	import { vaultState } from '$lib/state/vault.svelte';
	import type { VaultItemSummary } from '$lib/types';
	import { formatTimestamp, getInitials, itemKindLabel } from '$lib/utils/format';

	type ToolsSubView = 'menu' | 'audit' | 'expiring' | 'trash';

	interface Props {
		embedded?: boolean;
		trashedItems: VaultItemSummary[];
		onback: () => void;
		onopenGenerator: () => void;
		onopenImport: () => void;
		onopenBackup: () => void;
		onselectItem: (id: string) => void;
		onrestoreItem: (item: VaultItemSummary) => void | Promise<void>;
		ondeleteForever: (item: VaultItemSummary) => void;
		onemptyTrash: () => void;
	}

	let {
		embedded = false,
		trashedItems,
		onback,
		onopenGenerator,
		onopenImport,
		onopenBackup,
		onselectItem,
		onrestoreItem,
		ondeleteForever,
		onemptyTrash
	}: Props = $props();

	let subView = $state<ToolsSubView>('menu');
	let subNavDir = $state<'forward' | 'back' | 'fade'>('fade');
	let restoringId = $state<string | null>(null);
	let scrollEl = $state<HTMLDivElement | null>(null);

	const subAnimClass = $derived(
		subNavDir === 'forward'
			? 'zv-view-forward'
			: subNavDir === 'back'
				? 'zv-view-back'
				: 'zv-view-fade'
	);

	function openSubView(next: ToolsSubView): void {
		subNavDir = next === 'menu' ? 'back' : 'forward';
		subView = next;
	}

	const headerTitle = $derived.by(() => {
		switch (subView) {
			case 'audit':
				return 'Salud y auditoría';
			case 'expiring':
				return 'Próximos vencimientos';
			case 'trash':
				return 'Papelera';
			default:
				return 'Herramientas';
		}
	});

	const sortedTrash = $derived(
		[...trashedItems].sort((a, b) => (b.deletedAt ?? b.updatedAt) - (a.deletedAt ?? a.updatedAt))
	);

	export function handleBack(): boolean {
		if (subView !== 'menu') {
			openSubView('menu');
			return true;
		}
		return false;
	}

	$effect(() => {
		void subView;
		void tick().then(() => {
			if (scrollEl) {
				scrollEl.scrollTop = 0;
			}
		});
	});

	function handleHeaderBack(): void {
		if (subView !== 'menu') {
			openSubView('menu');
			return;
		}
		onback();
	}

	async function handleRestore(item: VaultItemSummary): Promise<void> {
		if (restoringId) return;
		restoringId = item.id;
		try {
			await onrestoreItem(item);
		} finally {
			if (restoringId === item.id) {
				restoringId = null;
			}
		}
	}

	function trashSubtitle(item: VaultItemSummary): string {
		const base = item.subtitle?.trim() || itemKindLabel(item.kind);
		if (item.deletedAt) {
			return `${base} · Borrado ${formatTimestamp(item.deletedAt)}`;
		}
		return base;
	}
</script>

<div
	class="flex min-h-0 flex-1 flex-col overflow-hidden bg-canvas text-text-primary {embedded
		? ''
		: 'zv-sheet-up'}"
>
	<header
		class="shrink-0 border-b border-border-subtle bg-canvas px-4 pb-3"
		style={embedded
			? 'padding-top: 14px;'
			: 'padding-top: max(14px, env(safe-area-inset-top, 0px));'}
	>
		<div class="mx-auto flex w-full max-w-2xl items-center justify-between gap-3">
			<button
				type="button"
				onclick={handleHeaderBack}
				class="zv-press flex min-h-[52px] shrink-0 cursor-pointer items-center gap-1.5 rounded-xl px-3 text-base font-semibold text-text-primary hover:bg-surface-hover"
			>
				<ChevronLeft class="h-6 w-6 shrink-0" />
				<span>{subView === 'menu' ? (embedded ? 'Cerrar' : 'Volver') : 'Herramientas'}</span>
			</button>

			<h1 class="min-w-0 flex-1 truncate text-right text-xl font-bold text-text-primary">
				{headerTitle}
			</h1>

			{#if subView === 'trash' && sortedTrash.length > 0}
				<button
					type="button"
					onclick={onemptyTrash}
					class="flex min-h-[46px] shrink-0 cursor-pointer items-center gap-1.5 rounded-xl border border-danger/40 bg-danger-soft px-3 text-sm font-semibold text-danger transition-colors hover:bg-danger hover:text-white"
				>
					<Trash2 class="h-4 w-4 shrink-0" />
					<span>Vaciar</span>
				</button>
			{/if}
		</div>
	</header>

	{#if subView === 'audit'}
		<div class="min-h-0 flex-1 overflow-hidden {subAnimClass}">
			<AuditView {onselectItem} />
		</div>
	{:else if subView === 'expiring'}
		<div class="min-h-0 flex-1 overflow-hidden {subAnimClass}">
			<ExpiringView {onselectItem} />
		</div>
	{:else}
		<div
			bind:this={scrollEl}
			class="min-h-0 flex-1 overflow-y-auto px-4 py-5"
			style={embedded
				? 'padding-bottom: 24px;'
				: 'padding-bottom: max(24px, env(safe-area-inset-bottom, 0px));'}
		>
			{#key subView}
			<div class="mx-auto flex w-full max-w-2xl flex-col gap-3 {subAnimClass}">
				{#if subView === 'menu'}
					<p class="px-1 text-base leading-relaxed text-text-secondary">
						Utilidades para cuidar tus contraseñas, traer datos de otra app o hacer copias seguras.
					</p>

					<button
						type="button"
						onclick={onopenGenerator}
						class="zv-press flex min-h-[78px] w-full cursor-pointer items-center gap-4 rounded-2xl border border-border-subtle bg-surface p-4 text-left shadow-xs hover:border-border-strong hover:bg-surface-hover"
					>
						<div class="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-accent-soft text-accent">
							<Dices class="h-6 w-6" />
						</div>
						<div class="min-w-0 flex-1">
							<p class="text-lg font-bold text-text-primary">Generador completo</p>
							<p class="mt-0.5 text-sm leading-snug text-text-secondary">
								Creá contraseñas largas o frases fáciles de recordar.
							</p>
						</div>
						<ChevronRight class="h-5 w-5 shrink-0 text-text-muted" />
					</button>

					<button
						type="button"
						onclick={() => openSubView('audit')}
						class="zv-press flex min-h-[78px] w-full cursor-pointer items-center gap-4 rounded-2xl border border-border-subtle bg-surface p-4 text-left shadow-xs hover:border-border-strong hover:bg-surface-hover"
					>
						<div class="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-secure-soft text-secure">
							<ShieldCheck class="h-6 w-6" />
						</div>
						<div class="min-w-0 flex-1">
							<p class="text-lg font-bold text-text-primary">Salud y auditoría</p>
							<p class="mt-0.5 text-sm leading-snug text-text-secondary">
								Detectá claves débiles, repetidas o filtradas.
							</p>
						</div>
						<ChevronRight class="h-5 w-5 shrink-0 text-text-muted" />
					</button>

					<button
						type="button"
						onclick={() => openSubView('expiring')}
						class="zv-press flex min-h-[78px] w-full cursor-pointer items-center gap-4 rounded-2xl border border-border-subtle bg-surface p-4 text-left shadow-xs hover:border-border-strong hover:bg-surface-hover"
					>
						<div class="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-warning-soft text-warning">
							<CalendarClock class="h-6 w-6" />
						</div>
						<div class="min-w-0 flex-1">
							<p class="text-lg font-bold text-text-primary">Próximos vencimientos</p>
							<p class="mt-0.5 text-sm leading-snug text-text-secondary">
								Tarjetas, licencias o claves próximas a vencer.
							</p>
						</div>
						{#if vaultState.expiringCount > 0}
							<span class="shrink-0 rounded-full bg-warning-soft px-2.5 py-1 text-xs font-bold text-warning tabular-nums">
								{vaultState.expiringCount}
							</span>
						{/if}
						<ChevronRight class="h-5 w-5 shrink-0 text-text-muted" />
					</button>

					<button
						type="button"
						onclick={onopenImport}
						class="zv-press flex min-h-[78px] w-full cursor-pointer items-center gap-4 rounded-2xl border border-border-subtle bg-surface p-4 text-left shadow-xs hover:border-border-strong hover:bg-surface-hover"
					>
						<div class="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-accent-soft text-accent">
							<Upload class="h-6 w-6" />
						</div>
						<div class="min-w-0 flex-1">
							<p class="text-lg font-bold text-text-primary">Importar contraseñas</p>
							<p class="mt-0.5 text-sm leading-snug text-text-secondary">
								Traé datos de 1Password (.1pux / CSV), Bitwarden o navegadores.
							</p>
						</div>
						<ChevronRight class="h-5 w-5 shrink-0 text-text-muted" />
					</button>

					<button
						type="button"
						onclick={onopenBackup}
						class="zv-press flex min-h-[78px] w-full cursor-pointer items-center gap-4 rounded-2xl border border-border-subtle bg-surface p-4 text-left shadow-xs hover:border-border-strong hover:bg-surface-hover"
					>
						<div class="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-accent-soft text-accent">
							<Archive class="h-6 w-6" />
						</div>
						<div class="min-w-0 flex-1">
							<p class="text-lg font-bold text-text-primary">Copia de seguridad cifrada</p>
							<p class="mt-0.5 text-sm leading-snug text-text-secondary">
								Guardá o restaurá un archivo protegido (.zvbak).
							</p>
						</div>
						<ChevronRight class="h-5 w-5 shrink-0 text-text-muted" />
					</button>

					<button
						type="button"
						onclick={() => openSubView('trash')}
						class="zv-press flex min-h-[78px] w-full cursor-pointer items-center gap-4 rounded-2xl border border-border-subtle bg-surface p-4 text-left shadow-xs hover:border-border-strong hover:bg-surface-hover"
					>
						<div class="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-danger-soft text-danger">
							<Trash2 class="h-6 w-6" />
						</div>
						<div class="min-w-0 flex-1">
							<p class="text-lg font-bold text-text-primary">Papelera</p>
							<p class="mt-0.5 text-sm leading-snug text-text-secondary">
								{sortedTrash.length === 0
									? 'No hay elementos borrados.'
									: `${sortedTrash.length} ${sortedTrash.length === 1 ? 'elemento guardado' : 'elementos guardados'} para recuperar.`}
							</p>
						</div>
						{#if sortedTrash.length > 0}
							<span class="shrink-0 rounded-full bg-danger-soft px-2.5 py-1 text-xs font-bold text-danger tabular-nums">
								{sortedTrash.length}
							</span>
						{/if}
						<ChevronRight class="h-5 w-5 shrink-0 text-text-muted" />
					</button>
				{:else if subView === 'trash'}
					{#if sortedTrash.length === 0}
						<div class="mt-8 rounded-2xl border border-border-subtle bg-surface px-6 py-10 text-center">
							<div class="mx-auto mb-3 flex h-14 w-14 items-center justify-center rounded-2xl bg-surface-hover text-text-muted">
								<Trash2 class="h-7 w-7" />
							</div>
							<p class="text-lg font-bold text-text-primary">La papelera está vacía</p>
							<p class="mt-2 text-base text-text-secondary">
								Cuando borres una contraseña, va a aparecer acá por si querés recuperarla.
							</p>
						</div>
					{:else}
						<ul class="flex flex-col gap-3">
							{#each sortedTrash as item (item.id)}
								<li class="rounded-2xl border border-border-subtle bg-surface p-4 shadow-xs">
									<div class="flex items-center gap-3.5">
										<div
											class="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-surface-hover text-lg font-bold text-text-secondary"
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
											<p class="truncate text-base font-bold text-text-primary">
												{item.title || 'Sin nombre'}
											</p>
											<p class="mt-0.5 truncate text-sm text-text-secondary">
												{trashSubtitle(item)}
											</p>
										</div>
									</div>

									<div class="mt-3 flex flex-wrap gap-2 border-t border-border-subtle pt-3">
										<button
											type="button"
											disabled={restoringId === item.id}
											onclick={() => void handleRestore(item)}
											class="flex min-h-[46px] flex-1 cursor-pointer items-center justify-center gap-2 rounded-xl border border-border-strong bg-surface-elevated px-4 text-sm font-semibold text-text-primary transition-colors hover:bg-surface-hover disabled:cursor-not-allowed disabled:opacity-60"
										>
											<RotateCcw class="h-4 w-4 shrink-0" />
											<span>{restoringId === item.id ? 'Restaurando...' : 'Restaurar'}</span>
										</button>
										<button
											type="button"
											onclick={() => ondeleteForever(item)}
											class="flex min-h-[46px] flex-1 cursor-pointer items-center justify-center gap-2 rounded-xl border border-danger/40 bg-danger-soft px-4 text-sm font-semibold text-danger transition-colors hover:bg-danger hover:text-white"
										>
											<Trash2 class="h-4 w-4 shrink-0" />
											<span>Borrar definitivo</span>
										</button>
									</div>
								</li>
							{/each}
						</ul>
					{/if}
				{/if}
			</div>
			{/key}
		</div>
	{/if}
</div>
