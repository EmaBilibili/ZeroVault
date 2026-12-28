<script lang="ts">
	import { onMount } from 'svelte';
	import {
		CalendarClock,
		ChevronRight,
		Clock,
		RefreshCw,
		ShieldAlert,
		ShieldCheck,
		TriangleAlert
	} from 'lucide-svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import SiteIcon from '$lib/components/ui/SiteIcon.svelte';
	import { getExpiringItems, isAppError } from '$lib/ipc/client';
	import type { ExpiringItem } from '$lib/types';
	import { getErrorMessage, itemKindLabel } from '$lib/utils/format';

	let { onselectItem }: { onselectItem: (id: string) => void } = $props();

	const WARNING_DAYS = 30;

	let items = $state<ExpiringItem[]>([]);
	let loading = $state(true);
	let error = $state<string | null>(null);
	let activeFilter = $state<'all' | 'expired' | 'expiringSoon'>('all');

	let expiredItems = $derived(
		items
			.filter((item) => item.status === 'expired' || item.daysRemaining <= 0)
			.sort((a, b) => a.daysRemaining - b.daysRemaining)
	);
	let soonItems = $derived(
		items
			.filter((item) => item.status === 'expiringSoon' && item.daysRemaining > 0)
			.sort((a, b) => a.daysRemaining - b.daysRemaining)
	);
	let visibleItems = $derived(
		activeFilter === 'expired'
			? expiredItems
			: activeFilter === 'expiringSoon'
				? soonItems
				: [...expiredItems, ...soonItems]
	);

	function formatExpiryDate(raw: string): string {
		const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(raw.trim());
		if (!match) return raw;
		const year = Number(match[1]);
		const month = Number(match[2]);
		const day = Number(match[3]);
		const parsed = new Date(year, month - 1, day);
		if (
			parsed.getFullYear() !== year ||
			parsed.getMonth() !== month - 1 ||
			parsed.getDate() !== day
		) {
			return raw;
		}
		return parsed.toLocaleDateString('es', { dateStyle: 'medium' });
	}

	function formatCountdownLabel(item: ExpiringItem): string {
		const days = item.daysRemaining;
		if (days < 0) {
			const ago = Math.abs(days);
			return ago === 1 ? 'Venció hace 1 día' : `Venció hace ${ago} días`;
		}
		if (days === 0) return 'Vence hoy';
		if (days === 1) return 'Vence mañana';
		return `Vence en ${days} días`;
	}

	function isExpiredItem(item: ExpiringItem): boolean {
		return item.status === 'expired' || item.daysRemaining <= 0;
	}

	function toggleFilter(target: 'expired' | 'expiringSoon'): void {
		activeFilter = activeFilter === target ? 'all' : target;
	}

	async function loadExpiring(): Promise<void> {
		loading = true;
		error = null;
		try {
			items = await getExpiringItems(WARNING_DAYS);
		} catch (err) {
			error = isAppError(err)
				? err.message
				: getErrorMessage(err, 'No se pudieron consultar los vencimientos.');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		void loadExpiring();
	});
</script>

<div class="flex h-full flex-col overflow-y-auto bg-canvas p-4 sm:p-6">
	<div class="mx-auto w-full max-w-4xl space-y-5 sm:space-y-6">
		<!-- Header -->
		<div class="flex flex-wrap items-center justify-between gap-4">
			<div>
				<h1 class="text-xl font-semibold text-text-primary">Próximos vencimientos</h1>
				<p class="mt-1 text-sm text-text-secondary">
					Recordatorios 100% locales de tarjetas, licencias y credenciales que vencen en los
					próximos {WARNING_DAYS} días.
				</p>
			</div>
			<Button variant="secondary" onclick={loadExpiring} loading={loading}>
				<RefreshCw class="size-4" />
				Re-analizar
			</Button>
		</div>

		{#if error}
			<div class="rounded-lg border border-danger/40 bg-danger-soft p-4 text-sm text-danger sm:p-5">
				<div class="flex items-center gap-2 font-medium">
					<ShieldAlert class="size-4 shrink-0" />
					<span>{error}</span>
				</div>
				<Button variant="secondary" size="sm" onclick={loadExpiring} class="mt-3">
					Reintentar
				</Button>
			</div>
		{:else if loading && items.length === 0}
			<div
				class="flex flex-col items-center justify-center rounded-lg border border-border-subtle bg-surface p-10 text-center sm:p-12"
			>
				<RefreshCw class="size-6 animate-spin text-accent" />
				<p class="mt-3 font-mono text-xs text-text-secondary">Revisando fechas de vencimiento…</p>
			</div>
		{:else}
			<!-- Summary cards -->
			<div class="grid grid-cols-1 gap-3 sm:grid-cols-2 sm:gap-4">
				<button
					type="button"
					onclick={() => toggleFilter('expired')}
					class="flex cursor-pointer items-center justify-between rounded-lg border p-4 text-left transition-colors sm:p-5 {activeFilter ===
					'expired'
						? 'border-danger/50 bg-danger-soft'
						: 'border-border-subtle bg-surface hover:border-border-strong'}"
				>
					<div>
						<p class="text-xs font-medium text-text-muted">Vencidos</p>
						<p
							class="mt-1 font-mono text-3xl font-bold tabular-nums {expiredItems.length > 0
								? 'text-danger'
								: 'text-secure'}"
						>
							{expiredItems.length}
						</p>
						<p class="mt-1 text-[11px] text-text-secondary">
							{expiredItems.length > 0
								? 'Requieren renovación inmediata'
								: 'Sin elementos vencidos'}
						</p>
					</div>
					<div
						class="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border sm:h-11 sm:w-11 {expiredItems.length >
						0
							? 'border-danger/30 bg-danger-soft text-danger'
							: 'border-secure/30 bg-secure-soft text-secure'}"
					>
						{#if expiredItems.length > 0}
							<TriangleAlert class="size-5" />
						{:else}
							<ShieldCheck class="size-5" />
						{/if}
					</div>
				</button>

				<button
					type="button"
					onclick={() => toggleFilter('expiringSoon')}
					class="flex cursor-pointer items-center justify-between rounded-lg border p-4 text-left transition-colors sm:p-5 {activeFilter ===
					'expiringSoon'
						? 'border-warning/50 bg-warning-soft'
						: 'border-border-subtle bg-surface hover:border-border-strong'}"
				>
					<div>
						<p class="text-xs font-medium text-text-muted">Por vencer en {WARNING_DAYS} días</p>
						<p
							class="mt-1 font-mono text-3xl font-bold tabular-nums {soonItems.length > 0
								? 'text-warning'
								: 'text-secure'}"
						>
							{soonItems.length}
						</p>
						<p class="mt-1 text-[11px] text-text-secondary">
							{soonItems.length > 0
								? 'Conviene renovarlos antes del límite'
								: 'Nada por vencer pronto'}
						</p>
					</div>
					<div
						class="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border sm:h-11 sm:w-11 {soonItems.length >
						0
							? 'border-warning/30 bg-warning-soft text-warning'
							: 'border-secure/30 bg-secure-soft text-secure'}"
					>
						{#if soonItems.length > 0}
							<Clock class="size-5" />
						{:else}
							<CalendarClock class="size-5" />
						{/if}
					</div>
				</button>
			</div>

			{#if items.length === 0}
				<div
					class="flex flex-col items-center justify-center rounded-lg border border-border-subtle bg-surface px-4 py-12 text-center sm:px-6 sm:py-14"
				>
					<div
						class="flex h-12 w-12 items-center justify-center rounded-lg border border-secure/30 bg-secure-soft text-secure"
					>
						<ShieldCheck class="size-6" />
					</div>
					<p class="mt-4 text-sm font-medium text-text-primary">
						No hay elementos próximos a vencer
					</p>
					<p class="mt-1 max-w-md text-xs text-text-secondary">
						Asigna una fecha de vencimiento a tus tarjetas, licencias o credenciales para recibir
						avisos locales antes de que caduquen.
					</p>
				</div>
			{:else}
				<div class="space-y-3">
					{#if activeFilter !== 'all'}
						<div class="flex items-center justify-between text-xs text-text-secondary">
							<span>
								Mostrando:
								<strong class="font-medium text-text-primary">
									{activeFilter === 'expired' ? 'Vencidos' : `Por vencer en ${WARNING_DAYS} días`}
								</strong>
							</span>
							<button
								type="button"
								onclick={() => (activeFilter = 'all')}
								class="cursor-pointer text-accent hover:underline"
							>
								Ver todos ({items.length})
							</button>
						</div>
					{/if}

					{#if visibleItems.length === 0}
						<div
							class="flex items-center gap-3 rounded-lg border border-secure/30 bg-secure-soft p-4 text-sm text-secure"
						>
							<ShieldCheck class="size-5 shrink-0" />
							<span>
								{activeFilter === 'expired'
									? 'No hay elementos vencidos en este momento.'
									: `No hay elementos por vencer en los próximos ${WARNING_DAYS} días.`}
							</span>
						</div>
					{:else}
						<ul
							class="divide-y divide-border-subtle overflow-hidden rounded-lg border border-border-subtle bg-surface"
						>
							{#each visibleItems as item (item.id)}
								<li>
									<button
										type="button"
										onclick={() => onselectItem(item.id)}
										class="flex w-full cursor-pointer flex-wrap items-center justify-between gap-2 px-4 py-3 text-left transition-colors hover:bg-surface-hover sm:flex-nowrap"
									>
										<div class="flex min-w-0 flex-1 items-center gap-3">
											<SiteIcon kind={item.kind} title={item.title} size="md" />
											<div class="min-w-0">
												<p class="truncate text-sm font-medium text-text-primary">{item.title}</p>
												<p class="mt-0.5 truncate text-xs text-text-muted">
													{itemKindLabel(item.kind)} · <span class="font-mono tabular-nums">{formatExpiryDate(item.expiresAt)}</span>
												</p>
											</div>
										</div>
										<div class="flex shrink-0 items-center gap-2">
											<span
												class="inline-flex items-center rounded-md border px-2 py-0.5 font-mono text-[10px] font-medium tabular-nums {isExpiredItem(
													item
												)
													? 'border-danger/35 bg-danger-soft text-danger'
													: 'border-warning/35 bg-warning-soft text-warning'}"
											>
												{formatCountdownLabel(item)}
											</span>
											<ChevronRight class="size-4 text-text-muted" />
										</div>
									</button>
								</li>
							{/each}
						</ul>
					{/if}
				</div>
			{/if}
		{/if}
	</div>
</div>
