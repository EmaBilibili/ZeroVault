<script lang="ts">
	import { onMount } from 'svelte';
	import {
		ChevronRight,
		Clock,
		KeyRound,
		RefreshCw,
		Repeat,
		ShieldAlert,
		ShieldCheck,
		TriangleAlert
	} from 'lucide-svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import {
		isAppError,
		runBreachCheck,
		runPasswordAudit,
		updateSettings
	} from '$lib/ipc/client';
	import { settingsState } from '$lib/state/settings.svelte';
	import { toastState } from '$lib/state/toast.svelte';
	import { formatTimestamp } from '$lib/utils/format';
	import type { BreachCheckReport, PasswordAuditReport } from '$lib/types';

	let { onselectItem }: { onselectItem: (id: string) => void } = $props();

	type AuditTab = 'weak' | 'reused' | 'old' | 'breached';

	let report = $state<PasswordAuditReport | null>(null);
	let loading = $state(true);
	let error = $state<string | null>(null);
	let activeTab = $state<AuditTab>('weak');

	let breachReport = $state<BreachCheckReport | null>(null);
	let breachLoading = $state(false);
	let breachError = $state<string | null>(null);
	let enablingBreach = $state(false);

	let breachEnabled = $derived(Boolean(settingsState.current.breachCheckEnabled));

	const RADIUS = 42;
	const CIRCUMFERENCE = 2 * Math.PI * RADIUS;

	let score = $derived(report ? Math.max(0, Math.min(100, Math.round(report.score))) : 0);
	let dashOffset = $derived(CIRCUMFERENCE * (1 - score / 100));
	let scoreTone = $derived<'secure' | 'warning' | 'danger'>(
		score >= 80 ? 'secure' : score >= 50 ? 'warning' : 'danger'
	);
	let scoreColorClass = $derived(
		scoreTone === 'secure'
			? 'text-secure'
			: scoreTone === 'warning'
				? 'text-warning'
				: 'text-danger'
	);
	let scoreLabel = $derived(
		scoreTone === 'secure'
			? 'Saludable'
			: scoreTone === 'warning'
				? 'Mejorable'
				: 'Requiere atención'
	);
	let reusedItemsCount = $derived(
		report ? report.reused.reduce((acc, g) => acc + g.items.length, 0) : 0
	);

	async function runAudit(): Promise<void> {
		loading = true;
		error = null;
		try {
			const res = await runPasswordAudit();
			report = res;
			// Focus the first tab that has issues so user sees actionable items immediately
			if (res.weak.length > 0) activeTab = 'weak';
			else if (res.reused.length > 0) activeTab = 'reused';
			else if (res.old.length > 0) activeTab = 'old';
		} catch (err) {
			error = isAppError(err) ? err.message : 'No se pudo ejecutar la auditoría de contraseñas.';
		} finally {
			loading = false;
		}
	}

	async function handleEnableBreachCheck(): Promise<void> {
		enablingBreach = true;
		breachError = null;
		try {
			const updated = await updateSettings({ breachCheckEnabled: true });
			settingsState.apply(updated);
			toastState.push('Verificación de filtraciones activada', 'success');
		} catch (err) {
			breachError = isAppError(err)
				? err.message
				: 'No se pudo activar la verificación de filtraciones.';
			toastState.push(breachError, 'error');
		} finally {
			enablingBreach = false;
		}
	}

	async function handleRunBreachCheck(): Promise<void> {
		breachLoading = true;
		breachError = null;
		try {
			breachReport = await runBreachCheck();
		} catch (err) {
			breachError = isAppError(err)
				? err.message
				: 'No se pudo ejecutar la verificación de filtraciones.';
			toastState.push(breachError, 'error');
		} finally {
			breachLoading = false;
		}
	}

	function formatBreachTime(ts: number): string {
		const unixSecs = ts > 1_000_000_000_000 ? Math.floor(ts / 1000) : ts;
		return formatTimestamp(unixSecs);
	}

	onMount(() => {
		void runAudit();
	});
</script>

<div class="flex h-full flex-col overflow-y-auto bg-canvas p-4 sm:p-6">
	<div class="mx-auto w-full max-w-4xl space-y-5 sm:space-y-6">
		<!-- Header -->
		<div class="flex flex-wrap items-center justify-between gap-4">
			<div>
				<h1 class="text-xl font-semibold text-text-primary">Salud de contraseñas</h1>
				<p class="mt-1 text-sm text-text-secondary">
					Análisis 100% offline: detecta contraseñas débiles, reutilizadas y antiguas sin salir de tu PC.
				</p>
			</div>
			<Button variant="secondary" onclick={runAudit} loading={loading}>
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
				<Button variant="secondary" size="sm" onclick={runAudit} class="mt-3">
					Reintentar
				</Button>
			</div>
		{:else if loading && !report}
			<div class="flex flex-col items-center justify-center rounded-lg border border-border-subtle bg-surface p-10 text-center sm:p-12">
				<RefreshCw class="size-6 animate-spin text-accent" />
				<p class="mt-3 font-mono text-xs text-text-secondary">Analizando la bóveda localmente...</p>
			</div>
		{:else if report}
			<!-- Score & Summary Stats -->
			<div class="grid grid-cols-1 gap-4 rounded-lg border border-border-subtle bg-surface p-4 sm:p-5 md:grid-cols-[auto_1fr] md:items-center md:gap-8">
				<div class="flex flex-col items-center">
					<div class="relative flex size-28 items-center justify-center">
						<svg class="size-28 -rotate-90" viewBox="0 0 100 100" aria-hidden="true">
							<circle
								cx="50"
								cy="50"
								r={RADIUS}
								fill="none"
								stroke="currentColor"
								stroke-width="8"
								class="text-border-subtle"
							/>
							<circle
								cx="50"
								cy="50"
								r={RADIUS}
								fill="none"
								stroke="currentColor"
								stroke-width="8"
								stroke-linecap="round"
								stroke-dasharray={CIRCUMFERENCE}
								stroke-dashoffset={dashOffset}
								class="{scoreColorClass} transition-[stroke-dashoffset,color] duration-500 ease-out"
							/>
						</svg>
						<div class="absolute text-center">
							<span class="block font-mono text-2xl font-bold tabular-nums text-text-primary">{score}</span>
							<span class="block font-mono text-[10px] uppercase tracking-wider text-text-muted">/ 100</span>
						</div>
					</div>
					<span class="mt-2 font-mono text-[11px] font-medium uppercase tracking-wide {scoreColorClass}">{scoreLabel}</span>
				</div>

				<div class="grid grid-cols-2 gap-2.5 sm:grid-cols-5 sm:gap-3">
					<div class="rounded-lg border border-border-subtle bg-surface-elevated p-3">
						<p class="text-[11px] font-medium text-text-muted">Logins</p>
						<p class="mt-1 font-mono text-2xl font-semibold tabular-nums text-text-primary">
							{report.totalLogins}
						</p>
					</div>
					<button
						type="button"
						onclick={() => (activeTab = 'weak')}
						class="cursor-pointer rounded-lg border p-3 text-left transition-colors {activeTab === 'weak'
							? 'border-danger/50 bg-danger-soft'
							: 'border-border-subtle bg-surface-elevated hover:border-border-strong'}"
					>
						<p class="text-[11px] font-medium text-text-muted">Débiles</p>
						<p class="mt-1 font-mono text-2xl font-semibold tabular-nums {report.weak.length > 0 ? 'text-danger' : 'text-secure'}">
							{report.weak.length}
						</p>
					</button>
					<button
						type="button"
						onclick={() => (activeTab = 'reused')}
						class="cursor-pointer rounded-lg border p-3 text-left transition-colors {activeTab === 'reused'
							? 'border-warning/50 bg-warning-soft'
							: 'border-border-subtle bg-surface-elevated hover:border-border-strong'}"
					>
						<p class="truncate text-[11px] font-medium text-text-muted">Reutilizadas</p>
						<p class="mt-1 font-mono text-2xl font-semibold tabular-nums {reusedItemsCount > 0 ? 'text-warning' : 'text-secure'}">
							{reusedItemsCount}
						</p>
					</button>
					<button
						type="button"
						onclick={() => (activeTab = 'old')}
						class="cursor-pointer rounded-lg border p-3 text-left transition-colors {activeTab === 'old'
							? 'border-accent/50 bg-accent-soft'
							: 'border-border-subtle bg-surface-elevated hover:border-border-strong'}"
					>
						<p class="text-[11px] font-medium text-text-muted">Antiguas</p>
						<p class="mt-1 font-mono text-2xl font-semibold tabular-nums {report.old.length > 0 ? 'text-info' : 'text-secure'}">
							{report.old.length}
						</p>
					</button>
					<button
						type="button"
						onclick={() => (activeTab = 'breached')}
						class="col-span-2 cursor-pointer rounded-lg border p-3 text-left transition-colors sm:col-span-1 {activeTab === 'breached'
							? 'border-danger/50 bg-danger-soft'
							: 'border-border-subtle bg-surface-elevated hover:border-border-strong'}"
					>
						<p class="text-[11px] font-medium text-text-muted">Filtradas</p>
						<p class="mt-1 font-mono text-2xl font-semibold tabular-nums {!breachReport ? 'text-text-muted' : breachReport.breached.length > 0 ? 'text-danger' : 'text-secure'}">
							{breachReport ? breachReport.breached.length : '—'}
						</p>
					</button>
				</div>
			</div>

			{#if report.totalLogins === 0}
				<div class="flex flex-col items-center justify-center rounded-lg border border-border-subtle bg-surface p-8 text-center sm:p-10">
					<KeyRound class="size-8 text-text-muted" />
					<p class="mt-3 text-sm font-medium text-text-primary">No hay inicios de sesión para analizar</p>
					<p class="mt-1 text-xs text-text-secondary">
						Crea o importa algunos inicios de sesión para evaluar su fortaleza.
					</p>
				</div>
			{:else}
				<!-- Tabs -->
				<div class="space-y-4">
					<div class="flex gap-1.5 overflow-x-auto border-b border-border-subtle pb-px">
						<button
							type="button"
							onclick={() => (activeTab = 'weak')}
							class="inline-flex shrink-0 items-center gap-2 border-b-2 px-3 py-2 text-xs font-medium transition-colors {activeTab === 'weak'
								? 'border-danger text-text-primary'
								: 'border-transparent text-text-secondary hover:text-text-primary'}"
						>
							<TriangleAlert class="size-3.5 text-danger" />
							<span>Débiles</span>
							<span class="rounded-md border border-border-subtle bg-surface-elevated px-1.5 py-0.5 font-mono text-[10px] tabular-nums">
								{report.weak.length}
							</span>
						</button>
						<button
							type="button"
							onclick={() => (activeTab = 'reused')}
							class="inline-flex shrink-0 items-center gap-2 border-b-2 px-3 py-2 text-xs font-medium transition-colors {activeTab === 'reused'
								? 'border-warning text-text-primary'
								: 'border-transparent text-text-secondary hover:text-text-primary'}"
						>
							<Repeat class="size-3.5 text-warning" />
							<span>Reutilizadas</span>
							<span class="rounded-md border border-border-subtle bg-surface-elevated px-1.5 py-0.5 font-mono text-[10px] tabular-nums">
								{report.reused.length}
							</span>
						</button>
						<button
							type="button"
							onclick={() => (activeTab = 'old')}
							class="inline-flex shrink-0 items-center gap-2 border-b-2 px-3 py-2 text-xs font-medium transition-colors {activeTab === 'old'
								? 'border-info text-text-primary'
								: 'border-transparent text-text-secondary hover:text-text-primary'}"
						>
							<Clock class="size-3.5 text-info" />
							<span>Antiguas</span>
							<span class="rounded-md border border-border-subtle bg-surface-elevated px-1.5 py-0.5 font-mono text-[10px] tabular-nums">
								{report.old.length}
							</span>
						</button>
						<button
							type="button"
							onclick={() => (activeTab = 'breached')}
							class="inline-flex shrink-0 items-center gap-2 border-b-2 px-3 py-2 text-xs font-medium transition-colors {activeTab === 'breached'
								? 'border-danger text-text-primary'
								: 'border-transparent text-text-secondary hover:text-text-primary'}"
						>
							<ShieldAlert class="size-3.5 text-danger" />
							<span>Filtradas</span>
							{#if breachReport}
								<span class="rounded-md border border-border-subtle bg-surface-elevated px-1.5 py-0.5 font-mono text-[10px] tabular-nums">
									{breachReport.breached.length}
								</span>
							{/if}
						</button>
					</div>

					<!-- Tab Content -->
					{#if activeTab === 'weak'}
						{#if report.weak.length === 0}
							<div class="flex items-center gap-3 rounded-lg border border-secure/30 bg-secure-soft p-4 text-sm text-secure">
								<ShieldCheck class="size-5 shrink-0" />
								<span>No se detectaron contraseñas débiles.</span>
							</div>
						{:else}
							<ul class="divide-y divide-border-subtle overflow-hidden rounded-lg border border-border-subtle bg-surface">
								{#each report.weak as item (item.id)}
									<li>
										<button
											type="button"
											onclick={() => onselectItem(item.id)}
											class="flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition-colors hover:bg-surface-hover"
										>
											<div class="min-w-0">
												<p class="truncate text-sm font-medium text-text-primary">{item.title}</p>
												<p class="truncate text-xs text-text-muted">
													{item.username || 'Sin usuario'}
												</p>
											</div>
											<span class="inline-flex shrink-0 items-center gap-1 text-xs text-danger">
												Cambiar
												<ChevronRight class="size-4" />
											</span>
										</button>
									</li>
								{/each}
							</ul>
						{/if}
					{:else if activeTab === 'reused'}
						{#if report.reused.length === 0}
							<div class="flex items-center gap-3 rounded-lg border border-secure/30 bg-secure-soft p-4 text-sm text-secure">
								<ShieldCheck class="size-5 shrink-0" />
								<span>Cada inicio de sesión usa una contraseña única.</span>
							</div>
						{:else}
							<div class="space-y-3">
								{#each report.reused as group, idx (idx)}
									<div class="overflow-hidden rounded-lg border border-border-subtle bg-surface">
										<div class="flex items-center justify-between border-b border-border-subtle bg-surface-elevated px-4 py-2 text-xs">
											<span class="font-medium text-warning">
												Repetida en {group.count} sitios
											</span>
											<span class="font-mono text-[11px] tabular-nums text-text-muted">Grupo #{idx + 1}</span>
										</div>
										<ul class="divide-y divide-border-subtle">
											{#each group.items as item (item.id)}
												<li>
													<button
														type="button"
														onclick={() => onselectItem(item.id)}
														class="flex w-full items-center justify-between gap-3 px-4 py-2.5 text-left transition-colors hover:bg-surface-hover"
													>
														<div class="min-w-0">
															<p class="truncate text-sm font-medium text-text-primary">{item.title}</p>
															<p class="truncate text-xs text-text-muted">
																{item.username || 'Sin usuario'}
															</p>
														</div>
														<ChevronRight class="size-4 shrink-0 text-text-muted" />
													</button>
												</li>
											{/each}
										</ul>
									</div>
								{/each}
							</div>
						{/if}
					{:else if activeTab === 'old'}
						{#if report.old.length === 0}
							<div class="flex items-center gap-3 rounded-lg border border-secure/30 bg-secure-soft p-4 text-sm text-secure">
								<ShieldCheck class="size-5 shrink-0" />
								<span>No hay contraseñas con más de 365 días sin actualizarse.</span>
							</div>
						{:else}
							<ul class="divide-y divide-border-subtle overflow-hidden rounded-lg border border-border-subtle bg-surface">
								{#each report.old as item (item.id)}
									<li>
										<button
											type="button"
											onclick={() => onselectItem(item.id)}
											class="flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition-colors hover:bg-surface-hover"
										>
											<div class="min-w-0">
												<p class="truncate text-sm font-medium text-text-primary">{item.title}</p>
												<p class="truncate text-xs text-text-muted">
													{item.username || 'Sin usuario'}
												</p>
											</div>
											<span class="inline-flex shrink-0 items-center gap-1 text-xs text-info">
												Actualizar
												<ChevronRight class="size-4" />
											</span>
										</button>
									</li>
								{/each}
							</ul>
						{/if}
					{:else if activeTab === 'breached'}
						{#if !breachEnabled}
							<div class="space-y-4 rounded-lg border border-border-subtle bg-surface p-4 sm:p-6">
								<div class="flex items-start gap-3">
									<div class="flex size-10 shrink-0 items-center justify-center rounded-md border border-accent/35 bg-accent-soft text-accent">
										<ShieldCheck class="size-5" />
									</div>
									<div class="space-y-1">
										<h2 class="text-sm font-semibold text-text-primary">
											Verificación de filtraciones (opcional y privada)
										</h2>
										<p class="text-xs leading-relaxed text-text-secondary">
											Desactivado por defecto. Solo se envían los primeros 5 caracteres del hash SHA-1 — tu contraseña jamás sale de tu PC.
										</p>
									</div>
								</div>

								{#if breachError}
									<p class="rounded-lg border border-danger/40 bg-danger-soft px-3 py-2 text-xs text-danger">
										{breachError}
									</p>
								{/if}

								<div>
									<Button
										variant="primary"
										size="sm"
										loading={enablingBreach}
										onclick={handleEnableBreachCheck}
									>
										<ShieldCheck class="size-3.5" />
										Activar verificación de filtraciones
									</Button>
								</div>
							</div>
						{:else}
							<div class="space-y-4">
								<div class="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border-subtle bg-surface p-4">
									<div class="space-y-0.5">
										<p class="text-xs font-medium text-text-primary">
											Consulta por k-anonimato (SHA-1 de 5 caracteres)
										</p>
										<p class="text-[11px] text-text-secondary">
											{#if breachReport}
												Verificados {breachReport.checkedLogins} inicios de sesión · Última revisión: {formatBreachTime(breachReport.checkedAt)}
											{:else}
												Tu contraseña jamás sale de tu PC. Ejecuta una comprobación cuando lo necesites.
											{/if}
										</p>
									</div>
									<Button
										variant="primary"
										size="sm"
										loading={breachLoading}
										onclick={handleRunBreachCheck}
									>
										{#if !breachLoading}
											<ShieldAlert class="size-3.5" />
										{/if}
										Verificar filtraciones (k-anonimato)
									</Button>
								</div>

								{#if breachError}
									<div class="rounded-lg border border-danger/40 bg-danger-soft p-4 text-xs text-danger">
										<div class="flex items-center gap-2 font-medium">
											<ShieldAlert class="size-4 shrink-0" />
											<span>{breachError}</span>
										</div>
									</div>
								{/if}

								{#if breachReport}
									{#if breachReport.breached.length === 0}
										<div class="flex items-center gap-3 rounded-lg border border-secure/30 bg-secure-soft p-4 text-sm text-secure">
											<ShieldCheck class="size-5 shrink-0" />
											<span>
												Ninguna de las {breachReport.checkedLogins} contraseñas verificadas apareció en filtraciones conocidas.
											</span>
										</div>
									{:else}
										<div class="space-y-2">
											<p class="text-xs font-medium text-danger">
												Se encontraron {breachReport.breached.length}
												{breachReport.breached.length === 1 ? 'contraseña comprometida' : 'contraseñas comprometidas'}
												de {breachReport.checkedLogins} verificadas.
											</p>
											<ul class="divide-y divide-border-subtle overflow-hidden rounded-lg border border-border-subtle bg-surface">
												{#each breachReport.breached as item (item.id)}
													<li>
														<button
															type="button"
															onclick={() => onselectItem(item.id)}
															class="flex w-full flex-wrap items-center justify-between gap-2 px-4 py-3 text-left transition-colors hover:bg-surface-hover sm:flex-nowrap"
														>
															<div class="min-w-0 flex-1">
																<p class="truncate text-sm font-medium text-text-primary">{item.title}</p>
																<p class="truncate text-xs text-text-muted">
																	{item.username || 'Sin usuario'}
																</p>
															</div>
															<div class="flex shrink-0 items-center gap-2">
																<span class="rounded-md border border-danger/35 bg-danger-soft px-2 py-0.5 font-mono text-[10px] font-medium tabular-nums text-danger">
																	Vista {item.breachCount.toLocaleString('es-ES')}
																	{item.breachCount === 1 ? 'vez' : 'veces'}
																</span>
																<ChevronRight class="size-4 text-text-muted" />
															</div>
														</button>
													</li>
												{/each}
											</ul>
										</div>
									{/if}
								{:else if !breachLoading}
									<div class="flex flex-col items-center justify-center rounded-lg border border-dashed border-border-subtle bg-surface p-6 text-center sm:p-8">
										<ShieldAlert class="size-7 text-text-muted" />
										<p class="mt-2.5 text-sm font-medium text-text-primary">
											Aún no se ha ejecutado ninguna verificación
										</p>
										<p class="mt-1 text-xs text-text-secondary">
											Pulsa «Verificar filtraciones (k-anonimato)» para comprobar tus inicios de sesión.
										</p>
									</div>
								{/if}
							</div>
						{/if}
					{/if}
				</div>
			{/if}
		{/if}
	</div>
</div>
