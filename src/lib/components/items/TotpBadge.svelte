<script lang="ts">
	import { onDestroy } from 'svelte';
	import { Check, Copy, AlertCircle, RefreshCw } from 'lucide-svelte';
	import { copySecret, getTotpCode, isAppError } from '$lib/ipc/client';
	import { settingsState } from '$lib/state/settings.svelte';
	import { toastState } from '$lib/state/toast.svelte';
	import { formatTotpCode } from '$lib/utils/format';
	import type { TotpCode } from '$lib/types';

	let { itemId }: { itemId: string } = $props();

	let totp = $state<TotpCode | null>(null);
	let remaining = $state(30);
	let loading = $state(false);
	let error = $state<string | null>(null);
	let copied = $state(false);

	let timer: ReturnType<typeof setInterval> | null = null;
	let copiedTimer: ReturnType<typeof setTimeout> | null = null;
	let fetchVersion = 0;

	const RADIUS = 15;
	const CIRCUMFERENCE = 2 * Math.PI * RADIUS;

	let period = $derived(totp?.period && totp.period > 0 ? totp.period : 30);
	let progress = $derived(Math.max(0, Math.min(1, remaining / period)));
	let dashOffset = $derived(CIRCUMFERENCE * (1 - progress));
	let urgency = $derived<'normal' | 'warning' | 'danger'>(
		remaining <= 4 ? 'danger' : remaining <= 8 ? 'warning' : 'normal'
	);
	let ringColor = $derived(
		urgency === 'danger'
			? 'text-danger'
			: urgency === 'warning'
				? 'text-warning'
				: 'text-secure'
	);
	let formattedCode = $derived(totp ? formatTotpCode(totp.code) : '——— ———');

	function stopTimer(): void {
		if (timer !== null) {
			clearInterval(timer);
			timer = null;
		}
	}

	async function fetchCode(targetId: string): Promise<void> {
		const version = ++fetchVersion;
		if (!totp) {
			loading = true;
		}
		error = null;
		try {
			const res = await getTotpCode(targetId);
			if (version !== fetchVersion) return;
			totp = res;
			remaining = Math.max(0, res.remainingSeconds);
		} catch (err) {
			if (version !== fetchVersion) return;
			error = isAppError(err) ? err.message : 'No se pudo generar el código 2FA.';
		} finally {
			if (version === fetchVersion) {
				loading = false;
			}
		}
	}

	function startTicker(targetId: string): void {
		stopTimer();
		timer = setInterval(() => {
			if (remaining > 1) {
				remaining -= 1;
			} else {
				remaining = 0;
				void fetchCode(targetId);
			}
		}, 1000);
	}

	$effect(() => {
		const targetId = itemId;
		totp = null;
		error = null;
		copied = false;
		if (!targetId) {
			stopTimer();
			return;
		}
		void fetchCode(targetId);
		startTicker(targetId);
		return () => {
			stopTimer();
			fetchVersion++;
		};
	});

	async function handleCopy(): Promise<void> {
		if (!totp) return;
		try {
			await copySecret(totp.code, 'totp');
			copied = true;
			const secs = settingsState.current.clipboardClearSeconds;
			const suffix = secs > 0 ? ` — se limpiará en ${secs} s` : '';
			toastState.push(`Código 2FA copiado${suffix}`, 'success');
			if (copiedTimer !== null) clearTimeout(copiedTimer);
			copiedTimer = setTimeout(() => {
				copied = false;
			}, 1800);
		} catch (err) {
			const msg = isAppError(err) ? err.message : 'No se pudo copiar el código 2FA.';
			toastState.push(msg, 'error');
		}
	}

	onDestroy(() => {
		stopTimer();
		if (copiedTimer !== null) clearTimeout(copiedTimer);
	});
</script>

<div class="rounded-lg border border-border-subtle bg-surface-elevated p-3">
	{#if error}
		<div class="flex items-center justify-between gap-2 text-xs text-danger">
			<div class="flex items-center gap-2 min-w-0">
				<AlertCircle class="size-4 shrink-0" />
				<span class="truncate">{error}</span>
			</div>
			<button
				type="button"
				onclick={() => fetchCode(itemId)}
				class="inline-flex shrink-0 items-center gap-1 rounded-md border border-border-subtle bg-surface px-2 py-1 text-text-secondary transition-colors hover:bg-surface-hover hover:text-text-primary"
				title="Reintentar"
			>
				<RefreshCw class="size-3.5" />
				Reintentar
			</button>
		</div>
	{:else}
		<div class="flex items-center justify-between gap-3">
			<div class="flex items-center gap-3 min-w-0">
				<div class="relative flex size-9 shrink-0 items-center justify-center" title={`${remaining} s restantes`}>
					<svg class="size-9 -rotate-90" viewBox="0 0 36 36" aria-hidden="true">
						<circle
							cx="18"
							cy="18"
							r={RADIUS}
							fill="none"
							stroke="currentColor"
							stroke-width="2.5"
							class="text-border-subtle"
						/>
						<circle
							cx="18"
							cy="18"
							r={RADIUS}
							fill="none"
							stroke="currentColor"
							stroke-width="2.5"
							stroke-linecap="round"
							stroke-dasharray={CIRCUMFERENCE}
							stroke-dashoffset={dashOffset}
							class="{ringColor} transition-[stroke-dashoffset,color] duration-300 ease-linear"
						/>
					</svg>
					<span class="absolute font-mono text-[10px] font-semibold tabular-nums {ringColor}">
						{loading && !totp ? '…' : remaining}
					</span>
				</div>

				<div class="min-w-0">
					<p class="font-mono text-[10px] font-medium uppercase tracking-wider text-text-muted">
						Código 2FA · TOTP
					</p>
					<p
						class="font-mono text-xl font-semibold tracking-wider text-text-primary tabular-nums select-all"
					>
						{formattedCode}
					</p>
				</div>
			</div>

			<button
				type="button"
				onclick={handleCopy}
				disabled={!totp}
				class="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-border-subtle bg-surface px-2.5 py-1.5 text-xs font-medium text-text-secondary transition-colors hover:border-border-strong hover:bg-surface-hover hover:text-text-primary disabled:cursor-not-allowed disabled:opacity-50"
				aria-label="Copiar código 2FA"
				title="Copiar código 2FA"
			>
				{#if copied}
					<Check class="size-3.5 text-secure" />
					<span class="text-secure">Copiado</span>
				{:else}
					<Copy class="size-3.5" />
					<span>Copiar</span>
				{/if}
			</button>
		</div>
	{/if}
</div>
