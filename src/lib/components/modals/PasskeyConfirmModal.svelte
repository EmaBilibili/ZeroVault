<script lang="ts">
	import { Check, Fingerprint, Globe, KeyRound, TriangleAlert, UserRound, X } from 'lucide-svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import Modal from '$lib/components/ui/Modal.svelte';
	import Select from '$lib/components/ui/Select.svelte';
	import { approvePasskeyRequest, isAppError, rejectPasskeyRequest } from '$lib/ipc/client';
	import { toastState } from '$lib/state/toast.svelte';
	import { vaultState } from '$lib/state/vault.svelte';
	import { formatTimestamp } from '$lib/utils/format';
	import type { PendingPasskeyRequest } from '$lib/types';

	let {
		request,
		onclose,
		onresolved
	}: {
		request: PendingPasskeyRequest | null;
		onclose: () => void;
		onresolved: () => void;
	} = $props();

	let selectedItemId = $state('');
	let actionBusy = $state<'approve' | 'reject' | null>(null);
	let errorMsg = $state<string | null>(null);
	let lastRequestId: string | null = null;

	let isCreate = $derived(request?.kind === 'create');
	let actionLabel = $derived(
		isCreate ? 'Crear nueva Passkey' : 'Iniciar sesión con Passkey'
	);

	let matchingOptions = $derived.by(() => {
		if (!request) return [];
		return request.matchingItemIds.map((id) => {
			const summary = vaultState.summaries.find((item) => item.id === id);
			const label = summary
				? summary.subtitle
					? `${summary.title} (${summary.subtitle})`
					: summary.title
				: `Elemento ${id.slice(0, 8)}`;
			return { value: id, label };
		});
	});

	let singleMatchLabel = $derived(
		matchingOptions.length === 1 ? matchingOptions[0].label : null
	);

	$effect(() => {
		const nextId = request?.requestId ?? null;
		if (nextId !== lastRequestId) {
			actionBusy = null;
			errorMsg = null;
			selectedItemId = request?.matchingItemIds[0] ?? '';
			lastRequestId = nextId;
		}
	});

	function formatRequestTime(ts: number): string {
		const unixSecs = ts > 1_000_000_000_000 ? Math.floor(ts / 1000) : ts;
		return formatTimestamp(unixSecs);
	}

	function handleClose(): void {
		if (actionBusy !== null) return;
		onclose();
	}

	async function handleConfirm(): Promise<void> {
		if (!request || actionBusy !== null) return;
		actionBusy = 'approve';
		errorMsg = null;
		try {
			const itemId =
				request.matchingItemIds.length > 0
					? selectedItemId || request.matchingItemIds[0]
					: undefined;
			await approvePasskeyRequest(request.requestId, itemId);
			toastState.push(
				isCreate
					? 'Passkey creada y confirmada correctamente'
					: 'Inicio de sesión con Passkey autorizado',
				'success'
			);
			onresolved();
			onclose();
		} catch (err) {
			errorMsg = isAppError(err)
				? err.message
				: 'No se pudo confirmar la solicitud de Passkey.';
			toastState.push(errorMsg, 'error');
		} finally {
			actionBusy = null;
		}
	}

	async function handleReject(): Promise<void> {
		if (!request || actionBusy !== null) return;
		actionBusy = 'reject';
		errorMsg = null;
		try {
			await rejectPasskeyRequest(request.requestId);
			toastState.push('Solicitud de Passkey rechazada', 'info');
			onresolved();
			onclose();
		} catch (err) {
			errorMsg = isAppError(err)
				? err.message
				: 'No se pudo rechazar la solicitud de Passkey.';
			toastState.push(errorMsg, 'error');
		} finally {
			actionBusy = null;
		}
	}
</script>

<Modal
	open={request !== null}
	title={actionLabel}
	subtitle="Confirmá el sitio y la cuenta antes de firmar con tu bóveda"
	maxWidth="sm"
	onclose={handleClose}
>
	{#if request}
		<div class="space-y-4">
			<!-- Action badge -->
			<div class="flex items-center gap-3 rounded-lg border border-accent/35 bg-accent-soft/30 p-3.5">
				<div class="flex size-9 shrink-0 items-center justify-center rounded-md border border-accent/35 bg-canvas text-accent">
					{#if isCreate}
						<KeyRound class="size-4" />
					{:else}
						<Fingerprint class="size-4" />
					{/if}
				</div>
				<div class="min-w-0 flex-1">
					<p class="text-xs font-semibold text-accent">
						{actionLabel}
					</p>
					<p class="mt-0.5 font-mono text-[10px] tabular-nums text-text-secondary">
						Solicitado: {formatRequestTime(request.requestedAt)}
					</p>
				</div>
			</div>

			<!-- Site info (rpId + origin) -->
			<div class="space-y-2.5 rounded-lg border border-border-subtle bg-canvas p-3.5">
				<div class="flex items-start gap-2.5">
					<Globe class="mt-0.5 size-4 shrink-0 text-text-muted" />
					<div class="min-w-0 flex-1 space-y-1">
						<div>
							<p class="text-[11px] font-medium text-text-muted">Sitio (RP ID)</p>
							<p class="truncate text-sm font-semibold text-text-primary select-all">
								{request.rpId}
							</p>
						</div>
						<div>
							<p class="text-[11px] font-medium text-text-muted">Origen</p>
							<p class="break-all font-mono text-[11px] text-text-secondary select-all">
								{request.origin}
							</p>
						</div>
					</div>
				</div>

				{#if request.userName}
					<div class="flex items-center gap-2 border-t border-border-subtle/80 pt-2.5 text-xs">
						<UserRound class="size-3.5 shrink-0 text-text-muted" />
						<span class="text-text-muted">Usuario:</span>
						<span class="truncate font-medium text-text-primary">{request.userName}</span>
					</div>
				{/if}
			</div>

			<!-- Account selector when multiple matches -->
			{#if matchingOptions.length > 1}
				<Select
					id="passkey-confirm-item"
					label="Seleccionar cuenta de la bóveda"
					bind:value={selectedItemId}
					options={matchingOptions}
					disabled={actionBusy !== null}
				/>
			{:else if singleMatchLabel}
				<div class="rounded-lg border border-border-subtle bg-surface-elevated px-3 py-2.5 text-xs">
					<p class="text-[11px] text-text-muted">Cuenta vinculada</p>
					<p class="mt-0.5 truncate font-medium text-text-primary">{singleMatchLabel}</p>
				</div>
			{/if}

			<p class="flex items-start gap-2 rounded-lg border border-warning/30 bg-warning-soft px-3 py-2 text-[11px] leading-snug text-warning">
				<TriangleAlert class="mt-0.5 size-3.5 shrink-0" />
				<span>
					Verificá que el dominio coincida con el sitio donde querés {isCreate ? 'registrar' : 'usar'} esta Passkey.
				</span>
			</p>

			{#if errorMsg}
				<p class="rounded-md border border-danger/40 bg-danger-soft px-3 py-2 text-xs text-danger">
					{errorMsg}
				</p>
			{/if}
		</div>
	{/if}

	{#snippet footer()}
		<Button
			variant="danger"
			size="sm"
			loading={actionBusy === 'reject'}
			disabled={actionBusy !== null}
			onclick={handleReject}
		>
			{#if actionBusy !== 'reject'}
				<X class="size-3.5" />
			{/if}
			Rechazar
		</Button>
		<Button
			variant="primary"
			size="sm"
			loading={actionBusy === 'approve'}
			disabled={actionBusy !== null}
			onclick={handleConfirm}
		>
			{#if actionBusy !== 'approve'}
				<Check class="size-3.5" />
			{/if}
			Confirmar
		</Button>
	{/snippet}
</Modal>
