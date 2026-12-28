<script lang="ts">
	import { Check, Puzzle, ShieldCheck, TriangleAlert, X } from 'lucide-svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import Modal from '$lib/components/ui/Modal.svelte';
	import {
		approveExtensionPairing,
		isAppError,
		rejectExtensionPairing
	} from '$lib/ipc/client';
	import { toastState } from '$lib/state/toast.svelte';
	import type { PendingPairingRequest } from '$lib/types';

	let {
		request,
		onclose,
		onresolved
	}: {
		request: PendingPairingRequest | null;
		onclose: () => void;
		onresolved: () => void;
	} = $props();

	let actionBusy = $state<'approve' | 'reject' | null>(null);
	let errorMsg = $state<string | null>(null);
	let lastRequestId: string | null = null;

	$effect(() => {
		const nextId = request?.requestId ?? null;
		if (nextId !== lastRequestId) {
			actionBusy = null;
			errorMsg = null;
			lastRequestId = nextId;
		}
	});

	function formatTimestamp(ts: number): string {
		const ms = ts > 1_000_000_000_000 ? ts : ts * 1000;
		try {
			return new Date(ms).toLocaleString('es-ES', {
				dateStyle: 'medium',
				timeStyle: 'short'
			});
		} catch {
			return '—';
		}
	}

	function formatCode(code: string): string {
		const clean = code.replace(/\s+/g, '');
		if (clean.length === 6) {
			return `${clean.slice(0, 3)} ${clean.slice(3)}`;
		}
		return code;
	}

	function handleClose(): void {
		if (actionBusy !== null) return;
		onclose();
	}

	async function handleApprove(): Promise<void> {
		if (!request || actionBusy !== null) return;
		actionBusy = 'approve';
		errorMsg = null;
		try {
			await approveExtensionPairing(request.requestId);
			toastState.push('Extensión autorizada correctamente', 'success');
			onresolved();
			onclose();
		} catch (err) {
			errorMsg = isAppError(err)
				? err.message
				: 'No se pudo autorizar la extensión.';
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
			await rejectExtensionPairing(request.requestId);
			toastState.push('Solicitud de vinculación rechazada', 'info');
			onresolved();
			onclose();
		} catch (err) {
			errorMsg = isAppError(err)
				? err.message
				: 'No se pudo rechazar la solicitud.';
			toastState.push(errorMsg, 'error');
		} finally {
			actionBusy = null;
		}
	}
</script>

<Modal
	open={request !== null}
	title="Autorizar extensión de navegador"
	subtitle="Verificá el código antes de conceder acceso al puente local"
	maxWidth="sm"
	onclose={handleClose}
>
	{#if request}
		<div class="space-y-4">
			<!-- Browser & Extension info -->
			<div class="space-y-2.5 rounded-lg border border-border-subtle bg-canvas p-3.5">
				<div class="flex items-center gap-2.5">
					<div class="flex size-8 shrink-0 items-center justify-center rounded-lg border border-accent/30 bg-accent-soft text-accent">
						<Puzzle class="size-4" />
					</div>
					<div class="min-w-0 flex-1">
						<p class="truncate text-sm font-semibold text-text-primary">
							{request.browserName}
						</p>
						<p class="text-[11px] text-text-muted">
							Solicitado: {formatTimestamp(request.requestedAt)}
						</p>
					</div>
				</div>

				<div class="space-y-1 border-t border-border-subtle/80 pt-2.5">
					<p class="text-[11px] font-medium text-text-secondary">ID de la extensión</p>
					<p
						class="break-all rounded-md border border-border-subtle bg-surface px-2.5 py-1.5 font-mono text-[11px] text-text-primary select-all"
					>
						{request.extensionId}
					</p>
				</div>
			</div>

			<!-- 6-digit verification code -->
			<div class="space-y-2 rounded-xl border border-accent/40 bg-accent-soft/40 p-4 text-center">
				<div class="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-accent">
					<ShieldCheck class="size-3.5" />
					Código de verificación
				</div>
				<div
					class="rounded-lg border border-accent/30 bg-canvas px-4 py-3 font-mono text-3xl font-bold tracking-[0.28em] text-text-primary tabular-nums select-all"
				>
					{formatCode(request.verificationCode)}
				</div>
				<p class="text-xs leading-relaxed text-text-secondary">
					Comprobá que este código coincida con el que muestra la extensión
				</p>
			</div>

			<p class="flex items-start gap-2 rounded-lg border border-warning/30 bg-warning-soft px-3 py-2 text-[11px] leading-snug text-warning">
				<TriangleAlert class="mt-0.5 size-3.5 shrink-0" />
				<span>
					Solo aprobá si acabás de iniciar la vinculación desde tu navegador.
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
			onclick={handleApprove}
		>
			{#if actionBusy !== 'approve'}
				<Check class="size-3.5" />
			{/if}
			Aprobar
		</Button>
	{/snippet}
</Modal>
