<script lang="ts">
	import { Fingerprint, KeyRound, Plus, Trash2, X } from 'lucide-svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import Select from '$lib/components/ui/Select.svelte';
	import { createPasskey, deletePasskey, isAppError } from '$lib/ipc/client';
	import { toastState } from '$lib/state/toast.svelte';
	import { formatTimestamp } from '$lib/utils/format';
	import type { PasskeyAlgorithm, PasskeyCredential } from '$lib/types';

	let {
		itemId,
		passkeys,
		defaultRpId = '',
		defaultUserName = '',
		readonly = false,
		onchanged
	}: {
		itemId: string;
		passkeys: PasskeyCredential[];
		defaultRpId?: string;
		defaultUserName?: string;
		readonly?: boolean;
		onchanged: () => void;
	} = $props();

	const algorithmOptions = [
		{ value: 'es256', label: 'ES256 (ECDSA P-256)' },
		{ value: 'ed25519', label: 'Ed25519 (EdDSA)' }
	];

	let showCreateForm = $state(false);
	let rpId = $state('');
	let rpName = $state('');
	let userName = $state('');
	let algorithm = $state<string>('es256');
	let creating = $state(false);
	let deletingId = $state<string | null>(null);
	let confirmingDeleteId = $state<string | null>(null);
	let errorMsg = $state<string | null>(null);
	let lastItemId: string | null = null;

	$effect(() => {
		if (itemId !== lastItemId) {
			showCreateForm = false;
			confirmingDeleteId = null;
			errorMsg = null;
			lastItemId = itemId;
		}
	});

	function openCreateForm(): void {
		errorMsg = null;
		rpId = defaultRpId;
		rpName = defaultRpId;
		userName = defaultUserName;
		algorithm = 'es256';
		showCreateForm = true;
	}

	function toggleCreateForm(): void {
		if (showCreateForm) {
			showCreateForm = false;
			errorMsg = null;
		} else {
			openCreateForm();
		}
	}

	function formatAlgorithm(alg: PasskeyAlgorithm): string {
		return alg === 'ed25519' ? 'Ed25519' : 'ES256';
	}

	function formatLastUsed(ts: number | null): string {
		if (!ts) return 'Sin usar aún';
		const unixSecs = ts > 1_000_000_000_000 ? Math.floor(ts / 1000) : ts;
		return formatTimestamp(unixSecs);
	}

	async function handleCreate(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (readonly || creating) return;
		const cleanRpId = rpId.trim();
		const cleanUserName = userName.trim();
		const cleanRpName = rpName.trim() || cleanRpId;

		if (!cleanRpId) {
			errorMsg = 'Indica el dominio o RP ID (por ejemplo, github.com).';
			return;
		}
		if (!cleanUserName) {
			errorMsg = 'Indica el nombre de usuario para la Passkey.';
			return;
		}

		creating = true;
		errorMsg = null;
		try {
			await createPasskey(
				itemId,
				cleanRpId,
				cleanRpName,
				cleanUserName,
				algorithm === 'ed25519' ? 'ed25519' : 'es256'
			);
			showCreateForm = false;
			rpId = '';
			rpName = '';
			userName = '';
			toastState.push('Passkey creada correctamente', 'success');
			onchanged();
		} catch (err) {
			errorMsg = isAppError(err) ? err.message : 'No se pudo crear la Passkey.';
			toastState.push(errorMsg, 'error');
		} finally {
			creating = false;
		}
	}

	async function handleDelete(pk: PasskeyCredential): Promise<void> {
		if (readonly || deletingId !== null) return;
		deletingId = pk.id;
		errorMsg = null;
		try {
			await deletePasskey(itemId, pk.id);
			confirmingDeleteId = null;
			toastState.push('Passkey eliminada', 'info');
			onchanged();
		} catch (err) {
			errorMsg = isAppError(err) ? err.message : 'No se pudo eliminar la Passkey.';
			toastState.push(errorMsg, 'error');
		} finally {
			deletingId = null;
		}
	}
</script>

<div class="space-y-3 rounded-lg border border-border-subtle bg-surface/60 p-3.5">
	<div class="flex flex-wrap items-center justify-between gap-2">
		<div class="flex items-center gap-2">
			<Fingerprint class="size-4 text-accent" />
			<h4 class="text-xs font-semibold text-text-primary">Passkeys (WebAuthn)</h4>
			<span class="rounded-md border border-border-subtle bg-surface-elevated px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums text-text-muted">
				{passkeys.length}
			</span>
		</div>

		{#if !readonly}
			<Button
				variant="secondary"
				size="sm"
				disabled={creating}
				onclick={toggleCreateForm}
			>
				{#if showCreateForm}
					<X class="size-3.5" />
					Cancelar
				{:else}
					<Plus class="size-3.5" />
					Crear Passkey
				{/if}
			</Button>
		{/if}
	</div>

	{#if errorMsg}
		<p class="rounded-lg border border-danger/40 bg-danger-soft px-3 py-2 text-xs text-danger">
			{errorMsg}
		</p>
	{/if}

	{#if showCreateForm && !readonly}
		<form
			onsubmit={handleCreate}
			class="space-y-3 rounded-lg border border-accent/35 bg-canvas p-3"
		>
			<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
				<div class="flex flex-col gap-1">
					<label for={`pk-rpid-${itemId}`} class="text-[11px] font-medium text-text-secondary">
						RP ID (dominio)
					</label>
					<input
						id={`pk-rpid-${itemId}`}
						type="text"
						bind:value={rpId}
						disabled={creating}
						placeholder="ejemplo.com"
						class="h-9 rounded-lg border border-border-subtle bg-surface px-3 font-mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none disabled:opacity-50"
					/>
				</div>
				<div class="flex flex-col gap-1">
					<label for={`pk-rpname-${itemId}`} class="text-[11px] font-medium text-text-secondary">
						Nombre del servicio (RP Name)
					</label>
					<input
						id={`pk-rpname-${itemId}`}
						type="text"
						bind:value={rpName}
						disabled={creating}
						placeholder="Mi Servicio"
						class="h-9 rounded-lg border border-border-subtle bg-surface px-3 text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none disabled:opacity-50"
					/>
				</div>
			</div>

			<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2 sm:items-end">
				<div class="flex flex-col gap-1">
					<label for={`pk-user-${itemId}`} class="text-[11px] font-medium text-text-secondary">
						Usuario
					</label>
					<input
						id={`pk-user-${itemId}`}
						type="text"
						bind:value={userName}
						disabled={creating}
						placeholder="usuario@ejemplo.com"
						class="h-9 rounded-lg border border-border-subtle bg-surface px-3 text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none disabled:opacity-50"
					/>
				</div>
				<Select
					id={`pk-alg-${itemId}`}
					label="Algoritmo"
					bind:value={algorithm}
					options={algorithmOptions}
					disabled={creating}
				/>
			</div>

			<div class="flex justify-end gap-2 pt-0.5">
				<Button
					variant="ghost"
					size="sm"
					disabled={creating}
					onclick={() => {
						showCreateForm = false;
						errorMsg = null;
					}}
				>
					Cancelar
				</Button>
				<Button variant="primary" size="sm" type="submit" loading={creating}>
					{#if !creating}
						<KeyRound class="size-3.5" />
					{/if}
					Guardar Passkey
				</Button>
			</div>
		</form>
	{/if}

	{#if passkeys.length === 0}
		<p class="rounded-lg border border-dashed border-border-subtle bg-canvas/50 px-3 py-3 text-xs text-text-muted">
			No hay Passkeys asociadas a este elemento.
		</p>
	{:else}
		<ul class="space-y-2">
			{#each passkeys as pk (pk.id)}
				<li class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border-subtle bg-canvas px-3 py-2.5">
					<div class="flex min-w-0 flex-1 items-start gap-2.5">
						<div class="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-md border border-accent/30 bg-accent-soft text-accent">
							<KeyRound class="size-4" />
						</div>
						<div class="min-w-0 flex-1 space-y-0.5">
							<div class="flex flex-wrap items-center gap-2">
								<p class="truncate text-xs font-semibold text-text-primary">{pk.rpId}</p>
								<span class="rounded-md border border-border-strong bg-surface-elevated px-1.5 py-0.5 font-mono text-[10px] font-medium text-text-secondary">
									{formatAlgorithm(pk.algorithm)}
								</span>
							</div>
							<p class="truncate text-xs text-text-secondary">{pk.userName}</p>
							<p class="text-[11px] text-text-muted">
								Usos: <span class="font-mono tabular-nums text-text-secondary">{pk.signCount}</span>
								· Último uso: <span class="font-mono tabular-nums text-text-secondary">{formatLastUsed(pk.lastUsedAt)}</span>
							</p>
						</div>
					</div>

					{#if !readonly}
						<div class="flex shrink-0 items-center gap-1.5">
							{#if confirmingDeleteId === pk.id}
								<Button
									variant="danger"
									size="sm"
									loading={deletingId === pk.id}
									disabled={deletingId !== null}
									onclick={() => handleDelete(pk)}
								>
									Confirmar
								</Button>
								<Button
									variant="ghost"
									size="sm"
									disabled={deletingId === pk.id}
									onclick={() => (confirmingDeleteId = null)}
								>
									Cancelar
								</Button>
							{:else}
								<Button
									variant="danger"
									size="sm"
									disabled={deletingId !== null}
									onclick={() => (confirmingDeleteId = pk.id)}
								>
									<Trash2 class="size-3.5" />
									Eliminar
								</Button>
							{/if}
						</div>
					{/if}
				</li>
			{/each}
		</ul>
	{/if}
</div>
