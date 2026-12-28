<script lang="ts">
	import {
		Clock,
		CopyCheck,
		Eye,
		EyeOff,
		Folder,
		GitCompareArrows,
		Laptop,
		MonitorSmartphone,
		Trash2,
		TriangleAlert
	} from 'lucide-svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import Modal from '$lib/components/ui/Modal.svelte';
	import { isAppError, resolveSyncConflict } from '$lib/ipc/client';
	import { toastState } from '$lib/state/toast.svelte';
	import type { ConflictResolution, SyncConflictDetail } from '$lib/types';
	import { formatTimestamp } from '$lib/utils/format';

	let {
		open,
		conflict,
		onclose,
		onresolved
	}: {
		open: boolean;
		conflict: SyncConflictDetail | null;
		onclose: () => void;
		onresolved: () => void;
	} = $props();

	let revealPassword = $state(false);
	let resolving = $state<ConflictResolution | null>(null);
	let error = $state<string | null>(null);

	let lastConflictId = $state<string | null>(null);

	$effect(() => {
		const id = open && conflict ? conflict.id : null;
		if (id !== lastConflictId) {
			revealPassword = false;
			error = null;
			resolving = null;
			lastConflictId = id;
		}
	});

	let localPayload = $derived(conflict?.localPayload ?? null);
	let remotePayload = $derived(conflict?.remotePayload ?? null);

	let localTitle = $derived(localPayload?.title ?? conflict?.localTitle ?? '');
	let remoteTitle = $derived(remotePayload?.title ?? conflict?.remoteTitle ?? '');
	let titleDiffers = $derived(localTitle !== remoteTitle);

	let localUsername = $derived(localPayload?.username ?? '');
	let remoteUsername = $derived(remotePayload?.username ?? '');
	let usernameDiffers = $derived(localUsername !== remoteUsername);

	let localPassword = $derived(localPayload?.password ?? '');
	let remotePassword = $derived(remotePayload?.password ?? '');
	let passwordDiffers = $derived(localPassword !== remotePassword);

	let localUrls = $derived((localPayload?.urls ?? []).filter((u) => u.trim().length > 0));
	let remoteUrls = $derived((remotePayload?.urls ?? []).filter((u) => u.trim().length > 0));
	let urlsDiffer = $derived(localUrls.join('\n') !== remoteUrls.join('\n'));

	let localNotes = $derived(localPayload?.notes ?? '');
	let remoteNotes = $derived(remotePayload?.notes ?? '');
	let notesDiffer = $derived(localNotes !== remoteNotes);

	let localUpdatedLabel = $derived(
		conflict?.localUpdatedAt ? formatTimestamp(conflict.localUpdatedAt) : '—'
	);
	let remoteUpdatedLabel = $derived(
		conflict ? formatTimestamp(conflict.remoteUpdatedAt) : '—'
	);
	let updatedDiffers = $derived(
		conflict !== null && conflict.localUpdatedAt !== conflict.remoteUpdatedAt
	);

	let remoteDeleted = $derived(Boolean(conflict?.remoteDeletedAt));
	let localMissing = $derived(conflict?.entityType === 'item' && localPayload === null);
	let deletedDiffers = $derived(remoteDeleted || localMissing);

	let localFolderName = $derived(conflict?.localFolderName ?? '');
	let remoteFolderName = $derived(conflict?.remoteFolderName ?? '');
	let folderNameDiffers = $derived(localFolderName !== remoteFolderName);

	let showUsernameRow = $derived(
		localPayload?.kind === 'login' ||
			remotePayload?.kind === 'login' ||
			localUsername.length > 0 ||
			remoteUsername.length > 0
	);
	let showPasswordRow = $derived(
		localPayload?.kind === 'login' ||
			remotePayload?.kind === 'login' ||
			localPassword.length > 0 ||
			remotePassword.length > 0
	);
	let showUrlsRow = $derived(
		localPayload?.kind === 'login' ||
			remotePayload?.kind === 'login' ||
			localUrls.length > 0 ||
			remoteUrls.length > 0
	);

	let otherFieldsDiffer = $derived.by(() => {
		if (!conflict || conflict.entityType !== 'item') return false;
		if (!localPayload || !remotePayload) return false;
		const strip = (p: typeof localPayload) => {
			if (!p) return '';
			const { title: _t, username: _u, password: _pw, urls: _urls, notes: _n, ...rest } = p;
			return JSON.stringify(rest);
		};
		return strip(localPayload) !== strip(remotePayload);
	});

	function formatPeerSnippet(peerId: string): string {
		return peerId.length > 18 ? `${peerId.slice(0, 14)}…${peerId.slice(-4)}` : peerId;
	}

	function maskPassword(value: string): string {
		if (!value) return '—';
		const len = Math.min(Math.max(value.length, 8), 16);
		return '•'.repeat(len);
	}

	async function handleResolve(resolution: ConflictResolution): Promise<void> {
		if (!conflict || resolving !== null) return;
		resolving = resolution;
		error = null;
		try {
			await resolveSyncConflict(conflict.id, resolution);
			const message =
				resolution === 'keepLocal'
					? 'Se conservó la versión local'
					: resolution === 'keepRemote'
						? 'Se aplicó la versión remota'
						: 'Se conservaron ambas versiones';
			toastState.push(message, 'success');
			onresolved();
			onclose();
		} catch (err) {
			error = isAppError(err) ? err.message : 'No se pudo resolver el conflicto.';
		} finally {
			resolving = null;
		}
	}
</script>

<Modal
	{open}
	title="Resolver conflicto de sincronización"
	subtitle="Compara los cambios detectados y elige qué versión conservar"
	maxWidth="xl"
	{onclose}
>
	{#if conflict}
		<div class="space-y-4">
			<!-- Meta bar -->
			<div class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-warning/30 bg-warning-soft/50 px-3.5 py-2.5 text-xs">
				<div class="flex flex-wrap items-center gap-2">
					<span class="inline-flex items-center gap-1 rounded-md border border-warning/40 bg-canvas/80 px-2 py-0.5 font-mono text-[10px] font-medium text-warning">
						{#if conflict.entityType === 'folder'}
							<Folder class="size-3" />
							Carpeta
						{:else}
							<GitCompareArrows class="size-3" />
							Elemento
						{/if}
					</span>
					<span class="text-text-secondary">
						Equipo remoto:
						<span class="font-mono text-text-primary" title={conflict.remotePeerId}>
							{formatPeerSnippet(conflict.remotePeerId)}
						</span>
					</span>
				</div>
				<span class="inline-flex items-center gap-1 font-mono text-[10px] tabular-nums text-text-secondary">
					<Clock class="size-3 text-warning" />
					Detectado: {formatTimestamp(conflict.detectedAt)}
				</span>
			</div>

			{#if error}
				<p class="rounded-md border border-danger/40 bg-danger-soft px-3 py-2 text-xs text-danger">
					{error}
				</p>
			{/if}

			{#if otherFieldsDiffer}
				<p class="flex items-start gap-2 rounded-md border border-warning/30 bg-warning-soft/40 px-3 py-2 text-[11px] text-warning">
					<TriangleAlert class="mt-0.5 size-3.5 shrink-0" />
					<span>También hay diferencias en otros campos (etiquetas, 2FA, campos personalizados o metadatos).</span>
				</p>
			{/if}

			<!-- Column headers -->
			<div class="grid grid-cols-1 gap-3 md:grid-cols-2">
				<div class="flex items-center gap-2 rounded-lg border border-border-subtle bg-surface-elevated/80 px-3 py-2">
					<Laptop class="size-4 text-accent" />
					<div class="min-w-0">
						<p class="text-xs font-semibold text-text-primary">Versión local</p>
						<p class="truncate font-mono text-[10px] tabular-nums text-text-muted">{localUpdatedLabel}</p>
					</div>
				</div>
				<div class="flex items-center gap-2 rounded-lg border border-border-subtle bg-surface-elevated/80 px-3 py-2">
					<MonitorSmartphone class="size-4 text-info" />
					<div class="min-w-0">
						<p class="text-xs font-semibold text-text-primary">Versión remota</p>
						<p class="truncate font-mono text-[10px] tabular-nums text-text-muted">{remoteUpdatedLabel}</p>
					</div>
				</div>
			</div>

			{#if conflict.entityType === 'folder'}
				<!-- Folder comparison -->
				<div class="space-y-3">
					<div class="space-y-1.5">
						<div class="flex items-center gap-2">
							<span class="text-[11px] font-medium uppercase tracking-wide text-text-muted">
								Nombre de carpeta
							</span>
							{#if folderNameDiffers}
								<span class="rounded-md bg-warning-soft px-1.5 py-0.5 font-mono text-[10px] font-medium text-warning">
									Difiere
								</span>
							{/if}
						</div>
						<div class="grid grid-cols-1 gap-3 md:grid-cols-2">
							<div
								class="rounded-lg border px-3 py-2.5 text-sm text-text-primary {folderNameDiffers
									? 'border-warning/50 bg-warning-soft/50'
									: 'border-border-subtle bg-canvas'}"
							>
								{localFolderName || '—'}
							</div>
							<div
								class="rounded-lg border px-3 py-2.5 text-sm text-text-primary {folderNameDiffers
									? 'border-warning/50 bg-warning-soft/50'
									: 'border-border-subtle bg-canvas'}"
							>
								{remoteFolderName || '—'}
							</div>
						</div>
					</div>

					<div class="space-y-1.5">
						<div class="flex items-center gap-2">
							<span class="text-[11px] font-medium uppercase tracking-wide text-text-muted">
								Estado y actualización
							</span>
							{#if updatedDiffers || remoteDeleted}
								<span class="rounded-md bg-warning-soft px-1.5 py-0.5 font-mono text-[10px] font-medium text-warning">
									Difiere
								</span>
							{/if}
						</div>
						<div class="grid grid-cols-1 gap-3 md:grid-cols-2">
							<div
								class="rounded-lg border px-3 py-2 text-xs text-text-secondary {updatedDiffers || remoteDeleted
									? 'border-warning/50 bg-warning-soft/50'
									: 'border-border-subtle bg-canvas'}"
							>
								<p class="font-medium text-text-primary">
									{conflict.localFolderName === null ? 'No existe localmente' : 'Activa'}
								</p>
								<p class="mt-0.5 font-mono text-[10px] tabular-nums text-text-muted">{localUpdatedLabel}</p>
							</div>
							<div
								class="rounded-lg border px-3 py-2 text-xs text-text-secondary {updatedDiffers || remoteDeleted
									? 'border-warning/50 bg-warning-soft/50'
									: 'border-border-subtle bg-canvas'}"
							>
								<p class="font-medium {remoteDeleted ? 'text-danger' : 'text-text-primary'}">
									{remoteDeleted ? 'Eliminada remotamente' : 'Activa'}
								</p>
								<p class="mt-0.5 font-mono text-[10px] tabular-nums text-text-muted">{remoteUpdatedLabel}</p>
							</div>
						</div>
					</div>
				</div>
			{:else}
				<!-- Item comparison -->
				<div class="space-y-3">
					<!-- Title -->
					<div class="space-y-1.5">
						<div class="flex items-center gap-2">
							<span class="text-[11px] font-medium uppercase tracking-wide text-text-muted">
								Título
							</span>
							{#if titleDiffers}
								<span class="rounded-md bg-warning-soft px-1.5 py-0.5 font-mono text-[10px] font-medium text-warning">
									Difiere
								</span>
							{/if}
						</div>
						<div class="grid grid-cols-1 gap-3 md:grid-cols-2">
							<div
								class="rounded-lg border px-3 py-2 text-sm font-medium text-text-primary {titleDiffers
									? 'border-warning/50 bg-warning-soft/50'
									: 'border-border-subtle bg-canvas'}"
							>
								{localTitle || '—'}
							</div>
							<div
								class="rounded-lg border px-3 py-2 text-sm font-medium text-text-primary {titleDiffers
									? 'border-warning/50 bg-warning-soft/50'
									: 'border-border-subtle bg-canvas'}"
							>
								{remoteTitle || '—'}
							</div>
						</div>
					</div>

					<!-- Username -->
					{#if showUsernameRow}
						<div class="space-y-1.5">
							<div class="flex items-center gap-2">
								<span class="text-[11px] font-medium uppercase tracking-wide text-text-muted">
									Usuario
								</span>
								{#if usernameDiffers}
									<span class="rounded-md bg-warning-soft px-1.5 py-0.5 font-mono text-[10px] font-medium text-warning">
										Difiere
									</span>
								{/if}
							</div>
							<div class="grid grid-cols-1 gap-3 md:grid-cols-2">
								<div
									class="break-all rounded-lg border px-3 py-2 font-mono text-xs text-text-primary {usernameDiffers
										? 'border-warning/50 bg-warning-soft/50'
										: 'border-border-subtle bg-canvas'}"
								>
									{localUsername || '—'}
								</div>
								<div
									class="break-all rounded-lg border px-3 py-2 font-mono text-xs text-text-primary {usernameDiffers
										? 'border-warning/50 bg-warning-soft/50'
										: 'border-border-subtle bg-canvas'}"
								>
									{remoteUsername || '—'}
								</div>
							</div>
						</div>
					{/if}

					<!-- Password -->
					{#if showPasswordRow}
						<div class="space-y-1.5">
							<div class="flex items-center justify-between gap-2">
								<div class="flex items-center gap-2">
									<span class="text-[11px] font-medium uppercase tracking-wide text-text-muted">
										Contraseña
									</span>
									{#if passwordDiffers}
										<span class="rounded-full bg-warning-soft px-1.5 py-0.5 text-[10px] font-medium text-warning">
											Difiere
										</span>
									{/if}
								</div>
								<button
									type="button"
									onclick={() => (revealPassword = !revealPassword)}
									class="inline-flex cursor-pointer items-center gap-1 rounded-md px-1.5 py-0.5 text-[11px] text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary"
								>
									{#if revealPassword}
										<EyeOff class="size-3" />
										Ocultar
									{:else}
										<Eye class="size-3" />
										Mostrar
									{/if}
								</button>
							</div>
							<div class="grid grid-cols-1 gap-3 md:grid-cols-2">
								<div
									class="break-all rounded-lg border px-3 py-2 font-mono text-xs text-text-primary {passwordDiffers
										? 'border-warning/50 bg-warning-soft/50'
										: 'border-border-subtle bg-canvas'}"
								>
									{revealPassword ? localPassword || '—' : maskPassword(localPassword)}
								</div>
								<div
									class="break-all rounded-lg border px-3 py-2 font-mono text-xs text-text-primary {passwordDiffers
										? 'border-warning/50 bg-warning-soft/50'
										: 'border-border-subtle bg-canvas'}"
								>
									{revealPassword ? remotePassword || '—' : maskPassword(remotePassword)}
								</div>
							</div>
						</div>
					{/if}

					<!-- URLs -->
					{#if showUrlsRow}
						<div class="space-y-1.5">
							<div class="flex items-center gap-2">
								<span class="text-[11px] font-medium uppercase tracking-wide text-text-muted">
									URLs
								</span>
								{#if urlsDiffer}
									<span class="rounded-md bg-warning-soft px-1.5 py-0.5 font-mono text-[10px] font-medium text-warning">
										Difiere
									</span>
								{/if}
							</div>
							<div class="grid grid-cols-1 gap-3 md:grid-cols-2">
								<div
									class="rounded-lg border px-3 py-2 font-mono text-xs text-text-primary {urlsDiffer
										? 'border-warning/50 bg-warning-soft/50'
										: 'border-border-subtle bg-canvas'}"
								>
									{#if localUrls.length > 0}
										<ul class="space-y-0.5">
											{#each localUrls as url, i (i)}
												<li class="break-all">{url}</li>
											{/each}
										</ul>
									{:else}
										<span class="text-text-muted">—</span>
									{/if}
								</div>
								<div
									class="rounded-lg border px-3 py-2 font-mono text-xs text-text-primary {urlsDiffer
										? 'border-warning/50 bg-warning-soft/50'
										: 'border-border-subtle bg-canvas'}"
								>
									{#if remoteUrls.length > 0}
										<ul class="space-y-0.5">
											{#each remoteUrls as url, i (i)}
												<li class="break-all">{url}</li>
											{/each}
										</ul>
									{:else}
										<span class="text-text-muted">—</span>
									{/if}
								</div>
							</div>
						</div>
					{/if}

					<!-- Notes -->
					<div class="space-y-1.5">
						<div class="flex items-center gap-2">
							<span class="text-[11px] font-medium uppercase tracking-wide text-text-muted">
								Notas
							</span>
							{#if notesDiffer}
								<span class="rounded-md bg-warning-soft px-1.5 py-0.5 font-mono text-[10px] font-medium text-warning">
									Difiere
								</span>
							{/if}
						</div>
						<div class="grid grid-cols-1 gap-3 md:grid-cols-2">
							<div
								class="max-h-32 overflow-y-auto whitespace-pre-wrap break-words rounded-lg border px-3 py-2 text-xs text-text-secondary {notesDiffer
									? 'border-warning/50 bg-warning-soft/50 text-text-primary'
									: 'border-border-subtle bg-canvas'}"
							>
								{localNotes || '—'}
							</div>
							<div
								class="max-h-32 overflow-y-auto whitespace-pre-wrap break-words rounded-lg border px-3 py-2 text-xs text-text-secondary {notesDiffer
									? 'border-warning/50 bg-warning-soft/50 text-text-primary'
									: 'border-border-subtle bg-canvas'}"
							>
								{remoteNotes || '—'}
							</div>
						</div>
					</div>

					<!-- Updated & deleted state -->
					<div class="space-y-1.5">
						<div class="flex items-center gap-2">
							<span class="text-[11px] font-medium uppercase tracking-wide text-text-muted">
								Estado y fecha de actualización
							</span>
							{#if deletedDiffers || updatedDiffers}
								<span class="rounded-md bg-warning-soft px-1.5 py-0.5 font-mono text-[10px] font-medium text-warning">
									Difiere
								</span>
							{/if}
						</div>
						<div class="grid grid-cols-1 gap-3 md:grid-cols-2">
							<div
								class="rounded-lg border px-3 py-2 text-xs {deletedDiffers || updatedDiffers
									? 'border-warning/50 bg-warning-soft/50'
									: 'border-border-subtle bg-canvas'}"
							>
								<p class="font-medium {localMissing ? 'text-warning' : 'text-text-primary'}">
									{localMissing ? 'No disponible localmente' : 'Activo'}
								</p>
								<p class="mt-0.5 font-mono text-[10px] tabular-nums text-text-muted">{localUpdatedLabel}</p>
							</div>
							<div
								class="rounded-lg border px-3 py-2 text-xs {deletedDiffers || updatedDiffers
									? 'border-warning/50 bg-warning-soft/50'
									: 'border-border-subtle bg-canvas'}"
							>
								<p class="inline-flex items-center gap-1 font-medium {remoteDeleted ? 'text-danger' : 'text-text-primary'}">
									{#if remoteDeleted}
										<Trash2 class="size-3.5" />
										En papelera ({formatTimestamp(conflict.remoteDeletedAt!)})
									{:else}
										Activo
									{/if}
								</p>
								<p class="mt-0.5 font-mono text-[10px] tabular-nums text-text-muted">{remoteUpdatedLabel}</p>
							</div>
						</div>
					</div>
				</div>
			{/if}
		</div>
	{/if}

	{#snippet footer()}
		<div class="flex w-full flex-wrap items-center justify-between gap-2">
			<Button variant="ghost" size="sm" disabled={resolving !== null} onclick={onclose}>
				Cancelar
			</Button>
			<div class="flex flex-wrap items-center gap-2">
				<Button
					variant="secondary"
					size="sm"
					loading={resolving === 'keepLocal'}
					disabled={resolving !== null && resolving !== 'keepLocal'}
					onclick={() => handleResolve('keepLocal')}
				>
					<Laptop class="size-3.5" />
					Conservar local
				</Button>
				<Button
					variant="secondary"
					size="sm"
					loading={resolving === 'keepRemote'}
					disabled={resolving !== null && resolving !== 'keepRemote'}
					onclick={() => handleResolve('keepRemote')}
				>
					<MonitorSmartphone class="size-3.5" />
					Usar versión remota
				</Button>
				<Button
					variant="primary"
					size="sm"
					loading={resolving === 'keepBoth'}
					disabled={resolving !== null && resolving !== 'keepBoth'}
					onclick={() => handleResolve('keepBoth')}
				>
					<CopyCheck class="size-3.5" />
					Conservar ambos
				</Button>
			</div>
		</div>
	{/snippet}
</Modal>
