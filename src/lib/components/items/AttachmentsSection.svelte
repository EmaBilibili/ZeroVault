<script lang="ts">
	import { open as openDialog, save as saveDialog } from '@tauri-apps/plugin-dialog';
	import { Download, ExternalLink, FileText, Paperclip, Trash2 } from 'lucide-svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import {
		attachFile,
		deleteAttachment,
		exportAttachment,
		isAppError,
		openAttachmentSafely
	} from '$lib/ipc/client';
	import { toastState } from '$lib/state/toast.svelte';
	import type { AttachmentMeta } from '$lib/types';

	let {
		itemId,
		attachments,
		readonly = false,
		onchanged
	}: {
		itemId: string;
		attachments: AttachmentMeta[];
		readonly?: boolean;
		onchanged: () => void;
	} = $props();

	let attaching = $state(false);
	let busyId = $state<string | null>(null);
	let busyAction = $state<'open' | 'export' | 'delete' | null>(null);
	let confirmingDeleteId = $state<string | null>(null);
	let errorMsg = $state<string | null>(null);
	let lastItemId: string | null = null;

	$effect(() => {
		if (itemId !== lastItemId) {
			confirmingDeleteId = null;
			errorMsg = null;
			lastItemId = itemId;
		}
	});

	function formatBytes(bytes: number): string {
		if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
		if (bytes < 1024) return `${bytes} B`;
		if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
		if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
		return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
	}

	function truncateHash(hex: string): string {
		if (!hex) return '—';
		if (hex.length <= 16) return hex;
		return `${hex.slice(0, 8)}…${hex.slice(-6)}`;
	}

	async function handleAttach(): Promise<void> {
		if (readonly || attaching) return;
		errorMsg = null;
		try {
			const selected = await openDialog({
				multiple: false,
				directory: false,
				title: 'Seleccionar archivo para cifrar y adjuntar'
			});
			if (!selected || typeof selected !== 'string') return;
			attaching = true;
			await attachFile(itemId, selected);
			toastState.push('Archivo cifrado y adjuntado correctamente', 'success');
			onchanged();
		} catch (err) {
			errorMsg = isAppError(err) ? err.message : 'No se pudo adjuntar el archivo.';
			toastState.push(errorMsg, 'error');
		} finally {
			attaching = false;
		}
	}

	async function handleOpen(att: AttachmentMeta): Promise<void> {
		if (busyId !== null) return;
		busyId = att.id;
		busyAction = 'open';
		errorMsg = null;
		try {
			await openAttachmentSafely(itemId, att.id);
			toastState.push('Adjunto abierto temporalmente (se borrará al bloquear)', 'info');
		} catch (err) {
			errorMsg = isAppError(err) ? err.message : 'No se pudo abrir el archivo adjunto.';
			toastState.push(errorMsg, 'error');
		} finally {
			busyId = null;
			busyAction = null;
		}
	}

	async function handleExport(att: AttachmentMeta): Promise<void> {
		if (busyId !== null) return;
		errorMsg = null;
		try {
			const destPath = await saveDialog({
				defaultPath: att.fileName,
				title: 'Guardar copia descifrada del adjunto'
			});
			if (!destPath || typeof destPath !== 'string') return;
			busyId = att.id;
			busyAction = 'export';
			await exportAttachment(itemId, att.id, destPath);
			toastState.push('Copia del adjunto guardada', 'success');
		} catch (err) {
			errorMsg = isAppError(err) ? err.message : 'No se pudo guardar la copia del adjunto.';
			toastState.push(errorMsg, 'error');
		} finally {
			busyId = null;
			busyAction = null;
		}
	}

	async function handleDelete(att: AttachmentMeta): Promise<void> {
		if (readonly || busyId !== null) return;
		busyId = att.id;
		busyAction = 'delete';
		errorMsg = null;
		try {
			await deleteAttachment(itemId, att.id);
			confirmingDeleteId = null;
			toastState.push('Adjunto eliminado', 'info');
			onchanged();
		} catch (err) {
			errorMsg = isAppError(err) ? err.message : 'No se pudo eliminar el adjunto.';
			toastState.push(errorMsg, 'error');
		} finally {
			busyId = null;
			busyAction = null;
		}
	}
</script>

<div class="space-y-3 rounded-lg border border-border-subtle bg-surface/60 p-3.5">
	<div class="flex flex-wrap items-center justify-between gap-2">
		<div class="flex items-center gap-2">
			<Paperclip class="size-4 text-accent" />
			<h4 class="text-xs font-semibold text-text-primary">Archivos adjuntos cifrados</h4>
			<span class="rounded-md border border-border-subtle bg-surface-elevated px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums text-text-muted">
				{attachments.length}
			</span>
		</div>

		{#if !readonly}
			<Button
				variant="secondary"
				size="sm"
				loading={attaching}
				disabled={busyId !== null}
				onclick={handleAttach}
			>
				{#if !attaching}
					<Paperclip class="size-3.5" />
				{/if}
				Adjuntar archivo
			</Button>
		{/if}
	</div>

	{#if errorMsg}
		<p class="rounded-lg border border-danger/40 bg-danger-soft px-3 py-2 text-xs text-danger">
			{errorMsg}
		</p>
	{/if}

	{#if attachments.length === 0}
		<p class="rounded-lg border border-dashed border-border-subtle bg-canvas/50 px-3 py-3 text-xs text-text-muted">
			No hay archivos adjuntos. Los adjuntos se cifran localmente por fragmentos antes de guardarse en la bóveda.
		</p>
	{:else}
		<ul class="space-y-2">
			{#each attachments as att (att.id)}
				<li class="space-y-2 rounded-lg border border-border-subtle bg-canvas px-3 py-2.5">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<div class="flex min-w-0 flex-1 items-center gap-2.5">
							<div class="flex size-8 shrink-0 items-center justify-center rounded-md border border-border-subtle bg-surface-elevated text-text-secondary">
								<FileText class="size-4" />
							</div>
							<div class="min-w-0 flex-1">
								<p class="truncate text-xs font-semibold text-text-primary" title={att.fileName}>
									{att.fileName}
								</p>
								<p class="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[10px] tabular-nums text-text-muted">
									<span>{formatBytes(att.sizeBytes)}</span>
									<span aria-hidden="true">·</span>
									<span class="truncate" title={`SHA-256: ${att.sha256Hex}`}>
										SHA-256: {truncateHash(att.sha256Hex)}
									</span>
								</p>
							</div>
						</div>

						<div class="flex shrink-0 flex-wrap items-center gap-1.5">
							<Button
								variant="secondary"
								size="sm"
								title="Se borra de forma segura al bloquear o cerrar"
								loading={busyId === att.id && busyAction === 'open'}
								disabled={busyId !== null || attaching}
								onclick={() => handleOpen(att)}
							>
								{#if !(busyId === att.id && busyAction === 'open')}
									<ExternalLink class="size-3.5" />
								{/if}
								Abrir
							</Button>
							<Button
								variant="ghost"
								size="sm"
								loading={busyId === att.id && busyAction === 'export'}
								disabled={busyId !== null || attaching}
								onclick={() => handleExport(att)}
							>
								{#if !(busyId === att.id && busyAction === 'export')}
									<Download class="size-3.5" />
								{/if}
								Guardar copia
							</Button>
							{#if !readonly}
								{#if confirmingDeleteId === att.id}
									<Button
										variant="danger"
										size="sm"
										loading={busyId === att.id && busyAction === 'delete'}
										disabled={busyId !== null || attaching}
										onclick={() => handleDelete(att)}
									>
										Confirmar
									</Button>
									<Button
										variant="ghost"
										size="sm"
										disabled={busyId === att.id}
										onclick={() => (confirmingDeleteId = null)}
									>
										Cancelar
									</Button>
								{:else}
									<Button
										variant="danger"
										size="sm"
										disabled={busyId !== null || attaching}
										onclick={() => (confirmingDeleteId = att.id)}
									>
										<Trash2 class="size-3.5" />
										Eliminar
									</Button>
								{/if}
							{/if}
						</div>
					</div>
				</li>
			{/each}
		</ul>
	{/if}
</div>
