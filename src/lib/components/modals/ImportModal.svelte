<script lang="ts">
	import { open as openDialog } from '@tauri-apps/plugin-dialog';
	import { CheckCircle2, FileWarning, FolderOpen, Upload } from 'lucide-svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import Modal from '$lib/components/ui/Modal.svelte';
	import Select from '$lib/components/ui/Select.svelte';
	import { executeImport, isAppError, previewImport } from '$lib/ipc/client';
	import { toastState } from '$lib/state/toast.svelte';
	import { basename } from '$lib/utils/format';
	import type { ImportFormat, ImportPreview, ImportResult } from '$lib/types';

	let {
		open,
		onclose,
		onimported
	}: {
		open: boolean;
		onclose: () => void;
		onimported: () => void;
	} = $props();

	type Step = 'select' | 'preview' | 'done';

	const formatOptions: { value: ImportFormat; label: string }[] = [
		{ value: 'onePassword1Pux', label: '1Password (.1pux — recomendado)' },
		{ value: 'onePasswordCsv', label: '1Password (CSV)' },
		{ value: 'bitwardenJson', label: 'Bitwarden (JSON)' },
		{ value: 'bitwardenCsv', label: 'Bitwarden (CSV)' },
		{ value: 'browserCsv', label: 'Chrome / Firefox / Brave (CSV)' }
	];

	let step = $state<Step>('select');
	let format = $state<ImportFormat>('bitwardenJson');
	let filePath = $state('');
	let preview = $state<ImportPreview | null>(null);
	let skipDuplicates = $state(true);
	let result = $state<ImportResult | null>(null);
	let loading = $state(false);
	let error = $state<string | null>(null);
	let wasOpen = false;

	function reset(): void {
		step = 'select';
		format = 'bitwardenJson';
		filePath = '';
		preview = null;
		skipDuplicates = true;
		result = null;
		loading = false;
		error = null;
	}

	$effect(() => {
		if (open && !wasOpen) {
			reset();
		}
		wasOpen = open;
	});

	async function pickFile(): Promise<void> {
		error = null;
		const filter =
			format === 'onePassword1Pux'
				? { name: 'Exportación 1Password (.1pux)', extensions: ['1pux'] }
				: format === 'bitwardenJson'
					? { name: 'Archivo JSON', extensions: ['json'] }
					: { name: 'Archivo CSV', extensions: ['csv'] };
		try {
			const selected = await openDialog({
				multiple: false,
				directory: false,
				title: 'Seleccionar archivo a importar',
				filters: [filter]
			});
			if (!selected || typeof selected !== 'string') return;
			filePath = selected;
			loading = true;
			preview = await previewImport(format, selected);
			step = 'preview';
		} catch (err) {
			error = isAppError(err) ? err.message : 'No se pudo leer el archivo seleccionado.';
			preview = null;
			step = 'select';
		} finally {
			loading = false;
		}
	}

	async function handleExecute(): Promise<void> {
		if (!filePath || !preview) return;
		loading = true;
		error = null;
		try {
			const res = await executeImport(format, filePath, skipDuplicates);
			result = res;
			step = 'done';
			toastState.push(
				`Importación completada: ${res.importedCount} elemento${res.importedCount === 1 ? '' : 's'}`,
				'success'
			);
			onimported();
		} catch (err) {
			error = isAppError(err) ? err.message : 'Error al importar los elementos.';
		} finally {
			loading = false;
		}
	}
</script>

<Modal
	{open}
	title="Importar contraseñas"
	subtitle="Importa tus claves desde 1Password, Bitwarden o navegadores de forma 100% local"
	maxWidth="md"
	{onclose}
>
	<div class="space-y-4">
		<!-- Progress pills -->
		<div class="flex flex-wrap items-center gap-x-2 gap-y-1 font-mono text-[11px] font-medium tabular-nums">
			<span class={step === 'select' ? 'text-accent' : 'text-text-muted'}>01 ARCHIVO</span>
			<span class="text-border-strong">/</span>
			<span class={step === 'preview' ? 'text-accent' : 'text-text-muted'}>02 VISTA PREVIA</span>
			<span class="text-border-strong">/</span>
			<span class={step === 'done' ? 'text-secure' : 'text-text-muted'}>03 RESULTADO</span>
		</div>

		{#if error}
			<div class="flex items-start gap-2 rounded-lg border border-danger/40 bg-danger-soft px-3 py-2.5 text-xs text-danger">
				<FileWarning class="mt-0.5 size-4 shrink-0" />
				<span>{error}</span>
			</div>
		{/if}

		{#if step === 'select'}
			<div class="space-y-4 rounded-lg border border-border-subtle bg-surface/60 p-4">
				<div class="space-y-1.5">
					<Select
						id="import-format"
						label="Formato de origen"
						bind:value={format}
						options={formatOptions}
						disabled={loading}
					/>
					{#if format === 'onePassword1Pux'}
						<p class="text-[11px] leading-relaxed text-text-secondary">
							Incluye inicios de sesión, tarjetas, identidades, contraseñas sueltas, 2FA/TOTP, historial y campos extra.
						</p>
					{:else if format === 'onePasswordCsv'}
						<p class="text-[11px] leading-relaxed text-text-secondary">
							Recomendamos usar <span class="font-mono text-text-primary">.1pux</span> si también quieres importar tarjetas, identidades e historial de contraseñas.
						</p>
					{/if}
				</div>

				<div class="flex flex-col items-center justify-center rounded-lg border border-dashed border-border-strong bg-canvas/60 px-4 py-8 text-center">
					<Upload class="size-7 text-text-muted" />
					<p class="mt-2.5 text-sm font-medium text-text-primary">
						Selecciona el archivo exportado
					</p>
					<p class="mt-1 text-xs text-text-secondary">
						Se analizará localmente para detectar duplicados antes de importar.
					</p>
					<Button variant="primary" size="sm" loading={loading} onclick={pickFile} class="mt-4">
						<FolderOpen class="size-3.5" />
						Elegir archivo
					</Button>
				</div>

				<p class="text-[11px] text-text-muted">
					Consejo de seguridad: borra el archivo exportado sin cifrar cuando termines de importar.
				</p>
			</div>
		{:else if step === 'preview' && preview}
			<div class="space-y-4">
				<div class="flex items-center justify-between gap-2 rounded-lg border border-border-subtle bg-surface/60 px-3.5 py-2.5 text-xs">
					<div class="min-w-0">
						<p class="truncate font-medium text-text-primary">{basename(filePath)}</p>
						<p class="text-text-muted">
							{formatOptions.find((o) => o.value === format)?.label ?? format}
						</p>
					</div>
					<Button variant="ghost" size="sm" disabled={loading} onclick={pickFile}>
						Cambiar
					</Button>
				</div>

				<div class="grid grid-cols-2 gap-3">
					<div class="rounded-lg border border-border-subtle bg-surface-elevated p-3">
						<p class="text-[11px] text-text-muted">Encontrados</p>
						<p class="mt-1 font-mono text-2xl font-semibold tabular-nums text-text-primary">
							{preview.totalCount}
						</p>
					</div>
					<div class="rounded-lg border border-border-subtle bg-surface-elevated p-3">
						<p class="text-[11px] text-text-muted">Posibles duplicados</p>
						<p class="mt-1 font-mono text-2xl font-semibold tabular-nums {preview.duplicateCount > 0 ? 'text-warning' : 'text-secure'}">
							{preview.duplicateCount}
						</p>
					</div>
				</div>

				{#if preview.sampleTitles.length > 0}
					<div class="space-y-1.5">
						<p class="text-xs font-medium text-text-secondary">Vista previa de títulos</p>
						<div class="flex flex-wrap gap-1.5 rounded-lg border border-border-subtle bg-canvas p-2.5">
							{#each preview.sampleTitles as title, i (i)}
								<span class="rounded-md border border-border-subtle bg-surface-elevated px-2 py-0.5 text-xs text-text-secondary">
									{title}
								</span>
							{/each}
						</div>
					</div>
				{/if}

				<label class="flex cursor-pointer items-center gap-2.5 rounded-lg border border-border-subtle bg-surface/60 px-3 py-2.5 text-xs text-text-primary">
					<input
						type="checkbox"
						bind:checked={skipDuplicates}
						disabled={loading}
						class="accent-accent"
					/>
					<span>Omitir posibles duplicados (recomendado)</span>
				</label>
			</div>
		{:else if step === 'done' && result}
			<div class="flex flex-col items-center rounded-lg border border-secure/30 bg-secure-soft px-5 py-7 text-center">
				<CheckCircle2 class="size-9 text-secure" />
				<h3 class="mt-3 text-base font-semibold text-text-primary">Importación completada</h3>
				<div class="mt-4 flex gap-6 text-sm">
					<div>
						<span class="block font-mono text-xl font-bold tabular-nums text-secure">{result.importedCount}</span>
						<span class="text-xs text-text-secondary">Importados</span>
					</div>
					<div>
						<span class="block font-mono text-xl font-bold tabular-nums text-text-secondary">{result.skippedCount}</span>
						<span class="text-xs text-text-secondary">Omitidos</span>
					</div>
				</div>
			</div>
		{/if}
	</div>

	{#snippet footer()}
		{#if step === 'select'}
			<Button variant="secondary" onclick={onclose} disabled={loading}>
				Cancelar
			</Button>
		{:else if step === 'preview'}
			<Button variant="secondary" onclick={() => { step = 'select'; error = null; }} disabled={loading}>
				Atrás
			</Button>
			<Button
				variant="primary"
				onclick={handleExecute}
				loading={loading}
				disabled={!preview || preview.totalCount === 0}
			>
				Importar ahora
			</Button>
		{:else}
			<Button variant="primary" onclick={onclose}>
				Listo
			</Button>
		{/if}
	{/snippet}
</Modal>
