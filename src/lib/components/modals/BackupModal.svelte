<script lang="ts">
	import { onDestroy } from 'svelte';
	import { open as openDialog, save as saveDialog } from '@tauri-apps/plugin-dialog';
	import {
		Archive,
		Eye,
		EyeOff,
		FolderOpen,
		HardDrive,
		Save,
		TriangleAlert
	} from 'lucide-svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import Modal from '$lib/components/ui/Modal.svelte';
	import Select from '$lib/components/ui/Select.svelte';
	import StrengthMeter from '$lib/components/ui/StrengthMeter.svelte';
	import {
		estimatePasswordStrength,
		exportEncryptedBackup,
		exportPlaintext,
		isAppError,
		restoreEncryptedBackup
	} from '$lib/ipc/client';
	import { toastState } from '$lib/state/toast.svelte';
	import { basename } from '$lib/utils/format';
	import type { ExportFormat, PasswordStrength } from '$lib/types';

	let {
		open,
		onclose
	}: {
		open: boolean;
		onclose: () => void;
	} = $props();

	type BackupTab = 'create' | 'restore' | 'plaintext';

	const exportFormatOptions: { value: ExportFormat; label: string }[] = [
		{ value: 'json', label: 'JSON (completo)' },
		{ value: 'csv', label: 'CSV (tabla de logins)' }
	];

	let tab = $state<BackupTab>('create');
	let busy = $state(false);
	let error = $state<string | null>(null);

	// Create encrypted backup
	let backupDestPath = $state('');
	let backupPassword = $state('');
	let backupConfirm = $state('');
	let showBackupPassword = $state(false);
	let backupStrength = $state<PasswordStrength | null>(null);

	// Restore encrypted backup
	let restoreSrcPath = $state('');
	let restoreDestPath = $state('');
	let restorePassword = $state('');
	let showRestorePassword = $state(false);

	// Export plaintext
	let exportFormat = $state<ExportFormat>('json');
	let exportDestPath = $state('');
	let masterPassword = $state('');
	let showMasterPassword = $state(false);

	let wasOpen = false;
	let strengthTimer: ReturnType<typeof setTimeout> | null = null;
	let strengthVersion = 0;

	function clearSecrets(): void {
		backupPassword = '';
		backupConfirm = '';
		showBackupPassword = false;
		backupStrength = null;
		restorePassword = '';
		showRestorePassword = false;
		masterPassword = '';
		showMasterPassword = false;
		error = null;
	}

	function resetAll(): void {
		clearSecrets();
		tab = 'create';
		backupDestPath = '';
		restoreSrcPath = '';
		restoreDestPath = '';
		exportDestPath = '';
		exportFormat = 'json';
		busy = false;
	}

	$effect(() => {
		if (open && !wasOpen) {
			resetAll();
		} else if (!open && wasOpen) {
			clearSecrets();
		}
		wasOpen = open;
	});

	$effect(() => {
		const pw = backupPassword;
		if (strengthTimer !== null) clearTimeout(strengthTimer);
		if (!open || tab !== 'create' || !pw) {
			backupStrength = null;
			return;
		}
		const version = ++strengthVersion;
		strengthTimer = setTimeout(async () => {
			try {
				const res = await estimatePasswordStrength(pw);
				if (version === strengthVersion) {
					backupStrength = res;
				}
			} catch {
				// Ignore transient error
			}
		}, 160);
	});

	function switchTab(next: BackupTab): void {
		if (busy) return;
		clearSecrets();
		tab = next;
	}

	function todayStamp(): string {
		return new Date().toISOString().slice(0, 10);
	}

	async function pickBackupDest(): Promise<void> {
		const selected = await saveDialog({
			title: 'Guardar backup cifrado',
			defaultPath: `zerovault-backup-${todayStamp()}.zvbak`,
			filters: [{ name: 'Backup cifrado ZeroVault', extensions: ['zvbak'] }]
		});
		if (selected) backupDestPath = selected;
	}

	async function pickRestoreSrc(): Promise<void> {
		const selected = await openDialog({
			multiple: false,
			directory: false,
			title: 'Seleccionar backup cifrado',
			filters: [{ name: 'Backup cifrado ZeroVault', extensions: ['zvbak'] }]
		});
		if (selected && typeof selected === 'string') restoreSrcPath = selected;
	}

	async function pickRestoreDest(): Promise<void> {
		const selected = await saveDialog({
			title: 'Destino de la bóveda restaurada',
			defaultPath: `zerovault-restored-${todayStamp()}.vaultdb`,
			filters: [{ name: 'Bóveda ZeroVault', extensions: ['vaultdb', 'db'] }]
		});
		if (selected) restoreDestPath = selected;
	}

	async function pickExportDest(): Promise<void> {
		const ext = exportFormat === 'json' ? 'json' : 'csv';
		const selected = await saveDialog({
			title: 'Guardar exportación sin cifrar',
			defaultPath: `zerovault-export-${todayStamp()}.${ext}`,
			filters: [{ name: ext.toUpperCase(), extensions: [ext] }]
		});
		if (selected) exportDestPath = selected;
	}

	async function handleCreateBackup(): Promise<void> {
		error = null;
		if (!backupDestPath) {
			error = 'Elige dónde guardar el archivo de backup.';
			return;
		}
		if (backupPassword.length < 8) {
			error = 'La contraseña del backup debe tener al menos 8 caracteres.';
			return;
		}
		if (backupPassword !== backupConfirm) {
			error = 'Las contraseñas del backup no coinciden.';
			return;
		}
		busy = true;
		try {
			await exportEncryptedBackup(backupDestPath, backupPassword);
			toastState.push(`Backup cifrado guardado en ${basename(backupDestPath)}`, 'success');
			clearSecrets();
			onclose();
		} catch (err) {
			error = isAppError(err) ? err.message : 'No se pudo crear el backup cifrado.';
		} finally {
			busy = false;
		}
	}

	async function handleRestoreBackup(): Promise<void> {
		error = null;
		if (!restoreSrcPath || !restoreDestPath) {
			error = 'Selecciona el archivo de backup y la ruta de destino.';
			return;
		}
		if (!restorePassword) {
			error = 'Introduce la contraseña con la que se protegió el backup.';
			return;
		}
		busy = true;
		try {
			await restoreEncryptedBackup(restoreSrcPath, restorePassword, restoreDestPath);
			toastState.push(`Bóveda restaurada en ${basename(restoreDestPath)}`, 'success');
			clearSecrets();
			onclose();
		} catch (err) {
			error = isAppError(err) ? err.message : 'No se pudo restaurar el backup.';
		} finally {
			busy = false;
		}
	}

	async function handleExportPlaintext(): Promise<void> {
		error = null;
		if (!exportDestPath) {
			error = 'Elige la ruta de destino para la exportación.';
			return;
		}
		if (!masterPassword) {
			error = 'Debes re-ingresar tu contraseña maestra para confirmar.';
			return;
		}
		busy = true;
		try {
			await exportPlaintext(exportFormat, exportDestPath, masterPassword);
			toastState.push('Exportación completada. Guarda el archivo en un lugar seguro.', 'warning');
			clearSecrets();
			onclose();
		} catch (err) {
			error = isAppError(err) ? err.message : 'No se pudo exportar la bóveda.';
		} finally {
			busy = false;
		}
	}

	onDestroy(() => {
		clearSecrets();
		if (strengthTimer !== null) clearTimeout(strengthTimer);
	});
</script>

<Modal
	{open}
	title="Copias de seguridad y exportación"
	subtitle="Protege tu bóveda con backups cifrados portables"
	maxWidth="lg"
	{onclose}
>
	<div class="space-y-4">
		<!-- Tabs -->
		<div class="grid grid-cols-1 gap-1 rounded-lg border border-border-subtle bg-canvas p-1 sm:grid-cols-3">
			<button
				type="button"
				onclick={() => switchTab('create')}
				class="flex cursor-pointer items-center justify-center gap-1.5 rounded-md border px-2.5 py-2 text-xs font-medium transition-colors {tab === 'create'
					? 'border-border-strong bg-surface-elevated text-text-primary'
					: 'border-transparent text-text-secondary hover:text-text-primary'}"
			>
				<Archive class="size-3.5 shrink-0 text-secure" />
				<span class="truncate">Crear backup</span>
			</button>
			<button
				type="button"
				onclick={() => switchTab('restore')}
				class="flex cursor-pointer items-center justify-center gap-1.5 rounded-md border px-2.5 py-2 text-xs font-medium transition-colors {tab === 'restore'
					? 'border-border-strong bg-surface-elevated text-text-primary'
					: 'border-transparent text-text-secondary hover:text-text-primary'}"
			>
				<HardDrive class="size-3.5 shrink-0 text-info" />
				<span class="truncate">Restaurar backup</span>
			</button>
			<button
				type="button"
				onclick={() => switchTab('plaintext')}
				class="flex cursor-pointer items-center justify-center gap-1.5 rounded-md border px-2.5 py-2 text-xs font-medium transition-colors {tab === 'plaintext'
					? 'border-border-strong bg-surface-elevated text-text-primary'
					: 'border-transparent text-text-secondary hover:text-text-primary'}"
			>
				<TriangleAlert class="size-3.5 shrink-0 text-danger" />
				<span class="truncate">Exportar sin cifrar</span>
			</button>
		</div>

		{#if error}
			<div class="rounded-lg border border-danger/40 bg-danger-soft px-3 py-2 text-xs text-danger">
				{error}
			</div>
		{/if}

		{#if tab === 'create'}
			<div class="space-y-4 rounded-lg border border-border-subtle bg-surface/60 p-4">
				<p class="text-xs leading-relaxed text-text-secondary">
					Guarda una copia cifrada en un pendrive o disco externo por si falla tu equipo. El archivo incluye verificación de integridad y solo puede abrirse con la contraseña que elijas aquí.
				</p>

				<div>
					<span class="mb-1.5 block text-xs font-medium text-text-secondary">Archivo de destino</span>
					<div class="flex items-center gap-2">
						<input
							type="text"
							readonly
							value={backupDestPath}
							placeholder="Selecciona dónde guardar..."
							aria-label="Ruta de destino del backup cifrado"
							class="min-w-0 flex-1 rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-xs text-text-primary placeholder:text-text-muted"
						/>
						<Button variant="secondary" size="sm" onclick={pickBackupDest} disabled={busy}>
							<Save class="size-3.5" />
							Elegir
						</Button>
					</div>
				</div>

				<div class="space-y-2">
					<label for="backup-pw" class="block text-xs font-medium text-text-secondary">
						Contraseña del backup
					</label>
					<div class="relative flex items-center">
						<input
							id="backup-pw"
							type={showBackupPassword ? 'text' : 'password'}
							bind:value={backupPassword}
							autocomplete="new-password"
							placeholder="Mínimo 8 caracteres"
							class="w-full rounded-lg border border-border-subtle bg-canvas py-2 pl-3 pr-10 font-mono text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
						/>
						<button
							type="button"
							onclick={() => (showBackupPassword = !showBackupPassword)}
							class="absolute right-2 rounded p-1 text-text-muted hover:text-text-primary"
							aria-label={showBackupPassword ? 'Ocultar contraseña' : 'Mostrar contraseña'}
						>
							{#if showBackupPassword}
								<EyeOff class="size-4" />
							{:else}
								<Eye class="size-4" />
							{/if}
						</button>
					</div>
					{#if backupPassword}
						<StrengthMeter password={backupPassword} strength={backupStrength} />
					{/if}
				</div>

				<div>
					<label for="backup-pw-confirm" class="mb-1.5 block text-xs font-medium text-text-secondary">
						Confirmar contraseña del backup
					</label>
					<input
						id="backup-pw-confirm"
						type={showBackupPassword ? 'text' : 'password'}
						bind:value={backupConfirm}
						autocomplete="new-password"
						placeholder="Repite la contraseña"
						class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 font-mono text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
					/>
				</div>
			</div>
		{:else if tab === 'restore'}
			<div class="space-y-4 rounded-lg border border-border-subtle bg-surface/60 p-4">
				<p class="text-xs leading-relaxed text-text-secondary">
					Restaura un archivo <span class="font-mono text-text-primary">.zvbak</span> hacia un nuevo archivo de bóveda. No sobrescribe automáticamente tu bóveda activa.
				</p>

				<div>
					<span class="mb-1.5 block text-xs font-medium text-text-secondary">Archivo de backup cifrado</span>
					<div class="flex items-center gap-2">
						<input
							type="text"
							readonly
							value={restoreSrcPath}
							placeholder="Selecciona el archivo .zvbak..."
							aria-label="Archivo de backup de origen"
							class="min-w-0 flex-1 rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-xs text-text-primary placeholder:text-text-muted"
						/>
						<Button variant="secondary" size="sm" onclick={pickRestoreSrc} disabled={busy}>
							<FolderOpen class="size-3.5" />
							Abrir
						</Button>
					</div>
				</div>

				<div>
					<span class="mb-1.5 block text-xs font-medium text-text-secondary">Guardar bóveda restaurada en</span>
					<div class="flex items-center gap-2">
						<input
							type="text"
							readonly
							value={restoreDestPath}
							placeholder="Selecciona ruta de destino..."
							aria-label="Ruta de destino de la bóveda restaurada"
							class="min-w-0 flex-1 rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-xs text-text-primary placeholder:text-text-muted"
						/>
						<Button variant="secondary" size="sm" onclick={pickRestoreDest} disabled={busy}>
							<Save class="size-3.5" />
							Elegir
						</Button>
					</div>
				</div>

				<div>
					<label for="restore-pw" class="mb-1.5 block text-xs font-medium text-text-secondary">
						Contraseña del backup
					</label>
					<div class="relative flex items-center">
						<input
							id="restore-pw"
							type={showRestorePassword ? 'text' : 'password'}
							bind:value={restorePassword}
							autocomplete="off"
							placeholder="Contraseña del archivo .zvbak"
							class="w-full rounded-lg border border-border-subtle bg-canvas py-2 pl-3 pr-10 font-mono text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
						/>
						<button
							type="button"
							onclick={() => (showRestorePassword = !showRestorePassword)}
							class="absolute right-2 rounded p-1 text-text-muted hover:text-text-primary"
							aria-label={showRestorePassword ? 'Ocultar contraseña' : 'Mostrar contraseña'}
						>
							{#if showRestorePassword}
								<EyeOff class="size-4" />
							{:else}
								<Eye class="size-4" />
							{/if}
						</button>
					</div>
				</div>
			</div>
		{:else}
			<div class="space-y-4">
				<div class="flex items-start gap-3 rounded-lg border border-danger/50 bg-danger-soft p-3.5 text-xs text-danger">
					<TriangleAlert class="mt-0.5 size-5 shrink-0" />
					<div class="space-y-1">
						<p class="font-semibold">Advertencia de seguridad</p>
						<p class="leading-relaxed text-danger/90">
							Este archivo contendrá todas tus contraseñas, códigos 2FA y notas en <strong>texto plano sin cifrar</strong>. Cualquier programa o persona con acceso al archivo podrá leerlo. Úsalo solo para migrar y bórralo inmediatamente después.
						</p>
					</div>
				</div>

				<div class="space-y-4 rounded-lg border border-border-subtle bg-surface/60 p-4">
					<Select
						id="export-format"
						label="Formato"
						bind:value={exportFormat}
						options={exportFormatOptions}
						disabled={busy}
					/>

					<div>
						<span class="mb-1.5 block text-xs font-medium text-text-secondary">Archivo de destino</span>
						<div class="flex items-center gap-2">
							<input
								type="text"
								readonly
								value={exportDestPath}
								placeholder="Selecciona dónde exportar..."
								aria-label="Ruta de destino de exportación sin cifrar"
								class="min-w-0 flex-1 rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-xs text-text-primary placeholder:text-text-muted"
							/>
							<Button variant="secondary" size="sm" onclick={pickExportDest} disabled={busy}>
								<Save class="size-3.5" />
								Elegir
							</Button>
						</div>
					</div>

					<div>
						<label for="export-master-pw" class="mb-1.5 block text-xs font-medium text-text-secondary">
							Confirma tu contraseña maestra
						</label>
						<div class="relative flex items-center">
							<input
								id="export-master-pw"
								type={showMasterPassword ? 'text' : 'password'}
								bind:value={masterPassword}
								autocomplete="current-password"
								placeholder="Introduce tu contraseña maestra"
								class="w-full rounded-lg border border-border-subtle bg-canvas py-2 pl-3 pr-10 font-mono text-sm text-text-primary placeholder:text-text-muted focus:border-danger focus:outline-none"
							/>
							<button
								type="button"
								onclick={() => (showMasterPassword = !showMasterPassword)}
								class="absolute right-2 rounded p-1 text-text-muted hover:text-text-primary"
								aria-label={showMasterPassword ? 'Ocultar contraseña' : 'Mostrar contraseña'}
							>
								{#if showMasterPassword}
									<EyeOff class="size-4" />
								{:else}
									<Eye class="size-4" />
								{/if}
							</button>
						</div>
					</div>
				</div>
			</div>
		{/if}
	</div>

	{#snippet footer()}
		<Button variant="secondary" onclick={onclose} disabled={busy}>
			Cancelar
		</Button>
		{#if tab === 'create'}
			<Button variant="primary" loading={busy} onclick={handleCreateBackup}>
				Crear backup cifrado
			</Button>
		{:else if tab === 'restore'}
			<Button variant="primary" loading={busy} onclick={handleRestoreBackup}>
				Restaurar backup
			</Button>
		{:else}
			<Button variant="danger" loading={busy} onclick={handleExportPlaintext}>
				Exportar sin cifrar
			</Button>
		{/if}
	{/snippet}
</Modal>
