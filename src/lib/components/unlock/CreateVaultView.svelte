<script lang="ts">
	import { appDataDir, join } from '@tauri-apps/api/path';
	import { open, save } from '@tauri-apps/plugin-dialog';
	import {
		AlertTriangle,
		ArrowLeft,
		Eye,
		EyeOff,
		FolderOpen,
		FolderPlus,
		Lock,
		ShieldCheck
	} from 'lucide-svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import StrengthMeter from '$lib/components/ui/StrengthMeter.svelte';
	import { createVault, isTauriRuntime } from '$lib/ipc/client';
	import type { VaultStatus } from '$lib/types';
	import { basename, getErrorMessage } from '$lib/utils/format';

	interface Props {
		oncreated: (status: VaultStatus) => void;
		onswitchToUnlock: (path?: string) => void;
		onback?: () => void;
	}

	let { oncreated, onswitchToUnlock, onback }: Props = $props();

	let customPath = $state<string | null>(null);
	let masterPassword = $state('');
	let confirmPassword = $state('');
	let showPassword = $state(false);
	let showConfirm = $state(false);
	let submitting = $state(false);
	let errorMsg = $state<string | null>(null);

	const passwordsMatch = $derived(
		confirmPassword.length > 0 && masterPassword === confirmPassword
	);
	const mismatch = $derived(confirmPassword.length > 0 && masterPassword !== confirmPassword);
	const canSubmit = $derived(
		!submitting && masterPassword.length >= 8 && masterPassword === confirmPassword
	);

	async function pickSaveLocation(): Promise<void> {
		if (!isTauriRuntime()) return;
		errorMsg = null;
		try {
			const selected = await save({
				title: 'Elegir ubicación de la nueva bóveda',
				defaultPath: 'zerovault.vaultdb',
				filters: [{ name: 'Bóveda ZeroVault', extensions: ['vaultdb'] }]
			});
			if (selected) {
				customPath = selected.endsWith('.vaultdb') ? selected : `${selected}.vaultdb`;
			}
		} catch (err) {
			errorMsg = getErrorMessage(err, 'No se pudo abrir el selector de archivos.');
		}
	}

	async function openExistingVault(): Promise<void> {
		if (!isTauriRuntime()) {
			onswitchToUnlock();
			return;
		}
		errorMsg = null;
		try {
			const selected = await open({
				title: 'Abrir bóveda existente',
				multiple: false,
				directory: false,
				filters: [{ name: 'Bóveda ZeroVault', extensions: ['vaultdb', 'db', 'kdb'] }]
			});
			if (typeof selected === 'string' && selected.trim()) {
				onswitchToUnlock(selected);
			}
		} catch (err) {
			errorMsg = getErrorMessage(err, 'No se pudo abrir el archivo de bóveda.');
		}
	}

	async function resolveTargetPath(): Promise<string> {
		if (customPath) return customPath;
		try {
			const dir = await appDataDir();
			return await join(dir, 'vault.vaultdb');
		} catch {
			return 'vault.vaultdb';
		}
	}

	async function handleSubmit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		errorMsg = null;

		if (masterPassword.length < 8) {
			errorMsg = 'La contraseña maestra debe tener al menos 8 caracteres.';
			return;
		}
		if (masterPassword !== confirmPassword) {
			errorMsg = 'Las contraseñas no coinciden.';
			return;
		}

		submitting = true;
		try {
			const path = await resolveTargetPath();
			const status = await createVault(path, masterPassword);
			masterPassword = '';
			confirmPassword = '';
			oncreated(status);
		} catch (err) {
			errorMsg = getErrorMessage(err, 'No se pudo crear la bóveda.');
		} finally {
			submitting = false;
		}
	}
</script>

<main class="flex min-h-screen items-center justify-center bg-canvas px-4 py-8 text-text-primary">
	<div class="w-full max-w-md space-y-5">
		{#if onback}
			<div>
				<button
					type="button"
					onclick={onback}
					disabled={submitting}
					class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg px-2 py-1.5 text-xs font-medium text-text-secondary transition-colors hover:bg-surface hover:text-text-primary disabled:cursor-not-allowed disabled:opacity-50"
				>
					<ArrowLeft class="h-4 w-4" />
					Volver
				</button>
			</div>
		{/if}

		<div class="flex flex-col items-center text-center">
			<div
				class="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl border border-accent/30 bg-accent-soft text-accent shadow-lg shadow-accent/10"
			>
				<ShieldCheck class="h-7 w-7" />
			</div>
			<h1 class="text-2xl font-semibold tracking-tight text-text-primary">ZeroVault</h1>
			<p class="mt-1.5 max-w-xs text-sm text-text-secondary">
				Tus claves viven solo en tu PC. Cero nube, cero telemetría, cifrado local.
			</p>
		</div>

		<section
			class="rounded-2xl border border-border-subtle bg-surface p-6 shadow-2xl shadow-black/50"
		>
			<div class="mb-5">
				<h2 class="text-base font-semibold text-text-primary">Crear nueva bóveda</h2>
				<p class="mt-0.5 text-xs text-text-muted">
					Define una contraseña maestra sólida para cifrar todos tus datos con Argon2id y
					XChaCha20-Poly1305.
				</p>
			</div>

			<form onsubmit={handleSubmit} class="space-y-4">
				<!-- Master password -->
				<div class="space-y-2">
					<label for="create-master-pw" class="block text-xs font-medium text-text-secondary">
						Contraseña maestra
					</label>
					<div class="relative">
						<Lock
							class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-text-muted"
						/>
						<input
							id="create-master-pw"
							type={showPassword ? 'text' : 'password'}
							bind:value={masterPassword}
							autocomplete="new-password"
							placeholder="Mínimo 8 caracteres (ideal 16+)"
							class="h-10 w-full rounded-lg border border-border-strong bg-surface-elevated pl-9 pr-10 text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/30 {showPassword
								? 'font-mono'
								: ''}"
						/>
						<button
							type="button"
							onclick={() => (showPassword = !showPassword)}
							aria-label={showPassword ? 'Ocultar contraseña' : 'Mostrar contraseña'}
							class="absolute right-2 top-1/2 flex h-7 w-7 -translate-y-1/2 cursor-pointer items-center justify-center rounded-md text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary"
						>
							{#if showPassword}
								<EyeOff class="h-4 w-4" />
							{:else}
								<Eye class="h-4 w-4" />
							{/if}
						</button>
					</div>
					<StrengthMeter password={masterPassword} />
				</div>

				<!-- Confirm password -->
				<div class="space-y-1.5">
					<label for="create-confirm-pw" class="block text-xs font-medium text-text-secondary">
						Confirmar contraseña maestra
					</label>
					<div class="relative">
						<Lock
							class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-text-muted"
						/>
						<input
							id="create-confirm-pw"
							type={showConfirm ? 'text' : 'password'}
							bind:value={confirmPassword}
							autocomplete="new-password"
							placeholder="Repite la contraseña maestra"
							class="h-10 w-full rounded-lg border bg-surface-elevated pl-9 pr-10 text-sm text-text-primary placeholder:text-text-muted focus:outline-none focus:ring-2 {mismatch
								? 'border-danger focus:border-danger focus:ring-danger/30'
								: passwordsMatch
									? 'border-secure/60 focus:border-secure focus:ring-secure/30'
									: 'border-border-strong focus:border-accent focus:ring-accent/30'} {showConfirm
								? 'font-mono'
								: ''}"
						/>
						<button
							type="button"
							onclick={() => (showConfirm = !showConfirm)}
							aria-label={showConfirm ? 'Ocultar confirmación' : 'Mostrar confirmación'}
							class="absolute right-2 top-1/2 flex h-7 w-7 -translate-y-1/2 cursor-pointer items-center justify-center rounded-md text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary"
						>
							{#if showConfirm}
								<EyeOff class="h-4 w-4" />
							{:else}
								<Eye class="h-4 w-4" />
							{/if}
						</button>
					</div>
					{#if mismatch}
						<p class="text-[11px] text-danger">Las contraseñas no coinciden.</p>
					{/if}
				</div>

				<!-- Optional vault location -->
				<div
					class="flex items-center justify-between gap-3 rounded-xl border border-border-subtle bg-surface-elevated/70 px-3 py-2.5"
				>
					<div class="min-w-0">
						<p class="text-[11px] font-medium text-text-secondary">Ubicación del archivo</p>
						<p class="truncate font-mono text-[11px] text-text-muted" title={customPath ?? ''}>
							{customPath ? basename(customPath) : 'Predeterminada (datos de la aplicación)'}
						</p>
					</div>
					<Button variant="ghost" size="sm" onclick={pickSaveLocation}>
						<FolderPlus class="h-3.5 w-3.5" />
						Cambiar
					</Button>
				</div>

				<!-- No recovery warning -->
				<div
					class="flex items-start gap-2.5 rounded-xl border border-warning/30 bg-warning-soft px-3.5 py-2.5 text-xs leading-relaxed text-warning"
				>
					<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
					<p>
						<strong class="font-semibold">No existe recuperación mágica:</strong> si olvidas tu
						contraseña maestra, nadie puede abrir tu bóveda.
					</p>
				</div>

				{#if errorMsg}
					<div
						class="rounded-lg border border-danger/30 bg-danger-soft px-3 py-2 text-xs text-danger"
					>
						{errorMsg}
					</div>
				{/if}

				<Button type="submit" variant="primary" disabled={!canSubmit} loading={submitting} class="w-full h-10">
					{submitting ? 'Creando bóveda cifrada…' : 'Crear bóveda'}
				</Button>
			</form>
		</section>

		{#if !onback}
			<div class="flex items-center justify-center">
				<button
					type="button"
					onclick={openExistingVault}
					class="inline-flex cursor-pointer items-center gap-2 rounded-lg px-3 py-1.5 text-xs text-text-secondary transition-colors hover:bg-surface hover:text-text-primary"
				>
					<FolderOpen class="h-3.5 w-3.5" />
					Abrir una bóveda existente (.vaultdb)
				</button>
			</div>
		{/if}
	</div>
</main>
