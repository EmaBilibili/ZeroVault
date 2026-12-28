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
		Lock
	} from 'lucide-svelte';
	import BrandMark from '$lib/components/ui/BrandMark.svelte';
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

<main
	class="flex min-h-screen items-center justify-center overflow-x-hidden bg-canvas px-4 py-6 text-text-primary sm:py-8"
>
	<div class="w-full max-w-md min-w-0 space-y-5">
		{#if onback}
			<div>
				<button
					type="button"
					onclick={onback}
					disabled={submitting}
					class="inline-flex min-h-[40px] cursor-pointer items-center gap-1.5 rounded-md px-2 py-1.5 text-xs font-medium text-text-secondary transition-colors hover:bg-surface hover:text-text-primary disabled:cursor-not-allowed disabled:opacity-50 sm:min-h-0"
				>
					<ArrowLeft class="h-4 w-4" />
					<span>Volver</span>
				</button>
			</div>
		{/if}

		<header class="flex flex-col items-center text-center">
			<div
				class="mb-4 flex h-14 w-14 items-center justify-center rounded-lg border border-border-strong bg-surface"
			>
				<BrandMark size={34} />
			</div>
			<h1 class="text-2xl font-semibold tracking-tight text-text-primary">ZeroVault</h1>
			<p class="mt-1.5 max-w-xs text-xs leading-relaxed text-text-secondary">
				Tus claves viven solo en este dispositivo. Cero nube, cero telemetría, cifrado local.
			</p>
		</header>

		<section class="rounded-lg border border-border-strong bg-surface p-4 sm:p-6">
			<div class="mb-5 border-b border-border-subtle pb-4">
				<h2 class="text-base font-semibold tracking-tight text-text-primary">
					Crear nueva bóveda
				</h2>
				<p class="mt-1 text-xs leading-relaxed text-text-secondary">
					Define una contraseña maestra sólida para cifrar tus datos con
					<span class="font-mono text-[11px] text-text-primary">Argon2id</span> y
					<span class="font-mono text-[11px] text-text-primary">XChaCha20-Poly1305</span>.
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
							class="min-h-[44px] w-full rounded-md border border-border-strong bg-surface-elevated pl-9 pr-11 text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent sm:h-10 sm:min-h-0 sm:pr-10 {showPassword
								? 'font-mono'
								: ''}"
						/>
						<button
							type="button"
							onclick={() => (showPassword = !showPassword)}
							aria-label={showPassword ? 'Ocultar contraseña' : 'Mostrar contraseña'}
							class="absolute right-1 top-1/2 flex h-9 w-9 -translate-y-1/2 cursor-pointer items-center justify-center rounded-md text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary sm:right-1.5 sm:h-7 sm:w-7"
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
							class="min-h-[44px] w-full rounded-md border bg-surface-elevated pl-9 pr-11 text-sm text-text-primary placeholder:text-text-muted focus:outline-none focus:ring-1 sm:h-10 sm:min-h-0 sm:pr-10 {mismatch
								? 'border-danger focus:border-danger focus:ring-danger'
								: passwordsMatch
									? 'border-secure/70 focus:border-secure focus:ring-secure'
									: 'border-border-strong focus:border-accent focus:ring-accent'} {showConfirm
								? 'font-mono'
								: ''}"
						/>
						<button
							type="button"
							onclick={() => (showConfirm = !showConfirm)}
							aria-label={showConfirm ? 'Ocultar confirmación' : 'Mostrar confirmación'}
							class="absolute right-1 top-1/2 flex h-9 w-9 -translate-y-1/2 cursor-pointer items-center justify-center rounded-md text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary sm:right-1.5 sm:h-7 sm:w-7"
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
					class="flex items-center justify-between gap-3 rounded-md border border-border-subtle bg-canvas/60 px-3 py-2.5"
				>
					<div class="min-w-0">
						<p
							class="font-mono text-[10px] font-medium tracking-[0.08em] text-text-muted uppercase"
						>
							Ubicación del archivo
						</p>
						<p
							class="mt-0.5 truncate font-mono text-[11px] text-text-secondary"
							title={customPath ?? ''}
						>
							{customPath ? basename(customPath) : 'Predeterminada (datos de la aplicación)'}
						</p>
					</div>
					<Button
						variant="secondary"
						size="sm"
						onclick={pickSaveLocation}
						class="min-h-[36px] sm:min-h-0"
					>
						<FolderPlus class="h-3.5 w-3.5" />
						Cambiar
					</Button>
				</div>

				<!-- No recovery warning -->
				<div
					class="flex items-start gap-2.5 rounded-md border border-warning/40 bg-warning-soft px-3 py-2.5 text-xs leading-relaxed text-warning"
				>
					<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
					<p>
						<strong class="font-semibold">No existe recuperación mágica:</strong> si olvidas tu
						contraseña maestra, nadie puede abrir tu bóveda.
					</p>
				</div>

				{#if errorMsg}
					<div
						role="alert"
						class="rounded-md border border-danger/40 bg-danger-soft px-3 py-2 text-xs text-danger"
					>
						{errorMsg}
					</div>
				{/if}

				<Button
					type="submit"
					variant="primary"
					disabled={!canSubmit}
					loading={submitting}
					class="min-h-[44px] w-full sm:h-10"
				>
					{submitting ? 'Creando bóveda cifrada…' : 'Crear bóveda'}
				</Button>
			</form>
		</section>

		{#if !onback}
			<div class="flex items-center justify-center">
				<button
					type="button"
					onclick={openExistingVault}
					class="inline-flex min-h-[40px] cursor-pointer items-center gap-2 rounded-md px-3 py-1.5 text-xs text-text-secondary transition-colors hover:bg-surface hover:text-text-primary sm:min-h-0"
				>
					<FolderOpen class="h-3.5 w-3.5" />
					<span>Abrir una bóveda existente (.vaultdb)</span>
				</button>
			</div>
		{/if}
	</div>
</main>
