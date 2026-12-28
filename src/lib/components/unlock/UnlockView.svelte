<script lang="ts">
	import { onMount } from 'svelte';
	import { open } from '@tauri-apps/plugin-dialog';
	import {
		Clock,
		Eye,
		EyeOff,
		Fingerprint,
		FingerprintPattern,
		FolderOpen,
		KeyRound,
		Laptop,
		Lock,
		PlusCircle,
		ShieldCheck
	} from 'lucide-svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import {
		biometricIsAvailable,
		biometricIsEnabled,
		biometricUnlock,
		isAppError,
		isTauriRuntime,
		switchVaultProfile,
		unlockVault,
		unlockVaultWithOs
	} from '$lib/ipc/client';
	import { vaultState } from '$lib/state/vault.svelte';
	import type { VaultStatus } from '$lib/types';
	import { basename, getErrorMessage } from '$lib/utils/format';

	interface Props {
		vaultPath: string | null;
		initialRetryAfterSecs?: number;
		onunlocked: (status: VaultStatus) => void;
		onpathChange: (path: string) => void;
		onswitchToCreate: () => void;
		onopenExisting?: () => void;
	}

	let {
		vaultPath,
		initialRetryAfterSecs = 0,
		onunlocked,
		onpathChange,
		onswitchToCreate,
		onopenExisting
	}: Props = $props();

	const isAndroid =
		typeof navigator !== 'undefined' && /Android/i.test(navigator.userAgent);

	let password = $state('');
	let showPassword = $state(false);
	let submitting = $state(false);
	let osUnlocking = $state(false);
	let biometricReady = $state(false);
	let biometricUnlocking = $state(false);
	let switchingProfileId = $state<string | null>(null);
	let errorMsg = $state<string | null>(null);
	let retryRemaining = $state(0);
	let lastPropRetry = 0;
	let autoBiometricAttempted = false;
	let passwordInput = $state<HTMLInputElement | null>(null);

	function safeHexColor(raw: string | null | undefined): string {
		return raw && /^#[0-9a-fA-F]{3,8}$/.test(raw.trim()) ? raw.trim() : '#6366f1';
	}

	$effect(() => {
		if (initialRetryAfterSecs > 0 && initialRetryAfterSecs !== lastPropRetry) {
			lastPropRetry = initialRetryAfterSecs;
			retryRemaining = Math.ceil(initialRetryAfterSecs);
		}
	});

	$effect(() => {
		if (retryRemaining <= 0) return;
		const timer = setInterval(() => {
			retryRemaining = Math.max(0, retryRemaining - 1);
			if (retryRemaining === 0) {
				passwordInput?.focus();
			}
		}, 1000);
		return () => clearInterval(timer);
	});

	function isBiometricInvalidatedError(msg: string): boolean {
		return /invalidat|permanently|enrollment|huella.{0,24}(cambi|nueva|actualiz)|biometric.{0,20}changed/i.test(
			msg
		);
	}

	function isBiometricCancelError(msg: string): boolean {
		return /cancel|dismiss|negative|abort|user.{0,12}cancel/i.test(msg);
	}

	async function checkBiometricOnMount(): Promise<void> {
		if (!isAndroid || !isTauriRuntime()) {
			passwordInput?.focus();
			return;
		}
		try {
			const avail = await biometricIsAvailable();
			if (!avail.available) {
				passwordInput?.focus();
				return;
			}
			const status = await biometricIsEnabled();
			if (!status.enabled) {
				passwordInput?.focus();
				return;
			}
			biometricReady = true;
			if (!autoBiometricAttempted && !isLockedOut && !isBusy) {
				autoBiometricAttempted = true;
				void handleBiometricUnlock({ automatic: true });
			}
		} catch {
			passwordInput?.focus();
		}
	}

	onMount(() => {
		void checkBiometricOnMount();
	});

	const activePath = $derived(vaultPath ?? vaultState.status.vaultPath);
	const activeProfile = $derived(vaultState.activeProfile);
	const profilePills = $derived(
		vaultState.profiles.map((profile) => ({
			profile,
			isCurrent:
				activeProfile?.id === profile.id || (activePath !== null && profile.path === activePath)
		}))
	);
	const canOsUnlock = $derived(
		!isAndroid && Boolean(vaultState.status.quickUnlockAvailable && activePath)
	);
	const isLockedOut = $derived(retryRemaining > 0);
	const isBusy = $derived(
		submitting || osUnlocking || biometricUnlocking || switchingProfileId !== null
	);

	async function handlePickVault(): Promise<void> {
		if (!isTauriRuntime() || isBusy) return;
		errorMsg = null;
		try {
			const selected = await open({
				title: 'Seleccionar archivo de bóveda',
				multiple: false,
				directory: false,
				filters: [{ name: 'Bóveda ZeroVault', extensions: ['vaultdb', 'db', 'kdb'] }]
			});
			if (typeof selected === 'string' && selected.trim()) {
				onpathChange(selected);
				password = '';
				retryRemaining = 0;
				setTimeout(() => passwordInput?.focus(), 0);
			}
		} catch (err) {
			errorMsg = getErrorMessage(err, 'No se pudo seleccionar el archivo de bóveda.');
		}
	}

	async function handleSwitchProfile(profileId: string): Promise<void> {
		if (isBusy || activeProfile?.id === profileId) return;
		errorMsg = null;
		switchingProfileId = profileId;
		try {
			const status = await switchVaultProfile(profileId);
			vaultState.setStatus(status);
			vaultState.setActiveProfileId(status.activeProfileId ?? profileId);
			if (status.vaultPath) {
				onpathChange(status.vaultPath);
			}
			password = '';
			retryRemaining = Math.max(0, Math.ceil(status.retryAfterSecs || 0));
			if (status.unlocked) {
				onunlocked(status);
				return;
			}
			setTimeout(() => passwordInput?.focus(), 0);
		} catch (err) {
			errorMsg = getErrorMessage(err, 'No se pudo cambiar de perfil.');
		} finally {
			switchingProfileId = null;
		}
	}

	async function handleBiometricUnlock(opts?: { automatic?: boolean }): Promise<void> {
		if (isBusy || isLockedOut) return;
		errorMsg = null;
		biometricUnlocking = true;
		try {
			const status = await biometricUnlock();
			password = '';
			retryRemaining = 0;
			onunlocked(status);
		} catch (err) {
			const rawMsg = getErrorMessage(err, '');
			if (isBiometricInvalidatedError(rawMsg)) {
				biometricReady = false;
				errorMsg =
					'Tu huella cambió o se agregó una nueva en el teléfono. Por seguridad, desbloquea con tu contraseña maestra y vuelve a activar la biometría en Ajustes.';
			} else if (isBiometricCancelError(rawMsg)) {
				errorMsg = null;
			} else if (!opts?.automatic) {
				errorMsg =
					rawMsg || 'No se pudo desbloquear con huella. Ingresa tu contraseña maestra.';
			}
			setTimeout(() => passwordInput?.focus(), 0);
		} finally {
			biometricUnlocking = false;
		}
	}

	async function handleOsUnlock(): Promise<void> {
		if (isBusy || isLockedOut || !activePath) return;
		errorMsg = null;
		osUnlocking = true;
		try {
			const status = await unlockVaultWithOs(activePath);
			password = '';
			retryRemaining = 0;
			onunlocked(status);
		} catch (err) {
			errorMsg = getErrorMessage(
				err,
				'No se pudo usar el desbloqueo rápido del SO. Ingresa tu contraseña maestra.'
			);
			setTimeout(() => passwordInput?.focus(), 0);
		} finally {
			osUnlocking = false;
		}
	}

	function extractRetrySecs(err: unknown): number {
		if (typeof err === 'object' && err !== null) {
			if (
				'retryAfterSecs' in err &&
				typeof (err as { retryAfterSecs: unknown }).retryAfterSecs === 'number'
			) {
				return Math.ceil((err as { retryAfterSecs: number }).retryAfterSecs);
			}
			const msg = getErrorMessage(err, '');
			const match = msg.match(/(\d+)\s*(?:s|seg|second)/i);
			if (match && isAppError(err) && /backoff|throttle|wait|rate|locked/i.test(err.code)) {
				return Number(match[1]);
			}
		}
		return 0;
	}

	async function handleSubmit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (isBusy || retryRemaining > 0) return;

		if (!activePath) {
			errorMsg = 'Selecciona un archivo de bóveda o crea uno nuevo.';
			return;
		}
		if (!password) {
			errorMsg = 'Introduce tu contraseña maestra.';
			passwordInput?.focus();
			return;
		}

		errorMsg = null;
		submitting = true;
		try {
			const status = await unlockVault(activePath, password);
			password = '';
			retryRemaining = 0;
			onunlocked(status);
		} catch (err) {
			const retry = extractRetrySecs(err);
			if (retry > 0) {
				retryRemaining = retry;
			}
			errorMsg = getErrorMessage(err, 'Contraseña maestra incorrecta.');
			password = '';
			passwordInput?.focus();
		} finally {
			submitting = false;
		}
	}
</script>

<main class="flex min-h-screen items-center justify-center bg-canvas px-4 py-8 text-text-primary">
	<div class="w-full max-w-sm space-y-5">
		<div class="flex flex-col items-center text-center">
			<div
				class="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl border border-accent/30 bg-accent-soft text-accent shadow-lg shadow-accent/10"
			>
				<ShieldCheck class="h-7 w-7" />
			</div>
			<h1 class="text-2xl font-semibold tracking-tight text-text-primary">ZeroVault</h1>
			<p class="mt-1 text-xs text-text-muted">Bóveda bloqueada · 100% local</p>
		</div>

		<section
			class="rounded-2xl border border-border-subtle bg-surface p-6 shadow-2xl shadow-black/50"
		>
			<!-- Profile switcher pills (when multiple profiles exist) -->
			{#if vaultState.profiles.length > 1}
				<div class="mb-4">
					<p class="mb-2 text-[11px] font-medium text-text-muted">Perfiles de bóveda</p>
					<div class="flex flex-wrap gap-1.5" role="group" aria-label="Cambiar perfil de bóveda">
						{#each profilePills as { profile, isCurrent } (profile.id)}
							<button
								type="button"
								disabled={isBusy}
								onclick={() => void handleSwitchProfile(profile.id)}
								title={profile.path}
								class="inline-flex max-w-full cursor-pointer items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-60 {isCurrent
									? 'border-accent/50 bg-accent-soft text-text-primary'
									: 'border-border-subtle bg-surface-elevated text-text-secondary hover:border-border-strong hover:text-text-primary'}"
							>
								<span
									class="h-2 w-2 shrink-0 rounded-full"
									style="background-color: {safeHexColor(profile.color)}"
									aria-hidden="true"
								></span>
								<span class="max-w-[130px] truncate">{profile.name}</span>
							</button>
						{/each}
					</div>
				</div>
			{/if}

			<!-- Active vault badge -->
			<div
				class="mb-5 flex items-center justify-between gap-2 rounded-xl border border-border-subtle bg-surface-elevated px-3 py-2.5"
			>
				<div class="flex min-w-0 items-center gap-2.5">
					<div
						class="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-surface-hover text-accent"
					>
						{#if activeProfile}
							<span
								class="h-3 w-3 rounded-full"
								style="background-color: {safeHexColor(activeProfile.color)}"
								aria-hidden="true"
							></span>
						{:else}
							<KeyRound class="h-4 w-4" />
						{/if}
					</div>
					<div class="min-w-0">
						<p
							class="truncate font-mono text-xs font-medium text-text-primary"
							title={activePath ?? ''}
						>
							{activeProfile ? activeProfile.name : basename(activePath)}
						</p>
						<p class="truncate text-[11px] text-text-muted">
							{activeProfile ? basename(activePath) : 'Archivo activo'}
						</p>
					</div>
				</div>
				<Button
					variant="ghost"
					size="sm"
					disabled={isBusy}
					onclick={handlePickVault}
					title="Cambiar archivo de bóveda"
				>
					<FolderOpen class="h-3.5 w-3.5" />
					Cambiar
				</Button>
			</div>

			{#if isAndroid && biometricReady}
				<div class="mb-4 space-y-3">
					<Button
						type="button"
						variant="secondary"
						onclick={() => void handleBiometricUnlock()}
						loading={biometricUnlocking}
						disabled={isLockedOut || submitting || osUnlocking || switchingProfileId !== null}
						class="h-11 w-full border-accent/40 bg-accent-soft text-text-primary hover:bg-accent/25"
					>
						{#if !biometricUnlocking}
							<Fingerprint class="h-4.5 w-4.5 text-accent" />
						{/if}
						<span>{biometricUnlocking ? 'Verificando huella…' : 'Desbloquear con huella'}</span>
					</Button>

					<div class="flex items-center gap-2 text-[10px] text-text-muted">
						<div class="h-px flex-1 bg-border-subtle"></div>
						<span>o usa tu contraseña maestra</span>
						<div class="h-px flex-1 bg-border-subtle"></div>
					</div>
				</div>
			{:else if canOsUnlock}
				<div class="mb-4 space-y-3">
					<Button
						type="button"
						variant="secondary"
						onclick={handleOsUnlock}
						loading={osUnlocking}
						disabled={isLockedOut || submitting || biometricUnlocking || switchingProfileId !== null}
						class="h-10 w-full border-accent/40 bg-accent-soft text-text-primary hover:bg-accent/25"
					>
						<FingerprintPattern class="h-4 w-4 text-accent" />
						<span>Desbloqueo rápido del SO</span>
					</Button>

					<div class="flex items-center gap-2 text-[10px] text-text-muted">
						<div class="h-px flex-1 bg-border-subtle"></div>
						<span>o usa tu contraseña maestra</span>
						<div class="h-px flex-1 bg-border-subtle"></div>
					</div>
				</div>
			{/if}

			<form onsubmit={handleSubmit} class="space-y-4">
				<div class="space-y-1.5">
					<label for="unlock-master-pw" class="block text-xs font-medium text-text-secondary">
						Contraseña maestra
					</label>
					<div class="relative">
						<Lock
							class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-text-muted"
						/>
						<input
							id="unlock-master-pw"
							bind:this={passwordInput}
							type={showPassword ? 'text' : 'password'}
							bind:value={password}
							autocomplete="current-password"
							disabled={isLockedOut || isBusy}
							placeholder="Escribe tu contraseña maestra"
							class="h-10 w-full rounded-lg border border-border-strong bg-surface-elevated pl-9 pr-10 text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/30 disabled:cursor-not-allowed disabled:opacity-60 {showPassword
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
				</div>

				{#if isLockedOut}
					<div
						class="flex items-center gap-2 rounded-lg border border-warning/35 bg-warning-soft px-3 py-2 text-xs text-warning"
					>
						<Clock class="h-4 w-4 shrink-0" />
						<span>
							Espera de seguridad activa: vuelve a intentarlo en
							<strong class="font-mono font-semibold">{retryRemaining} s</strong>.
						</span>
					</div>
				{/if}

				{#if errorMsg && !isLockedOut}
					<div
						role="alert"
						class="rounded-lg border border-danger/30 bg-danger-soft px-3 py-2 text-xs text-danger"
					>
						{errorMsg}
					</div>
				{/if}

				<Button
					type="submit"
					variant="primary"
					disabled={isLockedOut ||
						!password ||
						!activePath ||
						osUnlocking ||
						biometricUnlocking ||
						switchingProfileId !== null}
					loading={submitting}
					class="h-10 w-full"
				>
					{#if submitting}
						Desbloqueando…
					{:else if isLockedOut}
						Bloqueado ({retryRemaining} s)
					{:else}
						Desbloquear
					{/if}
				</Button>
			</form>
		</section>

		<div class="flex flex-wrap items-center justify-center gap-1.5">
			{#if onopenExisting}
				<button
					type="button"
					onclick={onopenExisting}
					disabled={isBusy}
					class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs text-text-secondary transition-colors hover:bg-surface hover:text-text-primary disabled:cursor-not-allowed disabled:opacity-50"
				>
					<Laptop class="h-3.5 w-3.5" />
					Traer desde PC / abrir otra bóveda
				</button>
			{/if}
			<button
				type="button"
				onclick={onswitchToCreate}
				disabled={isBusy}
				class="inline-flex cursor-pointer items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs text-text-secondary transition-colors hover:bg-surface hover:text-text-primary disabled:cursor-not-allowed disabled:opacity-50"
			>
				<PlusCircle class="h-3.5 w-3.5" />
				Crear una nueva bóveda
			</button>
		</div>
	</div>
</main>
