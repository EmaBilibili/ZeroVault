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
		Laptop,
		Lock,
		PlusCircle
	} from 'lucide-svelte';
	import BrandMark from '$lib/components/ui/BrandMark.svelte';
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
	import { uiState } from '$lib/state/ui.svelte';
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
	let unlockingAnim = $state(false);
	let switchingProfileId = $state<string | null>(null);
	let errorMsg = $state<string | null>(null);
	let retryRemaining = $state(0);
	let lastPropRetry = 0;
	let autoBiometricAttempted = false;
	let passwordInput = $state<HTMLInputElement | null>(null);

	function safeHexColor(raw: string | null | undefined): string {
		return raw && /^#[0-9a-fA-F]{3,8}$/.test(raw.trim()) ? raw.trim() : '#e0a43b';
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
		submitting || osUnlocking || biometricUnlocking || unlockingAnim || switchingProfileId !== null
	);

	async function playUnlockAnimationThenOpen(status: VaultStatus): Promise<void> {
		uiState.unlockAnimationActive = true;
		unlockingAnim = true;
		const reduced =
			typeof window !== 'undefined' &&
			window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
		try {
			await new Promise((resolve) => setTimeout(resolve, reduced ? 80 : 860));
		} finally {
			uiState.unlockAnimationActive = false;
			onunlocked(status);
		}
	}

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
				await playUnlockAnimationThenOpen(status);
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
		// Reserve unlock view while biometric prompt resolves so `vault-unlocked` event cannot unmount before animation plays
		uiState.unlockAnimationActive = true;
		try {
			const status = await biometricUnlock();
			password = '';
			retryRemaining = 0;
			await playUnlockAnimationThenOpen(status);
		} catch (err) {
			uiState.unlockAnimationActive = false;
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
		uiState.unlockAnimationActive = true;
		try {
			const status = await unlockVaultWithOs(activePath);
			password = '';
			retryRemaining = 0;
			await playUnlockAnimationThenOpen(status);
		} catch (err) {
			uiState.unlockAnimationActive = false;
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
		uiState.unlockAnimationActive = true;
		try {
			const status = await unlockVault(activePath, password);
			password = '';
			retryRemaining = 0;
			await playUnlockAnimationThenOpen(status);
		} catch (err) {
			uiState.unlockAnimationActive = false;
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

<main
	class="flex min-h-dvh items-center justify-center overflow-x-hidden bg-canvas px-6 text-text-primary"
	style="padding-top: max(24px, env(safe-area-inset-top, 0px)); padding-bottom: max(24px, env(safe-area-inset-bottom, 0px));"
>
	<div class="flex w-full max-w-[332px] min-w-0 flex-col items-center gap-8">
		<!-- Hero vault dial with mechanical door-opening animation -->
		<header class="flex flex-col items-center text-center">
			<BrandMark size={112} unlocking={unlockingAnim} class="text-text-primary" />
			<h1 class="mt-5 text-[24px] font-semibold tracking-tight text-text-primary">ZeroVault</h1>
			{#if vaultState.profiles.length > 1}
				<div
					class="mt-3 flex flex-wrap items-center justify-center gap-1.5"
					role="group"
					aria-label="Cambiar perfil de bóveda"
				>
					{#each profilePills as { profile, isCurrent } (profile.id)}
						<button
							type="button"
							disabled={isBusy}
							onclick={() => void handleSwitchProfile(profile.id)}
							title={profile.path}
							class="inline-flex h-8 max-w-full cursor-pointer items-center gap-1.5 rounded-full border px-3 text-[12px] font-medium transition-colors disabled:opacity-50 {isCurrent
								? 'border-accent bg-accent-soft text-text-primary'
								: 'border-border-subtle bg-surface text-text-secondary hover:border-border-strong hover:text-text-primary'}"
						>
							<span
								class="h-2 w-2 shrink-0 rounded-full"
								style="background-color: {safeHexColor(profile.color)}"
								aria-hidden="true"
							></span>
							<span class="max-w-[120px] truncate">{profile.name}</span>
						</button>
					{/each}
				</div>
			{:else if activeProfile || activePath}
				<p class="mt-1 truncate font-mono text-[12px] text-text-muted">
					{activeProfile ? activeProfile.name : basename(activePath)}
				</p>
			{/if}
		</header>

		<!-- Minimal unlock controls -->
		<div class="w-full space-y-3.5 transition-opacity duration-300 {unlockingAnim ? 'pointer-events-none opacity-0' : 'opacity-100'}">
			<form onsubmit={handleSubmit} class="space-y-3">
				<div class="relative">
					<Lock
						class="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-text-muted"
					/>
					<input
						id="unlock-master-pw"
						bind:this={passwordInput}
						type={showPassword ? 'text' : 'password'}
						bind:value={password}
						autocomplete="current-password"
						disabled={isLockedOut || isBusy}
						placeholder="Contraseña maestra"
						aria-label="Contraseña maestra"
						class="h-12 w-full rounded-lg border border-border-strong bg-surface pl-10 pr-11 text-[16px] text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent disabled:cursor-not-allowed disabled:opacity-60 {showPassword
							? 'font-mono'
							: ''}"
					/>
					<button
						type="button"
						onclick={() => (showPassword = !showPassword)}
						aria-label={showPassword ? 'Ocultar contraseña' : 'Mostrar contraseña'}
						class="absolute right-1 top-1/2 flex h-10 w-10 -translate-y-1/2 cursor-pointer items-center justify-center rounded-md text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary"
					>
						{#if showPassword}
							<EyeOff class="h-4.5 w-4.5" />
						{:else}
							<Eye class="h-4.5 w-4.5" />
						{/if}
					</button>
				</div>

				{#if isLockedOut}
					<div
						class="flex items-center justify-center gap-2 rounded-md border border-warning/40 bg-warning-soft px-3 py-2 text-[12.5px] text-warning"
					>
						<Clock class="h-4 w-4 shrink-0" />
						<span>
							Espera <strong class="font-mono font-semibold tabular-nums">{retryRemaining} s</strong>
						</span>
					</div>
				{/if}

				{#if errorMsg && !isLockedOut}
					<div
						role="alert"
						class="rounded-md border border-danger/40 bg-danger-soft px-3 py-2 text-center text-[12.5px] text-danger"
					>
						{errorMsg}
					</div>
				{/if}

				<Button
					type="submit"
					variant="primary"
					disabled={isLockedOut || !password || !activePath || isBusy}
					loading={submitting}
					class="h-12 w-full text-[15px]"
				>
					{#if submitting}
						Desbloqueando…
					{:else if isLockedOut}
						<span class="font-mono tabular-nums">Bloqueado ({retryRemaining} s)</span>
					{:else}
						Desbloquear
					{/if}
				</Button>
			</form>

			{#if isAndroid && biometricReady}
				<button
					type="button"
					onclick={() => void handleBiometricUnlock()}
					disabled={isLockedOut || isBusy}
					class="flex h-12 w-full cursor-pointer items-center justify-center gap-2.5 rounded-lg border border-border-strong bg-surface text-[14.5px] font-medium text-text-primary transition-colors hover:border-accent/60 hover:bg-surface-elevated disabled:cursor-not-allowed disabled:opacity-50"
				>
					<Fingerprint class="h-5 w-5 text-accent" />
					<span>{biometricUnlocking ? 'Verificando…' : 'Usar huella'}</span>
				</button>
			{:else if canOsUnlock}
				<button
					type="button"
					onclick={handleOsUnlock}
					disabled={isLockedOut || isBusy}
					class="flex h-11 w-full cursor-pointer items-center justify-center gap-2 rounded-lg border border-border-strong bg-surface text-[14px] font-medium text-text-primary transition-colors hover:border-accent/60 hover:bg-surface-elevated disabled:cursor-not-allowed disabled:opacity-50"
				>
					<FingerprintPattern class="h-4.5 w-4.5 text-accent" />
					<span>{osUnlocking ? 'Verificando…' : 'Desbloqueo rápido del SO'}</span>
				</button>
			{/if}
		</div>

		<!-- Quiet minimal actions -->
		<nav
			aria-label="Opciones de bóveda"
			class="flex flex-wrap items-center justify-center gap-x-4 gap-y-2 text-[12.5px] text-text-muted transition-opacity duration-300 {unlockingAnim ? 'pointer-events-none opacity-0' : 'opacity-100'}"
		>
			<button
				type="button"
				onclick={handlePickVault}
				disabled={isBusy}
				class="inline-flex cursor-pointer items-center gap-1 transition-colors hover:text-text-primary disabled:opacity-50"
			>
				<FolderOpen class="h-3.5 w-3.5" />
				<span>Cambiar</span>
			</button>
			{#if onopenExisting}
				<span aria-hidden="true" class="text-border-strong">·</span>
				<button
					type="button"
					onclick={onopenExisting}
					disabled={isBusy}
					class="inline-flex cursor-pointer items-center gap-1 transition-colors hover:text-text-primary disabled:opacity-50"
				>
					<Laptop class="h-3.5 w-3.5" />
					<span>Abrir otra</span>
				</button>
			{/if}
			<span aria-hidden="true" class="text-border-strong">·</span>
			<button
				type="button"
				onclick={onswitchToCreate}
				disabled={isBusy}
				class="inline-flex cursor-pointer items-center gap-1 transition-colors hover:text-text-primary disabled:opacity-50"
			>
				<PlusCircle class="h-3.5 w-3.5" />
				<span>Nueva</span>
			</button>
		</nav>
	</div>
</main>
