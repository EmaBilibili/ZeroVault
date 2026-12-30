<script lang="ts">
	import { onMount } from 'svelte';
	import { appDataDir, join } from '@tauri-apps/api/path';
	import { ChevronLeft, Eye, EyeOff, Fingerprint, FingerprintPattern, Lock } from 'lucide-svelte';
	import BrandMark from '$lib/components/ui/BrandMark.svelte';
	import {
		biometricIsAvailable,
		biometricIsEnabled,
		biometricUnlock,
		createVault,
		isAppError,
		isTauriRuntime,
		unlockVault,
		unlockVaultWithOs
	} from '$lib/ipc/client';
	import { uiState } from '$lib/state/ui.svelte';
	import { vaultState } from '$lib/state/vault.svelte';
	import type { VaultStatus } from '$lib/types';
	import { getErrorMessage } from '$lib/utils/format';

	interface Props {
		mode: 'welcome' | 'create' | 'unlock';
		vaultPath: string | null;
		initialRetryAfterSecs?: number;
		onstartCreate: () => void;
		onopenExisting: () => void;
		onbackToWelcome: () => void;
		onauthenticated: (status: VaultStatus) => void;
	}

	let {
		mode,
		vaultPath,
		initialRetryAfterSecs = 0,
		onstartCreate,
		onopenExisting,
		onbackToWelcome,
		onauthenticated
	}: Props = $props();

	const isAndroid =
		typeof navigator !== 'undefined' && /Android/i.test(navigator.userAgent);

	// Unlock state
	let password = $state('');
	let showPassword = $state(false);
	let unlockingAnim = $state(false);
	let biometricReady = $state(false);
	let biometricUnlocking = $state(false);
	let osUnlocking = $state(false);
	let retryRemaining = $state(0);
	let lastPropRetry = 0;
	let autoBiometricAttempted = false;
	let passwordInput = $state<HTMLInputElement | null>(null);

	// Create state
	let newPassword = $state('');
	let confirmPassword = $state('');
	let showNewPassword = $state(false);
	let showConfirmPassword = $state(false);

	// Shared state
	let submitting = $state(false);
	let errorMsg = $state<string | null>(null);
	let infoMsg = $state<string | null>(null);

	const activePath = $derived(vaultPath ?? vaultState.status.vaultPath);
	const osQuickUnlockReady = $derived(
		!isAndroid && Boolean(vaultState.status.quickUnlockAvailable && activePath)
	);
	const isLockedOut = $derived(retryRemaining > 0);
	const isBusy = $derived(submitting || biometricUnlocking || osUnlocking || unlockingAnim);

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
			if (retryRemaining === 0 && mode === 'unlock') {
				errorMsg = null;
			}
		}, 1000);
		return () => clearInterval(timer);
	});

	$effect(() => {
		// Clear transient feedback when switching screens
		void mode;
		errorMsg = null;
		infoMsg = null;
	});

	function isBiometricInvalidatedError(msg: string): boolean {
		return /invalidat|permanently|enrollment|huella.{0,24}(cambi|nueva|actualiz)|biometric.{0,20}changed/i.test(
			msg
		);
	}

	function isBiometricCancelError(msg: string): boolean {
		return /cancel|dismiss|negative|abort|user.{0,12}cancel/i.test(msg);
	}

	function friendlyUnlockError(err: unknown): string {
		if (isAppError(err)) {
			const lower = err.message.toLowerCase();
			if (
				err.code === 'WRONG_PASSWORD' ||
				err.code === 'INVALID_PASSWORD' ||
				err.code === 'DECRYPT_FAILED' ||
				/wrong|invalid.{0,10}pass|no coincide|incorrect|decrypt/.test(lower)
			) {
				return 'Esa contraseña no coincide. Probá de nuevo.';
			}
			if (err.code === 'RATE_LIMITED' || err.code === 'LOCKED_OUT') {
				return 'Hubo varios intentos seguidos. Esperá unos segundos y probá de nuevo.';
			}
		}
		const msg = getErrorMessage(err, '');
		if (/wrong|invalid.{0,10}pass|no coincide|incorrect|decrypt/i.test(msg)) {
			return 'Esa contraseña no coincide. Probá de nuevo.';
		}
		return msg || 'No pudimos abrir tus contraseñas. Probá de nuevo.';
	}

	async function playUnlockAnimationThenOpen(status: VaultStatus): Promise<void> {
		uiState.unlockAnimationActive = true;
		unlockingAnim = true;
		const reduced =
			typeof window !== 'undefined' &&
			window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
		try {
			await new Promise((resolve) => setTimeout(resolve, reduced ? 80 : 980));
		} finally {
			uiState.unlockAnimationActive = false;
			onauthenticated(status);
		}
	}

	async function checkBiometricOnMount(): Promise<void> {
		if (mode !== 'unlock' || !isAndroid || !isTauriRuntime()) return;
		try {
			const avail = await biometricIsAvailable();
			if (!avail.available) return;
			const status = await biometricIsEnabled();
			if (!status.enabled) return;
			biometricReady = true;
			if (!autoBiometricAttempted && !isLockedOut && !isBusy) {
				autoBiometricAttempted = true;
				void handleBiometricUnlock(true);
			}
		} catch {
			// Fall back quietly to password input
		}
	}

	onMount(() => {
		void checkBiometricOnMount();
	});

	async function handleBiometricUnlock(automatic = false): Promise<void> {
		if (isBusy || isLockedOut || !biometricReady) return;
		errorMsg = null;
		infoMsg = null;
		biometricUnlocking = true;
		uiState.unlockAnimationActive = true;
		try {
			const status = await biometricUnlock();
			if (status.unlocked) {
				await playUnlockAnimationThenOpen(status);
			} else {
				uiState.unlockAnimationActive = false;
				errorMsg = 'No se pudo entrar con la huella. Probá con tu contraseña.';
			}
		} catch (err) {
			uiState.unlockAnimationActive = false;
			const raw = getErrorMessage(err, '');
			if (isBiometricInvalidatedError(raw)) {
				biometricReady = false;
				errorMsg =
					'Tu huella cambió en el teléfono. Entrá con tu contraseña y volvé a activar la huella en Ajustes.';
			} else if (isBiometricCancelError(raw)) {
				if (!automatic) {
					infoMsg = 'Cancelaste la huella. Podés tocar el botón de nuevo o usar tu contraseña.';
				}
			} else if (!automatic) {
				errorMsg = 'No se pudo usar la huella. Probá con tu contraseña.';
			}
		} finally {
			biometricUnlocking = false;
		}
	}

	async function handleOsUnlock(): Promise<void> {
		if (isBusy || isLockedOut || !osQuickUnlockReady || !activePath) return;
		errorMsg = null;
		infoMsg = null;
		osUnlocking = true;
		uiState.unlockAnimationActive = true;
		try {
			const status = await unlockVaultWithOs(activePath);
			password = '';
			showPassword = false;
			if (status.unlocked) {
				await playUnlockAnimationThenOpen(status);
			} else {
				uiState.unlockAnimationActive = false;
				errorMsg = 'No se pudo usar el desbloqueo rápido del SO. Probá con tu contraseña.';
			}
		} catch (err) {
			uiState.unlockAnimationActive = false;
			const raw = getErrorMessage(err, '');
			if (isBiometricCancelError(raw)) {
				infoMsg = 'Cancelaste el desbloqueo rápido. Podés probar de nuevo o usar tu contraseña.';
			} else {
				errorMsg =
					raw || 'No se pudo usar el desbloqueo rápido del SO. Probá con tu contraseña.';
			}
			setTimeout(() => passwordInput?.focus(), 0);
		} finally {
			osUnlocking = false;
		}
	}

	async function handleUnlockSubmit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (isBusy || isLockedOut) return;
		errorMsg = null;
		infoMsg = null;

		if (!password) {
			errorMsg = 'Escribí tu contraseña principal para entrar.';
			passwordInput?.focus();
			return;
		}
		if (!activePath) {
			errorMsg = 'No encontramos tus contraseñas guardadas en este equipo.';
			return;
		}

		submitting = true;
		uiState.unlockAnimationActive = true;
		try {
			const status = await unlockVault(activePath, password);
			password = '';
			showPassword = false;
			if (status.unlocked) {
				await playUnlockAnimationThenOpen(status);
			} else {
				uiState.unlockAnimationActive = false;
				errorMsg = 'Esa contraseña no coincide. Probá de nuevo.';
			}
		} catch (err) {
			uiState.unlockAnimationActive = false;
			if (isAppError(err) && /wait|esper|rate|limit/i.test(err.message)) {
				const match = /(\d+)/.exec(err.message);
				if (match) {
					retryRemaining = Math.max(retryRemaining, Number(match[1]));
				}
			}
			errorMsg = friendlyUnlockError(err);
		} finally {
			submitting = false;
		}
	}

	async function resolveTargetPath(): Promise<string> {
		try {
			const dir = await appDataDir();
			return await join(dir, 'vault.vaultdb');
		} catch {
			return 'vault.vaultdb';
		}
	}

	async function handleCreateSubmit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (isBusy) return;
		errorMsg = null;
		infoMsg = null;

		if (newPassword.length < 8) {
			errorMsg = 'Tiene que tener al menos 8 letras o números.';
			return;
		}
		if (newPassword !== confirmPassword) {
			errorMsg = 'Las dos contraseñas no coinciden. Revisalas.';
			return;
		}

		submitting = true;
		try {
			const path = await resolveTargetPath();
			const status = await createVault(path, newPassword);
			newPassword = '';
			confirmPassword = '';
			showNewPassword = false;
			showConfirmPassword = false;
			onauthenticated(status);
		} catch (err) {
			errorMsg = getErrorMessage(err, 'No se pudo crear tu bóveda. Probá de nuevo.');
		} finally {
			submitting = false;
		}
	}
</script>

{#if mode === 'welcome'}
	<div class="min-h-0 flex-1 overflow-y-auto bg-canvas text-text-primary">
		<main
			class="flex min-h-full flex-col justify-between px-6 sm:justify-center sm:gap-10"
			style="padding-top: max(28px, env(safe-area-inset-top, 0px)); padding-bottom: max(28px, env(safe-area-inset-bottom, 0px));"
		>
			<div class="mx-auto flex w-full max-w-md flex-1 flex-col items-center justify-center text-center sm:flex-none">
				<div class="mb-7 text-text-primary">
					<BrandMark size={104} />
				</div>
				<h1 class="text-3xl font-bold tracking-tight text-text-primary">ZeroVault</h1>
				<p class="mt-4 max-w-xs text-lg leading-relaxed text-text-secondary">
					{isAndroid
						? 'Tus contraseñas guardadas seguras en este teléfono.'
						: 'Tus contraseñas guardadas seguras en este equipo.'}
				</p>
			</div>

			<div class="mx-auto flex w-full max-w-md flex-col gap-3 pt-6 sm:pt-0">
				<button
					type="button"
					onclick={onstartCreate}
					class="flex min-h-[62px] w-full cursor-pointer items-center justify-center rounded-xl bg-accent px-6 text-lg font-bold text-accent-ink shadow-sm transition-colors hover:bg-accent-hover active:scale-[0.99]"
				>
					Empezar
				</button>
				<button
					type="button"
					onclick={onopenExisting}
					class="flex min-h-[56px] w-full cursor-pointer items-center justify-center rounded-xl px-4 text-base font-medium text-text-secondary underline underline-offset-4 transition-colors hover:bg-surface-hover hover:text-text-primary"
				>
					Ya tengo una en otro teléfono o compu
				</button>
			</div>
		</main>
	</div>
{:else if mode === 'create'}
	<div class="flex min-h-0 flex-1 flex-col overflow-hidden bg-canvas text-text-primary">
		<header
			class="flex shrink-0 items-center border-b border-border-subtle bg-canvas px-4 pb-3"
			style="padding-top: max(14px, env(safe-area-inset-top, 0px));"
		>
			<button
				type="button"
				onclick={onbackToWelcome}
				disabled={isBusy}
				class="flex min-h-[56px] cursor-pointer items-center gap-1.5 rounded-xl px-3 text-base font-semibold text-text-primary transition-colors hover:bg-surface-hover disabled:opacity-50"
			>
				<ChevronLeft class="h-6 w-6 shrink-0" />
				<span>Volver</span>
			</button>
		</header>

		<div
			class="min-h-0 flex-1 overflow-y-auto px-6 pt-5"
			style="padding-bottom: max(28px, env(safe-area-inset-bottom, 0px));"
		>
			<main class="mx-auto flex min-h-full w-full max-w-md flex-col">
			<div class="mb-5 flex justify-center">
				<BrandMark size={64} />
			</div>

			<h1 class="text-center text-2xl font-bold tracking-tight text-text-primary">
				Elegí una contraseña principal
			</h1>
			<p class="mt-3 text-center text-base leading-relaxed text-text-secondary">
				Anotala en un papel y guardala en un lugar seguro. Es la única que vas a necesitar
				recordar.
			</p>

			<form onsubmit={handleCreateSubmit} class="mt-7 flex flex-1 flex-col gap-5" novalidate>
				<div class="flex flex-col gap-2">
					<label for="simple-new-password" class="text-base font-semibold text-text-primary">
						Contraseña principal
					</label>
					<div class="flex gap-2">
						<input
							id="simple-new-password"
							type={showNewPassword ? 'text' : 'password'}
							autocomplete="new-password"
							bind:value={newPassword}
							disabled={isBusy}
							placeholder="Mínimo 8 letras o números"
							class="min-h-[58px] min-w-0 flex-1 rounded-xl border border-border-strong bg-surface px-4 text-lg text-text-primary placeholder:text-text-muted focus:border-accent focus:ring-2 focus:ring-accent-soft focus:outline-none"
						/>
						<button
							type="button"
							onclick={() => (showNewPassword = !showNewPassword)}
							disabled={isBusy}
							class="flex min-h-[58px] shrink-0 cursor-pointer items-center justify-center gap-1.5 rounded-xl border border-border-strong bg-surface px-4 text-base font-semibold text-text-primary transition-colors hover:bg-surface-hover"
						>
							{#if showNewPassword}
								<EyeOff class="h-5 w-5 shrink-0" />
								<span>Ocultar</span>
							{:else}
								<Eye class="h-5 w-5 shrink-0" />
								<span>Ver</span>
							{/if}
						</button>
					</div>
				</div>

				<div class="flex flex-col gap-2">
					<label for="simple-confirm-password" class="text-base font-semibold text-text-primary">
						Escribila otra vez
					</label>
					<div class="flex gap-2">
						<input
							id="simple-confirm-password"
							type={showConfirmPassword ? 'text' : 'password'}
							autocomplete="new-password"
							bind:value={confirmPassword}
							disabled={isBusy}
							placeholder="Repetila igual"
							class="min-h-[58px] min-w-0 flex-1 rounded-xl border border-border-strong bg-surface px-4 text-lg text-text-primary placeholder:text-text-muted focus:border-accent focus:ring-2 focus:ring-accent-soft focus:outline-none"
						/>
						<button
							type="button"
							onclick={() => (showConfirmPassword = !showConfirmPassword)}
							disabled={isBusy}
							class="flex min-h-[58px] shrink-0 cursor-pointer items-center justify-center gap-1.5 rounded-xl border border-border-strong bg-surface px-4 text-base font-semibold text-text-primary transition-colors hover:bg-surface-hover"
						>
							{#if showConfirmPassword}
								<EyeOff class="h-5 w-5 shrink-0" />
								<span>Ocultar</span>
							{:else}
								<Eye class="h-5 w-5 shrink-0" />
								<span>Ver</span>
							{/if}
						</button>
					</div>
				</div>

				{#if errorMsg}
					<div
						role="alert"
						class="rounded-xl border border-danger bg-danger-soft px-4 py-3 text-base font-medium text-danger"
					>
						{errorMsg}
					</div>
				{/if}

				<div class="mt-auto flex flex-col gap-3 pt-4 sm:mt-4">
					<button
						type="submit"
						disabled={isBusy}
						class="flex min-h-[62px] w-full cursor-pointer items-center justify-center rounded-xl bg-accent px-6 text-lg font-bold text-accent-ink shadow-sm transition-colors hover:bg-accent-hover disabled:cursor-not-allowed disabled:opacity-60"
					>
						{submitting ? 'Creando...' : 'Crear mi bóveda'}
					</button>
					<button
						type="button"
						onclick={onbackToWelcome}
						disabled={isBusy}
						class="flex min-h-[56px] w-full cursor-pointer items-center justify-center rounded-xl border border-border-subtle bg-surface px-6 text-base font-semibold text-text-primary transition-colors hover:bg-surface-hover disabled:opacity-50"
					>
						Volver
					</button>
				</div>
			</form>
			</main>
		</div>
	</div>
{:else}
	<div class="min-h-0 flex-1 overflow-y-auto bg-canvas text-text-primary">
		<main
			class="flex min-h-full flex-col justify-center px-6"
			style="padding-top: max(28px, env(safe-area-inset-top, 0px)); padding-bottom: max(28px, env(safe-area-inset-bottom, 0px));"
		>
		<div class="mx-auto flex w-full max-w-md flex-col gap-6">
			<div class="flex flex-col items-center text-center">
				<div class="mb-5 text-text-primary">
					<BrandMark size={112} unlocking={unlockingAnim} />
				</div>
				<h1 class="text-3xl font-bold tracking-tight text-text-primary">ZeroVault</h1>
				<p class="mt-2 text-base text-text-secondary">
					{#if biometricReady}
						Entrá con tu huella o con tu contraseña.
					{:else if osQuickUnlockReady}
						Entrá con desbloqueo rápido o con tu contraseña.
					{:else}
						Escribí tu contraseña principal para entrar.
					{/if}
				</p>
			</div>

			{#if biometricReady}
				<button
					type="button"
					onclick={() => handleBiometricUnlock(false)}
					disabled={isBusy || isLockedOut}
					class="flex min-h-[64px] w-full cursor-pointer items-center justify-center gap-3 rounded-xl bg-accent px-6 text-lg font-bold text-accent-ink shadow-sm transition-colors hover:bg-accent-hover disabled:cursor-not-allowed disabled:opacity-60"
				>
					<Fingerprint class="h-7 w-7 shrink-0" />
					<span>{biometricUnlocking ? 'Esperando huella...' : 'Entrar con mi huella'}</span>
				</button>
			{:else if osQuickUnlockReady}
				<button
					type="button"
					onclick={handleOsUnlock}
					disabled={isBusy || isLockedOut}
					class="flex min-h-[64px] w-full cursor-pointer items-center justify-center gap-3 rounded-xl bg-accent px-6 text-lg font-bold text-accent-ink shadow-sm transition-colors hover:bg-accent-hover disabled:cursor-not-allowed disabled:opacity-60"
				>
					<FingerprintPattern class="h-7 w-7 shrink-0" />
					<span>{osUnlocking ? 'Verificando...' : 'Desbloqueo rápido del SO'}</span>
				</button>
			{/if}

			<form onsubmit={handleUnlockSubmit} class="flex flex-col gap-4" novalidate>
				<div class="flex flex-col gap-2">
					<label for="simple-unlock-password" class="text-base font-semibold text-text-primary">
						Contraseña principal
					</label>
					<div class="flex gap-2">
						<input
							bind:this={passwordInput}
							id="simple-unlock-password"
							type={showPassword ? 'text' : 'password'}
							autocomplete="current-password"
							bind:value={password}
							disabled={isBusy || isLockedOut}
							placeholder="Tu contraseña"
							class="min-h-[58px] min-w-0 flex-1 rounded-xl border border-border-strong bg-surface px-4 text-lg text-text-primary placeholder:text-text-muted focus:border-accent focus:ring-2 focus:ring-accent-soft focus:outline-none disabled:opacity-60"
						/>
						<button
							type="button"
							onclick={() => (showPassword = !showPassword)}
							disabled={isBusy}
							class="flex min-h-[58px] shrink-0 cursor-pointer items-center justify-center gap-1.5 rounded-xl border border-border-strong bg-surface px-4 text-base font-semibold text-text-primary transition-colors hover:bg-surface-hover"
						>
							{#if showPassword}
								<EyeOff class="h-5 w-5 shrink-0" />
								<span>Ocultar</span>
							{:else}
								<Eye class="h-5 w-5 shrink-0" />
								<span>Ver</span>
							{/if}
						</button>
					</div>
				</div>

				{#if isLockedOut}
					<div
						role="alert"
						class="rounded-xl border border-warning bg-warning-soft px-4 py-3 text-base font-medium text-warning"
					>
						Esperá {retryRemaining} segundos antes de probar de nuevo.
					</div>
				{:else if errorMsg}
					<div
						role="alert"
						class="rounded-xl border border-danger bg-danger-soft px-4 py-3 text-base font-medium text-danger"
					>
						{errorMsg}
					</div>
				{:else if infoMsg}
					<div
						role="status"
						class="rounded-xl border border-border-subtle bg-surface px-4 py-3 text-base text-text-secondary"
					>
						{infoMsg}
					</div>
				{/if}

				<button
					type="submit"
					disabled={isBusy || isLockedOut}
					class="flex min-h-[60px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl px-6 text-lg font-bold transition-colors disabled:cursor-not-allowed disabled:opacity-60 {biometricReady || osQuickUnlockReady
						? 'border-2 border-border-strong bg-surface text-text-primary hover:bg-surface-hover'
						: 'bg-accent text-accent-ink shadow-sm hover:bg-accent-hover'}"
				>
					<Lock class="h-5 w-5 shrink-0" />
					<span>{submitting || unlockingAnim ? 'Abriendo...' : 'Entrar'}</span>
				</button>
			</form>
		</div>
		</main>
	</div>
{/if}
