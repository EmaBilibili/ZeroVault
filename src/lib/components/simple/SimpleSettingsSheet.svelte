<script lang="ts">
	import { onMount } from 'svelte';
	import {
		ChevronLeft,
		ChevronRight,
		Fingerprint,
		Laptop,
		Lock,
		Moon,
		Sun
	} from 'lucide-svelte';
	import {
		biometricDisable,
		biometricEnable,
		biometricIsAvailable,
		biometricIsEnabled,
		isTauriRuntime
	} from '$lib/ipc/client';
	import { simpleFontScale, type SimpleFontScale } from '$lib/state/appMode';
	import { themeState } from '$lib/state/theme.svelte';
	import { toastState } from '$lib/state/toast.svelte';
	import { getErrorMessage } from '$lib/utils/format';

	interface Props {
		onback: () => void;
		onlock: () => void | Promise<void>;
		onopenSync: () => void;
	}

	let { onback, onlock, onopenSync }: Props = $props();

	const isAndroid =
		typeof navigator !== 'undefined' && /Android/i.test(navigator.userAgent);

	const fontOptions: { id: SimpleFontScale; label: string; sample: string }[] = [
		{ id: 'normal', label: 'Normal', sample: 'Aa' },
		{ id: 'large', label: 'Grande', sample: 'Aa' },
		{ id: 'xlarge', label: 'Muy grande', sample: 'Aa' }
	];

	let biometricAvailable = $state(false);
	let biometricEnabled = $state(false);
	let biometricBusy = $state(false);
	let biometricError = $state<string | null>(null);
	let locking = $state(false);
	let scrollEl = $state<HTMLDivElement | null>(null);

	onMount(() => {
		if (scrollEl) {
			scrollEl.scrollTop = 0;
		}
		if (!isAndroid || !isTauriRuntime()) return;
		void (async () => {
			try {
				const avail = await biometricIsAvailable();
				if (!avail.available) return;
				biometricAvailable = true;
				const status = await biometricIsEnabled();
				biometricEnabled = Boolean(status.enabled);
			} catch {
				biometricAvailable = false;
			}
		})();
	});

	async function handleToggleBiometric(): Promise<void> {
		if (biometricBusy) return;
		biometricBusy = true;
		biometricError = null;
		try {
			if (biometricEnabled) {
				await biometricDisable();
				biometricEnabled = false;
				toastState.push('Desactivamos la entrada con huella.', 'info', 2500);
			} else {
				await biometricEnable();
				biometricEnabled = true;
				toastState.push('¡Listo! Ya podés entrar con tu huella.', 'success', 3000);
			}
		} catch (err) {
			const raw = getErrorMessage(err, '');
			if (/cancel|dismiss|negative|abort/i.test(raw)) {
				biometricError = 'Cancelaste el cambio. Podés probar de nuevo cuando quieras.';
			} else {
				biometricError =
					raw || 'No se pudo cambiar la opción de huella. Probá de nuevo.';
			}
		} finally {
			biometricBusy = false;
		}
	}

	async function handleLock(): Promise<void> {
		if (locking) return;
		locking = true;
		try {
			await onlock();
		} finally {
			locking = false;
		}
	}
</script>

<div class="flex min-h-0 flex-1 flex-col overflow-hidden bg-canvas text-text-primary">
	<header
		class="shrink-0 border-b border-border-subtle bg-canvas px-4 pb-3"
		style="padding-top: max(14px, env(safe-area-inset-top, 0px));"
	>
		<div class="mx-auto flex w-full max-w-2xl items-center justify-between gap-3">
			<button
				type="button"
				onclick={onback}
				class="flex min-h-[56px] shrink-0 cursor-pointer items-center gap-1.5 rounded-xl px-3 text-base font-semibold text-text-primary transition-colors hover:bg-surface-hover"
			>
				<ChevronLeft class="h-6 w-6 shrink-0" />
				<span>Volver</span>
			</button>
			<h1 class="text-xl font-bold text-text-primary">Ajustes</h1>
		</div>
	</header>

	<div
		bind:this={scrollEl}
		class="min-h-0 flex-1 overflow-y-auto px-4 pt-5"
		style="padding-bottom: max(28px, env(safe-area-inset-bottom, 0px));"
	>
		<div class="mx-auto flex w-full max-w-2xl flex-col gap-5">
		<!-- Font size -->
		<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
			<h2 class="text-lg font-bold text-text-primary">Tamaño de letra</h2>
			<p class="text-base text-text-secondary">
				Elegí qué tan grandes querés ver los textos.
			</p>
			<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
				{#each fontOptions as opt (opt.id)}
					<button
						type="button"
						onclick={() => simpleFontScale.set(opt.id)}
						aria-pressed={simpleFontScale.current === opt.id}
						class="flex min-h-[60px] cursor-pointer items-center justify-center gap-2 rounded-xl border px-4 text-base font-bold transition-colors {simpleFontScale.current === opt.id
							? 'border-accent bg-accent text-accent-ink shadow-sm'
							: 'border-border-strong bg-surface-elevated text-text-primary hover:bg-surface-hover'}"
					>
						<span
							class="font-bold {opt.id === 'normal'
								? 'text-sm'
								: opt.id === 'large'
									? 'text-lg'
									: 'text-xl'}"
							aria-hidden="true"
						>
							{opt.sample}
						</span>
						<span>{opt.label}</span>
					</button>
				{/each}
			</div>
		</section>

		<!-- Color theme -->
		<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
			<h2 class="text-lg font-bold text-text-primary">Colores</h2>
			<p class="text-base text-text-secondary">
				Usá fondo claro de día o fondo oscuro si te molesta la luz.
			</p>
			<div class="grid grid-cols-2 gap-3">
				<button
					type="button"
					onclick={() => themeState.setPreference('light')}
					aria-pressed={themeState.resolved === 'light'}
					class="flex min-h-[60px] cursor-pointer items-center justify-center gap-2 rounded-xl border px-4 text-base font-bold transition-colors {themeState.resolved === 'light'
						? 'border-accent bg-accent text-accent-ink shadow-sm'
						: 'border-border-strong bg-surface-elevated text-text-primary hover:bg-surface-hover'}"
				>
					<Sun class="h-5 w-5 shrink-0" />
					<span>Claro</span>
				</button>
				<button
					type="button"
					onclick={() => themeState.setPreference('dark')}
					aria-pressed={themeState.resolved === 'dark'}
					class="flex min-h-[60px] cursor-pointer items-center justify-center gap-2 rounded-xl border px-4 text-base font-bold transition-colors {themeState.resolved === 'dark'
						? 'border-accent bg-accent text-accent-ink shadow-sm'
						: 'border-border-strong bg-surface-elevated text-text-primary hover:bg-surface-hover'}"
				>
					<Moon class="h-5 w-5 shrink-0" />
					<span>Oscuro</span>
				</button>
			</div>
		</section>

		<!-- Fingerprint toggle (Android only when hardware available) -->
		{#if biometricAvailable}
			<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
				<div class="flex items-start justify-between gap-4">
					<div class="min-w-0 flex-1">
						<h2 class="flex items-center gap-2 text-lg font-bold text-text-primary">
							<Fingerprint class="h-6 w-6 shrink-0 text-accent" />
							<span>Entrar con huella</span>
						</h2>
						<p class="mt-1 text-base leading-relaxed text-text-secondary">
							Usá tu dedo para entrar sin escribir la contraseña.
						</p>
					</div>
				</div>

				<button
					type="button"
					role="switch"
					aria-checked={biometricEnabled}
					disabled={biometricBusy}
					onclick={handleToggleBiometric}
					class="flex min-h-[60px] w-full cursor-pointer items-center justify-between gap-4 rounded-xl border border-border-subtle bg-surface-elevated px-4 text-left transition-colors hover:bg-surface-hover disabled:opacity-60"
				>
					<span class="min-w-0 text-base font-bold text-text-primary">
						{#if biometricBusy}
							Cambiando...
						{:else if biometricEnabled}
							Huella activada
						{:else}
							Huella desactivada
						{/if}
					</span>
					<span
						class="relative inline-flex h-8 w-14 shrink-0 items-center rounded-full transition-colors {biometricEnabled
							? 'bg-secure'
							: 'bg-border-strong'}"
						aria-hidden="true"
					>
						<span
							class="inline-block h-6 w-6 rounded-full bg-white shadow transition-transform {biometricEnabled
								? 'translate-x-7'
								: 'translate-x-1'}"
						></span>
					</span>
				</button>

				{#if biometricError}
					<p class="text-base font-medium text-danger" role="alert">{biometricError}</p>
				{/if}
			</section>
		{/if}

		<!-- Lock now -->
		<button
			type="button"
			onclick={handleLock}
			disabled={locking}
			class="flex min-h-[62px] w-full cursor-pointer items-center justify-center gap-2.5 rounded-xl border-2 border-border-strong bg-surface px-6 text-lg font-bold text-text-primary transition-colors hover:bg-surface-hover disabled:opacity-60"
		>
			<Lock class="h-5 w-5 shrink-0" />
			<span>{locking ? 'Bloqueando...' : 'Bloquear ahora'}</span>
		</button>

		<!-- Quiet secondary section -->
		<div class="mt-4 flex flex-col gap-3 border-t border-border-subtle pt-5">
			<button
				type="button"
				onclick={onopenSync}
				class="flex min-h-[58px] w-full cursor-pointer items-center justify-between gap-3 rounded-xl border border-border-subtle bg-surface px-4 text-left text-base font-semibold text-text-secondary transition-colors hover:bg-surface-hover hover:text-text-primary"
			>
				<span class="flex items-center gap-3">
					<Laptop class="h-5 w-5 shrink-0" />
					<span>Pasar claves desde otro equipo</span>
				</span>
				<ChevronRight class="h-5 w-5 shrink-0 text-text-muted" />
			</button>

			<p class="pt-2 text-center text-sm text-text-muted">ZeroVault Fácil v0.6.8</p>
		</div>
		</div>
	</div>
</div>
