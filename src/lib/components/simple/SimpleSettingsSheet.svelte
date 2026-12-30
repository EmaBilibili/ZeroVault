<script lang="ts">
	import { onMount } from 'svelte';
	import {
		ChevronLeft,
		ChevronRight,
		Download,
		Fingerprint,
		Globe,
		Laptop,
		Lock,
		MonitorSmartphone,
		Moon,
		SlidersHorizontal,
		Sun,
		Trash2
	} from 'lucide-svelte';
	import {
		biometricDisable,
		biometricEnable,
		biometricIsAvailable,
		biometricIsEnabled,
		isTauriRuntime,
		updateSettings
	} from '$lib/ipc/client';
	import { advancedMode, simpleFontScale, type SimpleFontScale } from '$lib/state/appMode';
	import { faviconCache } from '$lib/state/favicons.svelte';
	import { settingsState } from '$lib/state/settings.svelte';
	import { themeState, type ThemePreference } from '$lib/state/theme.svelte';
	import { toastState } from '$lib/state/toast.svelte';
	import { getErrorMessage } from '$lib/utils/format';

	interface Props {
		embedded?: boolean;
		onback: () => void;
		onlock: () => void | Promise<void>;
		onopenSync: () => void;
		onopenAdvancedSettings?: () => void;
		oncheckUpdates?: () => void;
	}

	let {
		embedded = false,
		onback,
		onlock,
		onopenSync,
		onopenAdvancedSettings,
		oncheckUpdates
	}: Props = $props();

	const isAndroid =
		typeof navigator !== 'undefined' && /Android/i.test(navigator.userAgent);

	const fontOptions: { id: SimpleFontScale; label: string; sample: string }[] = [
		{ id: 'normal', label: 'Normal', sample: 'Aa' },
		{ id: 'large', label: 'Grande', sample: 'Aa' },
		{ id: 'xlarge', label: 'Muy grande', sample: 'Aa' }
	];

	const themeOptions: { id: ThemePreference; label: string }[] = [
		{ id: 'system', label: 'Automático' },
		{ id: 'light', label: 'Claro' },
		{ id: 'dark', label: 'Oscuro' }
	];

	let biometricAvailable = $state(false);
	let biometricEnabled = $state(false);
	let biometricBusy = $state(false);
	let biometricError = $state<string | null>(null);
	let locking = $state(false);
	let savingFavicons = $state(false);
	let clearingFavicons = $state(false);
	let scrollEl = $state<HTMLDivElement | null>(null);
	let fetchSiteIconsEnabled = $derived(Boolean(settingsState.current.fetchSiteIcons));

	async function handleToggleFetchSiteIcons(): Promise<void> {
		if (savingFavicons) return;
		savingFavicons = true;
		const next = !fetchSiteIconsEnabled;
		try {
			if (isTauriRuntime()) {
				const updated = await updateSettings({ fetchSiteIcons: next });
				settingsState.apply(updated);
			} else {
				settingsState.apply({ ...settingsState.current, fetchSiteIcons: next });
			}
			toastState.push(
				next
					? 'Descarga segura de íconos web activada'
					: 'Descarga de íconos web desactivada',
				'success'
			);
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo guardar el ajuste.'), 'error');
		} finally {
			savingFavicons = false;
		}
	}

	async function handleClearFaviconCache(): Promise<void> {
		if (clearingFavicons) return;
		clearingFavicons = true;
		try {
			const count = await faviconCache.clearAll();
			toastState.push(
				count > 0
					? `Caché borrada (${count} archivo${count === 1 ? '' : 's'})`
					: 'La caché de íconos ya estaba vacía',
				'success'
			);
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo borrar la caché.'), 'error');
		} finally {
			clearingFavicons = false;
		}
	}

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
			{#if !embedded}
				<button
					type="button"
					onclick={onback}
					class="flex min-h-[56px] shrink-0 cursor-pointer items-center gap-1.5 rounded-xl px-3 text-base font-semibold text-text-primary transition-colors hover:bg-surface-hover"
				>
					<ChevronLeft class="h-6 w-6 shrink-0" />
					<span>Volver</span>
				</button>
			{/if}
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
				Seguí los colores de tu equipo o elegí fondo claro u oscuro.
			</p>
			<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
				{#each themeOptions as opt (opt.id)}
					<button
						type="button"
						onclick={() => themeState.setPreference(opt.id)}
						aria-pressed={themeState.preference === opt.id}
						class="flex min-h-[60px] cursor-pointer items-center justify-center gap-2 rounded-xl border px-4 text-base font-bold transition-colors {themeState.preference === opt.id
							? 'border-accent bg-accent text-accent-ink shadow-sm'
							: 'border-border-strong bg-surface-elevated text-text-primary hover:bg-surface-hover'}"
					>
						{#if opt.id === 'system'}
							<MonitorSmartphone class="h-5 w-5 shrink-0" />
						{:else if opt.id === 'light'}
							<Sun class="h-5 w-5 shrink-0" />
						{:else}
							<Moon class="h-5 w-5 shrink-0" />
						{/if}
						<span>{opt.label}</span>
					</button>
				{/each}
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

		<!-- Sync & Advanced mode -->
		<div class="mt-2 flex flex-col gap-4 border-t border-border-subtle pt-5">
			<button
				type="button"
				onclick={onopenSync}
				class="flex min-h-[58px] w-full cursor-pointer items-center justify-between gap-3 rounded-xl border border-border-subtle bg-surface px-4 text-left text-base font-semibold text-text-primary transition-colors hover:bg-surface-hover"
			>
				<span class="flex items-center gap-3">
					<Laptop class="h-5 w-5 shrink-0 text-accent" />
					<span>Sincronizar con otro equipo</span>
				</span>
				<ChevronRight class="h-5 w-5 shrink-0 text-text-muted" />
			</button>

			{#if oncheckUpdates}
				<button
					type="button"
					onclick={oncheckUpdates}
					class="flex min-h-[58px] w-full cursor-pointer items-center justify-between gap-3 rounded-xl border border-border-subtle bg-surface px-4 text-left text-base font-semibold text-text-primary transition-colors hover:bg-surface-hover"
				>
					<span class="flex items-center gap-3">
						<Download class="h-5 w-5 shrink-0 text-accent" />
						<span>Buscar actualizaciones</span>
					</span>
					<ChevronRight class="h-5 w-5 shrink-0 text-text-muted" />
				</button>
			{/if}

			<!-- Site Icons opt-in card -->
			<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
				<div class="min-w-0">
					<h2 class="flex items-center gap-2 text-lg font-bold text-text-primary">
						<Globe class="h-5 w-5 shrink-0 text-accent" />
						<span>Íconos de sitios web</span>
					</h2>
					<p class="mt-1 text-base leading-relaxed text-text-secondary">
						Descarga desde Rust el logo de páginas que no están en el catálogo offline (solo se consulta el dominio público, se limpia a PNG y se guarda en caché local).
					</p>
				</div>

				<button
					type="button"
					role="switch"
					aria-checked={fetchSiteIconsEnabled}
					disabled={savingFavicons}
					onclick={handleToggleFetchSiteIcons}
					class="flex min-h-[60px] w-full cursor-pointer items-center justify-between gap-4 rounded-xl border border-border-subtle bg-surface-elevated px-4 text-left transition-colors hover:bg-surface-hover disabled:opacity-60"
				>
					<span class="min-w-0 text-base font-bold text-text-primary">
						{fetchSiteIconsEnabled ? 'Descarga de íconos activada' : 'Solo catálogo offline'}
					</span>
					<span
						class="relative inline-flex h-8 w-14 shrink-0 items-center rounded-full transition-colors {fetchSiteIconsEnabled
							? 'bg-accent'
							: 'bg-border-strong'}"
						aria-hidden="true"
					>
						<span
							class="inline-block h-6 w-6 rounded-full bg-white shadow transition-transform {fetchSiteIconsEnabled
								? 'translate-x-7'
								: 'translate-x-1'}"
						></span>
					</span>
				</button>

				{#if fetchSiteIconsEnabled}
					<button
						type="button"
						disabled={clearingFavicons}
						onclick={handleClearFaviconCache}
						class="flex min-h-[48px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl border border-border-subtle bg-surface-elevated px-4 text-sm font-semibold text-text-secondary transition-colors hover:bg-surface-hover hover:text-text-primary disabled:opacity-60"
					>
						<Trash2 class="h-4 w-4 shrink-0" />
						<span>{clearingFavicons ? 'Borrando caché...' : 'Borrar caché de íconos'}</span>
					</button>
				{/if}
			</section>

			<!-- Advanced Mode toggle card -->
			<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
				<div class="min-w-0">
					<h2 class="flex items-center gap-2 text-lg font-bold text-text-primary">
						<SlidersHorizontal class="h-5 w-5 shrink-0 text-accent" />
						<span>Modo avanzado</span>
					</h2>
					<p class="mt-1 text-base leading-relaxed text-text-secondary">
						Activa herramientas técnicas: auditoría, generador completo, importar de 1Password/Bitwarden, backups, más tipos de datos y extensión de navegador.
					</p>
				</div>

				<button
					type="button"
					role="switch"
					aria-checked={advancedMode.enabled}
					onclick={() => advancedMode.set(!advancedMode.enabled)}
					class="flex min-h-[60px] w-full cursor-pointer items-center justify-between gap-4 rounded-xl border border-border-subtle bg-surface-elevated px-4 text-left transition-colors hover:bg-surface-hover"
				>
					<span class="min-w-0 text-base font-bold text-text-primary">
						{advancedMode.enabled ? 'Modo avanzado activado' : 'Modo fácil activado'}
					</span>
					<span
						class="relative inline-flex h-8 w-14 shrink-0 items-center rounded-full transition-colors {advancedMode.enabled
							? 'bg-accent'
							: 'bg-border-strong'}"
						aria-hidden="true"
					>
						<span
							class="inline-block h-6 w-6 rounded-full bg-white shadow transition-transform {advancedMode.enabled
								? 'translate-x-7'
								: 'translate-x-1'}"
						></span>
					</span>
				</button>
			</section>

			{#if advancedMode.enabled && onopenAdvancedSettings}
				<section class="flex flex-col gap-3 rounded-2xl border border-border-strong bg-surface p-5">
					<div class="min-w-0">
						<h2 class="text-lg font-bold text-text-primary">Ajustes técnicos completos</h2>
						<p class="mt-1 text-base leading-relaxed text-text-secondary">
							Bloqueo automático, portapapeles, desbloqueo rápido del SO, extensión de navegador, Auto-Type, perfiles, cambio de contraseña maestra y actualizaciones.
						</p>
					</div>
					<button
						type="button"
						onclick={onopenAdvancedSettings}
						class="flex min-h-[58px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl bg-accent px-5 text-base font-bold text-accent-ink shadow-sm transition-colors hover:bg-accent-hover"
					>
						<SlidersHorizontal class="h-5 w-5 shrink-0" />
						<span>Abrir ajustes avanzados</span>
					</button>
				</section>
			{/if}

			<p class="pt-2 text-center text-sm text-text-muted">ZeroVault v0.7.3</p>
		</div>
		</div>
	</div>
</div>
