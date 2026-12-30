<script lang="ts">
	import { onDestroy, tick } from 'svelte';
	import { openUrl } from '@tauri-apps/plugin-opener';
	import {
		Check,
		ChevronLeft,
		Copy,
		CreditCard,
		ExternalLink,
		Eye,
		EyeOff,
		FileText,
		KeyRound,
		Pencil,
		RefreshCw,
		Shield,
		SlidersHorizontal,
		Smartphone,
		Star,
		Trash2,
		Unlink,
		User
	} from 'lucide-svelte';
	import SiteIconBadge from '$lib/components/ui/SiteIconBadge.svelte';
	import {
		copySecret,
		generatePassword,
		getTotpCode,
		isTauriRuntime,
		trashItem,
		upsertItem
	} from '$lib/ipc/client';
	import { advancedMode } from '$lib/state/appMode';
	import { toastState } from '$lib/state/toast.svelte';
	import { vaultState } from '$lib/state/vault.svelte';
	import type { CopySecretKind, TotpCode, VaultItemDetail, VaultItemPayload } from '$lib/types';
	import {
		formatCardNumber,
		formatTotpCode,
		getErrorMessage,
		isSafeHttpUrl,
		maskCardNumber,
		stripCardNumber
	} from '$lib/utils/format';

	type SimpleItemKind = 'login' | 'card' | 'note';

	interface Props {
		mode: 'view' | 'create' | 'edit';
		detail: VaultItemDetail | null;
		embedded?: boolean;
		advanced?: boolean;
		onback: () => void;
		onstartEdit: () => void;
		oncancelEdit: () => void;
		onsaved: (detail: VaultItemDetail) => void;
		ondeleted: (id: string) => void;
		onopenFullEdit?: (item: VaultItemDetail) => void;
		onopenFullDetail?: (item: VaultItemDetail) => void;
		ontoggleFavorite?: (item: VaultItemDetail) => Promise<void>;
	}

	let {
		mode,
		detail,
		embedded = false,
		advanced,
		onback,
		onstartEdit,
		oncancelEdit,
		onsaved,
		ondeleted,
		onopenFullEdit,
		onopenFullDetail,
		ontoggleFavorite
	}: Props = $props();

	const isAndroid =
		typeof navigator !== 'undefined' && /Android/i.test(navigator.userAgent);
	const isAdvanced = $derived(advanced ?? advancedMode.enabled);

	// View state
	let revealPassword = $state(false);
	let revealCardNumber = $state(false);
	let revealCvv = $state(false);
	let revealPin = $state(false);
	let revealWifiPassword = $state(false);
	let revealLicenseKey = $state(false);
	let revealSshPrivateKey = $state(false);
	let revealSshPassphrase = $state(false);
	let favoriteBusy = $state(false);
	let copiedKey = $state<string | null>(null);
	let copyTimer: ReturnType<typeof setTimeout> | null = null;
	let confirmDeleteOpen = $state(false);
	let deleting = $state(false);
	let unlinkingApp = $state<string | null>(null);

	// Live temporary code state
	let tempCode = $state<TotpCode | null>(null);
	let tempCodeSeconds = $state(0);
	let tempCodeInterval: ReturnType<typeof setInterval> | null = null;
	let tempCodeFetchToken = 0;

	// Form state
	let formKind = $state<SimpleItemKind>('login');
	let formTitle = $state('');
	let formUsername = $state('');
	let formPassword = $state('');
	let formShowPassword = $state(false);
	let formUrl = $state('');
	let formCardholder = $state('');
	let formCardNumber = $state('');
	let formExpMonth = $state('');
	let formExpYear = $state('');
	let formCvv = $state('');
	let formNotes = $state('');
	let generating = $state(false);
	let regenTick = $state(0);
	let passRevealActive = $state(false);
	let passRevealTimer: ReturnType<typeof setTimeout> | null = null;
	let saving = $state(false);
	let formError = $state<string | null>(null);
	let lastInitializedKey = '';
	let scrollEl = $state<HTMLDivElement | null>(null);

	export function handleBack(): boolean {
		if (mode === 'view' && confirmDeleteOpen) {
			confirmDeleteOpen = false;
			return true;
		}
		return false;
	}

	function stopTempCodeTimer(): void {
		if (tempCodeInterval) {
			clearInterval(tempCodeInterval);
			tempCodeInterval = null;
		}
	}

	async function loadTempCode(itemId: string): Promise<void> {
		const token = ++tempCodeFetchToken;
		try {
			const res = await getTotpCode(itemId);
			if (token !== tempCodeFetchToken) return;
			tempCode = res;
			tempCodeSeconds = Math.max(0, Math.ceil(res.remainingSeconds));
		} catch {
			if (token !== tempCodeFetchToken) return;
			tempCode = null;
			tempCodeSeconds = 0;
		}
	}

	$effect(() => {
		const activeItem = mode === 'view' ? detail : null;
		const shouldLoad =
			activeItem !== null &&
			activeItem.payload.kind === 'login' &&
			Boolean(activeItem.payload.totp?.secret);

		stopTempCodeTimer();
		if (!shouldLoad || !activeItem) {
			tempCodeFetchToken++;
			tempCode = null;
			tempCodeSeconds = 0;
			return;
		}

		const id = activeItem.id;
		void loadTempCode(id);
		tempCodeInterval = setInterval(() => {
			if (tempCodeSeconds > 1) {
				tempCodeSeconds -= 1;
			} else {
				void loadTempCode(id);
			}
		}, 1000);

		return () => stopTempCodeTimer();
	});

	$effect(() => {
		const key = `${mode}:${detail?.id ?? 'new'}:${detail?.updatedAt ?? 0}`;
		if (key === lastInitializedKey) return;
		lastInitializedKey = key;

		// Reset view toggles on item change
		revealPassword = false;
		revealCardNumber = false;
		revealCvv = false;
		revealPin = false;
		revealWifiPassword = false;
		revealLicenseKey = false;
		revealSshPrivateKey = false;
		revealSshPassphrase = false;
		confirmDeleteOpen = false;
		unlinkingApp = null;
		passRevealActive = false;
		formError = null;
		formShowPassword = false;

		if (mode === 'create') {
			formKind = 'login';
			formTitle = '';
			formUsername = '';
			formPassword = '';
			formUrl = '';
			formCardholder = '';
			formCardNumber = '';
			formExpMonth = '';
			formExpYear = '';
			formCvv = '';
			formNotes = '';
		} else if (mode === 'edit' && detail) {
			const p = detail.payload;
			if (p.kind === 'card') formKind = 'card';
			else if (p.kind === 'note') formKind = 'note';
			else formKind = 'login';
			formTitle = p.title ?? '';
			formUsername = p.username ?? '';
			formPassword = p.password ?? '';
			formUrl = p.urls?.[0] ?? '';
			formCardholder = p.cardholder ?? '';
			formCardNumber = p.cardNumber ? formatCardNumber(p.cardNumber) : '';
			formExpMonth = p.expMonth ?? '';
			formExpYear = p.expYear ?? '';
			formCvv = p.cvv ?? '';
			formNotes = p.notes ?? '';
		}

		void tick().then(() => {
			if (scrollEl) {
				scrollEl.scrollTop = 0;
			}
		});
	});

	onDestroy(() => {
		stopTempCodeTimer();
		if (copyTimer) clearTimeout(copyTimer);
		if (passRevealTimer) clearTimeout(passRevealTimer);
	});

	function markCopied(key: string): void {
		copiedKey = key;
		if (copyTimer) clearTimeout(copyTimer);
		copyTimer = setTimeout(() => {
			if (copiedKey === key) copiedKey = null;
		}, 2500);
	}

	async function handleCopy(key: string, value: string, kind: CopySecretKind): Promise<void> {
		if (!value) return;
		try {
			await copySecret(value, kind);
			markCopied(key);
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo copiar.'), 'error');
		}
	}

	async function handleOpenWeb(raw: string): Promise<void> {
		if (!isSafeHttpUrl(raw)) {
			toastState.push('Esa dirección web no es válida.', 'warning');
			return;
		}
		if (!isTauriRuntime()) {
			window.open(raw, '_blank', 'noopener,noreferrer');
			return;
		}
		try {
			await openUrl(raw);
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo abrir la página.'), 'error');
		}
	}

	const KNOWN_ANDROID_APP_NAMES: Record<string, string> = {
		'ar.gob.argentinagobar': 'miArgentina',
		'com.mercadolibre': 'Mercado Libre',
		'com.mercadopago.wallet': 'Mercado Pago',
		'com.whatsapp': 'WhatsApp',
		'com.whatsapp.w4b': 'WhatsApp Business',
		'com.instagram.android': 'Instagram',
		'com.facebook.katana': 'Facebook',
		'com.twitter.android': 'X (Twitter)',
		'com.zhiliaoapp.musically': 'TikTok',
		'com.discord': 'Discord',
		'com.spotify.music': 'Spotify',
		'com.netflix.mediaclient': 'Netflix',
		'com.github.android': 'GitHub',
		'com.google.android.gm': 'Gmail',
		'com.google.android.youtube': 'YouTube',
		'com.google.android.apps.walletnfcrel': 'Google Wallet',
		'com.google.android.apps.authenticator2': 'Google Authenticator',
		'com.ubercab': 'Uber',
		'com.pedidosya': 'PedidosYa',
		'ar.com.bancogalicia.android': 'Banco Galicia',
		'com.galicia.app': 'Banco Galicia',
		'ar.com.santander.rio.mbanking': 'Santander',
		'com.bbva.nxt_argentina': 'BBVA',
		'com.brubank': 'Brubank',
		'com.uala': 'Ualá',
		'ar.com.lemoncash': 'Lemon',
		'com.naranjax': 'Naranja X',
		'com.valvesoftware.android.steam.community': 'Steam',
		'com.microsoft.office.outlook': 'Outlook',
		'com.amazon.mshop.android.shopping': 'Amazon',
		'org.telegram.messenger': 'Telegram',
		'org.thoughtcrime.securesms': 'Signal',
		'com.paypal.android.p2pmobile': 'PayPal',
		'com.airbnb.android': 'Airbnb',
		'com.duolingo': 'Duolingo',
		'com.linkedin.android': 'LinkedIn',
		'com.reddit.frontpage': 'Reddit',
		'com.anthropic.claude': 'Claude',
		'com.openai.chatgpt': 'ChatGPT'
	};

	const GENERIC_PKG_SEGMENTS = new Set(['android', 'app', 'apps', 'mobile', 'client', 'prod']);

	function getAndroidAppDisplayName(packageName: string): string {
		const normalized = packageName.trim().toLowerCase();
		const known = KNOWN_ANDROID_APP_NAMES[normalized];
		if (known) return known;

		const parts = packageName.trim().split('.').filter(Boolean);
		if (parts.length === 0) return packageName;

		let candidate = parts[parts.length - 1];
		if (parts.length >= 2 && GENERIC_PKG_SEGMENTS.has(candidate.toLowerCase())) {
			candidate = parts[parts.length - 2];
		}

		const spaced = candidate
			.replace(/[_-]+/g, ' ')
			.replace(/([a-z0-9])([A-Z])/g, '$1 $2')
			.trim();
		if (!spaced) return packageName;
		return spaced.charAt(0).toUpperCase() + spaced.slice(1);
	}

	async function handleUnlinkAndroidApp(packageName: string): Promise<void> {
		if (!detail || detail.payload.kind !== 'login' || unlinkingApp !== null) return;
		unlinkingApp = packageName;
		try {
			const nextApps = (detail.payload.androidApps ?? []).filter(
				(app) => app.packageName !== packageName
			);
			const updatedPayload: VaultItemPayload = {
				...detail.payload,
				androidApps: nextApps
			};
			const saved = await upsertItem(detail.id, updatedPayload);
			vaultState.upsertSummaryFromDetail(saved);
			vaultState.selectedItemDetail = saved;
			toastState.push('App desvinculada', 'success', 2500);
			onsaved(saved);
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo desvincular la app.'), 'error');
		} finally {
			unlinkingApp = null;
		}
	}

	async function triggerPassReveal(): Promise<void> {
		passRevealActive = false;
		if (passRevealTimer) clearTimeout(passRevealTimer);
		await tick();
		passRevealActive = true;
		passRevealTimer = setTimeout(() => {
			passRevealActive = false;
			passRevealTimer = null;
		}, 280);
	}

	async function handleGeneratePassword(): Promise<void> {
		if (generating) return;
		generating = true;
		formError = null;
		try {
			const res = await generatePassword({
				length: 18,
				uppercase: true,
				lowercase: true,
				numbers: true,
				symbols: true,
				excludeAmbiguous: true
			});
			formPassword = res.value;
			formShowPassword = true;
			regenTick += 1;
			void triggerPassReveal();
		} catch (err) {
			formError = getErrorMessage(err, 'No se pudo inventar una contraseña. Probá de nuevo.');
		} finally {
			generating = false;
		}
	}

	function normalizeOptionalUrl(raw: string): string | null {
		const trimmed = raw.trim();
		if (!trimmed) return null;
		if (/^https?:\/\//i.test(trimmed)) return trimmed;
		if (!trimmed.includes('://')) return `https://${trimmed}`;
		return null;
	}

	async function handleSave(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (saving) return;
		formError = null;

		const title = formTitle.trim();
		if (!title) {
			formError =
				formKind === 'note'
					? 'Escribí un título para la nota.'
					: 'Escribí un nombre para reconocerla después.';
			return;
		}

		let normalizedUrl: string | null = null;
		if (formKind === 'login' && formUrl.trim()) {
			normalizedUrl = normalizeOptionalUrl(formUrl);
			if (!normalizedUrl || !isSafeHttpUrl(normalizedUrl)) {
				formError = 'Revisá la página web. Por ejemplo: banco.com.ar';
				return;
			}
		}

		const existing = mode === 'edit' && detail ? detail.payload : null;
		let payload: VaultItemPayload;

		if (formKind === 'login') {
			const existingExtraUrls = existing?.urls?.slice(1) ?? [];
			const nextUrls = normalizedUrl
				? [normalizedUrl, ...existingExtraUrls]
				: existingExtraUrls;

			payload = {
				...(existing ?? {}),
				kind: 'login',
				title,
				favorite: existing?.favorite ?? false,
				folderId: existing?.folderId ?? null,
				tags: existing?.tags ?? [],
				notes: formNotes.trim(),
				customFields: existing?.customFields ?? [],
				username: formUsername.trim(),
				password: formPassword,
				urls: nextUrls
			};
		} else if (formKind === 'card') {
			payload = {
				...(existing ?? {}),
				kind: 'card',
				title,
				favorite: existing?.favorite ?? false,
				folderId: existing?.folderId ?? null,
				tags: existing?.tags ?? [],
				notes: formNotes.trim(),
				customFields: existing?.customFields ?? [],
				cardholder: formCardholder.trim(),
				cardNumber: stripCardNumber(formCardNumber),
				expMonth: formExpMonth.replace(/\D/g, '').slice(0, 2),
				expYear: formExpYear.replace(/\D/g, '').slice(0, 4),
				cvv: formCvv.trim()
			};
		} else {
			payload = {
				...(existing ?? {}),
				kind: 'note',
				title,
				favorite: existing?.favorite ?? false,
				folderId: existing?.folderId ?? null,
				tags: existing?.tags ?? [],
				notes: formNotes,
				customFields: existing?.customFields ?? []
			};
		}

		saving = true;
		try {
			const saved = await upsertItem(mode === 'edit' && detail ? detail.id : null, payload);
			toastState.push('¡Guardado!', 'success', 2500);
			onsaved(saved);
		} catch (err) {
			formError = getErrorMessage(err, 'No se pudo guardar. Probá de nuevo.');
		} finally {
			saving = false;
		}
	}

	async function handleDeleteConfirmed(): Promise<void> {
		if (!detail || deleting) return;
		deleting = true;
		try {
			await trashItem(detail.id);
			toastState.push('Borrado.', 'info', 2500);
			ondeleted(detail.id);
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo borrar.'), 'error');
		} finally {
			deleting = false;
		}
	}

	async function handleToggleFavorite(): Promise<void> {
		if (!detail || !ontoggleFavorite || favoriteBusy) return;
		favoriteBusy = true;
		try {
			await ontoggleFavorite(detail);
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo actualizar el favorito.'), 'error');
		} finally {
			favoriteBusy = false;
		}
	}

	const headerTitle = $derived.by(() => {
		if (mode === 'create') return 'Guardar nueva';
		if (mode === 'edit') return 'Editar';
		if (!detail) return '';
		switch (detail.payload.kind) {
			case 'card':
				return 'Tarjeta';
			case 'note':
				return 'Nota';
			case 'login':
				return 'Cuenta';
			case 'wifi':
				return 'Wi-Fi';
			case 'license':
				return 'Licencia';
			case 'sshKey':
				return 'Clave SSH';
			case 'identity':
				return 'Identidad';
			default:
				return 'Detalle';
		}
	});

	const hasAdvancedDetails = $derived.by(() => {
		if (!detail) return false;
		const item = detail.payload;
		return Boolean(
			(item.passkeys && item.passkeys.length > 0) ||
				(item.attachments && item.attachments.length > 0) ||
				(item.passwordHistory && item.passwordHistory.length > 0) ||
				item.kind === 'wifi' ||
				(item.customFields && item.customFields.length > 0) ||
				!isAndroid
		);
	});

	const tempCodePercent = $derived.by(() => {
		const period = tempCode?.period || 30;
		return Math.max(0, Math.min(100, (tempCodeSeconds / period) * 100));
	});

	const primaryUrl = $derived(
		detail?.payload.kind === 'login' && detail.payload.urls?.[0] && isSafeHttpUrl(detail.payload.urls[0])
			? detail.payload.urls[0]
			: null
	);

	const p = $derived(detail?.payload ?? null);
</script>

<div class="flex min-h-0 flex-1 flex-col overflow-hidden bg-canvas text-text-primary">
	<header
		class="shrink-0 border-b border-border-subtle bg-canvas px-4 pb-3"
		style="padding-top: max(14px, env(safe-area-inset-top, 0px));"
	>
		<div class="mx-auto flex w-full max-w-2xl items-center justify-between gap-3">
			{#if !embedded || mode !== 'view'}
				<button
					type="button"
					onclick={() => (mode === 'edit' ? oncancelEdit() : onback())}
					class="zv-press flex min-h-[56px] shrink-0 cursor-pointer items-center gap-1.5 rounded-xl px-3 text-base font-semibold text-text-primary transition-colors hover:bg-surface-hover"
				>
					<ChevronLeft class="h-6 w-6 shrink-0" />
					<span>{embedded && mode === 'edit' ? 'Cancelar' : 'Volver'}</span>
				</button>
			{/if}
			<h1
				class="min-w-0 flex-1 truncate text-xl font-bold text-text-primary {embedded && mode === 'view'
					? 'text-left'
					: 'text-right'}"
			>
				{headerTitle}
			</h1>
			{#if isAdvanced && mode === 'view' && detail && ontoggleFavorite}
				<button
					type="button"
					onclick={handleToggleFavorite}
					disabled={favoriteBusy}
					aria-pressed={detail.payload.favorite}
					aria-label={detail.payload.favorite ? 'Quitar de favoritos' : 'Marcar como favorito'}
					class="zv-press flex min-h-[56px] shrink-0 cursor-pointer items-center gap-1.5 rounded-xl border px-3 text-base font-semibold transition-colors disabled:opacity-60 {detail.payload.favorite
						? 'border-warning bg-warning-soft text-warning'
						: 'border-border-subtle bg-surface text-text-secondary hover:bg-surface-hover hover:text-text-primary'}"
				>
					<Star
						class="h-5 w-5 shrink-0 {detail.payload.favorite ? 'fill-current' : ''}"
					/>
					<span class="hidden sm:inline">Favorito</span>
				</button>
			{/if}
		</div>
	</header>

	{#if mode === 'view' && detail && p}
		<div
			bind:this={scrollEl}
			class="min-h-0 flex-1 overflow-y-auto px-4 pt-5"
			style="padding-bottom: max(28px, env(safe-area-inset-bottom, 0px));"
		>
			<div class="mx-auto flex w-full max-w-2xl flex-col gap-4">
			<div class="flex items-center gap-3.5 rounded-2xl border border-border-subtle bg-surface p-5">
				<SiteIconBadge
					kind={detail.payload.kind}
					title={detail.payload.title}
					primaryUrl={detail.payload.urls?.[0] ?? null}
					size="md"
				/>
				<h2 class="min-w-0 flex-1 text-2xl font-bold break-words text-text-primary">
					{p.title || 'Sin nombre'}
				</h2>
			</div>

			{#if p.kind === 'login'}
				{#if p.username}
					<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Usuario o correo
						</p>
						<p class="text-lg font-medium break-all text-text-primary">{p.username}</p>
						<button
							type="button"
							onclick={() => handleCopy('username', p.username ?? '', 'username')}
							class="zv-press flex min-h-[56px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl border text-base font-bold transition-colors {copiedKey === 'username'
								? 'border-secure bg-secure text-accent-ink'
								: 'border-border-strong bg-surface-elevated text-text-primary hover:bg-surface-hover'}"
						>
							{#if copiedKey === 'username'}
								<Check class="zv-copy-pop h-5 w-5 shrink-0" />
								<span>¡Copiado!</span>
							{:else}
								<Copy class="h-5 w-5 shrink-0" />
								<span>Copiar usuario</span>
							{/if}
						</button>
					</section>
				{/if}

				{#if p.password}
					<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Contraseña
						</p>
						<p
							class="rounded-xl bg-surface-elevated px-4 py-3 font-mono text-xl font-semibold break-all text-text-primary"
						>
							{revealPassword ? p.password : '•'.repeat(Math.min(Math.max(p.password.length, 8), 16))}
						</p>
						<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
							<button
								type="button"
								onclick={() => (revealPassword = !revealPassword)}
								class="zv-press flex min-h-[56px] cursor-pointer items-center justify-center gap-2 rounded-xl border border-border-strong bg-surface-elevated px-4 text-base font-bold text-text-primary transition-colors hover:bg-surface-hover"
							>
								{#if revealPassword}
									<EyeOff class="h-5 w-5 shrink-0" />
									<span>Ocultar</span>
								{:else}
									<Eye class="h-5 w-5 shrink-0" />
									<span>Ver</span>
								{/if}
							</button>
							<button
								type="button"
								onclick={() => handleCopy('password', p.password ?? '', 'password')}
								class="zv-press flex min-h-[56px] cursor-pointer items-center justify-center gap-2 rounded-xl px-4 text-base font-bold transition-colors {copiedKey === 'password'
									? 'bg-secure text-accent-ink'
									: 'bg-accent text-accent-ink hover:bg-accent-hover'}"
							>
								{#if copiedKey === 'password'}
									<Check class="zv-copy-pop h-5 w-5 shrink-0" />
									<span>¡Copiado!</span>
								{:else}
									<Copy class="h-5 w-5 shrink-0" />
									<span>Copiar contraseña</span>
								{/if}
							</button>
						</div>
					</section>
				{/if}

				{#if p.totp?.secret && tempCode}
					<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Código temporal
						</p>
						<p class="text-center font-mono text-4xl font-bold tracking-[0.18em] text-text-primary">
							{formatTotpCode(tempCode.code)}
						</p>
						<div class="flex flex-col gap-1.5">
							<div class="h-2.5 w-full overflow-hidden rounded-full bg-surface-elevated">
								<div
									class="h-full rounded-full transition-all duration-500 {tempCodeSeconds <= 5
										? 'bg-danger'
										: 'bg-accent'}"
									style="width: {tempCodePercent}%;"
								></div>
							</div>
							<p class="text-center text-sm text-text-secondary">
								Cambia en {tempCodeSeconds} segundos
							</p>
						</div>
						<button
							type="button"
							onclick={() => handleCopy('totp', tempCode?.code ?? '', 'totp')}
							class="zv-press flex min-h-[56px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl border text-base font-bold transition-colors {copiedKey === 'totp'
								? 'border-secure bg-secure text-accent-ink'
								: 'border-border-strong bg-surface-elevated text-text-primary hover:bg-surface-hover'}"
						>
							{#if copiedKey === 'totp'}
								<Check class="zv-copy-pop h-5 w-5 shrink-0" />
								<span>¡Copiado!</span>
							{:else}
								<Copy class="h-5 w-5 shrink-0" />
								<span>Copiar código</span>
							{/if}
						</button>
					</section>
				{/if}

				{#if primaryUrl}
					<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Página web
						</p>
						<p class="truncate text-base text-text-secondary">{primaryUrl}</p>
						<button
							type="button"
							onclick={() => handleOpenWeb(primaryUrl)}
							class="zv-press flex min-h-[56px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl border border-border-strong bg-surface-elevated px-4 text-base font-bold text-text-primary transition-colors hover:bg-surface-hover"
						>
							<ExternalLink class="h-5 w-5 shrink-0" />
							<span>Abrir página</span>
						</button>
					</section>
				{/if}

				{#if p.androidApps && p.androidApps.length > 0}
					<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Apps vinculadas (autocompletado)
						</p>
						<div class="flex flex-col gap-2.5">
							{#each p.androidApps as app, idx (`${app.packageName}-${app.sha256CertFingerprint}-${idx}`)}
								<div class="flex items-center justify-between gap-3 rounded-xl border border-border-subtle bg-surface-elevated px-4 py-3">
									<div class="flex min-w-0 flex-1 items-center gap-3">
										<div class="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-accent-soft text-accent">
											<Smartphone class="h-5 w-5" />
										</div>
										<div class="min-w-0 flex-1">
											<p class="truncate text-base font-bold text-text-primary">
												{getAndroidAppDisplayName(app.packageName)}
											</p>
											<p class="truncate font-mono text-xs text-text-muted">
												{app.packageName}
											</p>
										</div>
									</div>
									<button
										type="button"
										onclick={() => handleUnlinkAndroidApp(app.packageName)}
										disabled={unlinkingApp !== null}
										class="zv-press flex min-h-[44px] shrink-0 cursor-pointer items-center justify-center gap-1.5 rounded-xl border border-border-strong bg-surface px-3.5 text-sm font-bold text-danger transition-colors hover:border-danger hover:bg-danger-soft disabled:cursor-not-allowed disabled:opacity-60"
									>
										<Unlink class="h-4 w-4 shrink-0" />
										<span>{unlinkingApp === app.packageName ? 'Quitando...' : 'Desvincular'}</span>
									</button>
								</div>
							{/each}
						</div>
					</section>
				{/if}

				{#if p.notes}
					<section class="flex flex-col gap-2 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">Notas</p>
						<p class="text-base leading-relaxed whitespace-pre-wrap text-text-primary">
							{p.notes}
						</p>
					</section>
				{/if}
			{:else if p.kind === 'card'}
				{#if p.cardholder}
					<section class="flex flex-col gap-2 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Titular
						</p>
						<p class="text-lg font-medium text-text-primary">{p.cardholder}</p>
					</section>
				{/if}

				{#if p.cardNumber}
					<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">Número</p>
						<p
							class="rounded-xl bg-surface-elevated px-4 py-3 font-mono text-xl font-semibold tracking-wide text-text-primary"
						>
							{revealCardNumber ? formatCardNumber(p.cardNumber) : maskCardNumber(p.cardNumber)}
						</p>
						<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
							<button
								type="button"
								onclick={() => (revealCardNumber = !revealCardNumber)}
								class="zv-press flex min-h-[56px] cursor-pointer items-center justify-center gap-2 rounded-xl border border-border-strong bg-surface-elevated px-4 text-base font-bold text-text-primary transition-colors hover:bg-surface-hover"
							>
								{#if revealCardNumber}
									<EyeOff class="h-5 w-5 shrink-0" />
									<span>Ocultar</span>
								{:else}
									<Eye class="h-5 w-5 shrink-0" />
									<span>Ver</span>
								{/if}
							</button>
							<button
								type="button"
								onclick={() =>
									handleCopy('cardNumber', stripCardNumber(p.cardNumber ?? ''), 'card_number')}
								class="zv-press flex min-h-[56px] cursor-pointer items-center justify-center gap-2 rounded-xl px-4 text-base font-bold transition-colors {copiedKey === 'cardNumber'
									? 'bg-secure text-accent-ink'
									: 'bg-accent text-accent-ink hover:bg-accent-hover'}"
							>
								{#if copiedKey === 'cardNumber'}
									<Check class="zv-copy-pop h-5 w-5 shrink-0" />
									<span>¡Copiado!</span>
								{:else}
									<Copy class="h-5 w-5 shrink-0" />
									<span>Copiar</span>
								{/if}
							</button>
						</div>
					</section>
				{/if}

				{#if p.expMonth || p.expYear}
					<section class="flex flex-col gap-2 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Vencimiento
						</p>
						<p class="font-mono text-xl font-semibold text-text-primary">
							{p.expMonth || '--'} / {p.expYear || '----'}
						</p>
					</section>
				{/if}

				{#if p.cvv}
					<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Código (CVV)
						</p>
						<p
							class="rounded-xl bg-surface-elevated px-4 py-3 font-mono text-xl font-semibold tracking-widest text-text-primary"
						>
							{revealCvv ? p.cvv : '•'.repeat(Math.max(p.cvv.length, 3))}
						</p>
						<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
							<button
								type="button"
								onclick={() => (revealCvv = !revealCvv)}
								class="zv-press flex min-h-[56px] cursor-pointer items-center justify-center gap-2 rounded-xl border border-border-strong bg-surface-elevated px-4 text-base font-bold text-text-primary transition-colors hover:bg-surface-hover"
							>
								{#if revealCvv}
									<EyeOff class="h-5 w-5 shrink-0" />
									<span>Ocultar</span>
								{:else}
									<Eye class="h-5 w-5 shrink-0" />
									<span>Ver</span>
								{/if}
							</button>
							<button
								type="button"
								onclick={() => handleCopy('cvv', p.cvv ?? '', 'cvv')}
								class="zv-press flex min-h-[56px] cursor-pointer items-center justify-center gap-2 rounded-xl border text-base font-bold transition-colors {copiedKey === 'cvv'
									? 'border-secure bg-secure text-accent-ink'
									: 'border-border-strong bg-surface-elevated text-text-primary hover:bg-surface-hover'}"
							>
								{#if copiedKey === 'cvv'}
									<Check class="zv-copy-pop h-5 w-5 shrink-0" />
									<span>¡Copiado!</span>
								{:else}
									<Copy class="h-5 w-5 shrink-0" />
									<span>Copiar</span>
								{/if}
							</button>
						</div>
					</section>
				{/if}

				{#if p.pin}
					<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">PIN</p>
						<p
							class="rounded-xl bg-surface-elevated px-4 py-3 font-mono text-xl font-semibold tracking-widest text-text-primary"
						>
							{revealPin ? p.pin : '•'.repeat(Math.max(p.pin.length, 4))}
						</p>
						<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
							<button
								type="button"
								onclick={() => (revealPin = !revealPin)}
								class="zv-press flex min-h-[56px] cursor-pointer items-center justify-center gap-2 rounded-xl border border-border-strong bg-surface-elevated px-4 text-base font-bold text-text-primary transition-colors hover:bg-surface-hover"
							>
								{#if revealPin}
									<EyeOff class="h-5 w-5 shrink-0" />
									<span>Ocultar</span>
								{:else}
									<Eye class="h-5 w-5 shrink-0" />
									<span>Ver</span>
								{/if}
							</button>
							<button
								type="button"
								onclick={() => handleCopy('pin', p.pin ?? '', 'pin')}
								class="zv-press flex min-h-[56px] cursor-pointer items-center justify-center gap-2 rounded-xl border text-base font-bold transition-colors {copiedKey === 'pin'
									? 'border-secure bg-secure text-accent-ink'
									: 'border-border-strong bg-surface-elevated text-text-primary hover:bg-surface-hover'}"
							>
								{#if copiedKey === 'pin'}
									<Check class="zv-copy-pop h-5 w-5 shrink-0" />
									<span>¡Copiado!</span>
								{:else}
									<Copy class="h-5 w-5 shrink-0" />
									<span>Copiar</span>
								{/if}
							</button>
						</div>
					</section>
				{/if}

				{#if p.notes}
					<section class="flex flex-col gap-2 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">Notas</p>
						<p class="text-base leading-relaxed whitespace-pre-wrap text-text-primary">
							{p.notes}
						</p>
					</section>
				{/if}
			{:else if p.kind === 'note'}
				<section class="flex flex-col gap-4 rounded-2xl border border-border-subtle bg-surface p-5">
					<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">Texto</p>
					<p class="text-lg leading-relaxed whitespace-pre-wrap text-text-primary">
						{p.notes || 'Sin texto.'}
					</p>
					{#if p.notes}
						<button
							type="button"
							onclick={() => handleCopy('note', p.notes ?? '', 'other')}
							class="zv-press flex min-h-[56px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl px-4 text-base font-bold transition-colors {copiedKey === 'note'
								? 'bg-secure text-accent-ink'
								: 'bg-accent text-accent-ink hover:bg-accent-hover'}"
						>
							{#if copiedKey === 'note'}
								<Check class="zv-copy-pop h-5 w-5 shrink-0" />
								<span>¡Copiado!</span>
							{:else}
								<Copy class="h-5 w-5 shrink-0" />
								<span>Copiar texto</span>
							{/if}
						</button>
					{/if}
				</section>
			{:else if p.kind === 'wifi'}
				{#if p.wifiSsid}
					<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Nombre de red (SSID)
						</p>
						<p class="text-lg font-medium break-all text-text-primary">{p.wifiSsid}</p>
						<button
							type="button"
							onclick={() => handleCopy('wifiSsid', p.wifiSsid ?? '', 'other')}
							class="zv-press flex min-h-[56px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl border text-base font-bold transition-colors {copiedKey === 'wifiSsid'
								? 'border-secure bg-secure text-accent-ink'
								: 'border-border-strong bg-surface-elevated text-text-primary hover:bg-surface-hover'}"
						>
							{#if copiedKey === 'wifiSsid'}
								<Check class="zv-copy-pop h-5 w-5 shrink-0" />
								<span>¡Copiado!</span>
							{:else}
								<Copy class="h-5 w-5 shrink-0" />
								<span>Copiar red</span>
							{/if}
						</button>
					</section>
				{/if}
				{#if p.wifiSecurity}
					<section class="flex flex-col gap-2 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Seguridad
						</p>
						<p class="text-lg font-medium text-text-primary">{p.wifiSecurity}</p>
					</section>
				{/if}
				{#if p.wifiPassword}
					<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Contraseña de red
						</p>
						<p
							class="rounded-xl bg-surface-elevated px-4 py-3 font-mono text-xl font-semibold break-all text-text-primary"
						>
							{revealWifiPassword
								? p.wifiPassword
								: '•'.repeat(Math.min(Math.max(p.wifiPassword.length, 8), 16))}
						</p>
						<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
							<button
								type="button"
								onclick={() => (revealWifiPassword = !revealWifiPassword)}
								class="zv-press flex min-h-[56px] cursor-pointer items-center justify-center gap-2 rounded-xl border border-border-strong bg-surface-elevated px-4 text-base font-bold text-text-primary transition-colors hover:bg-surface-hover"
							>
								{#if revealWifiPassword}
									<EyeOff class="h-5 w-5 shrink-0" />
									<span>Ocultar</span>
								{:else}
									<Eye class="h-5 w-5 shrink-0" />
									<span>Ver</span>
								{/if}
							</button>
							<button
								type="button"
								onclick={() => handleCopy('wifi', p.wifiPassword ?? '', 'wifi_password')}
								class="zv-press flex min-h-[56px] cursor-pointer items-center justify-center gap-2 rounded-xl px-4 text-base font-bold transition-colors {copiedKey === 'wifi'
									? 'bg-secure text-accent-ink'
									: 'bg-accent text-accent-ink hover:bg-accent-hover'}"
							>
								{#if copiedKey === 'wifi'}
									<Check class="zv-copy-pop h-5 w-5 shrink-0" />
									<span>¡Copiado!</span>
								{:else}
									<Copy class="h-5 w-5 shrink-0" />
									<span>Copiar</span>
								{/if}
							</button>
						</div>
					</section>
				{/if}
				{#if p.notes}
					<section class="flex flex-col gap-2 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">Notas</p>
						<p class="text-base leading-relaxed whitespace-pre-wrap text-text-primary">
							{p.notes}
						</p>
					</section>
				{/if}
			{:else if p.kind === 'license'}
				{#if p.productName}
					<section class="flex flex-col gap-2 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Producto
						</p>
						<p class="text-lg font-medium text-text-primary">{p.productName}</p>
					</section>
				{/if}
				{#if p.licenseKey}
					<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Clave de licencia
						</p>
						<p
							class="rounded-xl bg-surface-elevated px-4 py-3 font-mono text-xl font-semibold break-all text-text-primary"
						>
							{revealLicenseKey
								? p.licenseKey
								: '•'.repeat(Math.min(Math.max(p.licenseKey.length, 8), 16))}
						</p>
						<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
							<button
								type="button"
								onclick={() => (revealLicenseKey = !revealLicenseKey)}
								class="zv-press flex min-h-[56px] cursor-pointer items-center justify-center gap-2 rounded-xl border border-border-strong bg-surface-elevated px-4 text-base font-bold text-text-primary transition-colors hover:bg-surface-hover"
							>
								{#if revealLicenseKey}
									<EyeOff class="h-5 w-5 shrink-0" />
									<span>Ocultar</span>
								{:else}
									<Eye class="h-5 w-5 shrink-0" />
									<span>Ver</span>
								{/if}
							</button>
							<button
								type="button"
								onclick={() => handleCopy('licenseKey', p.licenseKey ?? '', 'license_key')}
								class="zv-press flex min-h-[56px] cursor-pointer items-center justify-center gap-2 rounded-xl px-4 text-base font-bold transition-colors {copiedKey === 'licenseKey'
									? 'bg-secure text-accent-ink'
									: 'bg-accent text-accent-ink hover:bg-accent-hover'}"
							>
								{#if copiedKey === 'licenseKey'}
									<Check class="zv-copy-pop h-5 w-5 shrink-0" />
									<span>¡Copiado!</span>
								{:else}
									<Copy class="h-5 w-5 shrink-0" />
									<span>Copiar clave</span>
								{/if}
							</button>
						</div>
					</section>
				{/if}
				{#if p.licensedTo}
					<section class="flex flex-col gap-2 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							A nombre de
						</p>
						<p class="text-lg font-medium text-text-primary">{p.licensedTo}</p>
					</section>
				{/if}
				{#if p.licenseEmail}
					<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Correo registrado
						</p>
						<p class="text-lg font-medium break-all text-text-primary">{p.licenseEmail}</p>
						<button
							type="button"
							onclick={() => handleCopy('licenseEmail', p.licenseEmail ?? '', 'username')}
							class="zv-press flex min-h-[56px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl border text-base font-bold transition-colors {copiedKey === 'licenseEmail'
								? 'border-secure bg-secure text-accent-ink'
								: 'border-border-strong bg-surface-elevated text-text-primary hover:bg-surface-hover'}"
						>
							{#if copiedKey === 'licenseEmail'}
								<Check class="zv-copy-pop h-5 w-5 shrink-0" />
								<span>¡Copiado!</span>
							{:else}
								<Copy class="h-5 w-5 shrink-0" />
								<span>Copiar correo</span>
							{/if}
						</button>
					</section>
				{/if}
				{#if p.purchaseDate}
					<section class="flex flex-col gap-2 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Fecha de compra
						</p>
						<p class="text-lg font-medium text-text-primary">{p.purchaseDate}</p>
					</section>
				{/if}
				{#if p.notes}
					<section class="flex flex-col gap-2 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">Notas</p>
						<p class="text-base leading-relaxed whitespace-pre-wrap text-text-primary">
							{p.notes}
						</p>
					</section>
				{/if}
			{:else if p.kind === 'sshKey'}
				{#if p.sshKeyType}
					<section class="flex flex-col gap-2 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">Tipo</p>
						<p class="text-lg font-medium text-text-primary">{p.sshKeyType}</p>
					</section>
				{/if}
				{#if p.sshFingerprint}
					<section class="flex flex-col gap-2 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Huella (Fingerprint)
						</p>
						<p class="font-mono text-base break-all text-text-primary">{p.sshFingerprint}</p>
					</section>
				{/if}
				{#if p.sshPublicKey}
					<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Clave pública
						</p>
						<p
							class="rounded-xl bg-surface-elevated px-4 py-3 font-mono text-sm break-all text-text-primary"
						>
							{p.sshPublicKey}
						</p>
						<button
							type="button"
							onclick={() => handleCopy('sshPublicKey', p.sshPublicKey ?? '', 'other')}
							class="zv-press flex min-h-[56px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl border text-base font-bold transition-colors {copiedKey === 'sshPublicKey'
								? 'border-secure bg-secure text-accent-ink'
								: 'border-border-strong bg-surface-elevated text-text-primary hover:bg-surface-hover'}"
						>
							{#if copiedKey === 'sshPublicKey'}
								<Check class="zv-copy-pop h-5 w-5 shrink-0" />
								<span>¡Copiado!</span>
							{:else}
								<Copy class="h-5 w-5 shrink-0" />
								<span>Copiar clave pública</span>
							{/if}
						</button>
					</section>
				{/if}
				{#if p.sshPrivateKey}
					<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Clave privada
						</p>
						<p
							class="rounded-xl bg-surface-elevated px-4 py-3 font-mono text-sm break-all whitespace-pre-wrap text-text-primary"
						>
							{revealSshPrivateKey ? p.sshPrivateKey : '••••••••••••••••'}
						</p>
						<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
							<button
								type="button"
								onclick={() => (revealSshPrivateKey = !revealSshPrivateKey)}
								class="zv-press flex min-h-[56px] cursor-pointer items-center justify-center gap-2 rounded-xl border border-border-strong bg-surface-elevated px-4 text-base font-bold text-text-primary transition-colors hover:bg-surface-hover"
							>
								{#if revealSshPrivateKey}
									<EyeOff class="h-5 w-5 shrink-0" />
									<span>Ocultar</span>
								{:else}
									<Eye class="h-5 w-5 shrink-0" />
									<span>Ver</span>
								{/if}
							</button>
							<button
								type="button"
								onclick={() => handleCopy('sshPrivateKey', p.sshPrivateKey ?? '', 'ssh_private_key')}
								class="zv-press flex min-h-[56px] cursor-pointer items-center justify-center gap-2 rounded-xl px-4 text-base font-bold transition-colors {copiedKey === 'sshPrivateKey'
									? 'bg-secure text-accent-ink'
									: 'bg-accent text-accent-ink hover:bg-accent-hover'}"
							>
								{#if copiedKey === 'sshPrivateKey'}
									<Check class="zv-copy-pop h-5 w-5 shrink-0" />
									<span>¡Copiado!</span>
								{:else}
									<Copy class="h-5 w-5 shrink-0" />
									<span>Copiar</span>
								{/if}
							</button>
						</div>
					</section>
				{/if}
				{#if p.sshPassphrase}
					<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Frase de contraseña (Passphrase)
						</p>
						<p
							class="rounded-xl bg-surface-elevated px-4 py-3 font-mono text-xl font-semibold break-all text-text-primary"
						>
							{revealSshPassphrase
								? p.sshPassphrase
								: '•'.repeat(Math.min(Math.max(p.sshPassphrase.length, 8), 16))}
						</p>
						<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
							<button
								type="button"
								onclick={() => (revealSshPassphrase = !revealSshPassphrase)}
								class="zv-press flex min-h-[56px] cursor-pointer items-center justify-center gap-2 rounded-xl border border-border-strong bg-surface-elevated px-4 text-base font-bold text-text-primary transition-colors hover:bg-surface-hover"
							>
								{#if revealSshPassphrase}
									<EyeOff class="h-5 w-5 shrink-0" />
									<span>Ocultar</span>
								{:else}
									<Eye class="h-5 w-5 shrink-0" />
									<span>Ver</span>
								{/if}
							</button>
							<button
								type="button"
								onclick={() => handleCopy('sshPassphrase', p.sshPassphrase ?? '', 'ssh_passphrase')}
								class="zv-press flex min-h-[56px] cursor-pointer items-center justify-center gap-2 rounded-xl border text-base font-bold transition-colors {copiedKey === 'sshPassphrase'
									? 'border-secure bg-secure text-accent-ink'
									: 'border-border-strong bg-surface-elevated text-text-primary hover:bg-surface-hover'}"
							>
								{#if copiedKey === 'sshPassphrase'}
									<Check class="zv-copy-pop h-5 w-5 shrink-0" />
									<span>¡Copiado!</span>
								{:else}
									<Copy class="h-5 w-5 shrink-0" />
									<span>Copiar</span>
								{/if}
							</button>
						</div>
					</section>
				{/if}
				{#if p.notes}
					<section class="flex flex-col gap-2 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">Notas</p>
						<p class="text-base leading-relaxed whitespace-pre-wrap text-text-primary">
							{p.notes}
						</p>
					</section>
				{/if}
			{:else if p.kind === 'identity'}
				{#if p.fullName}
					<section class="flex flex-col gap-2 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Nombre completo
						</p>
						<p class="text-lg font-medium text-text-primary">{p.fullName}</p>
					</section>
				{/if}
				{#if p.documentId}
					<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Documento
						</p>
						<p class="font-mono text-lg font-medium text-text-primary">{p.documentId}</p>
						<button
							type="button"
							onclick={() => handleCopy('documentId', p.documentId ?? '', 'other')}
							class="zv-press flex min-h-[56px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl border text-base font-bold transition-colors {copiedKey === 'documentId'
								? 'border-secure bg-secure text-accent-ink'
								: 'border-border-strong bg-surface-elevated text-text-primary hover:bg-surface-hover'}"
						>
							{#if copiedKey === 'documentId'}
								<Check class="zv-copy-pop h-5 w-5 shrink-0" />
								<span>¡Copiado!</span>
							{:else}
								<Copy class="h-5 w-5 shrink-0" />
								<span>Copiar documento</span>
							{/if}
						</button>
					</section>
				{/if}
				{#if p.email}
					<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">Correo</p>
						<p class="text-lg font-medium break-all text-text-primary">{p.email}</p>
						<button
							type="button"
							onclick={() => handleCopy('idEmail', p.email ?? '', 'username')}
							class="zv-press flex min-h-[56px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl border text-base font-bold transition-colors {copiedKey === 'idEmail'
								? 'border-secure bg-secure text-accent-ink'
								: 'border-border-strong bg-surface-elevated text-text-primary hover:bg-surface-hover'}"
						>
							{#if copiedKey === 'idEmail'}
								<Check class="zv-copy-pop h-5 w-5 shrink-0" />
								<span>¡Copiado!</span>
							{:else}
								<Copy class="h-5 w-5 shrink-0" />
								<span>Copiar correo</span>
							{/if}
						</button>
					</section>
				{/if}
				{#if p.phone}
					<section class="flex flex-col gap-2 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Teléfono
						</p>
						<p class="text-lg font-medium text-text-primary">{p.phone}</p>
					</section>
				{/if}
				{#if p.address}
					<section class="flex flex-col gap-2 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Dirección
						</p>
						<p class="text-lg font-medium whitespace-pre-wrap text-text-primary">{p.address}</p>
					</section>
				{/if}
				{#if p.birthDate}
					<section class="flex flex-col gap-2 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
							Fecha de nacimiento
						</p>
						<p class="text-lg font-medium text-text-primary">{p.birthDate}</p>
					</section>
				{/if}
				{#if p.notes}
					<section class="flex flex-col gap-2 rounded-2xl border border-border-subtle bg-surface p-5">
						<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">Notas</p>
						<p class="text-base leading-relaxed whitespace-pre-wrap text-text-primary">
							{p.notes}
						</p>
					</section>
				{/if}
			{:else if p.notes}
				<section class="flex flex-col gap-2 rounded-2xl border border-border-subtle bg-surface p-5">
					<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">Notas</p>
					<p class="text-base leading-relaxed whitespace-pre-wrap text-text-primary">
						{p.notes}
					</p>
				</section>
			{/if}

			{#if p.passkeys && p.passkeys.length > 0}
				<section class="flex flex-col gap-3 rounded-2xl border border-border-subtle bg-surface p-5">
					<p class="text-sm font-semibold tracking-wide text-text-secondary uppercase">
						Llaves de acceso (Passkeys)
					</p>
					<div class="flex flex-col gap-2.5">
						{#each p.passkeys as pk (pk.id)}
							<div class="rounded-xl border border-border-subtle bg-surface-elevated px-4 py-3">
								<p class="text-base font-bold text-text-primary">
									{pk.rpName || pk.rpId}
								</p>
								{#if pk.userName}
									<p class="text-sm text-text-secondary">{pk.userName}</p>
								{/if}
							</div>
						{/each}
					</div>
				</section>
			{/if}

			<div class="mt-2 flex flex-col gap-3">
				{#if p.kind === 'login' || p.kind === 'card' || p.kind === 'note'}
					<button
						type="button"
						onclick={onstartEdit}
						class="zv-press flex min-h-[58px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl border border-border-strong bg-surface px-6 text-base font-bold text-text-primary transition-colors hover:bg-surface-hover"
					>
						<Pencil class="h-5 w-5 shrink-0" />
						<span>Editar</span>
					</button>
				{/if}

				{#if isAdvanced && onopenFullEdit}
					<button
						type="button"
						onclick={() => onopenFullEdit(detail)}
						class="zv-press flex min-h-[56px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl border border-border-strong bg-surface-elevated px-5 text-base font-semibold text-text-primary transition-colors hover:bg-surface-hover"
					>
						<SlidersHorizontal class="h-5 w-5 shrink-0 text-accent" />
						<span>Edición completa (2FA, etiquetas, campos...)</span>
					</button>
				{/if}

				{#if isAdvanced && onopenFullDetail && hasAdvancedDetails}
					<button
						type="button"
						onclick={() => onopenFullDetail(detail)}
						class="zv-press flex min-h-[56px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl border border-border-subtle bg-surface px-5 text-base font-semibold text-text-secondary transition-colors hover:bg-surface-hover hover:text-text-primary"
					>
						<Shield class="h-5 w-5 shrink-0 text-accent" />
						<span>Ver detalles avanzados (Passkeys, adjuntos, historial)</span>
					</button>
				{/if}

				{#if !confirmDeleteOpen}
					<button
						type="button"
						onclick={() => (confirmDeleteOpen = true)}
						class="zv-press flex min-h-[58px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl border border-danger bg-danger-soft px-6 text-base font-bold text-danger transition-colors hover:opacity-90"
					>
						<Trash2 class="h-5 w-5 shrink-0" />
						<span>Borrar</span>
					</button>
				{:else}
					<div
						role="alertdialog"
						aria-label="Confirmar borrado"
						class="flex flex-col gap-4 rounded-2xl border-2 border-danger bg-surface p-5"
					>
						<p class="text-center text-lg font-bold text-text-primary">
							¿Seguro que querés borrar «{p.title || 'esto'}»?
						</p>
						<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
							<button
								type="button"
								onclick={handleDeleteConfirmed}
								disabled={deleting}
								class="zv-press flex min-h-[58px] cursor-pointer items-center justify-center gap-2 rounded-xl bg-danger px-4 text-base font-bold text-white transition-opacity hover:opacity-90 disabled:opacity-60"
							>
								<Trash2 class="h-5 w-5 shrink-0" />
								<span>{deleting ? 'Borrando...' : 'Sí, borrar'}</span>
							</button>
							<button
								type="button"
								onclick={() => (confirmDeleteOpen = false)}
								disabled={deleting}
								class="zv-press flex min-h-[58px] cursor-pointer items-center justify-center rounded-xl border border-border-strong bg-surface-elevated px-4 text-base font-bold text-text-primary transition-colors hover:bg-surface-hover"
							>
								Cancelar
							</button>
						</div>
					</div>
				{/if}
			</div>
			</div>
		</div>
	{:else}
		<form onsubmit={handleSave} class="flex min-h-0 flex-1 flex-col overflow-hidden" novalidate>
			<div bind:this={scrollEl} class="min-h-0 flex-1 overflow-y-auto px-4 py-5">
				<div class="mx-auto flex w-full max-w-2xl flex-col gap-5">
				{#if mode === 'create'}
					<div class="flex flex-col gap-2">
						<p class="text-base font-semibold text-text-primary">¿Qué querés guardar?</p>
						<div class="grid grid-cols-3 gap-2">
							<button
								type="button"
								onclick={() => (formKind = 'login')}
								class="flex min-h-[58px] cursor-pointer flex-col items-center justify-center gap-1 rounded-xl border px-2 py-2 text-base font-semibold transition-colors {formKind === 'login'
									? 'border-accent bg-accent text-accent-ink'
									: 'border-border-subtle bg-surface text-text-primary hover:bg-surface-hover'}"
							>
								<User class="h-5 w-5 shrink-0" />
								<span>Cuenta</span>
							</button>
							<button
								type="button"
								onclick={() => (formKind = 'card')}
								class="flex min-h-[58px] cursor-pointer flex-col items-center justify-center gap-1 rounded-xl border px-2 py-2 text-base font-semibold transition-colors {formKind === 'card'
									? 'border-accent bg-accent text-accent-ink'
									: 'border-border-subtle bg-surface text-text-primary hover:bg-surface-hover'}"
							>
								<CreditCard class="h-5 w-5 shrink-0" />
								<span>Tarjeta</span>
							</button>
							<button
								type="button"
								onclick={() => (formKind = 'note')}
								class="flex min-h-[58px] cursor-pointer flex-col items-center justify-center gap-1 rounded-xl border px-2 py-2 text-base font-semibold transition-colors {formKind === 'note'
									? 'border-accent bg-accent text-accent-ink'
									: 'border-border-subtle bg-surface text-text-primary hover:bg-surface-hover'}"
							>
								<FileText class="h-5 w-5 shrink-0" />
								<span>Nota</span>
							</button>
						</div>
					</div>
				{/if}

				{#if formKind === 'login'}
					<div class="flex flex-col gap-2">
						<label for="sf-title" class="text-base font-semibold text-text-primary">
							Nombre (ej: Banco, Gmail)
						</label>
						<input
							id="sf-title"
							type="text"
							bind:value={formTitle}
							placeholder="Ej: Banco Nación"
							class="min-h-[56px] w-full rounded-xl border border-border-strong bg-surface px-4 text-lg text-text-primary placeholder:text-text-muted focus:border-accent focus:ring-2 focus:ring-accent-soft focus:outline-none"
						/>
					</div>

					<div class="flex flex-col gap-2">
						<label for="sf-user" class="text-base font-semibold text-text-primary">
							Usuario o correo
						</label>
						<input
							id="sf-user"
							type="text"
							autocomplete="off"
							bind:value={formUsername}
							placeholder="Ej: mimail@gmail.com"
							class="min-h-[56px] w-full rounded-xl border border-border-strong bg-surface px-4 text-lg text-text-primary placeholder:text-text-muted focus:border-accent focus:ring-2 focus:ring-accent-soft focus:outline-none"
						/>
					</div>

					<div class="flex flex-col gap-2">
						<label for="sf-password" class="text-base font-semibold text-text-primary">
							Contraseña
						</label>
						<div class="flex gap-2">
							<div class="min-w-0 flex-1 rounded-xl {passRevealActive ? 'zv-pass-reveal' : ''}">
								<input
									id="sf-password"
									type={formShowPassword ? 'text' : 'password'}
									autocomplete="new-password"
									bind:value={formPassword}
									placeholder="Tu contraseña"
									class="min-h-[56px] w-full rounded-xl border border-border-strong bg-surface px-4 font-mono text-lg text-text-primary placeholder:font-sans placeholder:text-text-muted focus:border-accent focus:ring-2 focus:ring-accent-soft focus:outline-none"
								/>
							</div>
							<button
								type="button"
								onclick={() => (formShowPassword = !formShowPassword)}
								class="zv-press flex min-h-[56px] shrink-0 cursor-pointer items-center justify-center gap-1.5 rounded-xl border border-border-strong bg-surface px-4 text-base font-semibold text-text-primary hover:bg-surface-hover"
							>
								{#if formShowPassword}
									<EyeOff class="h-5 w-5 shrink-0" />
									<span>Ocultar</span>
								{:else}
									<Eye class="h-5 w-5 shrink-0" />
									<span>Ver</span>
								{/if}
							</button>
						</div>
						<button
							type="button"
							onclick={handleGeneratePassword}
							disabled={generating}
							class="zv-press flex min-h-[56px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl border border-border-strong bg-surface-elevated px-4 text-base font-semibold text-text-primary transition-colors hover:bg-surface-hover disabled:opacity-60"
						>
							{#if generating}
								<RefreshCw class="h-5 w-5 shrink-0 animate-spin" />
								<span>Inventando...</span>
							{:else}
								{#key regenTick}
									<span class="inline-flex shrink-0 {regenTick > 0 ? 'zv-spin-once' : ''}">
										<KeyRound class="h-5 w-5" />
									</span>
								{/key}
								<span>Inventar una segura</span>
							{/if}
						</button>
					</div>

					<div class="flex flex-col gap-2">
						<label for="sf-url" class="text-base font-semibold text-text-primary">
							Página web (opcional)
						</label>
						<input
							id="sf-url"
							type="text"
							inputmode="url"
							bind:value={formUrl}
							placeholder="Ej: bna.com.ar"
							class="min-h-[56px] w-full rounded-xl border border-border-strong bg-surface px-4 text-lg text-text-primary placeholder:text-text-muted focus:border-accent focus:ring-2 focus:ring-accent-soft focus:outline-none"
						/>
					</div>

					<div class="flex flex-col gap-2">
						<label for="sf-notes" class="text-base font-semibold text-text-primary">
							Notas (opcional)
						</label>
						<textarea
							id="sf-notes"
							rows="4"
							bind:value={formNotes}
							placeholder="Algún dato extra para acordarte..."
							class="w-full rounded-xl border border-border-strong bg-surface px-4 py-3 text-base leading-relaxed text-text-primary placeholder:text-text-muted focus:border-accent focus:ring-2 focus:ring-accent-soft focus:outline-none"
						></textarea>
					</div>
				{:else if formKind === 'card'}
					<div class="flex flex-col gap-2">
						<label for="sf-card-title" class="text-base font-semibold text-text-primary">
							Nombre
						</label>
						<input
							id="sf-card-title"
							type="text"
							bind:value={formTitle}
							placeholder="Ej: Visa Banco"
							class="min-h-[56px] w-full rounded-xl border border-border-strong bg-surface px-4 text-lg text-text-primary placeholder:text-text-muted focus:border-accent focus:ring-2 focus:ring-accent-soft focus:outline-none"
						/>
					</div>

					<div class="flex flex-col gap-2">
						<label for="sf-cardholder" class="text-base font-semibold text-text-primary">
							Titular
						</label>
						<input
							id="sf-cardholder"
							type="text"
							bind:value={formCardholder}
							placeholder="Nombre como figura en la tarjeta"
							class="min-h-[56px] w-full rounded-xl border border-border-strong bg-surface px-4 text-lg text-text-primary placeholder:text-text-muted focus:border-accent focus:ring-2 focus:ring-accent-soft focus:outline-none"
						/>
					</div>

					<div class="flex flex-col gap-2">
						<label for="sf-card-num" class="text-base font-semibold text-text-primary">
							Número
						</label>
						<input
							id="sf-card-num"
							type="text"
							inputmode="numeric"
							bind:value={formCardNumber}
							placeholder="0000 0000 0000 0000"
							class="min-h-[56px] w-full rounded-xl border border-border-strong bg-surface px-4 font-mono text-lg text-text-primary placeholder:text-text-muted focus:border-accent focus:ring-2 focus:ring-accent-soft focus:outline-none"
						/>
					</div>

					<div class="flex flex-col gap-2">
						<span class="text-base font-semibold text-text-primary">Vencimiento (MM / AAAA)</span>
						<div class="grid grid-cols-2 gap-3">
							<input
								type="text"
								inputmode="numeric"
								maxlength="2"
								aria-label="Mes de vencimiento"
								bind:value={formExpMonth}
								placeholder="MM"
								class="min-h-[56px] w-full rounded-xl border border-border-strong bg-surface px-4 font-mono text-lg text-text-primary placeholder:text-text-muted focus:border-accent focus:ring-2 focus:ring-accent-soft focus:outline-none"
							/>
							<input
								type="text"
								inputmode="numeric"
								maxlength="4"
								aria-label="Año de vencimiento"
								bind:value={formExpYear}
								placeholder="AAAA"
								class="min-h-[56px] w-full rounded-xl border border-border-strong bg-surface px-4 font-mono text-lg text-text-primary placeholder:text-text-muted focus:border-accent focus:ring-2 focus:ring-accent-soft focus:outline-none"
							/>
						</div>
					</div>

					<div class="flex flex-col gap-2">
						<label for="sf-cvv" class="text-base font-semibold text-text-primary">
							Código de seguridad (CVV)
						</label>
						<input
							id="sf-cvv"
							type="text"
							inputmode="numeric"
							maxlength="4"
							bind:value={formCvv}
							placeholder="Los 3 números de atrás"
							class="min-h-[56px] w-full rounded-xl border border-border-strong bg-surface px-4 font-mono text-lg text-text-primary placeholder:font-sans placeholder:text-text-muted focus:border-accent focus:ring-2 focus:ring-accent-soft focus:outline-none"
						/>
					</div>

					<div class="flex flex-col gap-2">
						<label for="sf-card-notes" class="text-base font-semibold text-text-primary">
							Notas (opcional)
						</label>
						<textarea
							id="sf-card-notes"
							rows="3"
							bind:value={formNotes}
							placeholder="Algún dato extra..."
							class="w-full rounded-xl border border-border-strong bg-surface px-4 py-3 text-base leading-relaxed text-text-primary placeholder:text-text-muted focus:border-accent focus:ring-2 focus:ring-accent-soft focus:outline-none"
						></textarea>
					</div>
				{:else}
					<div class="flex flex-col gap-2">
						<label for="sf-note-title" class="text-base font-semibold text-text-primary">
							Título
						</label>
						<input
							id="sf-note-title"
							type="text"
							bind:value={formTitle}
							placeholder="Ej: Datos de la obra social"
							class="min-h-[56px] w-full rounded-xl border border-border-strong bg-surface px-4 text-lg text-text-primary placeholder:text-text-muted focus:border-accent focus:ring-2 focus:ring-accent-soft focus:outline-none"
						/>
					</div>

					<div class="flex flex-col gap-2">
						<label for="sf-note-body" class="text-base font-semibold text-text-primary">
							Texto
						</label>
						<textarea
							id="sf-note-body"
							rows="8"
							bind:value={formNotes}
							placeholder="Escribí acá lo que querés guardar seguro..."
							class="w-full rounded-xl border border-border-strong bg-surface px-4 py-3 text-lg leading-relaxed text-text-primary placeholder:text-text-muted focus:border-accent focus:ring-2 focus:ring-accent-soft focus:outline-none"
						></textarea>
					</div>
				{/if}

				{#if mode === 'edit' && isAdvanced && detail && onopenFullEdit}
					<button
						type="button"
						onclick={() => onopenFullEdit(detail)}
						class="flex min-h-[56px] w-full cursor-pointer items-center justify-center gap-2 rounded-xl border border-border-strong bg-surface-elevated px-5 text-base font-semibold text-text-primary transition-colors hover:bg-surface-hover"
					>
						<SlidersHorizontal class="h-5 w-5 shrink-0 text-accent" />
						<span>Edición completa (2FA, etiquetas, campos...)</span>
					</button>
				{/if}

				{#if formError}
					<div
						role="alert"
						class="rounded-xl border border-danger bg-danger-soft px-4 py-3 text-base font-medium text-danger"
					>
						{formError}
					</div>
				{/if}
				</div>
			</div>

			<div
				class="shrink-0 border-t border-border-subtle bg-canvas px-4 pt-3"
				style="padding-bottom: max(14px, env(safe-area-inset-bottom, 0px));"
			>
				<div class="mx-auto w-full max-w-2xl">
					<button
						type="submit"
						disabled={saving}
						class="zv-press flex min-h-[60px] w-full cursor-pointer items-center justify-center rounded-xl bg-accent px-6 text-lg font-bold text-accent-ink shadow-md transition-colors hover:bg-accent-hover disabled:cursor-not-allowed disabled:opacity-60"
					>
						{saving ? 'Guardando...' : 'Guardar'}
					</button>
				</div>
			</div>
		</form>
	{/if}
</div>
