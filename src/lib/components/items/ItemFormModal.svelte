<script lang="ts">
	import { onDestroy, tick } from 'svelte';
	import { open as openDialog } from '@tauri-apps/plugin-dialog';
	import {
		Award,
		Calendar,
		ChevronDown,
		CreditCard,
		Eye,
		EyeOff,
		FileText,
		KeyRound,
		Keyboard,
		Plus,
		QrCode,
		ShieldCheck,
		Smartphone,
		Star,
		Terminal,
		Trash2,
		User,
		Dices,
		Wifi,
		X
	} from 'lucide-svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import Modal from '$lib/components/ui/Modal.svelte';
	import Select from '$lib/components/ui/Select.svelte';
	import StrengthMeter from '$lib/components/ui/StrengthMeter.svelte';
	import {
		estimatePasswordStrength,
		isAppError,
		parseTotpInput,
		upsertItem
	} from '$lib/ipc/client';
	import { toastState } from '$lib/state/toast.svelte';
	import { vaultState } from '$lib/state/vault.svelte';
	import type {
		AndroidAppBinding,
		CustomField,
		ItemKind,
		PasswordStrength,
		TotpConfig,
		UrlMatchMode,
		VaultItemDetail,
		VaultItemPayload
	} from '$lib/types';

	let {
		open,
		mode,
		initialKind = 'login',
		item = null,
		onclose,
		onsaved,
		onopenGenerator
	}: {
		open: boolean;
		mode: 'create' | 'edit';
		initialKind?: ItemKind;
		item?: VaultItemDetail | null;
		onclose: () => void;
		onsaved: (detail: VaultItemDetail) => void;
		onopenGenerator: (apply: (secret: string) => void) => void;
	} = $props();

	const kindOptions: { kind: ItemKind; label: string }[] = [
		{ kind: 'login', label: 'Inicio de sesión' },
		{ kind: 'note', label: 'Nota segura' },
		{ kind: 'card', label: 'Tarjeta' },
		{ kind: 'identity', label: 'Identidad' },
		{ kind: 'wifi', label: 'Wi-Fi' },
		{ kind: 'license', label: 'Licencia' },
		{ kind: 'sshKey', label: 'Clave SSH' }
	];

	const wifiSecurityOptions = [
		{ value: 'WPA3', label: 'WPA3' },
		{ value: 'WPA2', label: 'WPA2' },
		{ value: 'WEP', label: 'WEP' },
		{ value: 'nopass', label: 'Sin contraseña (abierta)' }
	];

	const sshKeyTypeOptions = [
		{ value: 'ed25519', label: 'ed25519' },
		{ value: 'rsa', label: 'RSA' },
		{ value: 'ecdsa', label: 'ECDSA' },
		{ value: 'other', label: 'Otro' }
	];

	const urlMatchModeOptions: { value: UrlMatchMode; label: string }[] = [
		{ value: 'baseDomain', label: 'Dominio base (eTLD+1)' },
		{ value: 'exactHost', label: 'Host exacto' },
		{ value: 'exactOrigin', label: 'Origen exacto (con puerto)' },
		{ value: 'regex', label: 'Expresión regular' },
		{ value: 'never', label: 'Nunca sugerir' }
	];

	let kind = $state<ItemKind>('login');
	let title = $state('');
	let favorite = $state(false);
	let folderId = $state('');
	let tags = $state<string[]>([]);
	let tagInput = $state('');
	let notes = $state('');
	let customFields = $state<CustomField[]>([]);
	let revealedCustomIds = $state<Record<string, boolean>>({});
	let expiresAt = $state('');

	// Login fields
	let username = $state('');
	let password = $state('');
	let showPassword = $state(false);
	let strength = $state<PasswordStrength | null>(null);
	let urls = $state<string[]>(['']);
	let urlMatchMode = $state<string>('baseDomain');
	let androidApps = $state<AndroidAppBinding[]>([]);
	let showAndroidApps = $state(false);
	let autoTypeSequence = $state('');
	let totp = $state<TotpConfig | null>(null);
	let totpIssuerPreview = $state<string | null>(null);
	let totpAccountPreview = $state<string | null>(null);
	let totpRawInput = $state('');
	let totpError = $state<string | null>(null);
	let totpLoading = $state(false);
	let showTotpSecret = $state(false);

	// Card fields
	let cardholder = $state('');
	let cardNumber = $state('');
	let expMonth = $state('');
	let expYear = $state('');
	let cvv = $state('');
	let pin = $state('');
	let showCvv = $state(false);
	let showPin = $state(false);

	// Identity fields
	let fullName = $state('');
	let documentId = $state('');
	let email = $state('');
	let phone = $state('');
	let address = $state('');
	let birthDate = $state('');

	// Wi-Fi fields
	let wifiSsid = $state('');
	let wifiPassword = $state('');
	let wifiSecurity = $state('WPA2');
	let wifiHidden = $state(false);
	let showWifiPassword = $state(false);

	// License fields
	let productName = $state('');
	let licenseKey = $state('');
	let licensedTo = $state('');
	let licenseEmail = $state('');
	let purchaseDate = $state('');
	let showLicenseKey = $state(false);

	// SSH Key fields
	let sshKeyType = $state('ed25519');
	let sshFingerprint = $state('');
	let sshPublicKey = $state('');
	let sshPrivateKey = $state('');
	let sshPassphrase = $state('');
	let showSshPrivateKey = $state(true);
	let showSshPassphrase = $state(false);

	let saving = $state(false);
	let formError = $state<string | null>(null);
	let wasOpen = false;
	let strengthTimer: ReturnType<typeof setTimeout> | null = null;
	let strengthReqVersion = 0;
	let passwordRegenTick = $state(0);
	let wifiRegenTick = $state(0);
	let sshRegenTick = $state(0);
	let passRevealActive = $state(false);
	let passRevealTimer: ReturnType<typeof setTimeout> | null = null;

	let folderOptions = $derived([
		{ value: '', label: 'Sin carpeta' },
		...vaultState.folders.map((f) => ({ value: f.id, label: f.name }))
	]);

	let modalTitle = $derived(
		mode === 'edit' ? 'Editar elemento' : 'Nuevo elemento'
	);

	let modalSubtitle = $derived.by(() => {
		switch (kind) {
			case 'login':
				return 'Usuario, contraseña, URLs, Auto-Type y código 2FA opcional';
			case 'card':
				return 'Datos bancarios protegidos con cifrado local';
			case 'identity':
				return 'Datos personales, documento de identidad y contacto';
			case 'wifi':
				return 'Credenciales de red Wi-Fi con soporte para QR offline';
			case 'license':
				return 'Claves de producto, titular y fechas de vigencia';
			case 'sshKey':
				return 'Par de claves SSH, huella digital y frase de paso';
			default:
				return 'Códigos de recuperación, información sensible o texto privado';
		}
	});

	let titlePlaceholder = $derived.by(() => {
		switch (kind) {
			case 'login':
				return 'Ej. GitHub, Correo personal';
			case 'card':
				return 'Ej. Visa Débito';
			case 'identity':
				return 'Ej. DNI / Pasaporte personal';
			case 'wifi':
				return 'Ej. Wi-Fi Casa 5G';
			case 'license':
				return 'Ej. JetBrains Toolbox';
			case 'sshKey':
				return 'Ej. SSH Servidor Producción';
			default:
				return 'Ej. Códigos de recuperación';
		}
	});

	let showExpiryField = $derived(
		kind === 'login' || kind === 'note' || kind === 'identity' || kind === 'sshKey'
	);

	function makeId(): string {
		if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
			return crypto.randomUUID();
		}
		return `${Date.now()}-${Math.random().toString(16).slice(2)}`;
	}

	function initForm(): void {
		formError = null;
		totpError = null;
		totpRawInput = '';
		tagInput = '';
		showPassword = false;
		showTotpSecret = false;
		showCvv = false;
		showPin = false;
		showWifiPassword = false;
		showLicenseKey = false;
		showSshPassphrase = false;
		revealedCustomIds = {};
		strength = null;

		if (mode === 'edit' && item) {
			const p = item.payload;
			kind = p.kind;
			title = p.title;
			favorite = p.favorite;
			folderId = p.folderId ?? '';
			tags = [...p.tags];
			notes = p.notes;
			customFields = p.customFields.map((f) => ({ ...f }));
			expiresAt = p.expiresAt ?? '';

			// Login
			username = p.username ?? '';
			password = p.password ?? '';
			urls = p.urls && p.urls.length > 0 ? [...p.urls] : [''];
			urlMatchMode = p.urlMatchMode ?? 'baseDomain';
			androidApps = (p.androidApps ?? []).map((a) => ({ ...a }));
			showAndroidApps = false;
			autoTypeSequence = p.autoTypeSequence ?? '';
			totp = p.totp ? { ...p.totp } : null;
			totpIssuerPreview = p.totp?.issuer ?? null;
			totpAccountPreview = null;

			// Card
			cardholder = p.cardholder ?? '';
			cardNumber = p.cardNumber ?? '';
			expMonth = p.expMonth ?? '';
			expYear = p.expYear ?? '';
			cvv = p.cvv ?? '';
			pin = p.pin ?? '';

			// Identity
			fullName = p.fullName ?? '';
			documentId = p.documentId ?? '';
			email = p.email ?? '';
			phone = p.phone ?? '';
			address = p.address ?? '';
			birthDate = p.birthDate ?? '';

			// Wi-Fi
			wifiSsid = p.wifiSsid ?? '';
			wifiPassword = p.wifiPassword ?? '';
			wifiSecurity = p.wifiSecurity || 'WPA2';
			wifiHidden = Boolean(p.wifiHidden);

			// License
			productName = p.productName ?? '';
			licenseKey = p.licenseKey ?? '';
			licensedTo = p.licensedTo ?? '';
			licenseEmail = p.licenseEmail ?? '';
			purchaseDate = p.purchaseDate ?? '';

			// SSH Key
			sshKeyType = p.sshKeyType || 'ed25519';
			sshFingerprint = p.sshFingerprint ?? '';
			sshPublicKey = p.sshPublicKey ?? '';
			sshPrivateKey = p.sshPrivateKey ?? '';
			sshPassphrase = p.sshPassphrase ?? '';
			showSshPrivateKey = !(p.sshPrivateKey && p.sshPrivateKey.length > 0);
		} else {
			kind = initialKind;
			title = '';
			favorite = false;
			folderId = '';
			tags = [];
			notes = '';
			customFields = [];
			expiresAt = '';

			username = '';
			password = '';
			urls = [''];
			urlMatchMode = 'baseDomain';
			androidApps = [];
			showAndroidApps = false;
			autoTypeSequence = '';
			totp = null;
			totpIssuerPreview = null;
			totpAccountPreview = null;

			cardholder = '';
			cardNumber = '';
			expMonth = '';
			expYear = '';
			cvv = '';
			pin = '';

			fullName = '';
			documentId = '';
			email = '';
			phone = '';
			address = '';
			birthDate = '';

			wifiSsid = '';
			wifiPassword = '';
			wifiSecurity = 'WPA2';
			wifiHidden = false;

			productName = '';
			licenseKey = '';
			licensedTo = '';
			licenseEmail = '';
			purchaseDate = '';

			sshKeyType = 'ed25519';
			sshFingerprint = '';
			sshPublicKey = '';
			sshPrivateKey = '';
			sshPassphrase = '';
			showSshPrivateKey = true;
		}
	}

	$effect(() => {
		if (open && !wasOpen) {
			initForm();
		}
		wasOpen = open;
	});

	$effect(() => {
		const pw = password;
		if (strengthTimer !== null) clearTimeout(strengthTimer);
		if (!open || kind !== 'login' || !pw) {
			strength = null;
			return;
		}
		const version = ++strengthReqVersion;
		strengthTimer = setTimeout(async () => {
			try {
				const res = await estimatePasswordStrength(pw);
				if (version === strengthReqVersion) {
					strength = res;
				}
			} catch {
				// Ignore transient estimation errors
			}
		}, 160);
	});

	function addTag(): void {
		const trimmed = tagInput.trim();
		if (!trimmed) return;
		if (!tags.some((t) => t.toLowerCase() === trimmed.toLowerCase())) {
			tags = [...tags, trimmed];
		}
		tagInput = '';
	}

	function handleTagKeydown(e: KeyboardEvent): void {
		if (e.key === 'Enter' || e.key === ',') {
			e.preventDefault();
			addTag();
		}
	}

	function removeTag(tag: string): void {
		tags = tags.filter((t) => t !== tag);
	}

	function addUrl(): void {
		urls = [...urls, ''];
	}

	function removeUrl(index: number): void {
		const next = urls.filter((_, i) => i !== index);
		urls = next.length > 0 ? next : [''];
	}

	function addAndroidApp(): void {
		androidApps = [...androidApps, { packageName: '', sha256CertFingerprint: '' }];
		showAndroidApps = true;
	}

	function removeAndroidApp(index: number): void {
		androidApps = androidApps.filter((_, i) => i !== index);
	}

	function addCustomField(): void {
		customFields = [
			...customFields,
			{ id: makeId(), label: '', value: '', hidden: false }
		];
	}

	function removeCustomField(id: string): void {
		customFields = customFields.filter((f) => f.id !== id);
	}

	function toggleCustomHidden(id: string): void {
		customFields = customFields.map((f) =>
			f.id === id ? { ...f, hidden: !f.hidden } : f
		);
	}

	function toggleRevealCustom(id: string): void {
		revealedCustomIds = {
			...revealedCustomIds,
			[id]: !revealedCustomIds[id]
		};
	}

	async function applyTotpSource(rawOrPath: string): Promise<void> {
		totpLoading = true;
		totpError = null;
		try {
			const parsed = await parseTotpInput(rawOrPath);
			totp = {
				secret: parsed.secret,
				algorithm: parsed.algorithm,
				digits: parsed.digits,
				period: parsed.period,
				issuer: parsed.issuer ?? undefined
			};
			totpIssuerPreview = parsed.issuer;
			totpAccountPreview = parsed.accountName;
			totpRawInput = '';
			toastState.push('Configuración 2FA aplicada', 'success');
		} catch (err) {
			totpError = isAppError(err)
				? err.message
				: 'No se pudo interpretar el código 2FA o la imagen QR.';
		} finally {
			totpLoading = false;
		}
	}

	async function handleParseTotpText(): Promise<void> {
		const raw = totpRawInput.trim();
		if (!raw) {
			totpError = 'Pega un secreto Base32 o un enlace otpauth://.';
			return;
		}
		await applyTotpSource(raw);
	}

	async function handlePickQrImage(): Promise<void> {
		try {
			const selected = await openDialog({
				multiple: false,
				directory: false,
				title: 'Seleccionar imagen de código QR',
				filters: [
					{
						name: 'Imágenes',
						extensions: ['png', 'jpg', 'jpeg', 'webp', 'bmp', 'gif']
					}
				]
			});
			if (!selected || typeof selected !== 'string') return;
			await applyTotpSource(selected);
		} catch (err) {
			totpError = isAppError(err) ? err.message : 'No se pudo abrir la imagen.';
		}
	}

	function removeTotp(): void {
		totp = null;
		totpIssuerPreview = null;
		totpAccountPreview = null;
		totpError = null;
		showTotpSecret = false;
	}

	async function triggerPassReveal(): Promise<void> {
		passRevealActive = false;
		if (passRevealTimer !== null) clearTimeout(passRevealTimer);
		await tick();
		passRevealActive = true;
		passRevealTimer = setTimeout(() => {
			passRevealActive = false;
			passRevealTimer = null;
		}, 280);
	}

	function handleOpenGenerator(target: 'password' | 'wifiPassword' | 'sshPassphrase'): void {
		if (target === 'password') passwordRegenTick += 1;
		else if (target === 'wifiPassword') wifiRegenTick += 1;
		else sshRegenTick += 1;

		onopenGenerator((generated) => {
			if (target === 'password') {
				password = generated;
				showPassword = true;
				passwordRegenTick += 1;
				void triggerPassReveal();
			} else if (target === 'wifiPassword') {
				wifiPassword = generated;
				showWifiPassword = true;
				wifiRegenTick += 1;
			} else {
				sshPassphrase = generated;
				showSshPassphrase = true;
				sshRegenTick += 1;
			}
		});
	}

	async function handleSubmit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		const cleanTitle = title.trim();
		if (!cleanTitle) {
			formError = 'El título es obligatorio.';
			return;
		}

		saving = true;
		formError = null;

		const cleanFields = customFields
			.map((f) => ({
				...f,
				label: f.label.trim()
			}))
			.filter((f) => f.label.length > 0 || f.value.length > 0);

		const cleanUrls = urls.map((u) => u.trim()).filter(Boolean);
		const cleanExpiry = expiresAt.trim() || undefined;

		let payload: VaultItemPayload = {
			kind,
			title: cleanTitle,
			favorite,
			folderId: folderId || null,
			tags: [...tags],
			notes,
			customFields: cleanFields
		};

		if (kind === 'login') {
			const cleanAndroidApps = androidApps
				.map((a) => ({
					packageName: a.packageName.trim(),
					sha256CertFingerprint: a.sha256CertFingerprint.trim()
				}))
				.filter((a) => a.packageName.length > 0 || a.sha256CertFingerprint.length > 0);
			payload = {
				...payload,
				username: username.trim(),
				password,
				passwordUpdatedAt: mode === 'edit' ? item?.payload.passwordUpdatedAt : undefined,
				passwordHistory: mode === 'edit' ? item?.payload.passwordHistory : undefined,
				urls: cleanUrls,
				urlMatchMode: (urlMatchMode as UrlMatchMode) || 'baseDomain',
				androidApps: cleanAndroidApps,
				totp,
				autoTypeSequence: autoTypeSequence.trim() || undefined,
				expiresAt: cleanExpiry
			};
		} else if (kind === 'note') {
			payload = {
				...payload,
				expiresAt: cleanExpiry
			};
		} else if (kind === 'card') {
			payload = {
				...payload,
				cardholder: cardholder.trim(),
				cardNumber: cardNumber.trim(),
				expMonth: expMonth.trim(),
				expYear: expYear.trim(),
				cvv: cvv.trim(),
				pin: pin.trim()
			};
		} else if (kind === 'identity') {
			payload = {
				...payload,
				fullName: fullName.trim(),
				documentId: documentId.trim(),
				email: email.trim(),
				phone: phone.trim(),
				address: address.trim(),
				birthDate: birthDate.trim() || undefined,
				expiresAt: cleanExpiry
			};
		} else if (kind === 'wifi') {
			payload = {
				...payload,
				wifiSsid: wifiSsid.trim(),
				wifiPassword: wifiSecurity === 'nopass' ? '' : wifiPassword,
				wifiSecurity,
				wifiHidden
			};
		} else if (kind === 'license') {
			payload = {
				...payload,
				productName: productName.trim(),
				licenseKey: licenseKey.trim(),
				licensedTo: licensedTo.trim(),
				licenseEmail: licenseEmail.trim(),
				purchaseDate: purchaseDate.trim() || undefined,
				expiresAt: cleanExpiry
			};
		} else if (kind === 'sshKey') {
			payload = {
				...payload,
				sshKeyType,
				sshFingerprint: sshFingerprint.trim(),
				sshPublicKey: sshPublicKey.trim(),
				sshPrivateKey,
				sshPassphrase,
				expiresAt: cleanExpiry
			};
		}

		try {
			const saved = await upsertItem(mode === 'edit' && item ? item.id : null, payload);
			toastState.push(
				mode === 'edit' ? 'Elemento actualizado' : 'Elemento guardado',
				'success'
			);
			onsaved(saved);
			onclose();
		} catch (err) {
			formError = isAppError(err) ? err.message : 'No se pudo guardar el elemento.';
		} finally {
			saving = false;
		}
	}

	onDestroy(() => {
		if (strengthTimer !== null) clearTimeout(strengthTimer);
		if (passRevealTimer !== null) clearTimeout(passRevealTimer);
	});
</script>

<Modal
	{open}
	title={modalTitle}
	subtitle={modalSubtitle}
	maxWidth="lg"
	{onclose}
>
	<form id="item-form" onsubmit={handleSubmit} class="space-y-5">
		{#if formError}
			<div class="rounded-lg border border-danger/40 bg-danger-soft px-3 py-2 text-xs text-danger">
				{formError}
			</div>
		{/if}

		<!-- Kind selector (all 7 kinds) -->
		{#if mode === 'create'}
			<div class="grid grid-cols-2 gap-1.5 rounded-lg border border-border-subtle bg-canvas p-1 sm:grid-cols-4">
				{#each kindOptions as opt (opt.kind)}
					<button
						type="button"
						onclick={() => (kind = opt.kind)}
						class="flex cursor-pointer items-center justify-center gap-1.5 rounded-md border px-2 py-2 text-xs font-medium transition-colors {kind === opt.kind
							? 'border-border-strong bg-surface-elevated text-text-primary'
							: 'border-transparent text-text-secondary hover:bg-surface-hover/50 hover:text-text-primary'}"
					>
						{#if opt.kind === 'login'}
							<KeyRound class="size-3.5 shrink-0 text-accent" />
						{:else if opt.kind === 'note'}
							<FileText class="size-3.5 shrink-0 text-info" />
						{:else if opt.kind === 'card'}
							<CreditCard class="size-3.5 shrink-0 text-warning" />
						{:else if opt.kind === 'identity'}
							<User class="size-3.5 shrink-0 text-secure" />
						{:else if opt.kind === 'wifi'}
							<Wifi class="size-3.5 shrink-0 text-info" />
						{:else if opt.kind === 'license'}
							<Award class="size-3.5 shrink-0 text-warning" />
						{:else}
							<Terminal class="size-3.5 shrink-0 text-accent" />
						{/if}
						<span class="truncate">{opt.label}</span>
					</button>
				{/each}
			</div>
		{/if}

		<!-- Title & Favorite -->
		<div class="flex items-end gap-2">
			<div class="min-w-0 flex-1">
				<label for="item-title" class="mb-1.5 block text-xs font-medium text-text-secondary">
					Título *
				</label>
				<input
					id="item-title"
					type="text"
					bind:value={title}
					placeholder={titlePlaceholder}
					required
					class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
				/>
			</div>
			<button
				type="button"
				onclick={() => (favorite = !favorite)}
				aria-pressed={favorite}
				title={favorite ? 'Quitar de favoritos' : 'Marcar como favorito'}
				class="flex size-[38px] shrink-0 cursor-pointer items-center justify-center rounded-lg border transition-colors {favorite
					? 'border-warning/50 bg-warning-soft text-warning'
					: 'border-border-subtle bg-canvas text-text-muted hover:border-border-strong hover:text-text-primary'}"
			>
				<Star class="size-4 {favorite ? 'fill-warning' : ''}" />
			</button>
		</div>

		{#if kind === 'login'}
			<!-- Login section -->
			<div class="space-y-4 rounded-lg border border-border-subtle bg-surface/60 p-3.5">
				<div>
					<label for="item-username" class="mb-1.5 block text-xs font-medium text-text-secondary">
						Usuario o email
					</label>
					<input
						id="item-username"
						type="text"
						bind:value={username}
						autocomplete="off"
						placeholder="tu@correo.com"
						class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
					/>
				</div>

				<div class="space-y-2">
					<div class="flex items-center justify-between gap-2">
						<label for="item-password" class="text-xs font-medium text-text-secondary">
							Contraseña
						</label>
						<button
							type="button"
							onclick={() => handleOpenGenerator('password')}
							class="zv-press inline-flex cursor-pointer items-center gap-1 rounded-md px-2 py-0.5 text-xs font-medium text-accent transition-colors hover:bg-accent-soft"
						>
							{#key passwordRegenTick}
								<span class="inline-flex shrink-0 {passwordRegenTick > 0 ? 'zv-spin-once' : ''}">
									<Dices class="size-3.5" />
								</span>
							{/key}
							Generar
						</button>
					</div>
					<div class="relative flex items-center rounded-lg {passRevealActive ? 'zv-pass-reveal' : ''}">
						<input
							id="item-password"
							type={showPassword ? 'text' : 'password'}
							bind:value={password}
							autocomplete="new-password"
							placeholder="••••••••••••"
							class="w-full rounded-lg border border-border-subtle bg-canvas py-2 pl-3 pr-10 font-mono text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
						/>
						<button
							type="button"
							onclick={() => (showPassword = !showPassword)}
							class="absolute right-2 rounded-md p-1 text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary"
							aria-label={showPassword ? 'Ocultar contraseña' : 'Mostrar contraseña'}
						>
							{#if showPassword}
								<EyeOff class="size-4" />
							{:else}
								<Eye class="size-4" />
							{/if}
						</button>
					</div>
					{#if password}
						<StrengthMeter {password} {strength} />
					{/if}
				</div>

				<!-- URLs -->
				<div class="space-y-2">
					<div class="flex items-center justify-between">
						<span class="text-xs font-medium text-text-secondary">URLs del sitio</span>
						<button
							type="button"
							onclick={addUrl}
							class="inline-flex cursor-pointer items-center gap-1 text-xs font-medium text-text-secondary transition-colors hover:text-text-primary"
						>
							<Plus class="size-3.5" />
							Añadir URL
						</button>
					</div>
					<div class="space-y-1.5">
						{#each urls as _, i (i)}
							<div class="flex items-center gap-2">
								<input
									type="text"
									bind:value={urls[i]}
									placeholder="https://ejemplo.com"
									aria-label={`URL ${i + 1}`}
									class="min-w-0 flex-1 rounded-lg border border-border-subtle bg-canvas px-3 py-1.5 text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
								/>
								{#if urls.length > 1 || urls[i]}
									<button
										type="button"
										onclick={() => removeUrl(i)}
										class="rounded-md p-1.5 text-text-muted transition-colors hover:bg-danger-soft hover:text-danger"
										aria-label="Eliminar URL"
									>
										<Trash2 class="size-3.5" />
									</button>
								{/if}
							</div>
						{/each}
					</div>
				</div>

				<!-- Domain match rule (anti-phishing) -->
				<div class="space-y-1.5 border-t border-border-subtle pt-3">
					<Select
						id="item-url-match-mode"
						label="Coincidencia de dominio (anti-phishing)"
						bind:value={urlMatchMode}
						options={urlMatchModeOptions}
					/>
					<p class="text-[11px] leading-relaxed text-text-muted">
						{#if urlMatchMode === 'baseDomain'}
							Coincide con el dominio base y sus subdominios (recomendado).
						{:else if urlMatchMode === 'exactHost'}
							Solo sugiere si el host coincide exactamente (evita subdominios).
						{:else if urlMatchMode === 'exactOrigin'}
							Exige coincidencia exacta de esquema, host y puerto.
						{:else if urlMatchMode === 'regex'}
							Evalúa cada URL guardada como una expresión regular.
						{:else}
							Nunca se sugerirá automáticamente en el navegador ni en Android.
						{/if}
					</p>
				</div>

				<!-- Android App Bindings (removable chips + collapsible editor) -->
				<div class="space-y-2 border-t border-border-subtle pt-3">
					<button
						type="button"
						onclick={() => (showAndroidApps = !showAndroidApps)}
						aria-expanded={showAndroidApps}
						class="flex w-full cursor-pointer items-center justify-between gap-2 rounded-md py-1 text-left text-xs font-medium text-text-secondary transition-colors hover:text-text-primary"
					>
						<span class="flex items-center gap-1.5">
							<Smartphone class="size-3.5 text-info" />
							Apps Android vinculadas
							{#if androidApps.length > 0}
								<span class="rounded-md border border-border-subtle bg-surface-elevated px-1.5 py-0.5 font-mono text-[10px] font-medium tabular-nums text-text-primary">
									{androidApps.length}
								</span>
							{/if}
						</span>
						<ChevronDown
							class="size-3.5 text-text-muted transition-transform {showAndroidApps ? 'rotate-180' : ''}"
						/>
					</button>

					{#if androidApps.some((a) => a.packageName.trim().length > 0)}
						<div class="flex flex-wrap gap-1.5">
							{#each androidApps as app, i (`chip-${app.packageName}-${app.sha256CertFingerprint}-${i}`)}
								{#if app.packageName.trim()}
									<span
										class="inline-flex max-w-full items-center gap-1.5 rounded-md border border-border-subtle bg-surface-elevated px-2.5 py-1 font-mono text-xs text-text-secondary"
										title={app.sha256CertFingerprint
											? `SHA-256: ${app.sha256CertFingerprint}`
											: undefined}
									>
										<Smartphone class="size-3 shrink-0 text-info" />
										<span class="truncate">{app.packageName}</span>
										<button
											type="button"
											onclick={() => removeAndroidApp(i)}
											class="zv-press shrink-0 cursor-pointer rounded p-0.5 text-text-muted transition-colors hover:bg-danger-soft hover:text-danger"
											aria-label={`Desvincular app ${app.packageName}`}
											title="Quitar app vinculada"
										>
											<X class="size-3" />
										</button>
									</span>
								{/if}
							{/each}
						</div>
					{/if}

					{#if showAndroidApps}
						<div class="space-y-2 rounded-lg border border-border-subtle bg-canvas/70 p-3">
							<p class="text-[11px] leading-relaxed text-text-muted">
								Vinculá apps de Android por paquete y huella SHA-256 de firma para habilitar autocompletado verificado.
							</p>

							{#if androidApps.length > 0}
								<div class="space-y-2">
									{#each androidApps as _, i (i)}
										<div class="flex flex-col gap-2 rounded-md border border-border-subtle bg-surface/60 p-2 sm:flex-row sm:items-center">
											<input
												type="text"
												bind:value={androidApps[i].packageName}
												placeholder="com.github.android"
												aria-label={`Paquete Android ${i + 1}`}
												autocomplete="off"
												class="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 font-mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none sm:w-48"
											/>
											<input
												type="text"
												bind:value={androidApps[i].sha256CertFingerprint}
												placeholder="AB:CD:12:34:..."
												aria-label={`Huella SHA-256 del certificado ${i + 1}`}
												autocomplete="off"
												class="min-w-0 flex-1 rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 font-mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
											/>
											<button
												type="button"
												onclick={() => removeAndroidApp(i)}
												class="self-end rounded-md p-1.5 text-text-muted transition-colors hover:bg-danger-soft hover:text-danger sm:self-center"
												aria-label="Eliminar app Android"
											>
												<Trash2 class="size-3.5" />
											</button>
										</div>
									{/each}
								</div>
							{:else}
								<p class="text-[11px] text-text-muted">
									No hay apps vinculadas todavía.
								</p>
							{/if}

							<div class="flex justify-start pt-0.5">
								<button
									type="button"
									onclick={addAndroidApp}
									class="inline-flex cursor-pointer items-center gap-1 text-xs font-medium text-accent transition-colors hover:underline"
								>
									<Plus class="size-3.5" />
									Añadir app Android
								</button>
							</div>
						</div>
					{/if}
				</div>

				<!-- Auto-Type sequence -->
				<div class="space-y-1.5 border-t border-border-subtle pt-3">
					<label
						for="item-autotype"
						class="flex items-center gap-1.5 text-xs font-medium text-text-secondary"
					>
						<Keyboard class="size-3.5 text-accent" />
						Secuencia de Auto-Type (opcional)
					</label>
					<input
						id="item-autotype"
						type="text"
						bind:value={autoTypeSequence}
						autocomplete="off"
						placeholder={'{USERNAME}{TAB}{PASSWORD}{ENTER}'}
						class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-1.5 font-mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
					/>
					<p class="text-[11px] leading-relaxed text-text-muted">
						Etiquetas disponibles:
						<code class="text-text-secondary">{'{USERNAME}'}</code>,
						<code class="text-text-secondary">{'{PASSWORD}'}</code>,
						<code class="text-text-secondary">{'{TOTP}'}</code>,
						<code class="text-text-secondary">{'{TAB}'}</code>,
						<code class="text-text-secondary">{'{ENTER}'}</code>,
						<code class="text-text-secondary">{'{DELAY 200}'}</code>
					</p>
				</div>

				<!-- TOTP 2FA -->
				<div class="space-y-2.5 border-t border-border-subtle pt-3">
					<div class="flex items-center justify-between">
						<span class="flex items-center gap-1.5 text-xs font-medium text-text-secondary">
							<ShieldCheck class="size-3.5 text-secure" />
							Autenticación en dos pasos (TOTP)
						</span>
						{#if totp}
							<button
								type="button"
								onclick={removeTotp}
								class="text-xs text-danger hover:underline"
							>
								Quitar 2FA
							</button>
						{/if}
					</div>

					{#if totp}
						<div class="rounded-lg border border-secure/30 bg-secure-soft px-3 py-2.5 text-xs">
							<div class="flex flex-wrap items-center justify-between gap-2">
								<div class="space-y-0.5">
									<p class="font-medium text-text-primary">
										{#if totpIssuerPreview || totp.issuer}
											{totpIssuerPreview || totp.issuer}
										{:else}
											2FA configurado
										{/if}
										{#if totpAccountPreview}
											<span class="text-text-secondary"> · {totpAccountPreview}</span>
										{/if}
									</p>
									<p class="text-[11px] text-text-secondary">
										{totp.algorithm} · {totp.digits} dígitos · cada {totp.period} s
									</p>
								</div>
								<button
									type="button"
									onclick={() => (showTotpSecret = !showTotpSecret)}
									class="inline-flex items-center gap-1 rounded-md border border-border-subtle bg-surface px-2 py-1 text-[11px] text-text-secondary hover:text-text-primary"
								>
									{#if showTotpSecret}
										<EyeOff class="size-3" />
										Ocultar clave
									{:else}
										<Eye class="size-3" />
										Ver clave
									{/if}
								</button>
							</div>
							{#if showTotpSecret}
								<p class="mt-2 select-all break-all rounded bg-canvas/80 px-2 py-1 font-mono text-[11px] text-text-primary">
									{totp.secret}
								</p>
							{/if}
						</div>
					{/if}

					<div class="flex flex-col gap-2 sm:flex-row">
						<input
							type="text"
							bind:value={totpRawInput}
							placeholder="Pega clave Base32 o enlace otpauth://..."
							aria-label="Clave secreta TOTP o enlace otpauth"
							class="min-w-0 flex-1 rounded-lg border border-border-subtle bg-canvas px-3 py-1.5 font-mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
						/>
						<div class="flex shrink-0 flex-wrap gap-1.5">
							<Button
								variant="secondary"
								size="sm"
								loading={totpLoading}
								onclick={handleParseTotpText}
							>
								Aplicar
							</Button>
							<Button
								variant="secondary"
								size="sm"
								disabled={totpLoading}
								onclick={handlePickQrImage}
							>
								<QrCode class="size-3.5" />
								Cargar QR desde imagen
							</Button>
						</div>
					</div>
					{#if totpError}
						<p class="text-xs text-danger">{totpError}</p>
					{/if}
				</div>
			</div>
		{:else if kind === 'card'}
			<!-- Card section -->
			<div class="space-y-3.5 rounded-lg border border-border-subtle bg-surface/60 p-3.5">
				<div>
					<label for="card-holder" class="mb-1.5 block text-xs font-medium text-text-secondary">
						Titular de la tarjeta
					</label>
					<input
						id="card-holder"
						type="text"
						bind:value={cardholder}
						placeholder="NOMBRE APELLIDO"
						class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
					/>
				</div>

				<div>
					<label for="card-number" class="mb-1.5 block text-xs font-medium text-text-secondary">
						Número de tarjeta
					</label>
					<input
						id="card-number"
						type="text"
						bind:value={cardNumber}
						inputmode="numeric"
						autocomplete="off"
						placeholder="4000 1234 5678 9010"
						class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 font-mono text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
					/>
				</div>

				<div class="grid grid-cols-2 gap-3 sm:grid-cols-4">
					<div>
						<label for="card-exp-month" class="mb-1.5 block text-xs font-medium text-text-secondary">
							Mes (MM)
						</label>
						<input
							id="card-exp-month"
							type="text"
							bind:value={expMonth}
							maxlength={2}
							inputmode="numeric"
							placeholder="08"
							class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 font-mono text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
						/>
					</div>
					<div>
						<label for="card-exp-year" class="mb-1.5 block text-xs font-medium text-text-secondary">
							Año (AA/AAAA)
						</label>
						<input
							id="card-exp-year"
							type="text"
							bind:value={expYear}
							maxlength={4}
							inputmode="numeric"
							placeholder="2029"
							class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 font-mono text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
						/>
					</div>
					<div>
						<label for="card-cvv" class="mb-1.5 block text-xs font-medium text-text-secondary">
							CVV
						</label>
						<div class="relative flex items-center">
							<input
								id="card-cvv"
								type={showCvv ? 'text' : 'password'}
								bind:value={cvv}
								maxlength={4}
								inputmode="numeric"
								autocomplete="off"
								placeholder="•••"
								class="w-full rounded-lg border border-border-subtle bg-canvas py-2 pl-3 pr-9 font-mono text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
							/>
							<button
								type="button"
								onclick={() => (showCvv = !showCvv)}
								class="absolute right-1.5 rounded p-1 text-text-muted hover:text-text-primary"
								aria-label={showCvv ? 'Ocultar CVV' : 'Mostrar CVV'}
							>
								{#if showCvv}
									<EyeOff class="size-3.5" />
								{:else}
									<Eye class="size-3.5" />
								{/if}
							</button>
						</div>
					</div>
					<div>
						<label for="card-pin" class="mb-1.5 block text-xs font-medium text-text-secondary">
							PIN
						</label>
						<div class="relative flex items-center">
							<input
								id="card-pin"
								type={showPin ? 'text' : 'password'}
								bind:value={pin}
								maxlength={12}
								inputmode="numeric"
								autocomplete="off"
								placeholder="••••"
								class="w-full rounded-lg border border-border-subtle bg-canvas py-2 pl-3 pr-9 font-mono text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
							/>
							<button
								type="button"
								onclick={() => (showPin = !showPin)}
								class="absolute right-1.5 rounded p-1 text-text-muted hover:text-text-primary"
								aria-label={showPin ? 'Ocultar PIN' : 'Mostrar PIN'}
							>
								{#if showPin}
									<EyeOff class="size-3.5" />
								{:else}
									<Eye class="size-3.5" />
								{/if}
							</button>
						</div>
					</div>
				</div>
			</div>
		{:else if kind === 'identity'}
			<!-- Identity section -->
			<div class="space-y-3.5 rounded-lg border border-border-subtle bg-surface/60 p-3.5">
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div>
						<label for="id-fullname" class="mb-1.5 block text-xs font-medium text-text-secondary">
							Nombre completo
						</label>
						<input
							id="id-fullname"
							type="text"
							bind:value={fullName}
							placeholder="Nombre y apellidos"
							class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
						/>
					</div>
					<div>
						<label for="id-document" class="mb-1.5 block text-xs font-medium text-text-secondary">
							Documento / ID
						</label>
						<input
							id="id-document"
							type="text"
							bind:value={documentId}
							placeholder="DNI, pasaporte, NIE..."
							class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 font-mono text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
						/>
					</div>
				</div>

				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div>
						<label for="id-email" class="mb-1.5 block text-xs font-medium text-text-secondary">
							Correo electrónico
						</label>
						<input
							id="id-email"
							type="email"
							bind:value={email}
							placeholder="persona@ejemplo.com"
							class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
						/>
					</div>
					<div>
						<label for="id-phone" class="mb-1.5 block text-xs font-medium text-text-secondary">
							Teléfono
						</label>
						<input
							id="id-phone"
							type="tel"
							bind:value={phone}
							placeholder="+34 600 000 000"
							class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 font-mono text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
						/>
					</div>
				</div>

				<div>
					<label for="id-address" class="mb-1.5 block text-xs font-medium text-text-secondary">
						Dirección
					</label>
					<input
						id="id-address"
						type="text"
						bind:value={address}
						placeholder="Calle, número, ciudad, código postal"
						class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
					/>
				</div>

				<div class="sm:w-1/2">
					<label for="id-birthdate" class="mb-1.5 block text-xs font-medium text-text-secondary">
						Fecha de nacimiento
					</label>
					<input
						id="id-birthdate"
						type="date"
						bind:value={birthDate}
						class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-sm text-text-primary focus:border-accent focus:outline-none"
					/>
				</div>
			</div>
		{:else if kind === 'wifi'}
			<!-- Wi-Fi section -->
			<div class="space-y-3.5 rounded-lg border border-border-subtle bg-surface/60 p-3.5">
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
					<div class="sm:col-span-2">
						<label for="wifi-ssid" class="mb-1.5 block text-xs font-medium text-text-secondary">
							Nombre de red (SSID)
						</label>
						<input
							id="wifi-ssid"
							type="text"
							bind:value={wifiSsid}
							placeholder="MiRed_5G"
							class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
						/>
					</div>
					<Select
						id="wifi-security"
						label="Seguridad"
						bind:value={wifiSecurity}
						options={wifiSecurityOptions}
					/>
				</div>

				<div class="space-y-1.5">
					<div class="flex items-center justify-between gap-2">
						<label for="wifi-password" class="text-xs font-medium text-text-secondary">
							Contraseña Wi-Fi
						</label>
						<button
							type="button"
							disabled={wifiSecurity === 'nopass'}
							onclick={() => handleOpenGenerator('wifiPassword')}
							class="zv-press inline-flex cursor-pointer items-center gap-1 rounded-md px-2 py-0.5 text-xs font-medium text-accent transition-colors hover:bg-accent-soft disabled:cursor-not-allowed disabled:opacity-40"
						>
							{#key wifiRegenTick}
								<span class="inline-flex shrink-0 {wifiRegenTick > 0 ? 'zv-spin-once' : ''}">
									<Dices class="size-3.5" />
								</span>
							{/key}
							Generar
						</button>
					</div>
					<div class="relative flex items-center">
						<input
							id="wifi-password"
							type={showWifiPassword ? 'text' : 'password'}
							bind:value={wifiPassword}
							disabled={wifiSecurity === 'nopass'}
							autocomplete="new-password"
							placeholder={wifiSecurity === 'nopass' ? 'Red abierta sin contraseña' : '••••••••••••'}
							class="w-full rounded-lg border border-border-subtle bg-canvas py-2 pl-3 pr-10 font-mono text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none disabled:opacity-50"
						/>
						<button
							type="button"
							disabled={wifiSecurity === 'nopass'}
							onclick={() => (showWifiPassword = !showWifiPassword)}
							class="absolute right-2 rounded-md p-1 text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary disabled:opacity-40"
							aria-label={showWifiPassword ? 'Ocultar contraseña Wi-Fi' : 'Mostrar contraseña Wi-Fi'}
						>
							{#if showWifiPassword}
								<EyeOff class="size-4" />
							{:else}
								<Eye class="size-4" />
							{/if}
						</button>
					</div>
				</div>

				<label class="flex cursor-pointer items-center gap-2.5 rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-xs text-text-primary">
					<input
						type="checkbox"
						bind:checked={wifiHidden}
						class="accent-accent"
					/>
					<span>Red oculta (el SSID no se transmite públicamente)</span>
				</label>
			</div>
		{:else if kind === 'license'}
			<!-- License section -->
			<div class="space-y-3.5 rounded-lg border border-border-subtle bg-surface/60 p-3.5">
				<div>
					<label for="lic-product" class="mb-1.5 block text-xs font-medium text-text-secondary">
						Producto o software
					</label>
					<input
						id="lic-product"
						type="text"
						bind:value={productName}
						placeholder="Ej. Sublime Text, JetBrains, Windows Pro"
						class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
					/>
				</div>

				<div>
					<label for="lic-key" class="mb-1.5 block text-xs font-medium text-text-secondary">
						Clave de licencia / serial
					</label>
					<div class="relative flex items-center">
						<input
							id="lic-key"
							type={showLicenseKey ? 'text' : 'password'}
							bind:value={licenseKey}
							autocomplete="off"
							placeholder="XXXX-XXXX-XXXX-XXXX"
							class="w-full rounded-lg border border-border-subtle bg-canvas py-2 pl-3 pr-10 font-mono text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
						/>
						<button
							type="button"
							onclick={() => (showLicenseKey = !showLicenseKey)}
							class="absolute right-2 rounded-md p-1 text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary"
							aria-label={showLicenseKey ? 'Ocultar clave de licencia' : 'Mostrar clave de licencia'}
						>
							{#if showLicenseKey}
								<EyeOff class="size-4" />
							{:else}
								<Eye class="size-4" />
							{/if}
						</button>
					</div>
				</div>

				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div>
						<label for="lic-to" class="mb-1.5 block text-xs font-medium text-text-secondary">
							Licenciado a
						</label>
						<input
							id="lic-to"
							type="text"
							bind:value={licensedTo}
							placeholder="Nombre o empresa"
							class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
						/>
					</div>
					<div>
						<label for="lic-email" class="mb-1.5 block text-xs font-medium text-text-secondary">
							Correo registrado
						</label>
						<input
							id="lic-email"
							type="email"
							bind:value={licenseEmail}
							placeholder="compras@ejemplo.com"
							class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
						/>
					</div>
				</div>

				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div>
						<label for="lic-purchase" class="mb-1.5 block text-xs font-medium text-text-secondary">
							Fecha de compra
						</label>
						<input
							id="lic-purchase"
							type="date"
							bind:value={purchaseDate}
							class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-sm text-text-primary focus:border-accent focus:outline-none"
						/>
					</div>
					<div>
						<div class="mb-1.5 flex items-center justify-between">
							<label for="lic-expires" class="text-xs font-medium text-text-secondary">
								Fecha de vencimiento
							</label>
							{#if expiresAt}
								<button
									type="button"
									onclick={() => (expiresAt = '')}
									class="text-[11px] text-text-muted hover:text-danger"
								>
									Quitar
								</button>
							{/if}
						</div>
						<input
							id="lic-expires"
							type="date"
							bind:value={expiresAt}
							class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-sm text-text-primary focus:border-accent focus:outline-none"
						/>
					</div>
				</div>
			</div>
		{:else if kind === 'sshKey'}
			<!-- SSH Key section -->
			<div class="space-y-3.5 rounded-lg border border-border-subtle bg-surface/60 p-3.5">
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
					<Select
						id="ssh-type"
						label="Tipo de clave"
						bind:value={sshKeyType}
						options={sshKeyTypeOptions}
					/>
					<div class="sm:col-span-2">
						<label for="ssh-fingerprint" class="mb-1.5 block text-xs font-medium text-text-secondary">
							Huella digital (fingerprint)
						</label>
						<input
							id="ssh-fingerprint"
							type="text"
							bind:value={sshFingerprint}
							placeholder="SHA256:..."
							class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 font-mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
						/>
					</div>
				</div>

				<div>
					<label for="ssh-public" class="mb-1.5 block text-xs font-medium text-text-secondary">
						Clave pública
					</label>
					<textarea
						id="ssh-public"
						bind:value={sshPublicKey}
						rows={2}
						spellcheck="false"
						placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA..."
						class="w-full resize-y rounded-lg border border-border-subtle bg-canvas px-3 py-2 font-mono text-xs leading-relaxed text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
					></textarea>
				</div>

				<div class="space-y-1.5">
					<div class="flex items-center justify-between">
						<label for="ssh-private" class="text-xs font-medium text-text-secondary">
							Clave privada
						</label>
						<button
							type="button"
							onclick={() => (showSshPrivateKey = !showSshPrivateKey)}
							class="inline-flex cursor-pointer items-center gap-1 text-xs text-text-muted hover:text-text-primary"
						>
							{#if showSshPrivateKey}
								<EyeOff class="size-3.5" />
								Ocultar
							{:else}
								<Eye class="size-3.5" />
								Mostrar / editar
							{/if}
						</button>
					</div>
					{#if showSshPrivateKey}
						<textarea
							id="ssh-private"
							bind:value={sshPrivateKey}
							rows={5}
							spellcheck="false"
							placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
							class="w-full resize-y rounded-lg border border-border-subtle bg-canvas px-3 py-2 font-mono text-xs leading-relaxed text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
						></textarea>
					{:else}
						<div class="flex items-center justify-between rounded-lg border border-border-subtle bg-canvas px-3 py-3 text-xs text-text-muted">
							<span class="font-mono">••••••••••••••••••••••••••••••••</span>
							<span class="text-[11px]">{sshPrivateKey.length} caracteres protegidos</span>
						</div>
					{/if}
				</div>

				<div class="space-y-1.5">
					<div class="flex items-center justify-between gap-2">
						<label for="ssh-passphrase" class="text-xs font-medium text-text-secondary">
							Frase de paso (passphrase)
						</label>
						<button
							type="button"
							onclick={() => handleOpenGenerator('sshPassphrase')}
							class="zv-press inline-flex cursor-pointer items-center gap-1 rounded-md px-2 py-0.5 text-xs font-medium text-accent transition-colors hover:bg-accent-soft"
						>
							{#key sshRegenTick}
								<span class="inline-flex shrink-0 {sshRegenTick > 0 ? 'zv-spin-once' : ''}">
									<Dices class="size-3.5" />
								</span>
							{/key}
							Generar
						</button>
					</div>
					<div class="relative flex items-center">
						<input
							id="ssh-passphrase"
							type={showSshPassphrase ? 'text' : 'password'}
							bind:value={sshPassphrase}
							autocomplete="new-password"
							placeholder="Opcional"
							class="w-full rounded-lg border border-border-subtle bg-canvas py-2 pl-3 pr-10 font-mono text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
						/>
						<button
							type="button"
							onclick={() => (showSshPassphrase = !showSshPassphrase)}
							class="absolute right-2 rounded-md p-1 text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary"
							aria-label={showSshPassphrase ? 'Ocultar frase de paso' : 'Mostrar frase de paso'}
						>
							{#if showSshPassphrase}
								<EyeOff class="size-4" />
							{:else}
								<Eye class="size-4" />
							{/if}
						</button>
					</div>
				</div>
			</div>
		{/if}

		<!-- Folder & Tags -->
		<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
			<Select
				id="item-folder"
				label="Carpeta"
				bind:value={folderId}
				options={folderOptions}
			/>

			<div>
				<label for="item-tag-input" class="mb-1.5 block text-xs font-medium text-text-secondary">
					Etiquetas
				</label>
				<div class="flex gap-1.5">
					<input
						id="item-tag-input"
						type="text"
						bind:value={tagInput}
						onkeydown={handleTagKeydown}
						placeholder="Añadir etiqueta..."
						class="min-w-0 flex-1 rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
					/>
					<Button variant="secondary" size="sm" onclick={addTag} class="shrink-0">
						<Plus class="size-3.5" />
					</Button>
				</div>
				{#if tags.length > 0}
					<div class="mt-2 flex flex-wrap gap-1.5">
						{#each tags as tag (tag)}
							<span
								class="inline-flex items-center gap-1 rounded-md border border-border-subtle bg-surface-elevated px-2 py-0.5 text-xs text-text-secondary"
							>
								{tag}
								<button
									type="button"
									onclick={() => removeTag(tag)}
									class="text-text-muted hover:text-danger"
									aria-label={`Quitar etiqueta ${tag}`}
								>
									<X class="size-3" />
								</button>
							</span>
						{/each}
					</div>
				{/if}
			</div>
		</div>

		<!-- Optional expiry date for login, note, identity, sshKey (license has it inline, cards use expMonth/expYear) -->
		{#if showExpiryField}
			<div class="sm:w-1/2">
				<div class="mb-1.5 flex items-center justify-between gap-2">
					<label
						for="item-expires-at"
						class="flex items-center gap-1.5 text-xs font-medium text-text-secondary"
					>
						<Calendar class="size-3.5 text-text-muted" />
						Fecha de vencimiento (opcional)
					</label>
					{#if expiresAt}
						<button
							type="button"
							onclick={() => (expiresAt = '')}
							class="text-[11px] text-text-muted hover:text-danger"
						>
							Quitar
						</button>
					{/if}
				</div>
				<input
					id="item-expires-at"
					type="date"
					bind:value={expiresAt}
					class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-sm text-text-primary focus:border-accent focus:outline-none"
				/>
			</div>
		{/if}

		<!-- Notes -->
		<div>
			<label for="item-notes" class="mb-1.5 block text-xs font-medium text-text-secondary">
				{kind === 'note' ? 'Contenido seguro' : 'Notas'}
			</label>
			<textarea
				id="item-notes"
				bind:value={notes}
				rows={kind === 'note' ? 7 : 3}
				placeholder={kind === 'note'
					? 'Escribe códigos de recuperación, claves Wi-Fi, licencias o notas privadas...'
					: 'Información adicional opcional...'}
				class="w-full resize-y rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none {kind === 'note' ? 'font-mono text-xs leading-relaxed' : ''}"
			></textarea>
		</div>

		<!-- Custom fields -->
		<div class="space-y-2.5">
			<div class="flex items-center justify-between">
				<span class="text-xs font-medium text-text-secondary">Campos personalizados</span>
				<button
					type="button"
					onclick={addCustomField}
					class="inline-flex cursor-pointer items-center gap-1 text-xs font-medium text-accent transition-colors hover:underline"
				>
					<Plus class="size-3.5" />
					Añadir campo
				</button>
			</div>

			{#if customFields.length > 0}
				<div class="space-y-2">
					{#each customFields as field (field.id)}
						<div class="flex flex-wrap items-center gap-2 rounded-lg border border-border-subtle bg-surface/50 p-2 sm:flex-nowrap">
							<input
								type="text"
								bind:value={field.label}
								placeholder="Etiqueta"
								aria-label="Etiqueta del campo personalizado"
								class="w-full rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none sm:w-40"
							/>
							<div class="relative flex min-w-0 flex-1 items-center">
								<input
									type={field.hidden && !revealedCustomIds[field.id] ? 'password' : 'text'}
									bind:value={field.value}
									placeholder="Valor"
									aria-label="Valor del campo personalizado"
									class="w-full rounded-md border border-border-subtle bg-canvas py-1.5 pl-2.5 pr-8 text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none {field.hidden ? 'font-mono' : ''}"
								/>
								{#if field.hidden}
									<button
										type="button"
										onclick={() => toggleRevealCustom(field.id)}
										class="absolute right-1.5 p-1 text-text-muted hover:text-text-primary"
										aria-label={field.hidden && !revealedCustomIds[field.id] ? 'Mostrar valor' : 'Ocultar valor'}
									>
										{#if field.hidden && !revealedCustomIds[field.id]}
											<Eye class="size-3.5" />
										{:else}
											<EyeOff class="size-3.5" />
										{/if}
									</button>
								{/if}
							</div>
							<button
								type="button"
								onclick={() => toggleCustomHidden(field.id)}
								aria-pressed={field.hidden}
								title={field.hidden ? 'Campo oculto (clic para hacerlo visible)' : 'Ocultar valor como secreto'}
								class="rounded-md border px-2 py-1.5 text-[11px] transition-colors {field.hidden
									? 'border-accent/40 bg-accent-soft text-accent'
									: 'border-border-subtle bg-canvas text-text-muted hover:text-text-primary'}"
							>
								Secreto
							</button>
							<button
								type="button"
								onclick={() => removeCustomField(field.id)}
								class="rounded-md p-1.5 text-text-muted transition-colors hover:bg-danger-soft hover:text-danger"
								aria-label="Eliminar campo personalizado"
							>
								<Trash2 class="size-3.5" />
							</button>
						</div>
					{/each}
				</div>
			{/if}
		</div>
	</form>

	{#snippet footer()}
		<Button variant="secondary" onclick={onclose} disabled={saving}>
			Cancelar
		</Button>
		<Button variant="primary" type="button" loading={saving} onclick={() => {
			const form = document.getElementById('item-form') as HTMLFormElement | null;
			form?.requestSubmit();
		}}>
			{mode === 'edit' ? 'Guardar cambios' : 'Crear elemento'}
		</Button>
	{/snippet}
</Modal>
