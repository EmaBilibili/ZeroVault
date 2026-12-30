<script lang="ts">
	import { onDestroy } from 'svelte';
	import { openUrl } from '@tauri-apps/plugin-opener';
	import {
		AlertTriangle,
		ArrowLeft,
		BadgeCheck,
		CalendarClock,
		Check,
		Clock,
		Copy,
		CopyPlus,
		CreditCard,
		Download,
		ExternalLink,
		Eye,
		EyeOff,
		EyeOff as HiddenIcon,
		FileText,
		Folder,
		IdCard,
		Keyboard,
		KeyRound,
		Pencil,
		RotateCcw,
		ShieldCheck,
		Smartphone,
		Star,
		Tag,
		Terminal,
		Trash2,
		Unlink,
		Wifi,
		X
	} from 'lucide-svelte';
	import AttachmentsSection from '$lib/components/items/AttachmentsSection.svelte';
	import PasskeysSection from '$lib/components/items/PasskeysSection.svelte';
	import PasswordHistory from '$lib/components/items/PasswordHistory.svelte';
	import TotpBadge from '$lib/components/items/TotpBadge.svelte';
	import WifiQrCard from '$lib/components/items/WifiQrCard.svelte';
	import BrandMark from '$lib/components/ui/BrandMark.svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import SiteIconBadge from '$lib/components/ui/SiteIconBadge.svelte';
	import {
		copySecret,
		executeAutoType,
		getAutoTypeStatus,
		installAutoTypeDeps,
		isAppError,
		isTauriRuntime,
		upsertItem
	} from '$lib/ipc/client';
	import { settingsState } from '$lib/state/settings.svelte';
	import { toastState } from '$lib/state/toast.svelte';
	import { vaultState } from '$lib/state/vault.svelte';
	import type {
		AutoTypeStatus,
		CopySecretKind,
		UrlMatchMode,
		VaultItemDetail
	} from '$lib/types';
	import {
		extractHostname,
		formatCardNumber,
		formatExpiryBadge,
		formatTimestamp,
		getCopyToastLabel,
		getErrorMessage,
		isSafeHttpUrl,
		itemKindLabel,
		maskCardNumber,
		stripCardNumber
	} from '$lib/utils/format';
	import { charCategoryClass, splitPasswordForHighlight } from '$lib/utils/password-color';

	interface Props {
		detail: VaultItemDetail | null;
		loading?: boolean;
		hasConflict?: boolean;
		backLabel?: string;
		onback?: () => void;
		onopenSync?: () => void;
		onedit: (detail: VaultItemDetail) => void;
		onduplicate: (detail: VaultItemDetail) => void;
		ontoggleFavorite: (detail: VaultItemDetail) => void;
		ontrash: (detail: VaultItemDetail) => void;
		onrestore: (detail: VaultItemDetail) => void;
		ondeleteForever: (detail: VaultItemDetail) => void;
		onitemchanged?: () => void;
	}

	let {
		detail,
		loading = false,
		hasConflict = false,
		backLabel,
		onback,
		onopenSync,
		onedit,
		onduplicate,
		ontoggleFavorite,
		ontrash,
		onrestore,
		ondeleteForever,
		onitemchanged
	}: Props = $props();

	interface AutoTypeBannerState {
		message: string;
		status: AutoTypeStatus | null;
	}

	const AUTO_HIDE_MS = 15_000;

	let revealed = $state<Record<string, boolean>>({});
	let copiedKey = $state<string | null>(null);
	let autoTyping = $state(false);
	let autoTypeBanner = $state<AutoTypeBannerState | null>(null);
	let installingAutoTypeDeps = $state(false);
	let unlinkingAppKey = $state<string | null>(null);
	const hideTimers = new Map<string, ReturnType<typeof setTimeout>>();
	let copiedTimer: ReturnType<typeof setTimeout> | null = null;
	let lastDetailId: string | null = null;

	function clearAllRevealed(): void {
		for (const timer of hideTimers.values()) {
			clearTimeout(timer);
		}
		hideTimers.clear();
		revealed = {};
	}

	function cardExpiryToIso(expMonth?: string, expYear?: string): string | null {
		if (!expMonth || !expYear) return null;
		const m = Number(expMonth.trim());
		let y = Number(expYear.trim());
		if (!Number.isInteger(m) || m < 1 || m > 12 || !Number.isInteger(y)) return null;
		if (y < 100) y += 2000;
		if (y < 1900 || y > 2200) return null;
		const lastDay = new Date(y, m, 0).getDate();
		return `${y}-${String(m).padStart(2, '0')}-${String(lastDay).padStart(2, '0')}`;
	}

	function formatIsoDate(raw: string | undefined): string {
		if (!raw) return '';
		const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(raw.trim());
		if (!match) return raw;
		const y = Number(match[1]);
		const m = Number(match[2]);
		const d = Number(match[3]);
		const parsed = new Date(y, m - 1, d);
		if (parsed.getFullYear() !== y || parsed.getMonth() !== m - 1 || parsed.getDate() !== d) {
			return raw;
		}
		return parsed.toLocaleDateString('es', { dateStyle: 'medium' });
	}

	function wifiSecurityLabel(sec?: string): string {
		if (!sec) return 'WPA2';
		if (sec === 'nopass') return 'Abierta';
		return sec;
	}

	function urlMatchModeLabel(mode?: UrlMatchMode): string | null {
		switch (mode) {
			case 'exactHost':
				return 'Host exacto';
			case 'exactOrigin':
				return 'Origen exacto';
			case 'regex':
				return 'Expresión regular';
			case 'never':
				return 'Nunca sugerir';
			default:
				return null;
		}
	}

	function truncateFingerprint(raw: string): string {
		const clean = raw.trim().toUpperCase();
		const parts = clean.includes(':')
			? clean.split(':').filter(Boolean)
			: (clean.match(/.{1,2}/g) ?? [clean]);
		if (parts.length <= 6) {
			return parts.join(':');
		}
		return `${parts.slice(0, 2).join(':')}:…:${parts.slice(-2).join(':')}`;
	}

	// Auto-hide all revealed fields and clear Auto-Type banner whenever switching items
	$effect(() => {
		const id = detail?.id ?? null;
		if (id !== lastDetailId) {
			lastDetailId = id;
			clearAllRevealed();
			copiedKey = null;
			autoTyping = false;
			autoTypeBanner = null;
			installingAutoTypeDeps = false;
			unlinkingAppKey = null;
		}
	});

	onDestroy(() => {
		clearAllRevealed();
		if (copiedTimer) clearTimeout(copiedTimer);
	});

	function toggleReveal(key: string): void {
		const next = !revealed[key];
		const existingTimer = hideTimers.get(key);
		if (existingTimer) {
			clearTimeout(existingTimer);
			hideTimers.delete(key);
		}
		revealed = { ...revealed, [key]: next };
		if (next) {
			const timer = setTimeout(() => {
				revealed = { ...revealed, [key]: false };
				hideTimers.delete(key);
			}, AUTO_HIDE_MS);
			hideTimers.set(key, timer);
		}
	}

	async function handleUnlinkAndroidApp(
		targetPackage: string,
		targetFingerprint: string
	): Promise<void> {
		if (!detail || isTrashed || detail.payload.kind !== 'login' || unlinkingAppKey !== null) return;
		const key = `${targetPackage}::${targetFingerprint}`;
		unlinkingAppKey = key;
		try {
			const nextApps = (detail.payload.androidApps ?? []).filter(
				(app) =>
					!(
						app.packageName === targetPackage &&
						app.sha256CertFingerprint === targetFingerprint
					)
			);
			const saved = await upsertItem(detail.id, {
				...detail.payload,
				androidApps: nextApps
			});
			vaultState.upsertSummaryFromDetail(saved);
			vaultState.selectedItemDetail = saved;
			toastState.push('App desvinculada', 'success', 2500);
			onitemchanged?.();
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo desvincular la app.'), 'error');
		} finally {
			unlinkingAppKey = null;
		}
	}

	async function handleCopy(value: string, kind: CopySecretKind, key: string): Promise<void> {
		if (!value) return;
		try {
			await copySecret(value, kind);
			copiedKey = key;
			if (copiedTimer) clearTimeout(copiedTimer);
			copiedTimer = setTimeout(() => {
				if (copiedKey === key) copiedKey = null;
			}, 1600);
			toastState.push(
				getCopyToastLabel(kind, settingsState.current.clipboardClearSeconds),
				'success',
				3000
			);
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo copiar al portapapeles.'), 'error');
		}
	}

	async function handleAutoType(itemId: string): Promise<void> {
		if (autoTyping || isTrashed) return;
		if (!isTauriRuntime()) {
			toastState.push('Auto-Type solo está disponible en la aplicación de escritorio.', 'warning');
			return;
		}
		autoTyping = true;
		try {
			await executeAutoType(itemId);
			autoTypeBanner = null;
			toastState.push('Auto-Type ejecutado.', 'success', 2500);
		} catch (err) {
			if (isAppError(err) && err.code === 'AUTO_TYPE_UNAVAILABLE') {
				let status: AutoTypeStatus | null = null;
				try {
					status = await getAutoTypeStatus();
				} catch {
					status = null;
				}
				if (lastDetailId === itemId) {
					autoTypeBanner = {
						message:
							err.message ||
							status?.warning ||
							'Auto-Type requiere instalar dependencias del sistema.',
						status
					};
				}
			} else {
				toastState.push(getErrorMessage(err, 'No se pudo ejecutar Auto-Type.'), 'error');
			}
		} finally {
			autoTyping = false;
		}
	}

	async function handleInstallAutoTypeDeps(): Promise<void> {
		if (installingAutoTypeDeps) return;
		const targetId = lastDetailId;
		installingAutoTypeDeps = true;
		try {
			const status = await installAutoTypeDeps();
			if (status.available) {
				if (lastDetailId === targetId) {
					autoTypeBanner = null;
				}
				toastState.push(
					'Dependencias de Auto-Type instaladas. Ya puedes usar Auto-Type.',
					'success',
					4000
				);
			} else if (lastDetailId === targetId) {
				autoTypeBanner = {
					message:
						status.warning ||
						'La instalación terminó, pero Auto-Type aún no está disponible en esta sesión.',
					status
				};
				toastState.push(
					status.warning || 'Auto-Type aún no está disponible en esta sesión.',
					'warning',
					5000
				);
			}
		} catch (err) {
			toastState.push(
				getErrorMessage(err, 'No se pudieron instalar las dependencias de Auto-Type.'),
				'error'
			);
		} finally {
			installingAutoTypeDeps = false;
		}
	}

	async function handleCopyInstallCommand(command: string): Promise<void> {
		if (!command) return;
		try {
			if (navigator.clipboard?.writeText) {
				await navigator.clipboard.writeText(command);
				copiedKey = 'autotype-cmd';
				if (copiedTimer) clearTimeout(copiedTimer);
				copiedTimer = setTimeout(() => {
					if (copiedKey === 'autotype-cmd') copiedKey = null;
				}, 1600);
				toastState.push('Comando copiado al portapapeles.', 'success', 2500);
			} else {
				toastState.push('El portapapeles no está disponible en este entorno.', 'warning');
			}
		} catch {
			toastState.push('No se pudo copiar el comando al portapapeles.', 'error');
		}
	}

	async function handleOpenUrl(raw: string): Promise<void> {
		if (!isSafeHttpUrl(raw)) {
			toastState.push('Solo se permiten enlaces http:// o https://.', 'warning');
			return;
		}
		if (!isTauriRuntime()) {
			window.open(raw, '_blank', 'noopener,noreferrer');
			return;
		}
		try {
			await openUrl(raw);
		} catch (err) {
			toastState.push(getErrorMessage(err, 'No se pudo abrir la URL.'), 'error');
		}
	}

	const folderName = $derived.by(() => {
		const fid = detail?.payload.folderId;
		if (!fid) return null;
		return vaultState.folders.find((f) => f.id === fid)?.name ?? null;
	});

	const isTrashed = $derived(detail?.deletedAt !== null && detail !== null);

	const passwordSegments = $derived(
		detail?.payload.password ? splitPasswordForHighlight(detail.payload.password) : []
	);

	const wifiPasswordSegments = $derived(
		detail?.payload.wifiPassword ? splitPasswordForHighlight(detail.payload.wifiPassword) : []
	);

	const p = $derived(detail?.payload ?? null);

	const effectiveExpiresAt = $derived(
		p ? p.expiresAt || (p.kind === 'card' ? cardExpiryToIso(p.expMonth, p.expYear) : null) : null
	);

	const expiryBadge = $derived(formatExpiryBadge(effectiveExpiresAt, 30));

	const parsedUrls = $derived(
		(detail?.payload.urls ?? []).map((url) => ({
			url,
			safe: isSafeHttpUrl(url),
			host: extractHostname(url)
		}))
	);

	const urlMatchBadge = $derived.by(() => {
		if (!p || p.kind !== 'login') return null;
		const label = urlMatchModeLabel(p.urlMatchMode);
		if (!label || !p.urlMatchMode) return null;
		return {
			mode: p.urlMatchMode,
			label
		};
	});

	const androidApps = $derived(
		p?.kind === 'login' && p.androidApps && p.androidApps.length > 0
			? p.androidApps.map((app) => ({
					packageName: app.packageName,
					sha256CertFingerprint: app.sha256CertFingerprint,
					shortFingerprint: truncateFingerprint(app.sha256CertFingerprint),
					unlinkKey: `${app.packageName}::${app.sha256CertFingerprint}`
				}))
			: []
	);

	const parsedCustomFields = $derived(
		(detail?.payload.customFields ?? []).map((field) => {
			const key = `cf-${field.id}`;
			return {
				field,
				key,
				isRevealed: Boolean(revealed[key])
			};
		})
	);

	const identityRows = $derived.by(() => {
		if (!p || p.kind !== 'identity') return [];
		const rows: { key: string; label: string; value: string; kind: CopySecretKind; mono?: boolean }[] = [];
		if (p.fullName) rows.push({ key: 'id-name', label: 'Nombre completo', value: p.fullName, kind: 'other' });
		if (p.documentId) rows.push({ key: 'id-doc', label: 'Documento / ID', value: p.documentId, kind: 'custom', mono: true });
		if (p.email) rows.push({ key: 'id-email', label: 'Correo electrónico', value: p.email, kind: 'username', mono: true });
		if (p.phone) rows.push({ key: 'id-phone', label: 'Teléfono', value: p.phone, kind: 'other', mono: true });
		if (p.address) rows.push({ key: 'id-address', label: 'Dirección', value: p.address, kind: 'other' });
		if (p.birthDate) {
			rows.push({
				key: 'id-birth',
				label: 'Fecha de nacimiento',
				value: formatIsoDate(p.birthDate),
				kind: 'other'
			});
		}
		return rows;
	});

	const licenseTextRows = $derived.by(() => {
		if (!p || p.kind !== 'license') return [];
		const rows: { key: string; label: string; value: string; kind: CopySecretKind; mono?: boolean }[] = [];
		if (p.productName) rows.push({ key: 'lic-product', label: 'Producto', value: p.productName, kind: 'other' });
		if (p.licensedTo) rows.push({ key: 'lic-to', label: 'Licenciado a', value: p.licensedTo, kind: 'other' });
		if (p.licenseEmail) rows.push({ key: 'lic-email', label: 'Correo de licencia', value: p.licenseEmail, kind: 'username', mono: true });
		if (p.purchaseDate) {
			rows.push({
				key: 'lic-purchase',
				label: 'Fecha de compra',
				value: formatIsoDate(p.purchaseDate),
				kind: 'other'
			});
		}
		return rows;
	});
</script>

<main class="flex h-full min-h-0 min-w-0 flex-1 flex-col bg-canvas">
	{#if onback}
		<div
			class="flex shrink-0 items-center justify-between gap-2 border-b border-border-subtle bg-surface px-4 py-2 md:hidden"
		>
			<button
				type="button"
				onclick={onback}
				aria-label="Volver a la lista"
				class="zv-press zv-touch-target -ml-2 inline-flex min-h-[44px] cursor-pointer items-center gap-1.5 rounded-md px-2.5 py-2 text-[14px] font-semibold text-accent transition-colors hover:bg-surface-hover active:bg-surface-hover"
			>
				<ArrowLeft class="h-4 w-4 shrink-0" />
				<span>Volver</span>
			</button>

			{#if detail && p && !isTrashed}
				<div class="flex shrink-0 items-center gap-1.5">
					<button
						type="button"
						onclick={() => ontoggleFavorite(detail)}
						title={p.favorite ? 'Quitar de favoritos' : 'Añadir a favoritos'}
						aria-label={p.favorite ? 'Quitar de favoritos' : 'Añadir a favoritos'}
						class="zv-press zv-touch-target flex h-11 w-11 cursor-pointer items-center justify-center rounded-md border border-border-subtle bg-surface-elevated text-text-muted transition-colors hover:border-border-strong hover:bg-surface-hover active:bg-surface-hover"
					>
						<Star class="h-4 w-4 {p.favorite ? 'fill-accent text-accent' : ''}" />
					</button>
					<button
						type="button"
						onclick={() => onedit(detail)}
						class="zv-press zv-touch-target inline-flex min-h-[44px] cursor-pointer items-center gap-1.5 rounded-md border border-border-strong bg-surface-elevated px-3 text-sm font-medium text-text-primary transition-colors hover:bg-surface-hover active:bg-surface-hover"
					>
						<Pencil class="h-4 w-4" />
						<span>Editar</span>
					</button>
				</div>
			{:else if backLabel}
				<span class="truncate pr-1 text-[12px] font-medium uppercase tracking-wider text-text-muted">{backLabel}</span>
			{/if}
		</div>
	{/if}

	{#if loading}
		<div class="flex flex-1 flex-col items-center justify-center gap-3">
			<div class="h-px w-32 overflow-hidden bg-border-subtle" aria-hidden="true">
				<div class="h-full w-1/2 animate-pulse bg-accent"></div>
			</div>
			<p class="font-mono text-[11px] uppercase tracking-[0.14em] text-text-muted">Descifrando elemento…</p>
		</div>
	{:else if !detail}
		<div class="flex flex-1 flex-col items-center justify-center px-8 text-center">
			<div
				class="mb-5 flex h-16 w-16 items-center justify-center rounded-lg border border-border-strong bg-surface"
			>
				<BrandMark size={38} class="text-text-primary" />
			</div>
			<p class="font-mono text-[11px] font-semibold uppercase tracking-[0.14em] text-text-muted md:text-[10px] md:tracking-[0.18em]">
				Bóveda lista
			</p>
			<h2 class="mt-2 text-sm font-semibold tracking-tight text-text-primary">
				Selecciona un elemento
			</h2>
			<p class="mt-1.5 max-w-xs text-xs leading-relaxed text-text-muted">
				Los secretos solo se descifran bajo demanda cuando abres un registro.
			</p>
		</div>
	{:else if detail && p}
		<!-- Header -->
		<header class="border-b border-border-subtle bg-surface px-4 py-4 md:px-6">
			<div class="flex flex-wrap items-start justify-between gap-3 md:gap-4">
				<div class="flex min-w-0 items-center gap-3.5">
					<SiteIconBadge
						kind={p.kind}
						title={p.title}
						primaryUrl={p.urls?.[0] ?? null}
						size="lg"
					/>

					<div class="min-w-0">
						<div class="flex items-center gap-2">
							<h1 class="truncate text-lg font-semibold tracking-tight text-text-primary">
								{p.title || 'Sin título'}
							</h1>
							{#if !isTrashed}
								<button
									type="button"
									onclick={() => ontoggleFavorite(detail)}
									title={p.favorite ? 'Quitar de favoritos' : 'Añadir a favoritos'}
									aria-label={p.favorite ? 'Quitar de favoritos' : 'Añadir a favoritos'}
									class="{onback ? 'hidden md:flex' : 'flex'} h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded-md border border-transparent text-text-muted transition-colors hover:border-border-subtle hover:bg-surface-hover hover:text-accent"
								>
									<Star class="h-4 w-4 {p.favorite ? 'fill-accent text-accent' : ''}" />
								</button>
							{/if}
						</div>

						<div class="mt-1.5 flex flex-wrap items-center gap-2 text-xs text-text-muted md:mt-1 md:text-[11px]">
							<span class="inline-flex items-center gap-1 font-mono text-[11px] uppercase tracking-[0.06em] md:text-[10px]">
								{#if p.kind === 'login'}
									<KeyRound class="h-3.5 w-3.5 md:h-3 md:w-3" />
								{:else if p.kind === 'note'}
									<FileText class="h-3.5 w-3.5 md:h-3 md:w-3" />
								{:else if p.kind === 'card'}
									<CreditCard class="h-3.5 w-3.5 md:h-3 md:w-3" />
								{:else if p.kind === 'identity'}
									<IdCard class="h-3.5 w-3.5 md:h-3 md:w-3" />
								{:else if p.kind === 'wifi'}
									<Wifi class="h-3.5 w-3.5 md:h-3 md:w-3" />
								{:else if p.kind === 'license'}
									<BadgeCheck class="h-3.5 w-3.5 md:h-3 md:w-3" />
								{:else if p.kind === 'sshKey'}
									<Terminal class="h-3.5 w-3.5 md:h-3 md:w-3" />
								{/if}
								{itemKindLabel(p.kind)}
							</span>
							{#if folderName}
								<span class="text-border-strong">/</span>
								<span
									class="inline-flex items-center gap-1 rounded-[4px] border border-border-subtle bg-canvas px-1.5 py-0.5 text-text-secondary"
								>
									<Folder class="h-3 w-3 text-text-muted" />
									{folderName}
								</span>
							{/if}
							{#if expiryBadge}
								<span
									class="inline-flex items-center gap-1 rounded-[4px] border px-1.5 py-0.5 font-mono text-[11px] font-medium tabular-nums md:text-[10px] {expiryBadge.urgency ===
									'expired'
										? 'border-danger/35 bg-danger-soft text-danger'
										: expiryBadge.urgency === 'soon'
											? 'border-warning/35 bg-warning-soft text-warning'
											: 'border-border-subtle bg-canvas text-text-secondary'}"
								>
									{#if expiryBadge.urgency === 'expired'}
										<AlertTriangle class="h-3 w-3 md:h-2.5 md:w-2.5" />
									{:else if expiryBadge.urgency === 'soon'}
										<Clock class="h-3 w-3 md:h-2.5 md:w-2.5" />
									{:else}
										<CalendarClock class="h-3 w-3 md:h-2.5 md:w-2.5" />
									{/if}
									{expiryBadge.label}
								</span>
							{/if}
							{#if urlMatchBadge}
								<span
									class="inline-flex items-center gap-1 rounded-[4px] border px-1.5 py-0.5 font-mono text-[11px] font-medium md:text-[10px] {urlMatchBadge.mode ===
									'never'
										? 'border-warning/35 bg-warning-soft text-warning'
										: 'border-accent/35 bg-accent-soft text-accent'}"
									title="Modo de coincidencia de URL anti-phishing"
								>
									<ShieldCheck class="h-3 w-3 md:h-2.5 md:w-2.5" />
									{urlMatchBadge.label}
								</span>
							{/if}
						</div>
					</div>
				</div>

				<div class="flex flex-wrap shrink-0 items-center gap-2 md:gap-1.5">
					{#if isTrashed}
						<Button
							variant="secondary"
							size="sm"
							onclick={() => onrestore(detail)}
							class="zv-press zv-touch-target min-h-[44px] rounded-md md:min-h-0"
						>
							<RotateCcw class="h-4 w-4 md:h-3.5 md:w-3.5" />
							Restaurar
						</Button>
						<Button
							variant="danger"
							size="sm"
							onclick={() => ondeleteForever(detail)}
							class="zv-press zv-touch-target min-h-[44px] rounded-md md:min-h-0"
						>
							<Trash2 class="h-4 w-4 md:h-3.5 md:w-3.5" />
							Eliminar definitivamente
						</Button>
					{:else}
						{#if p.kind === 'login'}
							<Button
								variant="secondary"
								size="sm"
								loading={autoTyping}
								onclick={() => void handleAutoType(detail.id)}
								title="Escribir credenciales automáticamente en la ventana anterior"
								class="zv-press hidden rounded-md md:inline-flex"
							>
								<Keyboard class="h-3.5 w-3.5 text-accent" />
								Auto-Type
							</Button>
						{/if}
						<Button
							variant="secondary"
							size="sm"
							onclick={() => onedit(detail)}
							class="zv-press rounded-md {onback ? 'hidden md:inline-flex' : ''}"
						>
							<Pencil class="h-3.5 w-3.5" />
							Editar
						</Button>
						<Button
							variant="ghost"
							size="sm"
							onclick={() => onduplicate(detail)}
							title="Duplicar elemento"
							class="zv-press zv-touch-target min-h-[44px] rounded-md border border-border-subtle bg-surface-elevated md:min-h-0"
						>
							<CopyPlus class="h-4 w-4 md:h-3.5 md:w-3.5" />
							Duplicar
						</Button>
						<Button
							variant="ghost"
							size="sm"
							onclick={() => ontrash(detail)}
							title="Mover a la papelera"
							class="zv-press zv-touch-target min-h-[44px] min-w-[44px] rounded-md border border-border-subtle bg-surface-elevated hover:border-danger/35 hover:bg-danger-soft hover:text-danger md:min-h-0 md:min-w-0"
						>
							<Trash2 class="h-4 w-4 md:h-3.5 md:w-3.5" />
						</Button>
					{/if}
				</div>
			</div>

			{#if p.tags.length > 0}
				<div class="mt-3 flex flex-wrap gap-1.5">
					{#each p.tags as tag (tag)}
						<span
							class="inline-flex items-center gap-1 rounded-[4px] border border-border-subtle bg-canvas px-2 py-0.5 font-mono text-[12px] text-text-secondary md:text-[10px]"
						>
							<Tag class="h-3 w-3 text-text-muted md:h-2.5 md:w-2.5" />
							{tag}
						</span>
					{/each}
				</div>
			{/if}

			{#if hasConflict}
				<div
					role="status"
					class="mt-3 flex flex-wrap items-center justify-between gap-2.5 rounded-lg border border-warning/35 bg-warning-soft px-3.5 py-2.5"
				>
					<div class="flex min-w-0 items-center gap-2 text-xs font-medium text-warning">
						<AlertTriangle class="h-4 w-4 shrink-0" />
						<span>Conflicto de sincronización</span>
					</div>
					<Button
						variant="secondary"
						size="sm"
						onclick={() => onopenSync?.()}
						class="zv-press rounded-md border-warning/40 bg-surface-elevated text-warning hover:bg-warning/15 hover:text-warning"
					>
						Resolver conflicto
					</Button>
				</div>
			{/if}

			{#if autoTypeBanner && !isTrashed}
				<div
					role="alert"
					class="mt-3 rounded-lg border border-warning/35 bg-warning-soft px-4 py-3 text-xs text-text-primary"
				>
					<div class="flex items-start justify-between gap-3">
						<div class="flex min-w-0 flex-1 items-start gap-2.5">
							<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0 text-warning" />
							<div class="min-w-0 flex-1 space-y-2">
								<p class="leading-relaxed text-warning">{autoTypeBanner.message}</p>
								{#if autoTypeBanner.status?.installCommand}
									<pre
										class="overflow-x-auto rounded-md border border-border-subtle bg-canvas px-3 py-2 font-mono text-[11px] text-text-secondary select-all">{autoTypeBanner.status.installCommand}</pre>
								{/if}
								<div class="flex flex-wrap items-center gap-2 pt-0.5">
									{#if autoTypeBanner.status?.canAutoInstall}
										<Button
											variant="secondary"
											size="sm"
											loading={installingAutoTypeDeps}
											onclick={() => void handleInstallAutoTypeDeps()}
											class="zv-press rounded-md border-warning/40 bg-surface-elevated text-text-primary hover:bg-surface-hover"
										>
											{#if !installingAutoTypeDeps}
												<Download class="h-3.5 w-3.5 text-warning" />
											{/if}
											Instalar dependencias
										</Button>
									{/if}
									{#if autoTypeBanner.status?.installCommand}
										<Button
											variant="ghost"
											size="sm"
											onclick={() =>
												void handleCopyInstallCommand(
													autoTypeBanner?.status?.installCommand ?? ''
												)}
											class="rounded-md border border-border-subtle bg-canvas text-text-secondary hover:bg-surface-hover hover:text-text-primary"
										>
											{#if copiedKey === 'autotype-cmd'}
												<Check class="zv-copy-pop h-3.5 w-3.5 text-secure" />
												Comando copiado
											{:else}
												<Copy class="h-3.5 w-3.5" />
												Copiar comando
											{/if}
										</Button>
									{/if}
									{#if p.kind === 'login' && p.password}
										<Button
											variant="ghost"
											size="sm"
											onclick={() => void handleCopy(p.password ?? '', 'password', 'password')}
											class="rounded-md border border-border-subtle bg-canvas text-text-secondary hover:bg-surface-hover hover:text-text-primary"
										>
											{#if copiedKey === 'password'}
												<Check class="zv-copy-pop h-3.5 w-3.5 text-secure" />
											{:else}
												<Copy class="h-3.5 w-3.5" />
											{/if}
											Copiar contraseña
										</Button>
									{/if}
								</div>
							</div>
						</div>
						<button
							type="button"
							onclick={() => (autoTypeBanner = null)}
							aria-label="Cerrar aviso de Auto-Type"
							title="Cerrar aviso"
							class="flex h-11 w-11 shrink-0 cursor-pointer items-center justify-center rounded-md text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary md:h-6 md:w-6"
						>
							<X class="h-4 w-4 md:h-3.5 md:w-3.5" />
						</button>
					</div>
				</div>
			{/if}
		</header>

		<!-- Body -->
		<div class="flex-1 overflow-y-auto px-4 py-4 pb-[calc(2rem+env(safe-area-inset-bottom,0px))] md:px-6 md:py-5 md:pb-8">
			<div class="mx-auto max-w-2xl space-y-4 md:space-y-5">
				{#if isTrashed}
					<div
						class="flex items-center gap-2.5 rounded-lg border border-danger/35 bg-danger-soft px-4 py-3 text-sm text-danger md:text-xs"
					>
						<AlertTriangle class="h-4 w-4 shrink-0" />
						<p>
							Este elemento está en la papelera desde {formatTimestamp(detail.deletedAt ?? 0)}.
							Puedes restaurarlo o eliminarlo definitivamente.
						</p>
					</div>
				{/if}

				<!-- LOGIN FIELDS -->
				{#if p.kind === 'login'}
					{#if p.username || p.password || p.autoTypeSequence}
					<div class="divide-y divide-border-subtle overflow-hidden rounded-lg border border-border-subtle bg-surface">
						{#if p.username}
							<div
								class="flex items-center justify-between gap-3 px-4 py-3.5 md:py-3"
							>
								<div class="min-w-0 flex-1">
									<p class="font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-text-muted md:text-[10px] md:tracking-[0.08em]">
										Usuario / Correo
									</p>
									<p
										class="mt-1 truncate font-mono text-[15px] tabular-nums text-text-primary select-all md:mt-0.5 md:text-sm"
									>
										{p.username}
									</p>
								</div>
								<Button
									variant="ghost"
									size="sm"
									onclick={() => handleCopy(p.username ?? '', 'username', 'username')}
									title="Copiar usuario"
									class="zv-copy-btn"
								>
									{#if copiedKey === 'username'}
										<Check class="zv-copy-pop h-5 w-5 text-secure md:h-3.5 md:w-3.5" />
									{:else}
										<Copy class="h-5 w-5 md:h-3.5 md:w-3.5" />
									{/if}
								</Button>
							</div>
						{/if}

						{#if p.password}
							<div class="flex items-center justify-between gap-3 px-4 py-3.5 md:py-3">
								<div class="min-w-0 flex-1">
									<div class="flex items-center gap-2">
										<p class="font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-text-muted md:text-[10px] md:tracking-[0.08em]">
											Contraseña
										</p>
										{#if revealed.password}
											<span class="font-mono text-[11px] tabular-nums text-warning md:text-[10px]">Ocultar en 15s</span>
										{/if}
									</div>
									{#if revealed.password}
										<p
											class="mt-1 break-all font-mono text-base leading-relaxed tracking-wide tabular-nums select-all md:mt-0.5 md:text-sm md:leading-normal"
										>
											{#each passwordSegments as seg, i (i)}
												<span class={charCategoryClass(seg.category)}>{seg.text}</span>
											{/each}
										</p>
									{:else}
										<p
											class="mt-1 font-mono text-base tracking-widest text-text-secondary md:mt-0.5 md:text-sm"
										>
											••••••••••••••••
										</p>
									{/if}
								</div>
								<div class="flex shrink-0 items-center gap-2 md:gap-1">
									<Button
										variant="ghost"
										size="sm"
										onclick={() => toggleReveal('password')}
										title={revealed.password ? 'Ocultar contraseña' : 'Mostrar contraseña'}
										class="zv-copy-btn"
									>
										{#if revealed.password}
											<EyeOff class="h-5 w-5 md:h-3.5 md:w-3.5" />
										{:else}
											<Eye class="h-5 w-5 md:h-3.5 md:w-3.5" />
										{/if}
									</Button>
									<Button
										variant="ghost"
										size="sm"
										onclick={() => handleCopy(p.password ?? '', 'password', 'password')}
										title="Copiar contraseña"
										class="zv-copy-btn"
									>
										{#if copiedKey === 'password'}
											<Check class="zv-copy-pop h-5 w-5 text-secure md:h-3.5 md:w-3.5" />
										{:else}
											<Copy class="h-5 w-5 md:h-3.5 md:w-3.5" />
										{/if}
									</Button>
								</div>
							</div>
						{/if}

						{#if p.autoTypeSequence}
							<div
								class="flex items-center justify-between gap-3 bg-surface-elevated/50 px-4 py-2.5"
							>
								<div class="min-w-0 flex-1">
									<p class="font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-text-muted md:text-[10px] md:tracking-[0.08em]">Secuencia de Auto-Type</p>
									<p class="mt-0.5 truncate font-mono text-[15px] text-text-secondary md:text-xs">
										{p.autoTypeSequence}
									</p>
								</div>
							</div>
						{/if}
					</div>
					{/if}

					<!-- 2FA TOTP -->
					{#if p.totp?.secret && !isTrashed}
						<TotpBadge itemId={detail.id} />
					{/if}

					<!-- URLs -->
					{#if parsedUrls.length > 0}
						<div class="divide-y divide-border-subtle overflow-hidden rounded-lg border border-border-subtle bg-surface">
							<p
								class="bg-surface-elevated/60 px-4 py-2 font-mono text-[11px] font-semibold uppercase tracking-[0.08em] text-text-muted md:text-[10px] md:tracking-[0.12em]"
							>
								Sitios web
							</p>
							{#each parsedUrls as item, idx (idx)}
								<div
									class="flex items-center justify-between gap-3 px-4 py-3 md:py-2.5"
								>
									<div class="min-w-0 flex-1">
										<p class="truncate text-[15px] text-text-primary md:text-sm">
											{item.host ?? item.url}
										</p>
										{#if item.host && item.host !== item.url}
											<p class="truncate font-mono text-xs text-text-muted md:text-[11px]">
												{item.url}
											</p>
										{/if}
									</div>
									<div class="flex shrink-0 items-center gap-2 md:gap-1">
										{#if item.safe}
											<Button
												variant="ghost"
												size="sm"
												onclick={() => handleOpenUrl(item.url)}
												title="Abrir en el navegador"
												class="zv-copy-btn"
											>
												<ExternalLink class="h-5 w-5 md:h-3.5 md:w-3.5" />
											</Button>
										{/if}
										<Button
											variant="ghost"
											size="sm"
											onclick={() => handleCopy(item.url, 'other', `url-${idx}`)}
											title="Copiar URL"
											class="zv-copy-btn"
										>
											{#if copiedKey === `url-${idx}`}
												<Check class="zv-copy-pop h-5 w-5 text-secure md:h-3.5 md:w-3.5" />
											{:else}
												<Copy class="h-5 w-5 md:h-3.5 md:w-3.5" />
											{/if}
										</Button>
									</div>
								</div>
							{/each}
						</div>
					{/if}

					<!-- Linked Android Apps -->
					{#if androidApps.length > 0}
						<div class="divide-y divide-border-subtle overflow-hidden rounded-lg border border-border-subtle bg-surface">
							<div
								class="flex items-center gap-1.5 bg-surface-elevated/60 px-4 py-2 font-mono text-[11px] font-semibold uppercase tracking-[0.08em] text-text-muted md:text-[10px] md:tracking-[0.12em]"
							>
								<Smartphone class="h-3.5 w-3.5" />
								<span>Apps de Android vinculadas</span>
							</div>
							{#each androidApps as app, idx (`${app.packageName}-${app.sha256CertFingerprint}-${idx}`)}
								<div
									class="flex items-center justify-between gap-3 px-4 py-3 md:py-2.5"
								>
									<div class="min-w-0 flex-1">
										<p class="truncate font-mono text-[15px] text-text-primary select-all md:text-sm">
											{app.packageName}
										</p>
										<p
											class="mt-0.5 truncate font-mono text-xs tabular-nums text-text-muted md:text-[11px]"
											title={app.sha256CertFingerprint}
										>
											SHA-256: {app.shortFingerprint}
										</p>
									</div>
									<div class="flex shrink-0 items-center gap-2 md:gap-1.5">
										<Button
											variant="ghost"
											size="sm"
											onclick={() =>
												handleCopy(app.sha256CertFingerprint, 'other', `android-fp-${idx}`)}
											title="Copiar huella SHA-256"
											class="zv-copy-btn zv-press"
										>
											{#if copiedKey === `android-fp-${idx}`}
												<Check class="zv-copy-pop h-5 w-5 text-secure md:h-3.5 md:w-3.5" />
											{:else}
												<Copy class="h-5 w-5 md:h-3.5 md:w-3.5" />
											{/if}
										</Button>
										{#if !isTrashed}
											<button
												type="button"
												onclick={() =>
													void handleUnlinkAndroidApp(app.packageName, app.sha256CertFingerprint)}
												disabled={unlinkingAppKey !== null}
												title="Desvincular app Android"
												class="zv-press inline-flex min-h-[38px] cursor-pointer items-center gap-1.5 rounded-md border border-border-subtle bg-surface-elevated px-2.5 text-xs font-medium text-danger transition-colors hover:border-danger/35 hover:bg-danger-soft disabled:cursor-not-allowed disabled:opacity-60 md:min-h-[30px]"
											>
												<Unlink class="h-3.5 w-3.5 shrink-0" />
												<span>{unlinkingAppKey === app.unlinkKey ? 'Quitando…' : 'Desvincular'}</span>
											</button>
										{/if}
									</div>
								</div>
							{/each}
						</div>
					{/if}

					<!-- Passkeys (WebAuthn) -->
					<PasskeysSection
						itemId={detail.id}
						passkeys={p.passkeys ?? []}
						defaultRpId={extractHostname(p.urls?.[0]) ?? ''}
						defaultUserName={p.username ?? ''}
						readonly={Boolean(detail.deletedAt)}
						onchanged={() => onitemchanged?.()}
					/>

					<!-- Password History -->
					{#if p.passwordHistory && p.passwordHistory.length > 0}
						<PasswordHistory entries={p.passwordHistory} />
					{/if}
				{/if}

				<!-- CARD FIELDS -->
				{#if p.kind === 'card'}
					<div class="divide-y divide-border-subtle overflow-hidden rounded-lg border border-border-subtle bg-surface">
						{#if p.cardholder}
							<div
								class="flex items-center justify-between gap-3 px-4 py-3.5 md:py-3"
							>
								<div class="min-w-0 flex-1">
									<p class="font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-text-muted md:text-[10px] md:tracking-[0.08em]">
										Titular
									</p>
									<p class="mt-1 text-[15px] font-medium text-text-primary md:mt-0.5 md:text-sm">
										{p.cardholder}
									</p>
								</div>
								<Button
									variant="ghost"
									size="sm"
									onclick={() => handleCopy(p.cardholder ?? '', 'other', 'cardholder')}
									title="Copiar titular"
									class="zv-copy-btn"
								>
									{#if copiedKey === 'cardholder'}
										<Check class="zv-copy-pop h-5 w-5 text-secure md:h-3.5 md:w-3.5" />
									{:else}
										<Copy class="h-5 w-5 md:h-3.5 md:w-3.5" />
									{/if}
								</Button>
							</div>
						{/if}

						{#if p.cardNumber}
							<div
								class="flex items-center justify-between gap-3 px-4 py-3.5 md:py-3"
							>
								<div class="min-w-0 flex-1">
									<p class="font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-text-muted md:text-[10px] md:tracking-[0.08em]">
										Número de tarjeta
									</p>
									<p
										class="mt-1 font-mono text-base tracking-wider tabular-nums text-text-primary md:mt-0.5 md:text-sm"
									>
										{revealed.cardNumber
											? formatCardNumber(p.cardNumber)
											: maskCardNumber(p.cardNumber)}
									</p>
								</div>
								<div class="flex shrink-0 items-center gap-2 md:gap-1">
									<Button
										variant="ghost"
										size="sm"
										onclick={() => toggleReveal('cardNumber')}
										title={revealed.cardNumber ? 'Ocultar número' : 'Mostrar número'}
										class="zv-copy-btn"
									>
										{#if revealed.cardNumber}
											<EyeOff class="h-5 w-5 md:h-3.5 md:w-3.5" />
										{:else}
											<Eye class="h-5 w-5 md:h-3.5 md:w-3.5" />
										{/if}
									</Button>
									<Button
										variant="ghost"
										size="sm"
										onclick={() =>
											handleCopy(stripCardNumber(p.cardNumber ?? ''), 'card_number', 'cardNumber')}
										title="Copiar número sin espacios"
										class="zv-copy-btn"
									>
										{#if copiedKey === 'cardNumber'}
											<Check class="zv-copy-pop h-5 w-5 text-secure md:h-3.5 md:w-3.5" />
										{:else}
											<Copy class="h-5 w-5 md:h-3.5 md:w-3.5" />
										{/if}
									</Button>
								</div>
							</div>
						{/if}

						<div class="grid grid-cols-1 divide-y divide-border-subtle md:grid-cols-3 md:divide-x md:divide-y-0">
							<div class="px-4 py-3.5 md:py-3">
								<p class="font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-text-muted md:text-[10px] md:tracking-[0.08em]">
									Vencimiento
								</p>
								<p class="mt-1 font-mono text-[15px] tabular-nums text-text-primary md:mt-0.5 md:text-sm">
									{p.expMonth || '—'}/{p.expYear || '—'}
								</p>
							</div>

							<div class="flex items-center justify-between gap-2 px-4 py-3.5 md:gap-1 md:py-3">
								<div class="min-w-0">
									<p class="font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-text-muted md:text-[10px] md:tracking-[0.08em]">CVV</p>
									<p class="mt-1 font-mono text-base tabular-nums text-text-primary md:mt-0.5 md:text-sm">
										{revealed.cvv ? (p.cvv || '—') : p.cvv ? '•••' : '—'}
									</p>
								</div>
								{#if p.cvv}
									<div class="flex shrink-0 items-center gap-2 md:gap-0">
										<Button
											variant="ghost"
											size="sm"
											onclick={() => toggleReveal('cvv')}
											title={revealed.cvv ? 'Ocultar CVV' : 'Mostrar CVV'}
											class="zv-copy-btn md:px-1.5"
										>
											{#if revealed.cvv}
												<EyeOff class="h-5 w-5 md:h-3.5 md:w-3.5" />
											{:else}
												<Eye class="h-5 w-5 md:h-3.5 md:w-3.5" />
											{/if}
										</Button>
										<Button
											variant="ghost"
											size="sm"
											onclick={() => handleCopy(p.cvv ?? '', 'cvv', 'cvv')}
											title="Copiar CVV"
											class="zv-copy-btn md:px-1.5"
										>
											{#if copiedKey === 'cvv'}
												<Check class="zv-copy-pop h-5 w-5 text-secure md:h-3.5 md:w-3.5" />
											{:else}
												<Copy class="h-5 w-5 md:h-3.5 md:w-3.5" />
											{/if}
										</Button>
									</div>
								{/if}
							</div>

							<div class="flex items-center justify-between gap-2 px-4 py-3.5 md:gap-1 md:py-3">
								<div class="min-w-0">
									<p class="font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-text-muted md:text-[10px] md:tracking-[0.08em]">PIN</p>
									<p class="mt-1 font-mono text-base tabular-nums text-text-primary md:mt-0.5 md:text-sm">
										{revealed.pin ? (p.pin || '—') : p.pin ? '••••' : '—'}
									</p>
								</div>
								{#if p.pin}
									<div class="flex shrink-0 items-center gap-2 md:gap-0">
										<Button
											variant="ghost"
											size="sm"
											onclick={() => toggleReveal('pin')}
											title={revealed.pin ? 'Ocultar PIN' : 'Mostrar PIN'}
											class="zv-copy-btn md:px-1.5"
										>
											{#if revealed.pin}
												<EyeOff class="h-5 w-5 md:h-3.5 md:w-3.5" />
											{:else}
												<Eye class="h-5 w-5 md:h-3.5 md:w-3.5" />
											{/if}
										</Button>
										<Button
											variant="ghost"
											size="sm"
											onclick={() => handleCopy(p.pin ?? '', 'pin', 'pin')}
											title="Copiar PIN"
											class="zv-copy-btn md:px-1.5"
										>
											{#if copiedKey === 'pin'}
												<Check class="zv-copy-pop h-5 w-5 text-secure md:h-3.5 md:w-3.5" />
											{:else}
												<Copy class="h-5 w-5 md:h-3.5 md:w-3.5" />
											{/if}
										</Button>
									</div>
								{/if}
							</div>
						</div>
					</div>
				{/if}

				<!-- IDENTITY FIELDS -->
				{#if p.kind === 'identity' && identityRows.length > 0}
					<div class="divide-y divide-border-subtle overflow-hidden rounded-lg border border-border-subtle bg-surface">
						{#each identityRows as row (row.key)}
							<div
								class="flex items-center justify-between gap-3 px-4 py-3.5 md:py-3"
							>
								<div class="min-w-0 flex-1">
									<p class="font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-text-muted md:text-[10px] md:tracking-[0.08em]">
										{row.label}
									</p>
									<p
										class="mt-1 break-words text-[15px] text-text-primary select-all md:mt-0.5 md:text-sm {row.mono
											? 'font-mono tabular-nums'
											: ''}"
									>
										{row.value}
									</p>
								</div>
								<Button
									variant="ghost"
									size="sm"
									onclick={() => handleCopy(row.value, row.kind, row.key)}
									title={`Copiar ${row.label.toLowerCase()}`}
									class="zv-copy-btn"
								>
									{#if copiedKey === row.key}
										<Check class="zv-copy-pop h-5 w-5 text-secure md:h-3.5 md:w-3.5" />
									{:else}
										<Copy class="h-5 w-5 md:h-3.5 md:w-3.5" />
									{/if}
								</Button>
							</div>
						{/each}
					</div>
				{/if}

				<!-- WI-FI FIELDS -->
				{#if p.kind === 'wifi'}
					<div class="divide-y divide-border-subtle overflow-hidden rounded-lg border border-border-subtle bg-surface">
						<div
							class="flex items-center justify-between gap-3 px-4 py-3.5 md:py-3"
						>
							<div class="min-w-0 flex-1">
								<div class="flex flex-wrap items-center gap-2">
									<p class="font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-text-muted md:text-[10px] md:tracking-[0.08em]">
										Red (SSID)
									</p>
									<span
										class="inline-flex items-center rounded-[4px] border border-info/35 bg-info/10 px-1.5 py-0.5 font-mono text-[11px] font-medium text-info md:text-[10px]"
									>
										{wifiSecurityLabel(p.wifiSecurity)}
									</span>
									{#if p.wifiHidden}
										<span
											class="inline-flex items-center gap-1 rounded-[4px] border border-warning/35 bg-warning-soft px-1.5 py-0.5 font-mono text-[11px] font-medium text-warning md:text-[10px]"
										>
											<HiddenIcon class="h-2.5 w-2.5" />
											Oculta
										</span>
									{/if}
								</div>
								<p class="mt-1 truncate font-mono text-[15px] tabular-nums text-text-primary select-all md:text-sm">
									{p.wifiSsid || p.title || '—'}
								</p>
							</div>
							{#if p.wifiSsid}
								<Button
									variant="ghost"
									size="sm"
									onclick={() => handleCopy(p.wifiSsid ?? '', 'other', 'wifi-ssid')}
									title="Copiar SSID"
									class="zv-copy-btn"
								>
									{#if copiedKey === 'wifi-ssid'}
										<Check class="zv-copy-pop h-5 w-5 text-secure md:h-3.5 md:w-3.5" />
									{:else}
										<Copy class="h-5 w-5 md:h-3.5 md:w-3.5" />
									{/if}
								</Button>
							{/if}
						</div>

						{#if p.wifiPassword}
							<div class="flex items-center justify-between gap-3 px-4 py-3.5 md:py-3">
								<div class="min-w-0 flex-1">
									<div class="flex items-center gap-2">
										<p class="font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-text-muted md:text-[10px] md:tracking-[0.08em]">
											Contraseña Wi-Fi
										</p>
										{#if revealed.wifiPassword}
											<span class="font-mono text-[11px] tabular-nums text-warning md:text-[10px]">Ocultar en 15s</span>
										{/if}
									</div>
									{#if revealed.wifiPassword}
										<p
											class="mt-1 break-all font-mono text-base leading-relaxed tracking-wide tabular-nums select-all md:mt-0.5 md:text-sm md:leading-normal"
										>
											{#each wifiPasswordSegments as seg, i (i)}
												<span class={charCategoryClass(seg.category)}>{seg.text}</span>
											{/each}
										</p>
									{:else}
										<p
											class="mt-1 font-mono text-base tracking-widest text-text-secondary md:mt-0.5 md:text-sm"
										>
											••••••••••••••••
										</p>
									{/if}
								</div>
								<div class="flex shrink-0 items-center gap-2 md:gap-1">
									<Button
										variant="ghost"
										size="sm"
										onclick={() => toggleReveal('wifiPassword')}
										title={revealed.wifiPassword ? 'Ocultar contraseña' : 'Mostrar contraseña'}
										class="zv-copy-btn"
									>
										{#if revealed.wifiPassword}
											<EyeOff class="h-5 w-5 md:h-3.5 md:w-3.5" />
										{:else}
											<Eye class="h-5 w-5 md:h-3.5 md:w-3.5" />
										{/if}
									</Button>
									<Button
										variant="ghost"
										size="sm"
										onclick={() => handleCopy(p.wifiPassword ?? '', 'wifi_password', 'wifiPassword')}
										title="Copiar contraseña Wi-Fi"
										class="zv-copy-btn"
									>
										{#if copiedKey === 'wifiPassword'}
											<Check class="zv-copy-pop h-5 w-5 text-secure md:h-3.5 md:w-3.5" />
										{:else}
											<Copy class="h-5 w-5 md:h-3.5 md:w-3.5" />
										{/if}
									</Button>
								</div>
							</div>
						{/if}
					</div>

					<WifiQrCard itemId={detail.id} ssid={detail.payload.wifiSsid ?? detail.payload.title} />
				{/if}

				<!-- LICENSE FIELDS -->
				{#if p.kind === 'license'}
					<div class="divide-y divide-border-subtle overflow-hidden rounded-lg border border-border-subtle bg-surface">
						{#if p.licenseKey}
							<div
								class="flex items-center justify-between gap-3 px-4 py-3.5 md:py-3"
							>
								<div class="min-w-0 flex-1">
									<div class="flex items-center gap-2">
										<p class="font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-text-muted md:text-[10px] md:tracking-[0.08em]">
											Clave de licencia
										</p>
										{#if revealed.licenseKey}
											<span class="font-mono text-[11px] tabular-nums text-warning md:text-[10px]">Ocultar en 15s</span>
										{/if}
									</div>
									{#if revealed.licenseKey}
										<p
											class="mt-1 break-all font-mono text-base tracking-wide tabular-nums text-text-primary select-all md:mt-0.5 md:text-sm"
										>
											{p.licenseKey}
										</p>
									{:else}
										<p
											class="mt-1 font-mono text-base tracking-widest text-text-secondary md:mt-0.5 md:text-sm"
										>
											••••-••••-••••-••••
										</p>
									{/if}
								</div>
								<div class="flex shrink-0 items-center gap-2 md:gap-1">
									<Button
										variant="ghost"
										size="sm"
										onclick={() => toggleReveal('licenseKey')}
										title={revealed.licenseKey ? 'Ocultar clave' : 'Mostrar clave'}
										class="zv-copy-btn"
									>
										{#if revealed.licenseKey}
											<EyeOff class="h-5 w-5 md:h-3.5 md:w-3.5" />
										{:else}
											<Eye class="h-5 w-5 md:h-3.5 md:w-3.5" />
										{/if}
									</Button>
									<Button
										variant="ghost"
										size="sm"
										onclick={() => handleCopy(p.licenseKey ?? '', 'license_key', 'licenseKey')}
										title="Copiar clave de licencia"
										class="zv-copy-btn"
									>
										{#if copiedKey === 'licenseKey'}
											<Check class="zv-copy-pop h-5 w-5 text-secure md:h-3.5 md:w-3.5" />
										{:else}
											<Copy class="h-5 w-5 md:h-3.5 md:w-3.5" />
										{/if}
									</Button>
								</div>
							</div>
						{/if}

						{#each licenseTextRows as row (row.key)}
							<div
								class="flex items-center justify-between gap-3 px-4 py-3.5 md:py-3"
							>
								<div class="min-w-0 flex-1">
									<p class="font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-text-muted md:text-[10px] md:tracking-[0.08em]">
										{row.label}
									</p>
									<p
										class="mt-1 break-words text-[15px] text-text-primary select-all md:mt-0.5 md:text-sm {row.mono
											? 'font-mono tabular-nums'
											: ''}"
									>
										{row.value}
									</p>
								</div>
								<Button
									variant="ghost"
									size="sm"
									onclick={() => handleCopy(row.value, row.kind, row.key)}
									title={`Copiar ${row.label.toLowerCase()}`}
									class="zv-copy-btn"
								>
									{#if copiedKey === row.key}
										<Check class="zv-copy-pop h-5 w-5 text-secure md:h-3.5 md:w-3.5" />
									{:else}
										<Copy class="h-5 w-5 md:h-3.5 md:w-3.5" />
									{/if}
								</Button>
							</div>
						{/each}

						{#if p.expiresAt}
							<div
								class="flex items-center justify-between gap-3 px-4 py-3.5 md:py-3"
							>
								<div class="min-w-0 flex-1">
									<p class="font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-text-muted md:text-[10px] md:tracking-[0.08em]">
										Vencimiento
									</p>
									<p class="mt-1 font-mono text-[15px] tabular-nums text-text-primary md:mt-0.5 md:text-sm">
										{formatIsoDate(p.expiresAt)}
									</p>
								</div>
								{#if expiryBadge}
									<span
										class="inline-flex shrink-0 items-center rounded-[4px] border px-1.5 py-0.5 font-mono text-[11px] font-medium tabular-nums md:text-[10px] {expiryBadge.urgency ===
										'expired'
											? 'border-danger/35 bg-danger-soft text-danger'
											: expiryBadge.urgency === 'soon'
												? 'border-warning/35 bg-warning-soft text-warning'
												: 'border-border-subtle bg-canvas text-text-secondary'}"
									>
										{expiryBadge.label}
									</span>
								{/if}
							</div>
						{/if}
					</div>
				{/if}

				<!-- SSH KEY FIELDS -->
				{#if p.kind === 'sshKey'}
					<div class="divide-y divide-border-subtle overflow-hidden rounded-lg border border-border-subtle bg-surface">
						{#if p.sshKeyType || p.sshFingerprint}
							<div
								class="flex items-center justify-between gap-3 px-4 py-3.5 md:py-3"
							>
								<div class="min-w-0 flex-1">
									<div class="flex flex-wrap items-center gap-2">
										<p class="font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-text-muted md:text-[10px] md:tracking-[0.08em]">
											Huella (Fingerprint)
										</p>
										{#if p.sshKeyType}
											<span
												class="inline-flex items-center rounded-[4px] border border-accent/35 bg-accent-soft px-1.5 py-0.5 font-mono text-[11px] font-medium text-accent md:text-[10px]"
											>
												{p.sshKeyType}
											</span>
										{/if}
									</div>
									{#if p.sshFingerprint}
										<p class="mt-1 break-all font-mono text-sm tabular-nums text-text-primary select-all md:text-xs">
											{p.sshFingerprint}
										</p>
									{/if}
								</div>
								{#if p.sshFingerprint}
									<Button
										variant="ghost"
										size="sm"
										onclick={() => handleCopy(p.sshFingerprint ?? '', 'other', 'ssh-fp')}
										title="Copiar fingerprint"
										class="zv-copy-btn"
									>
										{#if copiedKey === 'ssh-fp'}
											<Check class="zv-copy-pop h-5 w-5 text-secure md:h-3.5 md:w-3.5" />
										{:else}
											<Copy class="h-5 w-5 md:h-3.5 md:w-3.5" />
										{/if}
									</Button>
								{/if}
							</div>
						{/if}

						{#if p.sshPublicKey}
							<div class="px-4 py-3.5 md:py-3">
								<div class="mb-2 flex items-center justify-between gap-2 md:mb-1.5">
									<p class="font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-text-muted md:text-[10px] md:tracking-[0.08em]">
										Clave pública
									</p>
									<Button
										variant="ghost"
										size="sm"
										onclick={() => handleCopy(p.sshPublicKey ?? '', 'other', 'ssh-pub')}
										title="Copiar clave pública"
										class="zv-copy-btn text-xs md:h-6 md:px-2 md:text-[11px]"
									>
										{#if copiedKey === 'ssh-pub'}
											<Check class="zv-copy-pop h-4 w-4 text-secure md:h-3 md:w-3" />
										{:else}
											<Copy class="h-4 w-4 md:h-3 md:w-3" />
										{/if}
										Copiar
									</Button>
								</div>
								<pre
									class="max-h-32 overflow-y-auto whitespace-pre-wrap break-all rounded-md border border-border-subtle bg-canvas p-2.5 font-mono text-xs leading-relaxed text-text-primary select-all md:text-[11px]">{p.sshPublicKey}</pre>
							</div>
						{/if}

						{#if p.sshPrivateKey}
							<div class="px-4 py-3.5 md:py-3">
								<div class="mb-2 flex items-center justify-between gap-2 md:mb-1.5">
									<div class="flex items-center gap-2">
										<p class="font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-text-muted md:text-[10px] md:tracking-[0.08em]">
											Clave privada
										</p>
										{#if revealed.sshPrivateKey}
											<span class="font-mono text-[11px] tabular-nums text-warning md:text-[10px]">Ocultar en 15s</span>
										{/if}
									</div>
									<div class="flex shrink-0 items-center gap-2 md:gap-1">
										<Button
											variant="ghost"
											size="sm"
											onclick={() => toggleReveal('sshPrivateKey')}
											title={revealed.sshPrivateKey ? 'Ocultar clave privada' : 'Mostrar clave privada'}
											class="zv-copy-btn text-xs md:h-6 md:px-2 md:text-[11px]"
										>
											{#if revealed.sshPrivateKey}
												<EyeOff class="h-4 w-4 md:h-3 md:w-3" />
											{:else}
												<Eye class="h-4 w-4 md:h-3 md:w-3" />
											{/if}
										</Button>
										<Button
											variant="ghost"
											size="sm"
											onclick={() =>
												handleCopy(p.sshPrivateKey ?? '', 'ssh_private_key', 'sshPrivateKey')}
											title="Copiar clave privada SSH"
											class="zv-copy-btn text-xs md:h-6 md:px-2 md:text-[11px]"
										>
											{#if copiedKey === 'sshPrivateKey'}
												<Check class="zv-copy-pop h-4 w-4 text-secure md:h-3 md:w-3" />
											{:else}
												<Copy class="h-4 w-4 md:h-3 md:w-3" />
											{/if}
											Copiar
										</Button>
									</div>
								</div>
								{#if revealed.sshPrivateKey}
									<pre
										class="max-h-56 overflow-y-auto whitespace-pre-wrap break-all rounded-md border border-border-subtle bg-canvas p-2.5 font-mono text-xs leading-relaxed text-text-primary select-all md:text-[11px]">{p.sshPrivateKey}</pre>
								{:else}
									<p class="font-mono text-base tracking-widest text-text-secondary md:text-sm">
										••••••••••••••••••••••••
									</p>
								{/if}
							</div>
						{/if}

						{#if p.sshPassphrase}
							<div class="flex items-center justify-between gap-3 px-4 py-3.5 md:py-3">
								<div class="min-w-0 flex-1">
									<div class="flex items-center gap-2">
										<p class="font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-text-muted md:text-[10px] md:tracking-[0.08em]">
											Passphrase
										</p>
										{#if revealed.sshPassphrase}
											<span class="font-mono text-[11px] tabular-nums text-warning md:text-[10px]">Ocultar en 15s</span>
										{/if}
									</div>
									{#if revealed.sshPassphrase}
										<p
											class="mt-1 break-all font-mono text-base tabular-nums text-text-primary select-all md:mt-0.5 md:text-sm"
										>
											{p.sshPassphrase}
										</p>
									{:else}
										<p
											class="mt-1 font-mono text-base tracking-widest text-text-secondary md:mt-0.5 md:text-sm"
										>
											••••••••••••••••
										</p>
									{/if}
								</div>
								<div class="flex shrink-0 items-center gap-2 md:gap-1">
									<Button
										variant="ghost"
										size="sm"
										onclick={() => toggleReveal('sshPassphrase')}
										title={revealed.sshPassphrase ? 'Ocultar passphrase' : 'Mostrar passphrase'}
										class="zv-copy-btn"
									>
										{#if revealed.sshPassphrase}
											<EyeOff class="h-5 w-5 md:h-3.5 md:w-3.5" />
										{:else}
											<Eye class="h-5 w-5 md:h-3.5 md:w-3.5" />
										{/if}
									</Button>
									<Button
										variant="ghost"
										size="sm"
										onclick={() =>
											handleCopy(p.sshPassphrase ?? '', 'ssh_passphrase', 'sshPassphrase')}
										title="Copiar passphrase SSH"
										class="zv-copy-btn"
									>
										{#if copiedKey === 'sshPassphrase'}
											<Check class="zv-copy-pop h-5 w-5 text-secure md:h-3.5 md:w-3.5" />
										{:else}
											<Copy class="h-5 w-5 md:h-3.5 md:w-3.5" />
										{/if}
									</Button>
								</div>
							</div>
						{/if}
					</div>
				{/if}

				<!-- CUSTOM FIELDS -->
				{#if parsedCustomFields.length > 0}
					<div class="divide-y divide-border-subtle overflow-hidden rounded-lg border border-border-subtle bg-surface">
						<p
							class="bg-surface-elevated/60 px-4 py-2 font-mono text-[11px] font-semibold uppercase tracking-[0.08em] text-text-muted md:text-[10px] md:tracking-[0.12em]"
						>
							Campos personalizados
						</p>
						{#each parsedCustomFields as entry (entry.field.id)}
							<div
								class="flex items-center justify-between gap-3 px-4 py-3 md:py-2.5"
							>
								<div class="min-w-0 flex-1">
									<p class="font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-text-muted md:text-[10px] md:tracking-[0.08em]">
										{entry.field.label || 'Campo'}
									</p>
									{#if entry.field.hidden && !entry.isRevealed}
										<p
											class="mt-1 font-mono text-base tracking-widest text-text-secondary md:mt-0.5 md:text-sm"
										>
											••••••••••••
										</p>
									{:else}
										<p
											class="mt-1 break-all font-mono text-[15px] tabular-nums text-text-primary select-all md:mt-0.5 md:text-sm"
										>
											{entry.field.value}
										</p>
									{/if}
								</div>
								<div class="flex shrink-0 items-center gap-2 md:gap-1">
									{#if entry.field.hidden}
										<Button
											variant="ghost"
											size="sm"
											onclick={() => toggleReveal(entry.key)}
											title={entry.isRevealed ? 'Ocultar' : 'Mostrar'}
											class="zv-copy-btn"
										>
											{#if entry.isRevealed}
												<EyeOff class="h-5 w-5 md:h-3.5 md:w-3.5" />
											{:else}
												<Eye class="h-5 w-5 md:h-3.5 md:w-3.5" />
											{/if}
										</Button>
									{/if}
									<Button
										variant="ghost"
										size="sm"
										onclick={() =>
											handleCopy(
												entry.field.value,
												entry.field.hidden ? 'custom' : 'other',
												entry.key
											)}
										title="Copiar campo"
										class="zv-copy-btn"
									>
										{#if copiedKey === entry.key}
											<Check class="zv-copy-pop h-5 w-5 text-secure md:h-3.5 md:w-3.5" />
										{:else}
											<Copy class="h-5 w-5 md:h-3.5 md:w-3.5" />
										{/if}
									</Button>
								</div>
							</div>
						{/each}
					</div>
				{/if}

				<!-- NOTES -->
				{#if p.notes}
					<div class="divide-y divide-border-subtle overflow-hidden rounded-lg border border-border-subtle bg-surface">
						<div
							class="flex items-center justify-between bg-surface-elevated/60 px-4 py-2"
						>
							<p class="font-mono text-[11px] font-semibold uppercase tracking-[0.08em] text-text-muted md:text-[10px] md:tracking-[0.12em]">Notas</p>
							<Button
								variant="ghost"
								size="sm"
								onclick={() => handleCopy(p.notes, 'other', 'notes')}
								title="Copiar notas"
								class="zv-copy-btn text-xs md:h-6 md:px-2 md:text-[11px]"
							>
								{#if copiedKey === 'notes'}
									<Check class="zv-copy-pop h-4 w-4 text-secure md:h-3 md:w-3" />
								{:else}
									<Copy class="h-4 w-4 md:h-3 md:w-3" />
								{/if}
								Copiar
							</Button>
						</div>
						<pre
							class="whitespace-pre-wrap break-words px-4 py-3.5 font-mono text-sm leading-relaxed text-text-primary select-all md:py-3 md:text-xs">{p.notes}</pre>
					</div>
				{/if}

				<!-- ATTACHMENTS -->
				<AttachmentsSection
					itemId={detail.id}
					attachments={p.attachments ?? []}
					readonly={Boolean(detail.deletedAt)}
					onchanged={() => onitemchanged?.()}
				/>

				<!-- METADATA -->
				<div
					class="grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-border-subtle bg-border-subtle text-xs sm:grid-cols-3 md:text-[11px]"
				>
					<div class="bg-surface px-4 py-3">
						<p class="font-mono text-[11px] uppercase tracking-[0.06em] text-text-muted md:text-[10px] md:tracking-[0.08em]">Modificado</p>
						<p class="mt-1 font-mono tabular-nums text-text-secondary">{formatTimestamp(detail.updatedAt)}</p>
					</div>
					<div class="bg-surface px-4 py-3">
						<p class="font-mono text-[11px] uppercase tracking-[0.06em] text-text-muted md:text-[10px] md:tracking-[0.08em]">Creado</p>
						<p class="mt-1 font-mono tabular-nums text-text-secondary">{formatTimestamp(detail.createdAt)}</p>
					</div>
					{#if p.kind === 'login' && p.passwordUpdatedAt}
						<div class="col-span-2 bg-surface px-4 py-3 sm:col-span-1">
							<p class="font-mono text-[11px] uppercase tracking-[0.06em] text-text-muted md:text-[10px] md:tracking-[0.08em]">Clave actualizada</p>
							<p class="mt-1 font-mono tabular-nums text-text-secondary">{formatTimestamp(p.passwordUpdatedAt)}</p>
						</div>
					{/if}
				</div>
			</div>
		</div>
	{/if}
</main>
