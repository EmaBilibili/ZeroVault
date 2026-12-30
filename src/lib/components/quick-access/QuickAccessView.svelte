<script lang="ts">
	import { onMount, tick } from 'svelte';
	import type { UnlistenFn } from '@tauri-apps/api/event';
	import {
		AlertCircle,
		AlertTriangle,
		Check,
		CheckCircle2,
		Clock,
		Copy,
		Download,
		ExternalLink,
		Eye,
		EyeOff,
		FingerprintPattern,
		Info,
		KeyRound,
		Loader2,
		Lock,
		Search,
		Star,
		X
	} from 'lucide-svelte';
	import BrandMark from '$lib/components/ui/BrandMark.svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import SiteIconBadge from '$lib/components/ui/SiteIconBadge.svelte';
	import {
		copySecret,
		executeAutoType,
		getAutoTypeStatus,
		getItemDetail,
		getQuickUnlockStatus,
		getTotpCode,
		getVaultStatus,
		hideQuickAccess,
		installAutoTypeDeps,
		isAppError,
		isTauriRuntime,
		listItemSummaries,
		onVaultChanged,
		onVaultLocked,
		onVaultUnlocked,
		showMainWindow,
		unlockVault,
		unlockVaultWithOs
	} from '$lib/ipc/client';
	import type {
		AutoTypeStatus,
		CopySecretKind,
		QuickUnlockStatus,
		VaultItemDetail,
		VaultItemSummary,
		VaultStatus
	} from '$lib/types';
	import {
		basename,
		formatExpiryBadge,
		getErrorMessage,
		itemKindLabel,
		stripCardNumber
	} from '$lib/utils/format';
	import { filterSummaries, normalizeQuery } from '$lib/utils/search';

	type NoticeVariant = 'success' | 'warning' | 'error' | 'info';

	interface Notice {
		variant: NoticeVariant;
		message: string;
	}

	let vaultStatus = $state<VaultStatus | null>(null);
	let quickUnlockStatus = $state<QuickUnlockStatus | null>(null);
	let autoTypeStatus = $state<AutoTypeStatus | null>(null);
	let summaries = $state<VaultItemSummary[]>([]);
	let loadingState = $state(true);

	// Unlock state
	let password = $state('');
	let showPassword = $state(false);
	let unlocking = $state(false);
	let osUnlocking = $state(false);
	let unlockError = $state<string | null>(null);
	let retryRemaining = $state(0);

	// Unlocked search & navigation state
	let query = $state('');
	let selectedIndex = $state(0);
	let busy = $state(false);
	let notice = $state<Notice | null>(null);
	let autoTypeUnavailable = $state<{ item: VaultItemSummary; message: string } | null>(null);
	let installingAutoTypeDeps = $state(false);
	let copiedInstallCmd = $state(false);

	let passwordInput = $state<HTMLInputElement | null>(null);
	let searchInput = $state<HTMLInputElement | null>(null);
	let listEl = $state<HTMLUListElement | null>(null);

	let noticeTimer: ReturnType<typeof setTimeout> | null = null;
	let copiedCmdTimer: ReturnType<typeof setTimeout> | null = null;

	const isUnlocked = $derived(Boolean(vaultStatus?.unlocked));
	const isLockedOut = $derived(retryRemaining > 0);
	const canOsUnlock = $derived(
		Boolean(vaultStatus?.quickUnlockAvailable && vaultStatus?.vaultPath)
	);

	function rankItems(list: VaultItemSummary[], rawQuery: string): VaultItemSummary[] {
		const q = normalizeQuery(rawQuery);
		return [...list].sort((a, b) => {
			if (q) {
				const aTitle = a.title.toLowerCase();
				const bTitle = b.title.toLowerCase();
				const aExact = aTitle === q ? 0 : 1;
				const bExact = bTitle === q ? 0 : 1;
				if (aExact !== bExact) return aExact - bExact;

				const aPrefix = aTitle.startsWith(q) ? 0 : 1;
				const bPrefix = bTitle.startsWith(q) ? 0 : 1;
				if (aPrefix !== bPrefix) return aPrefix - bPrefix;

				const aInTitle = aTitle.includes(q) ? 0 : 1;
				const bInTitle = bTitle.includes(q) ? 0 : 1;
				if (aInTitle !== bInTitle) return aInTitle - bInTitle;
			}

			if (a.favorite !== b.favorite) return a.favorite ? -1 : 1;
			if (!q && a.updatedAt !== b.updatedAt) return b.updatedAt - a.updatedAt;
			return a.title.localeCompare(b.title, 'es');
		});
	}

	let filteredItems = $derived(
		rankItems(filterSummaries(summaries, 'all', null, null, query), query).map((item) => ({
			item,
			expiry: formatExpiryBadge(item.expiresAt, 30)
		}))
	);

	$effect(() => {
		if (filteredItems.length === 0) {
			selectedIndex = 0;
		} else if (selectedIndex >= filteredItems.length) {
			selectedIndex = filteredItems.length - 1;
		} else if (selectedIndex < 0) {
			selectedIndex = 0;
		}
	});

	$effect(() => {
		if (retryRemaining <= 0) return;
		const timer = setInterval(() => {
			retryRemaining = Math.max(0, retryRemaining - 1);
			if (retryRemaining === 0) {
				void focusActiveInput();
			}
		}, 1000);
		return () => clearInterval(timer);
	});

	function showNotice(variant: NoticeVariant, message: string, durationMs = 4000): void {
		notice = { variant, message };
		if (noticeTimer) clearTimeout(noticeTimer);
		if (durationMs > 0) {
			noticeTimer = setTimeout(() => {
				notice = null;
				noticeTimer = null;
			}, durationMs);
		}
	}

	async function focusActiveInput(): Promise<void> {
		await tick();
		if (isUnlocked) {
			searchInput?.focus();
			searchInput?.select();
		} else {
			passwordInput?.focus();
		}
	}

	function scrollSelectedIntoView(): void {
		if (!listEl) return;
		const target = listEl.querySelector<HTMLElement>(`[data-qa-idx="${selectedIndex}"]`);
		target?.scrollIntoView({ block: 'nearest' });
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

	async function refreshState(focus = false): Promise<void> {
		if (!isTauriRuntime()) {
			loadingState = false;
			return;
		}
		try {
			const [vaultRes, quickRes, autoRes] = await Promise.allSettled([
				getVaultStatus(),
				getQuickUnlockStatus(),
				getAutoTypeStatus()
			]);

			if (vaultRes.status === 'fulfilled') {
				vaultStatus = vaultRes.value;
				if (!vaultRes.value.unlocked && vaultRes.value.retryAfterSecs > 0) {
					retryRemaining = Math.ceil(vaultRes.value.retryAfterSecs);
				} else if (vaultRes.value.unlocked) {
					retryRemaining = 0;
					unlockError = null;
				}
			}
			if (quickRes.status === 'fulfilled') {
				quickUnlockStatus = quickRes.value;
			}
			if (autoRes.status === 'fulfilled') {
				autoTypeStatus = autoRes.value;
			}

			if (vaultStatus?.unlocked) {
				summaries = await listItemSummaries(false);
			} else {
				summaries = [];
			}
		} catch (err) {
			showNotice('error', getErrorMessage(err, 'No se pudo actualizar el estado de la bóveda.'));
		} finally {
			loadingState = false;
			if (focus) {
				void focusActiveInput();
			}
		}
	}

	async function handleUnlockSubmit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (unlocking || osUnlocking || isLockedOut) return;

		if (!vaultStatus?.vaultPath) {
			unlockError = 'Abre ZeroVault para crear o seleccionar una bóveda.';
			return;
		}
		if (!password) {
			unlockError = 'Introduce tu contraseña maestra.';
			passwordInput?.focus();
			return;
		}

		unlockError = null;
		unlocking = true;
		try {
			vaultStatus = await unlockVault(vaultStatus.vaultPath, password);
			password = '';
			retryRemaining = 0;
			query = '';
			selectedIndex = 0;
			notice = null;
			await refreshState(true);
		} catch (err) {
			const retry = extractRetrySecs(err);
			if (retry > 0) {
				retryRemaining = retry;
			}
			unlockError = getErrorMessage(err, 'Contraseña maestra incorrecta.');
			password = '';
			void focusActiveInput();
		} finally {
			unlocking = false;
		}
	}

	async function handleOsUnlock(): Promise<void> {
		if (osUnlocking || unlocking || !vaultStatus?.vaultPath) return;
		unlockError = null;
		osUnlocking = true;
		try {
			vaultStatus = await unlockVaultWithOs(vaultStatus.vaultPath);
			password = '';
			retryRemaining = 0;
			query = '';
			selectedIndex = 0;
			notice = null;
			await refreshState(true);
		} catch (err) {
			unlockError = getErrorMessage(
				err,
				'No se pudo usar el desbloqueo rápido del SO. Usa tu contraseña maestra.'
			);
			void focusActiveInput();
		} finally {
			osUnlocking = false;
		}
	}

	function resolvePrimarySecret(detail: VaultItemDetail): {
		value: string;
		kind: CopySecretKind;
		label: string;
	} | null {
		const p = detail.payload;
		switch (p.kind) {
			case 'login':
				return p.password ? { value: p.password, kind: 'password', label: 'Contraseña' } : null;
			case 'card':
				if (p.cardNumber) {
					return {
						value: stripCardNumber(p.cardNumber),
						kind: 'card_number',
						label: 'Número de tarjeta'
					};
				}
				if (p.pin) return { value: p.pin, kind: 'pin', label: 'PIN' };
				if (p.cvv) return { value: p.cvv, kind: 'cvv', label: 'CVV' };
				return null;
			case 'wifi':
				return p.wifiPassword
					? { value: p.wifiPassword, kind: 'wifi_password', label: 'Contraseña Wi-Fi' }
					: null;
			case 'license':
				return p.licenseKey
					? { value: p.licenseKey, kind: 'license_key', label: 'Clave de licencia' }
					: null;
			case 'sshKey':
				if (p.sshPrivateKey) {
					return {
						value: p.sshPrivateKey,
						kind: 'ssh_private_key',
						label: 'Clave privada SSH'
					};
				}
				if (p.sshPassphrase) {
					return {
						value: p.sshPassphrase,
						kind: 'ssh_passphrase',
						label: 'Passphrase SSH'
					};
				}
				return null;
			case 'note':
				return p.notes ? { value: p.notes, kind: 'other', label: 'Nota' } : null;
			case 'identity':
				if (p.email) return { value: p.email, kind: 'username', label: 'Correo' };
				if (p.documentId) return { value: p.documentId, kind: 'other', label: 'Documento' };
				if (p.phone) return { value: p.phone, kind: 'other', label: 'Teléfono' };
				if (p.fullName) return { value: p.fullName, kind: 'other', label: 'Nombre' };
				return null;
			default:
				return null;
		}
	}

	function resolveUsernameSecret(detail: VaultItemDetail): {
		value: string;
		kind: CopySecretKind;
	} | null {
		const p = detail.payload;
		switch (p.kind) {
			case 'login':
				return p.username ? { value: p.username, kind: 'username' } : null;
			case 'identity': {
				const value = p.email || p.documentId || p.fullName;
				return value ? { value, kind: 'username' } : null;
			}
			case 'card':
				return p.cardholder ? { value: p.cardholder, kind: 'username' } : null;
			case 'wifi':
				return p.wifiSsid ? { value: p.wifiSsid, kind: 'username' } : null;
			case 'license': {
				const value = p.licenseEmail || p.licensedTo;
				return value ? { value, kind: 'username' } : null;
			}
			case 'sshKey':
				return p.sshPublicKey ? { value: p.sshPublicKey, kind: 'other' } : null;
			case 'note':
				return p.title ? { value: p.title, kind: 'other' } : null;
			default:
				return null;
		}
	}

	async function copyPrimary(item: VaultItemSummary): Promise<void> {
		if (busy) return;
		busy = true;
		try {
			const detail = await getItemDetail(item.id);
			const secret = resolvePrimarySecret(detail);
			if (!secret) {
				showNotice('warning', `«${item.title}» no tiene un secreto principal para copiar.`);
				return;
			}
			await copySecret(secret.value, secret.kind);
			showNotice('success', `${secret.label} copiada.`);
			await hideQuickAccess();
		} catch (err) {
			showNotice('error', getErrorMessage(err, 'No se pudo copiar el elemento.'));
		} finally {
			busy = false;
		}
	}

	async function copyUsername(item: VaultItemSummary): Promise<void> {
		if (busy) return;
		busy = true;
		try {
			const detail = await getItemDetail(item.id);
			const secret = resolveUsernameSecret(detail);
			if (!secret) {
				showNotice('warning', `«${item.title}» no tiene usuario ni correo guardado.`);
				return;
			}
			await copySecret(secret.value, secret.kind);
			showNotice('success', 'Usuario copiado.');
			await hideQuickAccess();
		} catch (err) {
			showNotice('error', getErrorMessage(err, 'No se pudo copiar el usuario.'));
		} finally {
			busy = false;
		}
	}

	async function copyTotp(item: VaultItemSummary): Promise<void> {
		if (busy) return;
		if (!item.hasTotp) {
			showNotice('info', `«${item.title}» no tiene código 2FA configurado.`);
			return;
		}
		busy = true;
		try {
			const totp = await getTotpCode(item.id);
			await copySecret(totp.code, 'totp');
			showNotice('success', 'Código 2FA copiado.');
			await hideQuickAccess();
		} catch (err) {
			showNotice('error', getErrorMessage(err, 'No se pudo obtener el código 2FA.'));
		} finally {
			busy = false;
		}
	}

	async function runAutoType(item: VaultItemSummary): Promise<void> {
		if (busy) return;
		busy = true;
		try {
			await executeAutoType(item.id);
			autoTypeUnavailable = null;
			showNotice('success', 'Auto-Type ejecutado.');
		} catch (err) {
			if (isAppError(err) && err.code === 'AUTO_TYPE_UNAVAILABLE') {
				try {
					autoTypeStatus = await getAutoTypeStatus();
				} catch {
					// Keep previous autoTypeStatus if refresh fails.
				}
				const extra = autoTypeStatus?.warning ? ` ${autoTypeStatus.warning}` : '';
				autoTypeUnavailable = {
					item,
					message:
						err.message ||
						`Auto-Type no está disponible en esta sesión.${extra}`
				};
				notice = null;
			} else {
				showNotice('error', getErrorMessage(err, 'No se pudo ejecutar Auto-Type.'));
			}
			void focusActiveInput();
		} finally {
			busy = false;
		}
	}

	async function handleInstallAutoTypeDeps(): Promise<void> {
		if (installingAutoTypeDeps) return;
		installingAutoTypeDeps = true;
		try {
			const status = await installAutoTypeDeps();
			autoTypeStatus = status;
			if (status.available) {
				autoTypeUnavailable = null;
				showNotice('success', 'Dependencias instaladas. Auto-Type listo para usar.', 4500);
			} else if (autoTypeUnavailable) {
				autoTypeUnavailable = {
					...autoTypeUnavailable,
					message:
						status.warning ||
						'La instalación finalizó, pero Auto-Type aún no está disponible.'
				};
				showNotice(
					'warning',
					status.warning || 'Auto-Type aún no está disponible en esta sesión.',
					5000
				);
			}
			void focusActiveInput();
		} catch (err) {
			showNotice(
				'error',
				getErrorMessage(err, 'No se pudieron instalar las dependencias de Auto-Type.')
			);
		} finally {
			installingAutoTypeDeps = false;
		}
	}

	async function handleCopyInstallCommand(): Promise<void> {
		const cmd = autoTypeStatus?.installCommand;
		if (!cmd) return;
		try {
			if (navigator.clipboard?.writeText) {
				await navigator.clipboard.writeText(cmd);
				copiedInstallCmd = true;
				if (copiedCmdTimer) clearTimeout(copiedCmdTimer);
				copiedCmdTimer = setTimeout(() => {
					copiedInstallCmd = false;
					copiedCmdTimer = null;
				}, 1600);
				showNotice('success', 'Comando copiado al portapapeles.', 2500);
			} else {
				showNotice('warning', 'El portapapeles no está disponible en este entorno.');
			}
		} catch {
			showNotice('error', 'No se pudo copiar el comando al portapapeles.');
		}
	}

	async function handleHide(): Promise<void> {
		if (!isTauriRuntime()) return;
		try {
			await hideQuickAccess();
		} catch {
			// Window may already be hidden.
		}
	}

	async function handleOpenMain(): Promise<void> {
		if (!isTauriRuntime()) return;
		try {
			await showMainWindow();
		} catch (err) {
			showNotice('error', getErrorMessage(err, 'No se pudo abrir la ventana principal.'));
		}
	}

	function handleQueryInput(): void {
		selectedIndex = 0;
	}

	function handleKeydown(e: KeyboardEvent): void {
		if (e.key === 'Escape') {
			e.preventDefault();
			void handleHide();
			return;
		}

		if (!isUnlocked) return;

		const total = filteredItems.length;
		if (e.key === 'ArrowDown') {
			e.preventDefault();
			if (total > 0) {
				selectedIndex = (selectedIndex + 1) % total;
				void tick().then(scrollSelectedIntoView);
			}
			return;
		}
		if (e.key === 'ArrowUp') {
			e.preventDefault();
			if (total > 0) {
				selectedIndex = (selectedIndex - 1 + total) % total;
				void tick().then(scrollSelectedIntoView);
			}
			return;
		}

		const activeItem = filteredItems[selectedIndex]?.item;
		if (!activeItem) return;

		const mod = e.ctrlKey || e.metaKey;
		const key = e.key.toLowerCase();

		if (mod && e.shiftKey && key === 'a') {
			e.preventDefault();
			void runAutoType(activeItem);
			return;
		}
		if (mod && !e.shiftKey && key === 't') {
			e.preventDefault();
			void copyTotp(activeItem);
			return;
		}
		if (mod && e.key === 'Enter') {
			e.preventDefault();
			void copyUsername(activeItem);
			return;
		}
		if (!mod && !e.altKey && !e.shiftKey && e.key === 'Enter') {
			e.preventDefault();
			void copyPrimary(activeItem);
		}
	}

	onMount(() => {
		let disposed = false;
		const unlisteners: UnlistenFn[] = [];

		const register = async (promise: Promise<UnlistenFn>): Promise<void> => {
			try {
				const fn = await promise;
				if (disposed) fn();
				else unlisteners.push(fn);
			} catch {
				// Ignore listener errors outside Tauri runtime.
			}
		};

		const handleFocus = (): void => {
			void refreshState(true);
		};

		window.addEventListener('focus', handleFocus);

		if (isTauriRuntime()) {
			void register(
				onVaultLocked(() => {
					summaries = [];
					query = '';
					selectedIndex = 0;
					notice = null;
					autoTypeUnavailable = null;
					installingAutoTypeDeps = false;
					void refreshState(true);
				})
			);
			void register(
				onVaultUnlocked(() => {
					password = '';
					unlockError = null;
					retryRemaining = 0;
					notice = null;
					autoTypeUnavailable = null;
					installingAutoTypeDeps = false;
					void refreshState(true);
				})
			);
			void register(
				onVaultChanged(() => {
					void refreshState(false);
				})
			);
		}

		void refreshState(true);

		return () => {
			disposed = true;
			window.removeEventListener('focus', handleFocus);
			if (noticeTimer) clearTimeout(noticeTimer);
			if (copiedCmdTimer) clearTimeout(copiedCmdTimer);
			for (const fn of unlisteners) {
				fn();
			}
		};
	});
</script>

<svelte:window onkeydown={handleKeydown} />

<div
	class="flex h-screen w-screen flex-col overflow-hidden border border-border-strong bg-surface text-text-primary select-none"
>
	{#if loadingState}
		<div class="flex flex-1 flex-col items-center justify-center gap-3 px-4">
			<BrandMark size={28} />
			<div class="flex items-center gap-2 font-mono text-xs text-text-muted">
				<Loader2 class="size-3.5 animate-spin text-accent" />
				<span>Cargando acceso rápido…</span>
			</div>
		</div>
	{:else if !isUnlocked}
		<!-- LOCKED STATE -->
		<div class="flex flex-1 flex-col justify-between px-4 py-4 sm:px-5">
			<div class="flex items-center gap-3 border-b border-border-subtle pb-3">
				<div
					class="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-border-strong bg-canvas"
				>
					<BrandMark size={22} />
				</div>
				<div class="min-w-0 flex-1">
					<p class="truncate font-mono text-xs font-semibold text-text-primary">
						{vaultStatus?.hasVault ? basename(vaultStatus.vaultPath) : 'ZeroVault'}
					</p>
					<p class="truncate text-[11px] text-text-muted">
						{vaultStatus?.hasVault
							? 'Bóveda bloqueada · Acceso rápido'
							: 'No hay ninguna bóveda activa'}
					</p>
				</div>
				{#if quickUnlockStatus?.warning && canOsUnlock}
					<span
						class="shrink-0 rounded border border-warning/40 bg-warning-soft px-2 py-0.5 font-mono text-[9px] font-medium tracking-wider text-warning uppercase"
						title={quickUnlockStatus.warning}
					>
						Aviso SO
					</span>
				{/if}
			</div>

			{#if vaultStatus?.hasVault}
				<form onsubmit={handleUnlockSubmit} class="my-auto space-y-3 py-3">
					{#if canOsUnlock}
						<Button
							type="button"
							variant="secondary"
							onclick={handleOsUnlock}
							loading={osUnlocking}
							disabled={unlocking || isLockedOut}
							class="h-10 w-full border-accent/50 bg-accent-soft text-text-primary hover:bg-accent/20"
						>
							<FingerprintPattern class="size-4 text-accent" />
							<span>Desbloqueo rápido del SO</span>
						</Button>
					{/if}

					<div class="flex items-center gap-2">
						<div class="relative flex-1">
							<Lock
								class="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-text-muted"
							/>
							<input
								bind:this={passwordInput}
								type={showPassword ? 'text' : 'password'}
								bind:value={password}
								autocomplete="current-password"
								disabled={isLockedOut || unlocking || osUnlocking}
								placeholder="Contraseña maestra"
								aria-label="Contraseña maestra"
								class="h-10 w-full rounded-md border border-border-strong bg-surface-elevated pl-9 pr-9 text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent disabled:cursor-not-allowed disabled:opacity-60 {showPassword
									? 'font-mono'
									: ''}"
							/>
							<button
								type="button"
								onclick={() => (showPassword = !showPassword)}
								aria-label={showPassword ? 'Ocultar contraseña' : 'Mostrar contraseña'}
								class="absolute right-1.5 top-1/2 flex h-7 w-7 -translate-y-1/2 cursor-pointer items-center justify-center rounded-md text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary"
							>
								{#if showPassword}
									<EyeOff class="size-3.5" />
								{:else}
									<Eye class="size-3.5" />
								{/if}
							</button>
						</div>
						<Button
							type="submit"
							variant="primary"
							loading={unlocking}
							disabled={isLockedOut || !password || osUnlocking}
							class="h-10 px-4"
						>
							{#if isLockedOut}
								<span class="font-mono tabular-nums">{retryRemaining} s</span>
							{:else}
								Entrar
							{/if}
						</Button>
					</div>

					{#if isLockedOut}
						<div
							class="flex items-center gap-2 rounded-md border border-warning/40 bg-warning-soft px-3 py-2 text-xs text-warning"
							role="alert"
						>
							<Clock class="size-3.5 shrink-0" />
							<span>
								Espera de seguridad: reintenta en
								<strong class="font-mono font-semibold tabular-nums">{retryRemaining} s</strong>.
							</span>
						</div>
					{:else if unlockError}
						<div
							class="flex items-center gap-2 rounded-md border border-danger/40 bg-danger-soft px-3 py-2 text-xs text-danger"
							role="alert"
						>
							<AlertCircle class="size-3.5 shrink-0" />
							<span class="truncate">{unlockError}</span>
						</div>
					{/if}
				</form>
			{:else}
				<div
					class="my-auto flex flex-col items-center justify-center rounded-md border border-border-subtle bg-canvas/60 p-5 text-center"
				>
					<BrandMark size={28} variant="mono" class="text-text-muted" />
					<p class="mt-2.5 text-xs text-text-secondary">
						Abre la ventana principal para crear o abrir tu bóveda.
					</p>
				</div>
			{/if}
		</div>
	{:else}
		<!-- UNLOCKED STATE: industrial mechanical command palette -->
		<div class="flex shrink-0 items-center gap-2.5 border-b border-border-strong bg-canvas/50 px-3.5 py-2.5">
			<Search class="size-4 shrink-0 text-accent" />
			<input
				bind:this={searchInput}
				type="text"
				bind:value={query}
				oninput={handleQueryInput}
				placeholder="Buscar cuentas, usuarios, URLs o etiquetas…"
				aria-label="Buscar en la bóveda"
				autocomplete="off"
				spellcheck="false"
				class="min-w-0 flex-1 bg-transparent text-sm text-text-primary placeholder:text-text-muted focus:outline-none"
			/>
			{#if busy}
				<Loader2 class="size-4 shrink-0 animate-spin text-accent" />
			{:else if query}
				<button
					type="button"
					onclick={() => {
						query = '';
						selectedIndex = 0;
						searchInput?.focus();
					}}
					class="cursor-pointer rounded border border-border-subtle bg-surface px-1.5 py-0.5 font-mono text-[10px] text-text-secondary transition-colors hover:border-border-strong hover:text-text-primary"
				>
					Limpiar
				</button>
			{:else if filteredItems.length > 0}
				<span
					class="shrink-0 rounded border border-border-subtle bg-surface px-1.5 py-0.5 font-mono text-[10px] text-text-muted tabular-nums"
				>
					{filteredItems.length}
				</span>
			{/if}
		</div>

		<div class="min-h-0 flex-1 overflow-y-auto">
			{#if filteredItems.length === 0}
				<div class="flex h-full flex-col items-center justify-center px-4 py-8 text-center">
					<div
						class="flex h-10 w-10 items-center justify-center rounded-md border border-border-subtle bg-canvas text-text-muted"
					>
						<Search class="size-4" />
					</div>
					<p class="mt-2.5 text-xs font-medium text-text-secondary">
						{query.trim()
							? 'No se encontraron resultados'
							: 'Tu bóveda aún no tiene elementos'}
					</p>
					{#if query.trim()}
						<p class="mt-0.5 text-[11px] text-text-muted">
							Prueba con otro término o abre ZeroVault.
						</p>
					{/if}
				</div>
			{:else}
				<ul
					bind:this={listEl}
					role="listbox"
					aria-label="Resultados de búsqueda"
					class="divide-y divide-border-subtle"
				>
					{#each filteredItems as entry, idx (entry.item.id)}
						<li role="option" aria-selected={idx === selectedIndex} data-qa-idx={idx}>
							<button
								type="button"
								onmouseenter={() => (selectedIndex = idx)}
								onclick={() => void copyPrimary(entry.item)}
								class="flex w-full cursor-pointer items-center justify-between gap-3 border-l-2 px-3.5 py-2.5 text-left transition-colors {idx ===
								selectedIndex
									? 'border-l-accent bg-accent-soft'
									: 'border-l-transparent hover:bg-surface-hover/70'}"
							>
								<div class="flex min-w-0 items-center gap-2.5">
									<SiteIconBadge
										kind={entry.item.kind}
										title={entry.item.title}
										primaryUrl={entry.item.primaryUrl}
										size="sm"
									/>
									<div class="min-w-0">
										<div class="flex items-center gap-1.5">
											<span class="truncate text-sm font-medium text-text-primary">
												{entry.item.title}
											</span>
											{#if entry.item.favorite}
												<Star class="size-3 shrink-0 fill-accent text-accent" />
											{/if}
										</div>
										<p class="truncate text-[11px] text-text-muted">
											{entry.item.subtitle || itemKindLabel(entry.item.kind)}
										</p>
									</div>
								</div>

								<div class="flex shrink-0 items-center gap-1.5">
									{#if entry.item.hasTotp}
										<span
											class="inline-flex items-center gap-1 rounded border border-secure/40 bg-secure-soft px-1.5 py-0.5 font-mono text-[9px] font-semibold tracking-wider text-secure uppercase"
										>
											<KeyRound class="size-2.5" />
											2FA
										</span>
									{/if}
									{#if entry.expiry && entry.expiry.urgency !== 'ok'}
										<span
											class="inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[9px] font-medium tabular-nums {entry.expiry
												.urgency === 'expired'
												? 'border-danger/40 bg-danger-soft text-danger'
												: 'border-warning/40 bg-warning-soft text-warning'}"
										>
											{entry.expiry.label}
										</span>
									{/if}
								</div>
							</button>
						</li>
					{/each}
				</ul>
			{/if}
		</div>
	{/if}

	<!-- Auto-Type unavailable compact action strip -->
	{#if isUnlocked && autoTypeUnavailable}
		<div
			role="alert"
			class="shrink-0 space-y-2 border-t border-warning/40 bg-warning-soft px-3.5 py-2.5 text-[11px] text-text-primary"
		>
			<div class="flex items-start justify-between gap-2">
				<div class="flex min-w-0 flex-1 items-start gap-2 text-warning">
					<AlertTriangle class="mt-0.5 size-3.5 shrink-0" />
					<div class="min-w-0 flex-1">
						<p class="leading-snug">{autoTypeUnavailable.message}</p>
						{#if autoTypeStatus?.installCommand}
							<p
								class="mt-1 truncate rounded border border-border-subtle bg-canvas px-2 py-1 font-mono text-[10px] text-text-secondary select-all"
								title={autoTypeStatus.installCommand}
							>
								{autoTypeStatus.installCommand}
							</p>
						{/if}
					</div>
				</div>
				<button
					type="button"
					onclick={() => (autoTypeUnavailable = null)}
					aria-label="Cerrar aviso de Auto-Type"
					class="flex size-5 shrink-0 cursor-pointer items-center justify-center rounded text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary"
				>
					<X class="size-3" />
				</button>
			</div>

			<div class="flex flex-wrap items-center gap-1.5">
				{#if autoTypeStatus?.canAutoInstall}
					<Button
						variant="secondary"
						size="sm"
						loading={installingAutoTypeDeps}
						disabled={busy}
						onclick={() => void handleInstallAutoTypeDeps()}
						class="h-7 border-warning/40 bg-surface-elevated px-2.5 text-[11px] text-text-primary hover:bg-surface-hover"
					>
						{#if !installingAutoTypeDeps}
							<Download class="size-3 text-warning" />
						{/if}
						Instalar dependencias
					</Button>
				{/if}
				{#if autoTypeStatus?.installCommand}
					<Button
						variant="ghost"
						size="sm"
						onclick={() => void handleCopyInstallCommand()}
						class="h-7 border border-border-subtle bg-canvas px-2 text-[11px] text-text-secondary hover:bg-surface-hover hover:text-text-primary"
					>
						{#if copiedInstallCmd}
							<Check class="size-3 text-secure" />
							Copiado
						{:else}
							<Copy class="size-3" />
							Copiar comando
						{/if}
					</Button>
				{/if}
				<Button
					variant="ghost"
					size="sm"
					disabled={busy || installingAutoTypeDeps}
					onclick={() => {
						if (autoTypeUnavailable) {
							void copyPrimary(autoTypeUnavailable.item);
						}
					}}
					class="h-7 border border-border-subtle bg-canvas px-2 text-[11px] text-text-secondary hover:bg-surface-hover hover:text-text-primary"
				>
					<Copy class="size-3" />
					Copiar contraseña
				</Button>
			</div>
		</div>
	{/if}

	<!-- Inline status feedback bar -->
	{#if notice}
		<div
			class="flex shrink-0 items-center gap-2 border-t px-3.5 py-1.5 text-[11px] {notice.variant ===
			'success'
				? 'border-secure/40 bg-secure-soft text-secure'
				: notice.variant === 'warning'
					? 'border-warning/40 bg-warning-soft text-warning'
					: notice.variant === 'error'
						? 'border-danger/40 bg-danger-soft text-danger'
						: 'border-border-subtle bg-surface-elevated text-info'}"
			role="status"
			aria-live="polite"
		>
			{#if notice.variant === 'success'}
				<CheckCircle2 class="size-3.5 shrink-0" />
			{:else if notice.variant === 'warning'}
				<AlertTriangle class="size-3.5 shrink-0" />
			{:else if notice.variant === 'error'}
				<AlertCircle class="size-3.5 shrink-0" />
			{:else}
				<Info class="size-3.5 shrink-0" />
			{/if}
			<span class="truncate">{notice.message}</span>
		</div>
	{/if}

	<!-- Mechanical keycap footer -->
	<footer
		class="flex shrink-0 items-center justify-between gap-2 border-t border-border-subtle bg-canvas px-3.5 py-2 text-[11px] text-text-muted"
	>
		<div class="flex min-w-0 items-center gap-2 overflow-hidden font-mono text-[10px]">
			{#if isUnlocked}
				<span class="inline-flex shrink-0 items-center gap-1">
					<kbd
						class="rounded border border-border-strong bg-surface px-1 py-0.5 text-[9px] text-text-secondary"
					>
						↵
					</kbd>
					<span>Copiar</span>
				</span>
				<span class="hidden shrink-0 items-center gap-1 sm:inline-flex">
					<kbd
						class="rounded border border-border-strong bg-surface px-1 py-0.5 text-[9px] text-text-secondary"
					>
						Ctrl+↵
					</kbd>
					<span>Usuario</span>
				</span>
				<span class="hidden shrink-0 items-center gap-1 sm:inline-flex">
					<kbd
						class="rounded border border-border-strong bg-surface px-1 py-0.5 text-[9px] text-text-secondary"
					>
						Ctrl+T
					</kbd>
					<span>2FA</span>
				</span>
				<span class="hidden shrink-0 items-center gap-1 md:inline-flex">
					<kbd
						class="rounded border border-border-strong bg-surface px-1 py-0.5 text-[9px] text-text-secondary"
					>
						Ctrl+Shift+A
					</kbd>
					<span>Auto</span>
				</span>
				<span class="inline-flex shrink-0 items-center gap-1">
					<kbd
						class="rounded border border-border-strong bg-surface px-1 py-0.5 text-[9px] text-text-secondary"
					>
						Esc
					</kbd>
				</span>
			{:else}
				<span class="inline-flex shrink-0 items-center gap-1">
					<kbd
						class="rounded border border-border-strong bg-surface px-1 py-0.5 text-[9px] text-text-secondary"
					>
						↵
					</kbd>
					<span>Desbloquear</span>
				</span>
				<span class="inline-flex shrink-0 items-center gap-1">
					<kbd
						class="rounded border border-border-strong bg-surface px-1 py-0.5 text-[9px] text-text-secondary"
					>
						Esc
					</kbd>
					<span>Cerrar</span>
				</span>
			{/if}
		</div>
		<button
			type="button"
			onclick={handleOpenMain}
			class="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded-md border border-transparent px-2 py-1 text-[11px] font-medium text-text-secondary transition-colors hover:border-border-subtle hover:bg-surface-hover hover:text-text-primary"
		>
			<ExternalLink class="size-3" />
			<span>Abrir ZeroVault</span>
		</button>
	</footer>
</div>
