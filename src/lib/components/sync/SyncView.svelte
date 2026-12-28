<script lang="ts">
	import { onDestroy, onMount, tick } from 'svelte';
	import { open as openDialog } from '@tauri-apps/plugin-dialog';
	import type { UnlistenFn } from '@tauri-apps/api/event';
	import {
		Check,
		CheckCircle2,
		ChevronDown,
		Clock,
		Cloud,
		Copy,
		Eye,
		EyeOff,
		Fingerprint,
		Folder,
		FolderOpen,
		FolderSync,
		GitCompareArrows,
		Laptop,
		Link2,
		Lock,
		Network,
		Power,
		QrCode,
		RefreshCw,
		Save,
		Server,
		ShieldAlert,
		ShieldCheck,
		Trash2,
		TriangleAlert,
		Wifi
	} from 'lucide-svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import ConflictModal from '$lib/components/sync/ConflictModal.svelte';
	import QrPairingScanner from '$lib/components/sync/QrPairingScanner.svelte';
	import {
		createPairingQr,
		getLanFirewallStatus,
		getSyncFolderConfig,
		getSyncServerStatus,
		isAppError,
		listSyncConflicts,
		listSyncPeers,
		onSyncUpdated,
		openLanFirewallPort,
		pairWithPeer,
		removeSyncPeer,
		startSyncServer,
		stopSyncServer,
		syncAllPeers,
		syncWithFolder,
		syncWithPeer,
		syncWithWebdav,
		updateSettings,
		updateSyncFolderConfig
	} from '$lib/ipc/client';
	import { settingsState } from '$lib/state/settings.svelte';
	import { toastState } from '$lib/state/toast.svelte';
	import type {
		LanFirewallStatus,
		PairingInfo,
		SyncConflictDetail,
		SyncFolderConfig,
		SyncPeerInfo,
		SyncServerStatus,
		SyncSummary
	} from '$lib/types';
	import { formatCountdown, formatTimestamp } from '$lib/utils/format';

	let { onsynced }: { onsynced?: () => void } = $props();

	type SyncTab = 'network' | 'storage' | 'conflicts';

	const isMobile =
		typeof navigator !== 'undefined' && /Android|iPhone|iPad/i.test(navigator.userAgent);

	let activeTab = $state<SyncTab>('network');
	let showMobileAdvancedStorage = $state(false);
	let togglingAutoStart = $state(false);

	// Global data
	let loading = $state(true);
	let serverStatus = $state<SyncServerStatus>({
		running: false,
		bindAddress: '0.0.0.0:8443',
		addresses: [],
		fingerprint: null,
		port: 8443
	});
	let peers = $state<SyncPeerInfo[]>([]);
	let outboundPeers = $derived(peers.filter((peer) => peer.canInitiateSync));
	let conflicts = $state<SyncConflictDetail[]>([]);

	// Server & network state
	let portInput = $state('8443');
	let serverBusy = $state(false);
	let networkError = $state<string | null>(null);
	let copiedKey = $state<string | null>(null);
	let copiedTimer: ReturnType<typeof setTimeout> | null = null;
	let firewallStatus = $state<LanFirewallStatus | null>(null);
	let openingFirewall = $state(false);
	let firewallPort = $derived(firewallStatus?.port || serverStatus.port);
	let firewallManualCommand = $derived(
		firewallStatus?.suggestedCommand ||
			(firewallStatus?.activeFirewall === 'firewalld'
				? `sudo firewall-cmd --add-port=${firewallPort}/tcp --permanent && sudo firewall-cmd --reload`
				: `sudo ufw allow ${firewallPort}/tcp`)
	);

	// Pairing QR state
	let pairing = $state<PairingInfo | null>(null);
	let creatingPairing = $state(false);
	let pairingSecondsLeft = $state(0);
	let pairingTimer: ReturnType<typeof setInterval> | null = null;

	let pairingDataUrl = $derived(
		pairing?.qrSvg ? `data:image/svg+xml;utf8,${encodeURIComponent(pairing.qrSvg)}` : null
	);

	// Connect to peer state
	let pairingUriInput = $state('');
	let pairingAliasInput = $state('');
	let pairingBusy = $state(false);
	let pairError = $state<string | null>(null);
	let pairSuccessMsg = $state<string | null>(null);
	let qrScanner = $state<QrPairingScanner | null>(null);
	let pairSubmitWrap = $state<HTMLDivElement | null>(null);

	// Peers sync/remove state
	let syncingPeerId = $state<string | null>(null);
	let syncingAll = $state(false);
	let confirmingRemoveId = $state<string | null>(null);
	let removingPeerId = $state<string | null>(null);

	// Folder & WebDAV state
	let folderEnabled = $state(false);
	let folderPath = $state('');
	let webdavUrl = $state('');
	let webdavUsername = $state('');
	let webdavPassword = $state('');
	let showWebdavPassword = $state(false);
	let savingFolderConfig = $state(false);
	let syncingFolder = $state(false);
	let syncingWebdav = $state(false);
	let storageError = $state<string | null>(null);

	// Conflicts modal state
	let activeConflict = $state<SyncConflictDetail | null>(null);
	let conflictModalOpen = $state(false);

	let unlistenSync: UnlistenFn | null = null;
	let destroyed = false;

	let webdavIsInsecureHttp = $derived(
		webdavUrl.trim().toLowerCase().startsWith('http://')
	);

	function isTailscaleIp(address: string): boolean {
		const cleaned = address.replace(/^https?:\/\//i, '').split(':')[0] ?? '';
		return /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(cleaned);
	}

	function formatFingerprintSnippet(fp: string): string {
		if (fp.length <= 24) return fp;
		return `${fp.slice(0, 18)}…${fp.slice(-6)}`;
	}

	function formatPeerIdSnippet(peerId: string): string {
		if (peerId.length <= 18) return peerId;
		return `${peerId.slice(0, 12)}…${peerId.slice(-4)}`;
	}

	function summarizeSync(summary: SyncSummary): string {
		const parts = [`${summary.pulled} recibidos`, `${summary.pushed} enviados`];
		if (summary.conflictsDetected > 0) {
			parts.push(
				`${summary.conflictsDetected} ${summary.conflictsDetected === 1 ? 'conflicto' : 'conflictos'}`
			);
		}
		return `Sincronización completa: ${parts.join(', ')}.`;
	}

	function stopPairingCountdown(): void {
		if (pairingTimer !== null) {
			clearInterval(pairingTimer);
			pairingTimer = null;
		}
	}

	function startPairingCountdown(expiresAtUnix: number): void {
		stopPairingCountdown();
		const update = () => {
			const nowSec = Math.floor(Date.now() / 1000);
			const remaining = Math.max(0, expiresAtUnix - nowSec);
			pairingSecondsLeft = remaining;
			if (remaining === 0) {
				stopPairingCountdown();
			}
		};
		update();
		pairingTimer = setInterval(update, 1000);
	}

	async function copyPublicText(text: string, key: string, label: string): Promise<void> {
		try {
			if (navigator.clipboard?.writeText) {
				await navigator.clipboard.writeText(text);
			} else {
				const textarea = document.createElement('textarea');
				textarea.value = text;
				textarea.setAttribute('readonly', '');
				textarea.style.position = 'fixed';
				textarea.style.opacity = '0';
				document.body.appendChild(textarea);
				textarea.select();
				const ok = document.execCommand('copy');
				document.body.removeChild(textarea);
				if (!ok) throw new Error('copy failed');
			}
			copiedKey = key;
			if (copiedTimer !== null) clearTimeout(copiedTimer);
			copiedTimer = setTimeout(() => {
				copiedKey = null;
				copiedTimer = null;
			}, 2000);
			toastState.push(label, 'success');
		} catch {
			toastState.push('No se pudo copiar al portapapeles', 'error');
		}
	}

	function applyFolderConfig(cfg: SyncFolderConfig): void {
		folderEnabled = cfg.enabled;
		folderPath = cfg.folderPath ?? '';
		webdavUrl = cfg.webdavUrl ?? '';
		webdavUsername = cfg.webdavUsername ?? '';
	}

	async function refreshFirewallStatus(port: number): Promise<void> {
		try {
			firewallStatus = await getLanFirewallStatus(port);
		} catch {
			firewallStatus = null;
		}
	}

	async function handleOpenFirewallPort(): Promise<void> {
		networkError = null;
		openingFirewall = true;
		const port = serverStatus.port || firewallStatus?.port || 8443;
		try {
			const msg = await openLanFirewallPort(port);
			toastState.push(msg?.trim() || `Puerto ${port}/tcp abierto en el firewall.`, 'success');
			await refreshFirewallStatus(port);
		} catch (err) {
			const message = isAppError(err)
				? err.message
				: err instanceof Error && err.message
					? err.message
					: `No se pudo abrir el puerto ${port}/tcp en el firewall.`;
			toastState.push(message, 'error');
			networkError = message;
		} finally {
			openingFirewall = false;
		}
	}

	async function refreshAll(silent = false): Promise<void> {
		if (!silent) loading = true;
		const [statusRes, peersRes, conflictsRes, folderRes] = await Promise.allSettled([
			getSyncServerStatus(),
			listSyncPeers(),
			listSyncConflicts(),
			getSyncFolderConfig()
		]);
		if (statusRes.status === 'fulfilled') {
			serverStatus = statusRes.value;
			if (!silent) {
				const preferredPort = statusRes.value.port || settingsState.current.syncPort || 8443;
				portInput = String(preferredPort);
			}
		}
		if (peersRes.status === 'fulfilled') peers = peersRes.value;
		if (conflictsRes.status === 'fulfilled') conflicts = conflictsRes.value;
		if (folderRes.status === 'fulfilled' && !silent) {
			applyFolderConfig(folderRes.value);
		}
		loading = false;
		if (!isMobile) {
			void refreshFirewallStatus(serverStatus.port);
		}
	}

	async function handleToggleAutoStartServer(): Promise<void> {
		if (togglingAutoStart) return;
		const next = !(settingsState.current.autoStartSyncServer ?? true);
		togglingAutoStart = true;
		networkError = null;
		try {
			const updated = await updateSettings({ autoStartSyncServer: next });
			settingsState.apply(updated);
			toastState.push(
				updated.autoStartSyncServer
					? 'Inicio automático del servidor LAN activado'
					: 'Inicio automático del servidor LAN desactivado',
				'info'
			);
		} catch (err) {
			networkError = isAppError(err)
				? err.message
				: 'No se pudo actualizar el inicio automático del servidor.';
		} finally {
			togglingAutoStart = false;
		}
	}

	async function refreshPeersAndConflicts(): Promise<void> {
		const [peersRes, conflictsRes] = await Promise.allSettled([
			listSyncPeers(),
			listSyncConflicts()
		]);
		if (peersRes.status === 'fulfilled') peers = peersRes.value;
		if (conflictsRes.status === 'fulfilled') conflicts = conflictsRes.value;
	}

	async function handleToggleServer(): Promise<void> {
		networkError = null;
		serverBusy = true;
		try {
			if (serverStatus.running) {
				const next = await stopSyncServer();
				serverStatus = next;
				pairing = null;
				stopPairingCountdown();
				toastState.push('Servidor de sincronización detenido', 'info');
			} else {
				const parsed = Number.parseInt(portInput, 10);
				if (!Number.isInteger(parsed) || parsed < 1024 || parsed > 65535) {
					networkError = 'Indica un puerto válido entre 1024 y 65535.';
					return;
				}
				const next = await startSyncServer(parsed);
				serverStatus = next;
				portInput = String(next.port);
				try {
					const updatedSettings = await updateSettings({ syncPort: next.port });
					settingsState.apply(updatedSettings);
				} catch {
					// Non-blocking preference persistence
				}
				void refreshFirewallStatus(next.port);
				toastState.push(`Servidor HTTPS activo en el puerto ${next.port}`, 'success');
			}
		} catch (err) {
			networkError = isAppError(err)
				? err.message
				: 'No se pudo cambiar el estado del servidor de sincronización.';
		} finally {
			serverBusy = false;
		}
	}

	async function handleCreatePairing(): Promise<void> {
		networkError = null;
		creatingPairing = true;
		try {
			const info = await createPairingQr();
			pairing = info;
			startPairingCountdown(info.expiresAt);
			if (!serverStatus.running) {
				try {
					serverStatus = await getSyncServerStatus();
					void refreshFirewallStatus(serverStatus.port);
				} catch {
					// Ignore transient status refresh failure
				}
			}
			toastState.push('Código de emparejamiento generado', 'success');
		} catch (err) {
			networkError = isAppError(err)
				? err.message
				: 'No se pudo generar el código QR de emparejamiento.';
		} finally {
			creatingPairing = false;
		}
	}

	function formatSyncError(err: unknown, fallback: string): string {
		const raw = isAppError(err)
			? err.message
			: err instanceof Error && err.message
				? err.message
				: fallback;
		const lower = raw.toLowerCase();
		if (
			lower.includes('authorization token') ||
			lower.includes('401') ||
			lower.includes('unauthorized')
		) {
			return 'Este dispositivo fue desconectado desde tu PC. Elimínalo de esta lista y vuelve a escanear el QR para emparejarlo de nuevo.';
		}
		return raw;
	}

	async function handleQrDecoded(payload: string): Promise<void> {
		pairingUriInput = payload;
		pairError = null;
		pairSuccessMsg = 'QR leído correctamente';
		await tick();
		pairSubmitWrap?.querySelector('button')?.focus();
	}

	function handleQrScanError(): void {
		pairSuccessMsg = null;
		pairError = null;
	}

	async function handlePairWithPeer(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		qrScanner?.stop();
		pairError = null;
		const raw = pairingUriInput.trim();
		if (!raw) {
			pairError = 'Pega el enlace zerovault-pair:// o el JSON de emparejamiento.';
			return;
		}
		pairingBusy = true;
		try {
			const peer = await pairWithPeer(raw, pairingAliasInput.trim() || null);
			pairingUriInput = '';
			pairingAliasInput = '';
			pairSuccessMsg = null;
			await refreshPeersAndConflicts();
			toastState.push(`Emparejado con ${peer.name || peer.address}`, 'success');
		} catch (err) {
			pairError = isAppError(err)
				? err.message
				: 'No se pudo completar el emparejamiento con el equipo.';
		} finally {
			pairingBusy = false;
		}
	}

	async function handleSyncPeer(peer: SyncPeerInfo): Promise<void> {
		networkError = null;
		syncingPeerId = peer.peerId;
		try {
			const summary = await syncWithPeer(peer.peerId);
			await refreshPeersAndConflicts();
			toastState.push(
				summarizeSync(summary),
				summary.conflictsDetected > 0 ? 'warning' : 'success'
			);
			onsynced?.();
		} catch (err) {
			networkError = formatSyncError(err, `No se pudo sincronizar con ${peer.name}.`);
		} finally {
			syncingPeerId = null;
		}
	}

	async function handleSyncAll(): Promise<void> {
		if (outboundPeers.length === 0) return;
		networkError = null;
		syncingAll = true;
		try {
			const summary = await syncAllPeers();
			await refreshPeersAndConflicts();
			toastState.push(
				summarizeSync(summary),
				summary.conflictsDetected > 0 ? 'warning' : 'success'
			);
			onsynced?.();
		} catch (err) {
			networkError = formatSyncError(err, 'No se pudieron sincronizar todos los equipos.');
		} finally {
			syncingAll = false;
		}
	}

	async function handleRemovePeer(peer: SyncPeerInfo): Promise<void> {
		if (confirmingRemoveId !== peer.peerId) {
			confirmingRemoveId = peer.peerId;
			return;
		}
		removingPeerId = peer.peerId;
		networkError = null;
		try {
			await removeSyncPeer(peer.peerId);
			confirmingRemoveId = null;
			await refreshPeersAndConflicts();
			toastState.push(`Equipo ${peer.name} eliminado`, 'info');
		} catch (err) {
			networkError = isAppError(err)
				? err.message
				: `No se pudo eliminar ${peer.name}.`;
		} finally {
			removingPeerId = null;
		}
	}

	async function handlePickFolder(): Promise<void> {
		storageError = null;
		try {
			const selected = await openDialog({
				directory: true,
				multiple: false,
				title: 'Seleccionar carpeta de sincronización'
			});
			if (selected && typeof selected === 'string') {
				folderPath = selected;
				folderEnabled = true;
			}
		} catch (err) {
			storageError = isAppError(err)
				? err.message
				: 'No se pudo abrir el selector de carpetas.';
		}
	}

	function buildFolderConfig(): SyncFolderConfig {
		return {
			enabled: folderEnabled,
			folderPath: folderPath.trim() || null,
			webdavUrl: webdavUrl.trim() || null,
			webdavUsername: webdavUsername.trim() || null
		};
	}

	async function handleSaveFolderConfig(): Promise<void> {
		storageError = null;
		savingFolderConfig = true;
		try {
			const saved = await updateSyncFolderConfig(
				buildFolderConfig(),
				webdavPassword.trim() || null
			);
			applyFolderConfig(saved);
			toastState.push('Configuración de carpeta y WebDAV guardada', 'success');
		} catch (err) {
			storageError = isAppError(err)
				? err.message
				: 'No se pudo guardar la configuración.';
		} finally {
			savingFolderConfig = false;
		}
	}

	async function handleSyncFolder(): Promise<void> {
		storageError = null;
		if (!folderPath.trim()) {
			storageError = 'Selecciona primero una carpeta compartida.';
			return;
		}
		syncingFolder = true;
		try {
			await updateSyncFolderConfig(
				{ ...buildFolderConfig(), enabled: true },
				webdavPassword.trim() || null
			);
			folderEnabled = true;
			const summary = await syncWithFolder();
			await refreshPeersAndConflicts();
			toastState.push(
				summarizeSync(summary),
				summary.conflictsDetected > 0 ? 'warning' : 'success'
			);
			onsynced?.();
		} catch (err) {
			storageError = isAppError(err)
				? err.message
				: 'No se pudo sincronizar con la carpeta compartida.';
		} finally {
			syncingFolder = false;
		}
	}

	async function handleSyncWebdav(): Promise<void> {
		storageError = null;
		if (!webdavUrl.trim()) {
			storageError = 'Introduce la URL HTTPS del servidor WebDAV.';
			return;
		}
		syncingWebdav = true;
		try {
			await updateSyncFolderConfig(
				buildFolderConfig(),
				webdavPassword.trim() || null
			);
			const summary = await syncWithWebdav(webdavPassword.trim() || null);
			await refreshPeersAndConflicts();
			toastState.push(
				summarizeSync(summary),
				summary.conflictsDetected > 0 ? 'warning' : 'success'
			);
			onsynced?.();
		} catch (err) {
			storageError = isAppError(err)
				? err.message
				: 'No se pudo sincronizar con WebDAV.';
		} finally {
			syncingWebdav = false;
		}
	}

	function openConflict(conflict: SyncConflictDetail): void {
		activeConflict = conflict;
		conflictModalOpen = true;
	}

	function closeConflictModal(): void {
		conflictModalOpen = false;
		activeConflict = null;
	}

	async function handleConflictResolved(): Promise<void> {
		await refreshPeersAndConflicts();
		onsynced?.();
	}

	$effect(() => {
		if (conflicts.length === 0 && activeTab === 'conflicts') {
			activeTab = 'network';
		}
	});

	onMount(() => {
		void refreshAll();
		void onSyncUpdated(() => {
			if (destroyed) return;
			void refreshAll(true);
			onsynced?.();
		})
			.then((fn) => {
				if (destroyed) {
					fn();
					return;
				}
				unlistenSync = fn;
			})
			.catch(() => {
				// Ignore event subscription errors in non-Tauri previews
			});
	});

	onDestroy(() => {
		destroyed = true;
		stopPairingCountdown();
		if (copiedTimer !== null) clearTimeout(copiedTimer);
		if (unlistenSync) unlistenSync();
		webdavPassword = '';
	});
</script>

<div class="flex h-full flex-col overflow-y-auto bg-canvas p-4 sm:p-6">
	<div class="mx-auto w-full max-w-4xl space-y-5 sm:space-y-6">
		<!-- Header -->
		<div class="flex flex-wrap items-center justify-between gap-4">
			<div>
				<h1 class="text-xl font-semibold text-text-primary">Sincronización directa</h1>
				<p class="mt-1 text-sm text-text-secondary">
					{isMobile
						? 'Empareja tu móvil con tu PC por red local o Tailscale para sincronizar tu bóveda cifrada de extremo a extremo.'
						: 'Mantén tu bóveda sincronizada de extremo a extremo por red local, Tailscale, carpeta compartida o WebDAV.'}
				</p>
			</div>
			<Button variant="secondary" size="sm" loading={loading} onclick={() => refreshAll()}>
				{#if !loading}
					<RefreshCw class="size-3.5" />
				{/if}
				Actualizar
			</Button>
		</div>

		<!-- Tabs -->
		{#if !isMobile || conflicts.length > 0}
			<div
				class="flex flex-wrap gap-1 rounded-lg border border-border-subtle bg-surface p-1"
				role="tablist"
				aria-label="Modos de sincronización"
			>
				<button
					type="button"
					role="tab"
					aria-selected={activeTab === 'network'}
					onclick={() => (activeTab = 'network')}
					class="inline-flex cursor-pointer items-center gap-2 rounded-md border px-3 py-2 text-xs font-medium transition-colors {activeTab === 'network'
						? 'border-border-strong bg-surface-elevated text-text-primary'
						: 'border-transparent text-text-secondary hover:bg-surface-hover hover:text-text-primary'}"
				>
					<Network class="size-3.5 {activeTab === 'network' ? 'text-accent' : 'text-text-muted'}" />
					Red local / Tailscale
				</button>

				{#if !isMobile}
					<button
						type="button"
						role="tab"
						aria-selected={activeTab === 'storage'}
						onclick={() => (activeTab = 'storage')}
						class="inline-flex cursor-pointer items-center gap-2 rounded-md border px-3 py-2 text-xs font-medium transition-colors {activeTab === 'storage'
							? 'border-border-strong bg-surface-elevated text-text-primary'
							: 'border-transparent text-text-secondary hover:bg-surface-hover hover:text-text-primary'}"
					>
						<FolderSync class="size-3.5 {activeTab === 'storage' ? 'text-info' : 'text-text-muted'}" />
						Carpeta / WebDAV
					</button>
				{/if}

				{#if conflicts.length > 0}
					<button
						type="button"
						role="tab"
						aria-selected={activeTab === 'conflicts'}
						onclick={() => (activeTab = 'conflicts')}
						class="inline-flex cursor-pointer items-center gap-2 rounded-md border px-3 py-2 text-xs font-medium transition-colors {activeTab === 'conflicts'
							? 'border-border-strong bg-surface-elevated text-text-primary'
							: 'border-transparent text-text-secondary hover:bg-surface-hover hover:text-text-primary'}"
					>
						<GitCompareArrows
							class="size-3.5 {activeTab === 'conflicts' ? 'text-warning' : 'text-text-muted'}"
						/>
						Conflictos
						<span class="rounded-md border border-warning/40 bg-warning-soft px-1.5 py-0.5 font-mono text-[10px] font-semibold leading-none tabular-nums text-warning">
							{conflicts.length}
						</span>
					</button>
				{/if}
			</div>
		{/if}

		<!-- Tab 1: Red local / Tailscale -->
		{#if activeTab === 'network'}
			<div class="space-y-5">
				{#if networkError}
					<p class="flex items-start gap-2 rounded-lg border border-danger/40 bg-danger-soft px-3.5 py-2.5 text-xs text-danger">
						<TriangleAlert class="mt-0.5 size-3.5 shrink-0" />
						<span>{networkError}</span>
					</p>
				{/if}

				<!-- Embedded HTTPS Server Card (PC only) -->
				{#if !isMobile}
					<section class="space-y-4 rounded-lg border border-border-subtle bg-surface p-4 sm:p-5">
					<div class="flex flex-wrap items-center justify-between gap-3">
						<div class="flex min-w-0 items-center gap-3">
							<div
								class="flex size-9 shrink-0 items-center justify-center rounded-md border {serverStatus.running
									? 'border-secure/30 bg-secure-soft text-secure'
									: 'border-border-subtle bg-surface-elevated text-text-muted'}"
							>
								<Server class="size-4" />
							</div>
							<div class="min-w-0">
								<div class="flex flex-wrap items-center gap-2">
									<h2 class="text-sm font-semibold text-text-primary">
										Servidor HTTPS integrado
									</h2>
									<span
										class="inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-[10px] font-medium {serverStatus.running
											? 'border-secure/30 bg-secure-soft text-secure'
											: 'border-border-subtle bg-canvas text-text-secondary'}"
									>
										<span
											class="size-1.5 rounded-[1px] {serverStatus.running
												? 'bg-secure'
												: 'bg-text-muted'}"
										></span>
										{serverStatus.running ? 'En línea' : 'Detenido'}
									</span>
								</div>
								<p class="mt-0.5 text-xs text-text-secondary">
									Cifrado TLS mutuo verificado por huella BLAKE3 sin nube intermedia.
								</p>
							</div>
						</div>

						<div class="flex flex-wrap items-center gap-2">
							<label for="sync-port" class="text-xs text-text-secondary">Puerto</label>
							<input
								id="sync-port"
								type="number"
								min="1024"
								max="65535"
								bind:value={portInput}
								disabled={serverStatus.running || serverBusy}
								class="w-24 rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5 font-mono text-xs tabular-nums text-text-primary focus:border-accent focus:outline-none disabled:opacity-50"
							/>
							<Button
								variant={serverStatus.running ? 'danger' : 'primary'}
								size="sm"
								loading={serverBusy}
								onclick={handleToggleServer}
							>
								{#if !serverBusy}
									<Power class="size-3.5" />
								{/if}
								{serverStatus.running ? 'Detener servidor' : 'Iniciar servidor'}
							</Button>
						</div>
					</div>

					<!-- Auto-start LAN server toggle (PC) -->
					<div class="flex items-start justify-between gap-4 rounded-lg border border-border-subtle bg-canvas/80 px-3.5 py-3">
						<div class="min-w-0 space-y-0.5">
							<span class="block text-xs font-medium text-text-primary">
								Iniciar automáticamente al desbloquear
							</span>
							<p class="text-[11px] leading-relaxed text-text-secondary">
								Al cerrar la ventana, ZeroVault sigue funcionando en la bandeja del sistema para sincronizar de fondo.
							</p>
						</div>
						<button
							type="button"
							role="switch"
							aria-checked={settingsState.current.autoStartSyncServer ?? true}
							aria-label="Iniciar automáticamente al desbloquear"
							disabled={togglingAutoStart}
							onclick={handleToggleAutoStartServer}
							class="relative mt-0.5 inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border border-transparent transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/50 disabled:cursor-not-allowed disabled:opacity-40 {settingsState.current.autoStartSyncServer ?? true
								? 'bg-secure'
								: 'bg-border-strong'}"
						>
							<span
								class="inline-block h-3.5 w-3.5 rounded-full bg-white transition-transform {settingsState.current.autoStartSyncServer ?? true
									? 'translate-x-4'
									: 'translate-x-0.5'}"
							></span>
						</button>
					</div>

					<!-- Discovered addresses & TLS fingerprint -->
					<div class="grid grid-cols-1 gap-3 md:grid-cols-2">
						<div class="space-y-2 rounded-lg border border-border-subtle bg-canvas/80 p-3.5">
							<div class="flex items-center gap-1.5 text-xs font-medium text-text-secondary">
								<Wifi class="size-3.5 text-info" />
								Direcciones LAN / Tailscale detectadas
							</div>
							{#if serverStatus.addresses.length > 0}
								<ul class="space-y-1.5">
									{#each serverStatus.addresses as addr (addr)}
										<li class="flex items-center justify-between gap-2 rounded-md border border-border-subtle bg-surface px-2.5 py-1.5">
											<div class="flex min-w-0 items-center gap-2">
												<span class="truncate font-mono text-xs text-text-primary" title={addr}>
													{addr}
												</span>
												<span
													class="shrink-0 rounded-md px-1.5 py-0.5 font-mono text-[10px] font-medium {isTailscaleIp(addr)
														? 'bg-accent-soft text-accent'
														: 'bg-surface-elevated text-text-secondary'}"
												>
													{isTailscaleIp(addr) ? 'Tailscale' : 'LAN'}
												</span>
											</div>
											<button
												type="button"
												onclick={() => copyPublicText(addr, `addr:${addr}`, 'Dirección copiada')}
												title="Copiar dirección"
												aria-label={`Copiar dirección ${addr}`}
												class="shrink-0 cursor-pointer rounded p-1 text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary"
											>
												{#if copiedKey === `addr:${addr}`}
													<Check class="size-3.5 text-secure" />
												{:else}
													<Copy class="size-3.5" />
												{/if}
											</button>
										</li>
									{/each}
								</ul>
							{:else}
								<p class="text-xs text-text-muted">
									{serverStatus.running
										? 'No se detectaron interfaces adicionales.'
										: 'Inicia el servidor para descubrir tus direcciones locales y de Tailscale.'}
								</p>
							{/if}
						</div>

						<div class="space-y-2 rounded-lg border border-border-subtle bg-canvas/80 p-3.5">
							<div class="flex items-center justify-between gap-2">
								<span class="inline-flex items-center gap-1.5 text-xs font-medium text-text-secondary">
									<Fingerprint class="size-3.5 text-secure" />
									Huella TLS
								</span>
								{#if serverStatus.fingerprint}
									<button
										type="button"
										onclick={() =>
											copyPublicText(
												serverStatus.fingerprint!,
												'fingerprint',
												'Huella TLS copiada'
											)}
										class="inline-flex cursor-pointer items-center gap-1 rounded-md px-2 py-0.5 text-[11px] text-text-secondary transition-colors hover:bg-surface-hover hover:text-text-primary"
									>
										{#if copiedKey === 'fingerprint'}
											<Check class="size-3 text-secure" />
											Copiada
										{:else}
											<Copy class="size-3" />
											Copiar
										{/if}
									</button>
								{/if}
							</div>
							{#if serverStatus.fingerprint}
								<div class="break-all rounded-md border border-border-subtle bg-surface px-2.5 py-2 font-mono text-[11px] leading-relaxed text-text-primary select-all">
									{serverStatus.fingerprint}
								</div>
							{:else}
								<p class="text-xs text-text-muted">
									La huella criptográfica se mostrará cuando el servidor esté iniciado.
								</p>
							{/if}
						</div>
					</div>

					<!-- Firewall warning banner (Linux ufw / firewalld) -->
					{#if firewallStatus?.activeFirewall}
						<div
							class="space-y-2.5 rounded-lg border border-warning/35 bg-warning-soft/45 p-3.5 text-xs"
						>
							<div class="flex items-start gap-2.5">
								<ShieldAlert class="mt-0.5 size-4 shrink-0 text-warning" />
								<p class="leading-relaxed text-text-primary">
									Firewall activo detectado (<code
										class="rounded bg-canvas/80 px-1 py-0.5 font-mono text-[11px] font-semibold text-warning"
										>{firewallStatus.activeFirewall}</code
									>). Si tu teléfono no logra conectarse desde tu Wi-Fi local, abre el puerto
									<code
										class="rounded bg-canvas/80 px-1 py-0.5 font-mono text-[11px] font-semibold text-text-primary"
										>{firewallPort}/tcp</code
									>.
								</p>
							</div>
							<div class="flex flex-wrap items-center gap-2 pl-0 sm:pl-6">
								<Button
									variant="secondary"
									size="sm"
									loading={openingFirewall}
									onclick={handleOpenFirewallPort}
									class="border-warning/40 bg-canvas text-text-primary hover:bg-surface-hover"
								>
									{#if !openingFirewall}
										<ShieldAlert class="size-3.5 text-warning" />
									{/if}
									Abrir puerto {firewallPort}/tcp en el firewall
								</Button>
								<div
									class="inline-flex min-w-0 max-w-full items-center gap-1.5 rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5"
								>
									<code class="truncate font-mono text-[11px] text-text-secondary select-all">
										{firewallManualCommand}
									</code>
									<button
										type="button"
										onclick={() =>
											copyPublicText(
												firewallManualCommand,
												'firewallCmd',
												'Comando de firewall copiado'
											)}
										title="Copiar comando"
										aria-label="Copiar comando de firewall"
										class="shrink-0 cursor-pointer rounded p-0.5 text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary"
									>
										{#if copiedKey === 'firewallCmd'}
											<Check class="size-3.5 text-secure" />
										{:else}
											<Copy class="size-3.5" />
										{/if}
									</button>
								</div>
							</div>
						</div>
					{/if}

					<!-- Pairing QR trigger & display -->
					<div class="flex flex-wrap items-center justify-between gap-3 border-t border-border-subtle pt-4">
						<div class="text-xs text-text-secondary">
							Genera un código QR y enlace temporal de un solo uso para vincular otro dispositivo.
						</div>
						<Button
							variant="secondary"
							size="sm"
							loading={creatingPairing}
							onclick={handleCreatePairing}
						>
							{#if !creatingPairing}
								<QrCode class="size-3.5" />
							{/if}
							Emparejar dispositivo
						</Button>
					</div>

					{#if pairing && pairingDataUrl}
						<div class="flex flex-col items-center gap-4 rounded-lg border border-border-subtle bg-canvas/90 p-4 sm:flex-row sm:items-start sm:gap-5 sm:p-5">
							<!-- Crisp white quiet-zone card for reliable camera scanning -->
							<div class="shrink-0 rounded-lg border border-border-strong bg-white p-3.5 sm:p-4">
								<img
									src={pairingDataUrl}
									alt="Código QR de emparejamiento ZeroVault"
									class="block h-48 w-48 select-none object-contain sm:h-60 sm:w-60"
								/>
							</div>

							<div class="min-w-0 w-full flex-1 space-y-3">
								<div class="flex flex-wrap items-center justify-between gap-2">
									<p class="text-sm font-semibold text-text-primary">
										Código listo para emparejar
									</p>
									{#if pairingSecondsLeft > 0}
										<span class="inline-flex items-center gap-1 rounded-md border border-secure/30 bg-secure-soft px-2 py-0.5 font-mono text-[11px] font-medium tabular-nums text-secure">
											<Clock class="size-3" />
											Expira en {formatCountdown(pairingSecondsLeft)}
										</span>
									{:else}
										<span class="inline-flex items-center gap-1 rounded-md border border-warning/40 bg-warning-soft px-2 py-0.5 font-mono text-[11px] font-medium text-warning">
											<TriangleAlert class="size-3" />
											Expirado
										</span>
									{/if}
								</div>

								<div class="space-y-1">
									<p class="text-[11px] font-medium text-text-secondary">
										URI de emparejamiento
									</p>
									<div class="max-h-20 overflow-y-auto break-all rounded-lg border border-border-subtle bg-surface px-3 py-2 font-mono text-[11px] text-text-primary select-all">
										{pairing.pairingUri}
									</div>
								</div>

								<div class="flex flex-wrap items-center gap-2">
									<Button
										variant="secondary"
										size="sm"
										onclick={() =>
											copyPublicText(
												pairing!.pairingUri,
												'pairingUri',
												'URI de emparejamiento copiado'
											)}
									>
										{#if copiedKey === 'pairingUri'}
											<Check class="size-3.5 text-secure" />
											URI copiado
										{:else}
											<Copy class="size-3.5" />
											Copiar URI
										{/if}
									</Button>
									<Button
										variant="ghost"
										size="sm"
										loading={creatingPairing}
										onclick={handleCreatePairing}
									>
										{#if !creatingPairing}
											<RefreshCw class="size-3.5" />
										{/if}
										Generar nuevo
									</Button>
								</div>

								{#if pairingSecondsLeft === 0}
									<p class="text-[11px] text-warning">
										Este enlace ha expirado. Pulsa «Generar nuevo» para crear otro token temporal.
									</p>
								{/if}
							</div>
						</div>
					{/if}
				</section>
				{/if}

				<!-- Connect to another device card -->
				<section class="space-y-4 rounded-lg border border-border-subtle bg-surface p-4 sm:p-5">
					<div class="flex items-center gap-2">
						<Link2 class="size-4 text-accent" />
						<h2 class="text-sm font-semibold text-text-primary">
							{isMobile ? 'Conectar / emparejar con tu PC' : 'Conectar a otro equipo'}
						</h2>
					</div>

					<QrPairingScanner
						bind:this={qrScanner}
						compact
						disabled={pairingBusy}
						ondecoded={(text) => void handleQrDecoded(text)}
						onerror={handleQrScanError}
					/>

					{#if pairSuccessMsg}
						<div
							class="flex items-center gap-2 rounded-lg border border-secure/30 bg-secure-soft px-3 py-2 text-xs text-secure"
						>
							<CheckCircle2 class="size-4 shrink-0" />
							<span>{pairSuccessMsg}</span>
						</div>
					{/if}

					{#if pairError}
						<p class="rounded-md border border-danger/40 bg-danger-soft px-3 py-2 text-xs text-danger">
							{pairError}
						</p>
					{/if}

					<form onsubmit={handlePairWithPeer} class="space-y-3">
						<div>
							<label for="pair-uri" class="mb-1 block text-xs font-medium text-text-secondary">
								URI <code class="font-mono text-text-primary">zerovault-pair://...</code> o JSON de emparejamiento
							</label>
							<textarea
								id="pair-uri"
								rows="2"
								bind:value={pairingUriInput}
								oninput={() => {
									if (!pairingUriInput.trim()) pairSuccessMsg = null;
								}}
								disabled={pairingBusy}
								placeholder="zerovault-pair://..."
								class="w-full resize-none rounded-lg border border-border-subtle bg-canvas px-3 py-2 font-mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none disabled:opacity-50"
							></textarea>
						</div>

						<div class="flex flex-col gap-2 sm:flex-row sm:items-end">
							<div class="flex-1">
								<label for="pair-alias" class="mb-1 block text-xs font-medium text-text-secondary">
									Alias opcional
								</label>
								<input
									id="pair-alias"
									type="text"
									bind:value={pairingAliasInput}
									disabled={pairingBusy}
									placeholder="Ej. Portátil trabajo, PC casa"
									class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none disabled:opacity-50"
								/>
							</div>
							<div bind:this={pairSubmitWrap}>
								<Button variant="primary" size="md" type="submit" loading={pairingBusy}>
									Emparejar
								</Button>
							</div>
						</div>
					</form>
				</section>

				<!-- Paired peers list -->
				<section class="space-y-4 rounded-lg border border-border-subtle bg-surface p-4 sm:p-5">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<div class="flex items-center gap-2">
							<Laptop class="size-4 text-info" />
							<h2 class="text-sm font-semibold text-text-primary">Equipos emparejados</h2>
							<span class="rounded-md border border-border-subtle bg-surface-elevated px-1.5 py-0.5 font-mono text-[10px] font-medium tabular-nums text-text-secondary">
								{peers.length}
							</span>
						</div>
						<Button
							variant="secondary"
							size="sm"
							loading={syncingAll}
							disabled={outboundPeers.length === 0 || syncingPeerId !== null}
							title={peers.length > 0 && outboundPeers.length === 0
								? 'Los clientes emparejados inician la sincronización desde su dispositivo'
								: undefined}
							onclick={handleSyncAll}
						>
							{#if !syncingAll}
								<RefreshCw class="size-3.5" />
							{/if}
							Sincronizar todos
						</Button>
					</div>

					{#if peers.length === 0}
						<div class="rounded-lg border border-dashed border-border-subtle bg-canvas/50 px-4 py-6 text-center">
							<p class="text-xs font-medium text-text-secondary">
								Todavía no hay equipos emparejados.
							</p>
							<p class="mt-1 text-[11px] text-text-muted">
								Genera un QR en el otro equipo o pega su URI arriba para empezar.
							</p>
						</div>
					{:else}
						<ul class="space-y-2.5">
							{#each peers as peer (peer.peerId)}
								<li class="space-y-2.5 rounded-lg border border-border-subtle bg-canvas p-3.5">
									<div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
										<div class="min-w-0 space-y-1">
											<div class="flex flex-wrap items-center gap-2">
												<p class="truncate text-sm font-semibold text-text-primary">
													{peer.name}
												</p>
												{#if isTailscaleIp(peer.address)}
													<span class="rounded-md bg-accent-soft px-1.5 py-0.5 font-mono text-[10px] font-medium text-accent">
														Tailscale
													</span>
												{/if}
											</div>
											<div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-text-secondary">
												<span class="break-all font-mono text-text-primary">{peer.address}</span>
												<span class="break-all font-mono text-text-muted" title={peer.tlsFingerprint}>
													{formatFingerprintSnippet(peer.tlsFingerprint)}
												</span>
											</div>
											<p class="font-mono text-[10px] tabular-nums text-text-muted">
												Última sincronización: {peer.lastSyncedAt ? formatTimestamp(peer.lastSyncedAt) : 'Nunca'}
											</p>
										</div>

										<div class="flex shrink-0 flex-wrap items-center gap-2">
											{#if peer.canInitiateSync}
												<Button
													variant="secondary"
													size="sm"
													loading={syncingPeerId === peer.peerId}
													disabled={syncingAll || removingPeerId === peer.peerId}
													onclick={() => handleSyncPeer(peer)}
												>
													{#if syncingPeerId !== peer.peerId}
														<RefreshCw class="size-3.5" />
													{/if}
													Sincronizar
												</Button>
											{:else}
												<span
													class="inline-flex items-center gap-1.5 rounded-md border border-info/30 bg-info/10 px-2.5 py-1 text-[11px] font-medium text-info"
													title="Este dispositivo es un cliente emparejado: sincroniza desde ese dispositivo hacia esta PC."
												>
													Cliente conectado (inicia sync desde el móvil)
												</span>
											{/if}

											{#if confirmingRemoveId === peer.peerId}
												<Button
													variant="danger"
													size="sm"
													loading={removingPeerId === peer.peerId}
													onclick={() => handleRemovePeer(peer)}
												>
													Confirmar
												</Button>
												<Button
													variant="ghost"
													size="sm"
													disabled={removingPeerId === peer.peerId}
													onclick={() => (confirmingRemoveId = null)}
												>
													No
												</Button>
											{:else}
												<Button
													variant="ghost"
													size="sm"
													title="Eliminar equipo emparejado"
													disabled={syncingPeerId === peer.peerId}
													onclick={() => handleRemovePeer(peer)}
												>
													<Trash2 class="size-3.5 text-text-muted hover:text-danger" />
													Eliminar
												</Button>
											{/if}
										</div>
									</div>

									{#if confirmingRemoveId === peer.peerId}
										<div
											role="note"
											class="flex items-start gap-2 rounded-lg border border-warning/35 bg-warning-soft/40 px-3 py-2 text-[11px] leading-relaxed text-text-primary"
										>
											<TriangleAlert class="mt-0.5 size-3.5 shrink-0 text-warning" />
											<span>
												Revocar la sincronización bloquea nuevos envíos y recepciones de este dispositivo, pero <strong class="font-semibold">no borra la copia local ya descargada en ese teléfono</strong> (modelo local-first sin nube).
											</span>
										</div>
									{/if}
								</li>
							{/each}
						</ul>
					{/if}
				</section>

				{#if isMobile}
					<div class="space-y-4 pt-1">
						<button
							type="button"
							aria-expanded={showMobileAdvancedStorage}
							onclick={() => (showMobileAdvancedStorage = !showMobileAdvancedStorage)}
							class="inline-flex cursor-pointer items-center gap-1.5 text-xs font-medium text-text-secondary transition-colors hover:text-text-primary"
						>
							<ChevronDown
								class="size-3.5 transition-transform {showMobileAdvancedStorage ? 'rotate-180' : ''}"
							/>
							Opciones avanzadas (Carpeta / WebDAV)
						</button>

						{#if showMobileAdvancedStorage}
							{@render storageContent()}
						{/if}
					</div>
				{/if}
			</div>
		{/if}

		{#snippet storageContent()}
			<div class="space-y-5">
				<p class="text-xs leading-relaxed text-text-secondary">
					Alternativa para sincronizar mediante Syncthing, Nextcloud o una carpeta compartida en lugar de conexión directa con tu PC.
				</p>

				<div class="flex items-start gap-2.5 rounded-lg border border-secure/30 bg-secure-soft/60 px-4 py-3 text-xs text-secure">
					<Lock class="mt-0.5 size-4 shrink-0" />
					<p class="leading-relaxed">
						Tus datos siempre viajan doblemente cifrados (<span class="font-mono font-semibold">XChaCha20-Poly1305</span> + <span class="font-mono font-semibold">TLS</span>). El proveedor de almacenamiento o servidor WebDAV nunca puede leer el contenido de tu bóveda.
					</p>
				</div>

				{#if storageError}
					<p class="flex items-start gap-2 rounded-lg border border-danger/40 bg-danger-soft px-3.5 py-2.5 text-xs text-danger">
						<TriangleAlert class="mt-0.5 size-3.5 shrink-0" />
						<span>{storageError}</span>
					</p>
				{/if}

				<!-- Shared folder -->
				<section class="space-y-4 rounded-lg border border-border-subtle bg-surface p-4 sm:p-5">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<div class="flex items-center gap-2">
							<Folder class="size-4 text-info" />
							<h2 class="text-sm font-semibold text-text-primary">Carpeta compartida</h2>
						</div>
						<label class="flex cursor-pointer items-center gap-2 text-xs text-text-secondary">
							<input
								type="checkbox"
								bind:checked={folderEnabled}
								class="accent-accent"
							/>
							<span>Activar carpeta</span>
						</label>
					</div>

					<p class="text-xs text-text-secondary">
						Ideal para sincronizar con Syncthing, Nextcloud local, Drive montado o un recurso de red.
					</p>

					<div class="flex flex-col gap-2 sm:flex-row">
						<input
							type="text"
							bind:value={folderPath}
							placeholder="Selecciona una carpeta local..."
							aria-label="Ruta de carpeta compartida"
							class="min-w-0 flex-1 rounded-lg border border-border-subtle bg-canvas px-3 py-2 font-mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
						/>
						<Button variant="secondary" size="md" onclick={handlePickFolder}>
							<FolderOpen class="size-4" />
							Elegir carpeta
						</Button>
					</div>

					<div class="flex flex-wrap items-center justify-end gap-2">
						<Button
							variant="secondary"
							size="sm"
							loading={savingFolderConfig}
							disabled={syncingFolder || syncingWebdav}
							onclick={handleSaveFolderConfig}
						>
							{#if !savingFolderConfig}
								<Save class="size-3.5" />
							{/if}
							Guardar configuración
						</Button>
						<Button
							variant="primary"
							size="sm"
							loading={syncingFolder}
							disabled={savingFolderConfig || syncingWebdav}
							onclick={handleSyncFolder}
						>
							{#if !syncingFolder}
								<FolderSync class="size-3.5" />
							{/if}
							Sincronizar carpeta
						</Button>
					</div>
				</section>

				<!-- WebDAV -->
				<section class="space-y-4 rounded-lg border border-border-subtle bg-surface p-4 sm:p-5">
					<div class="flex items-center gap-2">
						<Cloud class="size-4 text-accent" />
						<h2 class="text-sm font-semibold text-text-primary">WebDAV (HTTPS opcional)</h2>
					</div>

					<p class="text-xs text-text-secondary">
						Compatible con Nextcloud, ownCloud, Koofr y servidores WebDAV privados por HTTPS.
					</p>

					<div class="space-y-3">
						<div>
							<label for="webdav-url" class="mb-1 block text-xs font-medium text-text-secondary">
								URL HTTPS del servidor WebDAV
							</label>
							<input
								id="webdav-url"
								type="url"
								bind:value={webdavUrl}
								placeholder="https://nube.ejemplo.com/remote.php/dav/files/usuario/ZeroVault"
								class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 font-mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
							/>
							{#if webdavIsInsecureHttp}
								<p class="mt-1.5 flex items-center gap-1.5 text-[11px] text-warning">
									<TriangleAlert class="size-3.5 shrink-0" />
									Usa siempre <code>https://</code> para proteger tus credenciales de acceso con TLS.
								</p>
							{/if}
						</div>

						<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
							<div>
								<label for="webdav-user" class="mb-1 block text-xs font-medium text-text-secondary">
									Usuario
								</label>
								<input
									id="webdav-user"
									type="text"
									bind:value={webdavUsername}
									autocomplete="username"
									placeholder="usuario"
									class="w-full rounded-lg border border-border-subtle bg-canvas px-3 py-2 text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
								/>
							</div>

							<div>
								<label for="webdav-pass" class="mb-1 block text-xs font-medium text-text-secondary">
									Contraseña o token de aplicación
								</label>
								<div class="relative">
									<input
										id="webdav-pass"
										type={showWebdavPassword ? 'text' : 'password'}
										bind:value={webdavPassword}
										autocomplete="current-password"
										placeholder="••••••••••••"
										class="w-full rounded-lg border border-border-subtle bg-canvas py-2 pl-3 pr-9 font-mono text-xs text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
									/>
									<button
										type="button"
										onclick={() => (showWebdavPassword = !showWebdavPassword)}
										aria-label={showWebdavPassword ? 'Ocultar contraseña WebDAV' : 'Mostrar contraseña WebDAV'}
										class="absolute right-2 top-1/2 -translate-y-1/2 cursor-pointer rounded p-1 text-text-muted hover:text-text-primary"
									>
										{#if showWebdavPassword}
											<EyeOff class="size-3.5" />
										{:else}
											<Eye class="size-3.5" />
										{/if}
									</button>
								</div>
							</div>
						</div>
					</div>

					<div class="flex flex-wrap items-center justify-end gap-2">
						<Button
							variant="secondary"
							size="sm"
							loading={savingFolderConfig}
							disabled={syncingFolder || syncingWebdav}
							onclick={handleSaveFolderConfig}
						>
							{#if !savingFolderConfig}
								<Save class="size-3.5" />
							{/if}
							Guardar configuración
						</Button>
						<Button
							variant="primary"
							size="sm"
							loading={syncingWebdav}
							disabled={savingFolderConfig || syncingFolder}
							onclick={handleSyncWebdav}
						>
							{#if !syncingWebdav}
								<Cloud class="size-3.5" />
							{/if}
							Sincronizar WebDAV
						</Button>
					</div>
				</section>
			</div>
		{/snippet}

		<!-- Tab 2: Carpeta / WebDAV (PC) -->
		{#if !isMobile && activeTab === 'storage'}
			{@render storageContent()}
		{/if}

		<!-- Tab 3: Conflictos -->
		{#if activeTab === 'conflicts' && conflicts.length > 0}
			<section class="space-y-4 rounded-lg border border-border-subtle bg-surface p-4 sm:p-5">
				<div class="space-y-1">
					<div class="flex items-center justify-between gap-2">
						<div class="flex items-center gap-2">
							<GitCompareArrows class="size-4 text-warning" />
							<h2 class="text-sm font-semibold text-text-primary">Conflictos pendientes</h2>
						</div>
						<span class="font-mono text-[11px] tabular-nums text-text-muted">
							{conflicts.length} {conflicts.length === 1 ? 'conflicto' : 'conflictos'}
						</span>
					</div>
					<p class="text-xs text-text-secondary">
						Aparece solo si editaste el mismo elemento en la PC y en el móvil sin conexión; elige qué versión conservar.
					</p>
				</div>

				{#if conflicts.length === 0}
					<div class="flex flex-col items-center justify-center rounded-lg border border-dashed border-border-subtle bg-canvas/50 px-6 py-10 text-center">
						<div class="flex size-11 items-center justify-center rounded-md border border-secure/30 bg-secure-soft text-secure">
							<ShieldCheck class="size-5" />
						</div>
						<p class="mt-3 text-sm font-medium text-text-primary">Sin conflictos pendientes</p>
						<p class="mt-1 max-w-sm text-xs text-text-secondary">
							Cuando un mismo elemento se edite en dos dispositivos sin sincronizar, aparecerá aquí para que elijas qué versión conservar.
						</p>
					</div>
				{:else}
					<ul class="space-y-2.5">
						{#each conflicts as conflict (conflict.id)}
							<li class="flex flex-col gap-3 rounded-lg border border-warning/35 bg-warning-soft/25 p-3.5 sm:flex-row sm:items-center sm:justify-between">
								<div class="min-w-0 space-y-1">
									<div class="flex flex-wrap items-center gap-2">
										<span class="inline-flex items-center gap-1 rounded-md border border-warning/40 bg-canvas/80 px-2 py-0.5 font-mono text-[10px] font-medium text-warning">
											{#if conflict.entityType === 'folder'}
												<Folder class="size-3" />
												Carpeta
											{:else}
												<GitCompareArrows class="size-3" />
												Elemento
											{/if}
										</span>
										<p class="truncate text-sm font-semibold text-text-primary">
											{conflict.localTitle ??
												conflict.remoteTitle ??
												conflict.localFolderName ??
												conflict.remoteFolderName ??
												'Sin título'}
										</p>
									</div>
									<div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-text-secondary">
										<span>
											Equipo:
											<span class="font-mono text-text-primary" title={conflict.remotePeerId}>
												{formatPeerIdSnippet(conflict.remotePeerId)}
											</span>
										</span>
										<span>Detectado: {formatTimestamp(conflict.detectedAt)}</span>
									</div>
								</div>

								<Button
									variant="secondary"
									size="sm"
									onclick={() => openConflict(conflict)}
								>
									<GitCompareArrows class="size-3.5 text-warning" />
									Resolver
								</Button>
							</li>
						{/each}
					</ul>
				{/if}
			</section>
		{/if}
	</div>
</div>

<ConflictModal
	open={conflictModalOpen}
	conflict={activeConflict}
	onclose={closeConflictModal}
	onresolved={handleConflictResolved}
/>
