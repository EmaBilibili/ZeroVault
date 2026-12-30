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
		copySecret,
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

	let { onsynced, simple = false }: { onsynced?: () => void; simple?: boolean } = $props();

	type SyncTab = 'network' | 'storage' | 'conflicts';

	const isMobile =
		typeof navigator !== 'undefined' && /Android|iPhone|iPad/i.test(navigator.userAgent);
	const useSimpleLayout = $derived(isMobile || simple);

	let activeTab = $state<SyncTab>('network');
	let showMobilePairing = $state(false);
	let hasInitializedMobilePairing = false;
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
	let qrFullscreenOpen = $state(false);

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

	async function copyPairingUri(uri: string): Promise<void> {
		try {
			await copySecret(uri, 'other');
			copiedKey = 'pairingUri';
			if (copiedTimer !== null) clearTimeout(copiedTimer);
			copiedTimer = setTimeout(() => {
				copiedKey = null;
				copiedTimer = null;
			}, 2000);
			toastState.push('URI de emparejamiento copiado (se limpiará automáticamente)', 'success');
		} catch {
			toastState.push('No se pudo copiar al portapapeles', 'error');
		}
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
		if ((isMobile || simple) && !hasInitializedMobilePairing) {
			hasInitializedMobilePairing = true;
			showMobilePairing = peers.length === 0;
		}
		if (conflictsRes.status === 'fulfilled') conflicts = conflictsRes.value;
		if (folderRes.status === 'fulfilled' && !silent) {
			applyFolderConfig(folderRes.value);
		}
		loading = false;
		if (!isMobile && !simple) {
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
			pairError = 'Pega el código ZVP2:..., el enlace zerovault-pair:// o el JSON de emparejamiento.';
			return;
		}
		pairingBusy = true;
		try {
			const peer = await pairWithPeer(raw, pairingAliasInput.trim() || null);
			pairingUriInput = '';
			pairingAliasInput = '';
			pairSuccessMsg = null;
			await refreshPeersAndConflicts();
			if (isMobile && peers.length > 0) {
				showMobilePairing = false;
			}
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

<div
	class={simple
		? 'flex flex-col bg-canvas px-4 py-4'
		: 'zv-sync-scroll flex h-full flex-col overflow-y-auto bg-canvas px-4 sm:px-6'}
>
	<div class="mx-auto w-full {simple ? 'max-w-2xl' : 'max-w-4xl'} space-y-5">
		<!-- Header -->
		{#if !simple}
			<div class="flex flex-wrap items-center justify-between gap-3">
				<div class="min-w-0">
					<h1 class="text-[20px] font-semibold tracking-tight text-text-primary sm:text-xl">
						Sincronización
					</h1>
					<p class="mt-0.5 text-[13px] leading-snug text-text-secondary">
						{isMobile
							? 'Sincroniza tu bóveda cifrada con tu PC por red local o Tailscale.'
							: 'Sincronización cifrada de extremo a extremo por red local, Tailscale, carpeta o WebDAV.'}
					</p>
				</div>
				<Button variant="secondary" loading={loading} onclick={() => refreshAll()} class="h-10">
					{#if !loading}
						<RefreshCw class="size-4" />
					{/if}
					Actualizar
				</Button>
			</div>
		{/if}

		<!-- Tabs (PC always; mobile/simple only when conflicts exist) -->
		{#if !useSimpleLayout || conflicts.length > 0}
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
					class="inline-flex h-10 cursor-pointer items-center gap-2 rounded-md border px-3 text-[13.5px] font-medium transition-colors {activeTab === 'network'
						? 'border-border-strong bg-surface-elevated text-text-primary'
						: 'border-transparent text-text-secondary hover:bg-surface-hover hover:text-text-primary'}"
				>
					<Network class="size-4 {activeTab === 'network' ? 'text-accent' : 'text-text-muted'}" />
					{simple ? 'Equipos' : 'Red local / Tailscale'}
				</button>

				{#if !useSimpleLayout}
					<button
						type="button"
						role="tab"
						aria-selected={activeTab === 'storage'}
						onclick={() => (activeTab = 'storage')}
						class="inline-flex h-10 cursor-pointer items-center gap-2 rounded-md border px-3 text-[13.5px] font-medium transition-colors {activeTab === 'storage'
							? 'border-border-strong bg-surface-elevated text-text-primary'
							: 'border-transparent text-text-secondary hover:bg-surface-hover hover:text-text-primary'}"
					>
						<FolderSync class="size-4 {activeTab === 'storage' ? 'text-info' : 'text-text-muted'}" />
						Carpeta / WebDAV
					</button>
				{/if}

				{#if conflicts.length > 0}
					<button
						type="button"
						role="tab"
						aria-selected={activeTab === 'conflicts'}
						onclick={() => (activeTab = 'conflicts')}
						class="inline-flex h-10 cursor-pointer items-center gap-2 rounded-md border px-3 text-[13.5px] font-medium transition-colors {activeTab === 'conflicts'
							? 'border-border-strong bg-surface-elevated text-text-primary'
							: 'border-transparent text-text-secondary hover:bg-surface-hover hover:text-text-primary'}"
					>
						<GitCompareArrows
							class="size-4 {activeTab === 'conflicts' ? 'text-warning' : 'text-text-muted'}"
						/>
						Conflictos
						<span class="rounded-md border border-warning/40 bg-warning-soft px-1.5 py-0.5 font-mono text-[11px] font-semibold leading-none tabular-nums text-warning">
							{conflicts.length}
						</span>
					</button>
				{/if}
			</div>
		{/if}

		{#snippet pairingFormContent()}
			<div class="space-y-4">
				<QrPairingScanner
					bind:this={qrScanner}
					compact
					disabled={pairingBusy}
					ondecoded={(text) => void handleQrDecoded(text)}
					onerror={handleQrScanError}
				/>

				{#if pairSuccessMsg}
					<div class="flex items-center gap-2 rounded-lg border border-secure/30 bg-secure-soft px-3.5 py-2.5 text-[13px] text-secure">
						<CheckCircle2 class="size-4 shrink-0" />
						<span>{pairSuccessMsg}</span>
					</div>
				{/if}

				{#if pairError}
					<p class="rounded-md border border-danger/40 bg-danger-soft px-3.5 py-2.5 text-[13px] text-danger">
						{pairError}
					</p>
				{/if}

				<form onsubmit={handlePairWithPeer} class="space-y-3">
					<div>
						<label for="pair-uri" class="mb-1.5 block text-[13px] font-medium text-text-secondary">
							Código <code class="font-mono text-text-primary">ZVP2:...</code>, <code class="font-mono text-text-primary">zerovault-pair://...</code> o JSON
						</label>
						<textarea
							id="pair-uri"
							rows="2"
							bind:value={pairingUriInput}
							oninput={() => {
								if (!pairingUriInput.trim()) pairSuccessMsg = null;
							}}
							disabled={pairingBusy}
							placeholder="ZVP2:... o zerovault-pair://..."
							class="w-full resize-none rounded-lg border border-border-subtle bg-canvas px-3 py-2.5 font-mono text-[13px] text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none disabled:opacity-50"
						></textarea>
					</div>

					<div class="flex flex-col gap-2 sm:flex-row sm:items-end">
						<div class="flex-1">
							<label for="pair-alias" class="mb-1.5 block text-[13px] font-medium text-text-secondary">
								Alias opcional
							</label>
							<input
								id="pair-alias"
								type="text"
								bind:value={pairingAliasInput}
								disabled={pairingBusy}
								placeholder="Ej. PC casa, Portátil"
								class="h-10 w-full rounded-lg border border-border-subtle bg-canvas px-3 text-[14px] text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none disabled:opacity-50"
							/>
						</div>
						<div bind:this={pairSubmitWrap}>
							<Button variant="primary" type="submit" loading={pairingBusy} class="h-10 w-full sm:w-auto">
								Emparejar
							</Button>
						</div>
					</div>
				</form>
			</div>
		{/snippet}

		{#snippet peersListContent()}
			{#if peers.length === 0}
				<div class="rounded-lg border border-dashed border-border-subtle bg-canvas/50 px-4 py-6 text-center">
					<p class="text-[14px] font-medium text-text-secondary">
						Todavía no hay equipos emparejados.
					</p>
					<p class="mt-1 text-[13px] text-text-muted">
						{isMobile
							? 'Escanea el código QR de tu PC o pega su enlace abajo para empezar.'
							: 'Genera un QR arriba o pega la URI de otro equipo para empezar.'}
					</p>
				</div>
			{:else}
				<ul class="space-y-2.5">
					{#each peers as peer (peer.peerId)}
						<li class="space-y-2.5 rounded-lg border border-border-subtle bg-canvas p-3.5 sm:p-4">
							<div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
								<div class="min-w-0 space-y-1">
									<div class="flex flex-wrap items-center gap-2">
										<p class="truncate {simple ? 'text-lg font-bold' : 'text-[15px] font-semibold'} text-text-primary">
											{peer.name}
										</p>
										{#if !simple && isTailscaleIp(peer.address)}
											<span class="rounded-md bg-accent-soft px-1.5 py-0.5 font-mono text-[11px] font-medium text-accent">
												Tailscale
											</span>
										{/if}
									</div>
									{#if simple}
										<p class="text-[14px] text-text-secondary">
											Última sincronización: {peer.lastSyncedAt ? formatTimestamp(peer.lastSyncedAt) : 'Nunca'}
										</p>
									{:else}
										<div class="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[13px] text-text-secondary">
											<span class="break-all font-mono text-[12.5px] text-text-primary">{peer.address}</span>
											<span class="break-all font-mono text-[12px] text-text-muted" title={peer.tlsFingerprint}>
												{formatFingerprintSnippet(peer.tlsFingerprint)}
											</span>
										</div>
										<p class="font-mono text-[12px] tabular-nums text-text-muted">
											Última: {peer.lastSyncedAt ? formatTimestamp(peer.lastSyncedAt) : 'Nunca'}
										</p>
									{/if}
								</div>

								<div class="flex shrink-0 flex-wrap items-center gap-2">
									{#if peer.canInitiateSync}
										<Button
											variant={useSimpleLayout ? 'primary' : 'secondary'}
											loading={syncingPeerId === peer.peerId}
											disabled={syncingAll || removingPeerId === peer.peerId}
											onclick={() => handleSyncPeer(peer)}
											class={simple ? 'min-h-[52px] flex-1 px-5 text-base font-bold sm:flex-none' : 'h-10 flex-1 sm:flex-none'}
										>
											{#if syncingPeerId !== peer.peerId}
												<RefreshCw class="size-4" />
											{/if}
											Sincronizar
										</Button>
									{:else}
										<span
											class="inline-flex items-center gap-1.5 rounded-md border border-info/30 bg-info/10 px-2.5 py-1.5 text-[12px] font-medium text-info"
											title="Este dispositivo es un cliente emparejado: sincroniza desde ese dispositivo hacia esta PC."
										>
											{simple ? 'Se sincroniza desde el otro equipo' : 'Inicia sync desde el móvil'}
										</span>
									{/if}

									{#if confirmingRemoveId === peer.peerId}
										<Button
											variant="danger"
											loading={removingPeerId === peer.peerId}
											onclick={() => handleRemovePeer(peer)}
											class={simple ? 'min-h-[52px]' : 'h-10'}
										>
											Confirmar
										</Button>
										<Button
											variant="ghost"
											disabled={removingPeerId === peer.peerId}
											onclick={() => (confirmingRemoveId = null)}
											class={simple ? 'min-h-[52px]' : 'h-10'}
										>
											No
										</Button>
									{:else}
										<Button
											variant="ghost"
											title="Eliminar equipo emparejado"
											disabled={syncingPeerId === peer.peerId}
											onclick={() => handleRemovePeer(peer)}
											class={simple ? 'min-h-[52px]' : 'h-10'}
										>
											<Trash2 class="size-4 text-text-muted hover:text-danger" />
											<span class="sr-only sm:not-sr-only">Eliminar</span>
										</Button>
									{/if}
								</div>
							</div>

							{#if confirmingRemoveId === peer.peerId}
								<div
									role="note"
									class="flex items-start gap-2 rounded-lg border border-warning/35 bg-warning-soft/40 px-3 py-2.5 text-[12.5px] leading-relaxed text-text-primary"
								>
									<TriangleAlert class="mt-0.5 size-4 shrink-0 text-warning" />
									<span>
										Revocar bloquea nuevos envíos y recepciones, pero <strong class="font-semibold">no borra la copia local ya descargada en ese teléfono</strong>.
									</span>
								</div>
							{/if}
						</li>
					{/each}
				</ul>
			{/if}
		{/snippet}

		<!-- Tab 1: Red local / Tailscale -->
		{#if activeTab === 'network'}
			<div class="space-y-4">
				{#if networkError}
					<p class="flex items-start gap-2 rounded-lg border border-danger/40 bg-danger-soft px-3.5 py-2.5 text-[13px] text-danger">
						<TriangleAlert class="mt-0.5 size-4 shrink-0" />
						<span>{networkError}</span>
					</p>
				{/if}

				{#if useSimpleLayout}
					<!-- Mobile: Clear status card -->
					<section class="flex flex-col gap-3 rounded-lg border border-border-subtle bg-surface p-4">
						<div class="flex items-start justify-between gap-3">
							<div class="flex min-w-0 items-center gap-3">
								<div
									class="flex size-10 shrink-0 items-center justify-center rounded-md border {peers.length > 0
										? 'border-secure/30 bg-secure-soft text-secure'
										: 'border-border-subtle bg-surface-elevated text-text-muted'}"
								>
									<Laptop class="size-5" />
								</div>
								<div class="min-w-0">
									<h2 class="text-[15px] font-semibold text-text-primary">
										Sincronizar con tu PC
									</h2>
									<p class="mt-0.5 text-[13px] text-text-secondary">
										{#if peers.length === 0}
											Sin equipos vinculados todavía
										{:else}
											{peers.length} {peers.length === 1 ? 'equipo vinculado' : 'equipos vinculados'}
										{/if}
									</p>
								</div>
							</div>
						</div>

						{#if outboundPeers.length > 1}
							<Button
								variant="primary"
								loading={syncingAll}
								disabled={syncingPeerId !== null}
								onclick={handleSyncAll}
								class="h-10 w-full"
							>
								{#if !syncingAll}
									<RefreshCw class="size-4" />
								{/if}
								Sincronizar todos
							</Button>
						{/if}
					</section>

					<!-- Mobile: Paired devices list -->
					{#if peers.length > 0}
						<section class="space-y-3 rounded-lg border border-border-subtle bg-surface p-4">
							<div class="flex items-center gap-2">
								<h2 class="text-[15px] font-semibold text-text-primary">Equipos</h2>
								<span class="rounded-md border border-border-subtle bg-surface-elevated px-1.5 py-0.5 font-mono text-[11px] font-medium tabular-nums text-text-secondary">
									{peers.length}
								</span>
							</div>
							{@render peersListContent()}
						</section>
					{/if}

					<!-- Mobile: Collapsible pair new device -->
					<section class="overflow-hidden rounded-lg border border-border-subtle bg-surface">
						<button
							type="button"
							aria-expanded={showMobilePairing}
							onclick={() => (showMobilePairing = !showMobilePairing)}
							class="flex min-h-[54px] w-full cursor-pointer items-center justify-between gap-3 px-4 py-3 text-left transition-colors hover:bg-surface-hover"
						>
							<span class="flex items-center gap-2.5 text-[15px] font-semibold text-text-primary">
								<Link2 class="size-4 text-accent" />
								Conectar nuevo equipo (QR / código)
							</span>
							<ChevronDown
								class="size-4 shrink-0 text-text-muted transition-transform {showMobilePairing ? 'rotate-180' : ''}"
							/>
						</button>

						{#if showMobilePairing}
							<div class="border-t border-border-subtle p-4">
								{@render pairingFormContent()}
							</div>
						{/if}
					</section>

					<!-- Mobile: Collapsible advanced storage options -->
					{#if !simple}
						<section class="overflow-hidden rounded-lg border border-border-subtle bg-surface">
							<button
								type="button"
								aria-expanded={showMobileAdvancedStorage}
								onclick={() => (showMobileAdvancedStorage = !showMobileAdvancedStorage)}
								class="flex min-h-[52px] w-full cursor-pointer items-center justify-between gap-3 px-4 py-3 text-left transition-colors hover:bg-surface-hover"
							>
								<span class="flex items-center gap-2.5 text-[14px] font-medium text-text-secondary">
									<FolderSync class="size-4 text-text-muted" />
									Opciones avanzadas (Carpeta / WebDAV)
								</span>
								<ChevronDown
									class="size-4 shrink-0 text-text-muted transition-transform {showMobileAdvancedStorage ? 'rotate-180' : ''}"
								/>
							</button>

							{#if showMobileAdvancedStorage}
								<div class="border-t border-border-subtle p-4">
									{@render storageContent()}
								</div>
							{/if}
						</section>
					{/if}
				{:else}
					<!-- PC: Compact Server Panel -->
					<section class="space-y-4 rounded-lg border border-border-subtle bg-surface p-5">
						<div class="flex flex-wrap items-center justify-between gap-3">
							<div class="flex min-w-0 items-center gap-3">
								<div
									class="flex size-10 shrink-0 items-center justify-center rounded-md border {serverStatus.running
										? 'border-secure/30 bg-secure-soft text-secure'
										: 'border-border-subtle bg-surface-elevated text-text-muted'}"
								>
									<Server class="size-5" />
								</div>
								<div class="min-w-0">
									<div class="flex flex-wrap items-center gap-2">
										<h2 class="text-[15px] font-semibold text-text-primary">
											Servidor local
										</h2>
										<span
											class="inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium {serverStatus.running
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
									<p class="mt-0.5 text-[13px] text-text-secondary">
										TLS mutuo con huella BLAKE3 sin nube intermedia.
									</p>
								</div>
							</div>

							<div class="flex flex-wrap items-center gap-2">
								<label for="sync-port" class="text-[13px] text-text-secondary">Puerto</label>
								<input
									id="sync-port"
									type="number"
									min="1024"
									max="65535"
									bind:value={portInput}
									disabled={serverStatus.running || serverBusy}
									class="h-10 w-24 rounded-md border border-border-subtle bg-canvas px-2.5 font-mono text-[13px] tabular-nums text-text-primary focus:border-accent focus:outline-none disabled:opacity-50"
								/>
								<Button
									variant={serverStatus.running ? 'danger' : 'primary'}
									loading={serverBusy}
									onclick={handleToggleServer}
									class="h-10"
								>
									{#if !serverBusy}
										<Power class="size-4" />
									{/if}
									{serverStatus.running ? 'Detener' : 'Iniciar'}
								</Button>
							</div>
						</div>

						<!-- Auto-start LAN server toggle (PC) -->
						<div class="flex items-start justify-between gap-4 rounded-lg border border-border-subtle bg-canvas/80 px-3.5 py-3">
							<div class="min-w-0 space-y-0.5">
								<span class="block text-[14px] font-medium text-text-primary">
									Iniciar automáticamente al desbloquear
								</span>
								<p class="text-[13px] leading-snug text-text-secondary">
									Mantiene el servidor disponible en la bandeja del sistema para sincronizar de fondo.
								</p>
							</div>
							<button
								type="button"
								role="switch"
								aria-checked={settingsState.current.autoStartSyncServer ?? true}
								aria-label="Iniciar automáticamente al desbloquear"
								disabled={togglingAutoStart}
								onclick={handleToggleAutoStartServer}
								class="relative mt-0.5 inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border border-transparent transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/50 disabled:cursor-not-allowed disabled:opacity-40 {settingsState.current.autoStartSyncServer ?? true
									? 'bg-secure'
									: 'bg-border-strong'}"
							>
								<span
									class="inline-block size-4.5 rounded-full bg-white transition-transform {settingsState.current.autoStartSyncServer ?? true
										? 'translate-x-5.5'
										: 'translate-x-0.5'}"
								></span>
							</button>
						</div>

						<!-- Discovered addresses & TLS fingerprint -->
						<div class="grid grid-cols-1 gap-3 md:grid-cols-2">
							<div class="space-y-2 rounded-lg border border-border-subtle bg-canvas/80 p-3.5">
								<div class="flex items-center gap-1.5 text-[13px] font-medium text-text-secondary">
									<Wifi class="size-3.5 text-info" />
									Direcciones detectadas
								</div>
								{#if serverStatus.addresses.length > 0}
									<ul class="space-y-1.5">
										{#each serverStatus.addresses as addr (addr)}
											<li class="flex items-center justify-between gap-2 rounded-md border border-border-subtle bg-surface px-2.5 py-1.5">
												<div class="flex min-w-0 items-center gap-2">
													<span class="truncate font-mono text-[12.5px] text-text-primary" title={addr}>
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
									<p class="text-[13px] text-text-muted">
										{serverStatus.running
											? 'No se detectaron interfaces adicionales.'
											: 'Inicia el servidor para ver tus direcciones LAN y Tailscale.'}
									</p>
								{/if}
							</div>

							<div class="space-y-2 rounded-lg border border-border-subtle bg-canvas/80 p-3.5">
								<div class="flex items-center justify-between gap-2">
									<span class="inline-flex items-center gap-1.5 text-[13px] font-medium text-text-secondary">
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
											class="inline-flex cursor-pointer items-center gap-1 rounded-md px-2 py-0.5 text-[12px] text-text-secondary transition-colors hover:bg-surface-hover hover:text-text-primary"
										>
											{#if copiedKey === 'fingerprint'}
												<Check class="size-3.5 text-secure" />
												Copiada
											{:else}
												<Copy class="size-3.5" />
												Copiar
											{/if}
										</button>
									{/if}
								</div>
								{#if serverStatus.fingerprint}
									<div class="break-all rounded-md border border-border-subtle bg-surface px-2.5 py-2 font-mono text-[11.5px] leading-relaxed text-text-primary select-all">
										{serverStatus.fingerprint}
									</div>
								{:else}
									<p class="text-[13px] text-text-muted">
										Se mostrará cuando el servidor esté iniciado.
									</p>
								{/if}
							</div>
						</div>

						<!-- Firewall warning banner (Linux ufw / firewalld) -->
						{#if firewallStatus?.activeFirewall}
							<div class="space-y-2.5 rounded-lg border border-warning/35 bg-warning-soft/45 p-3.5 text-[13px]">
								<div class="flex items-start gap-2.5">
									<ShieldAlert class="mt-0.5 size-4 shrink-0 text-warning" />
									<p class="leading-relaxed text-text-primary">
										Firewall activo detectado (<code class="rounded bg-canvas/80 px-1 py-0.5 font-mono text-[12px] font-semibold text-warning">{firewallStatus.activeFirewall}</code>).
										Si tu teléfono no conecta por Wi-Fi local, abre el puerto
										<code class="rounded bg-canvas/80 px-1 py-0.5 font-mono text-[12px] font-semibold text-text-primary">{firewallPort}/tcp</code>.
									</p>
								</div>
								<div class="flex flex-wrap items-center gap-2 pl-0 sm:pl-6">
									<Button
										variant="secondary"
										loading={openingFirewall}
										onclick={handleOpenFirewallPort}
										class="h-10 border-warning/40 bg-canvas text-text-primary hover:bg-surface-hover"
									>
										{#if !openingFirewall}
											<ShieldAlert class="size-4 text-warning" />
										{/if}
										Abrir puerto {firewallPort}/tcp
									</Button>
									<div class="inline-flex min-w-0 max-w-full items-center gap-1.5 rounded-md border border-border-subtle bg-canvas px-2.5 py-1.5">
										<code class="truncate font-mono text-[12px] text-text-secondary select-all">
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
							<p class="text-[13px] text-text-secondary">
								Genera un código QR temporal de un solo uso para vincular tu móvil.
							</p>
							<Button
								variant="primary"
								loading={creatingPairing}
								onclick={handleCreatePairing}
								class="h-10"
							>
								{#if !creatingPairing}
									<QrCode class="size-4" />
								{/if}
								Mostrar QR de emparejamiento
							</Button>
						</div>

						{#if pairing && pairingDataUrl}
							<div class="flex flex-col items-center gap-5 rounded-lg border border-border-subtle bg-canvas/90 p-5 lg:flex-row lg:items-start">
								<div class="flex shrink-0 flex-col items-center gap-2.5">
									<button
										type="button"
										onclick={() => (qrFullscreenOpen = true)}
										title="Tocar para agrandar el QR"
										class="cursor-zoom-in rounded-xl border border-border-strong bg-white p-4 shadow-sm transition-transform hover:scale-[1.01]"
									>
										<img
											src={pairingDataUrl}
											alt="Código QR de emparejamiento ZeroVault"
											style="image-rendering: pixelated;"
											class="block h-72 w-72 select-none object-contain sm:h-80 sm:w-80"
										/>
									</button>
									<Button
										variant="secondary"
										size="sm"
										onclick={() => (qrFullscreenOpen = true)}
										class="h-9 w-full"
									>
										<QrCode class="size-3.5" />
										Agrandar QR en pantalla completa
									</Button>
								</div>

								<div class="min-w-0 w-full flex-1 space-y-3">
									<div class="flex flex-wrap items-center justify-between gap-2">
										<p class="text-[15px] font-semibold text-text-primary">
											Escanea con ZeroVault móvil
										</p>
										{#if pairingSecondsLeft > 0}
											<span class="inline-flex items-center gap-1 rounded-md border border-secure/30 bg-secure-soft px-2 py-0.5 font-mono text-[12px] font-medium tabular-nums text-secure">
												<Clock class="size-3.5" />
												{formatCountdown(pairingSecondsLeft)}
											</span>
										{:else}
											<span class="inline-flex items-center gap-1 rounded-md border border-warning/40 bg-warning-soft px-2 py-0.5 font-mono text-[12px] font-medium text-warning">
												<TriangleAlert class="size-3.5" />
												Expirado
											</span>
										{/if}
									</div>

									<div class="space-y-1">
										<p class="text-[12px] font-medium text-text-secondary">
											URI de emparejamiento
										</p>
										<div class="max-h-20 overflow-y-auto break-all rounded-lg border border-border-subtle bg-surface px-3 py-2 font-mono text-[11.5px] text-text-primary select-all">
											{pairing.pairingUri}
										</div>
									</div>

									<div class="flex flex-wrap items-center gap-2">
										<Button
											variant="secondary"
											onclick={() => copyPairingUri(pairing!.pairingUri)}
											class="h-10"
										>
											{#if copiedKey === 'pairingUri'}
												<Check class="size-4 text-secure" />
												Copiado
											{:else}
												<Copy class="size-4" />
												Copiar URI
											{/if}
										</Button>
										<Button
											variant="ghost"
											loading={creatingPairing}
											onclick={handleCreatePairing}
											class="h-10"
										>
											{#if !creatingPairing}
												<RefreshCw class="size-4" />
											{/if}
											Generar nuevo
										</Button>
									</div>

									{#if pairingSecondsLeft === 0}
										<p class="text-[13px] text-warning">
											Este enlace ha expirado. Pulsa «Generar nuevo» para crear otro token.
										</p>
									{/if}
								</div>
							</div>
						{/if}
					</section>

					<!-- PC: Paired peers list -->
					<section class="space-y-4 rounded-lg border border-border-subtle bg-surface p-5">
						<div class="flex flex-wrap items-center justify-between gap-2">
							<div class="flex items-center gap-2">
								<Laptop class="size-4 text-info" />
								<h2 class="text-[15px] font-semibold text-text-primary">Equipos emparejados</h2>
								<span class="rounded-md border border-border-subtle bg-surface-elevated px-1.5 py-0.5 font-mono text-[11px] font-medium tabular-nums text-text-secondary">
									{peers.length}
								</span>
							</div>
							<Button
								variant="secondary"
								loading={syncingAll}
								disabled={outboundPeers.length === 0 || syncingPeerId !== null}
								title={peers.length > 0 && outboundPeers.length === 0
									? 'Los clientes emparejados inician la sincronización desde su dispositivo'
									: undefined}
								onclick={handleSyncAll}
								class="h-10"
							>
								{#if !syncingAll}
									<RefreshCw class="size-4" />
								{/if}
								Sincronizar todos
							</Button>
						</div>
						{@render peersListContent()}
					</section>

					<!-- PC: Connect to another device card -->
					<section class="space-y-4 rounded-lg border border-border-subtle bg-surface p-5">
						<div class="flex items-center gap-2">
							<Link2 class="size-4 text-accent" />
							<h2 class="text-[15px] font-semibold text-text-primary">Conectar a otro equipo</h2>
						</div>
						{@render pairingFormContent()}
					</section>
				{/if}
			</div>
		{/if}

		{#snippet storageContent()}
			<div class="space-y-4">
				<p class="text-[13px] leading-relaxed text-text-secondary">
					Alternativa para sincronizar mediante Syncthing, Nextcloud o una carpeta compartida.
				</p>

				<div class="flex items-start gap-2.5 rounded-lg border border-secure/30 bg-secure-soft/60 px-3.5 py-3 text-[13px] text-secure">
					<Lock class="mt-0.5 size-4 shrink-0" />
					<p class="leading-relaxed">
						Tus datos siempre viajan doblemente cifrados (<span class="font-mono font-semibold">XChaCha20-Poly1305</span> + <span class="font-mono font-semibold">TLS</span>).
					</p>
				</div>

				{#if storageError}
					<p class="flex items-start gap-2 rounded-lg border border-danger/40 bg-danger-soft px-3.5 py-2.5 text-[13px] text-danger">
						<TriangleAlert class="mt-0.5 size-4 shrink-0" />
						<span>{storageError}</span>
					</p>
				{/if}

				<!-- Shared folder -->
				<section class="space-y-3.5 rounded-lg border border-border-subtle bg-surface p-4 sm:p-5">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<div class="flex items-center gap-2">
							<Folder class="size-4 text-info" />
							<h2 class="text-[15px] font-semibold text-text-primary">Carpeta compartida</h2>
						</div>
						<label class="flex cursor-pointer items-center gap-2 text-[13px] text-text-secondary">
							<input type="checkbox" bind:checked={folderEnabled} class="size-4 accent-accent" />
							<span>Activar</span>
						</label>
					</div>

					<div class="flex flex-col gap-2 sm:flex-row">
						<input
							type="text"
							bind:value={folderPath}
							placeholder="Selecciona una carpeta local..."
							aria-label="Ruta de carpeta compartida"
							class="h-10 min-w-0 flex-1 rounded-lg border border-border-subtle bg-canvas px-3 font-mono text-[13px] text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
						/>
						<Button variant="secondary" onclick={handlePickFolder} class="h-10">
							<FolderOpen class="size-4" />
							Elegir
						</Button>
					</div>

					<div class="flex flex-wrap items-center justify-end gap-2">
						<Button
							variant="secondary"
							loading={savingFolderConfig}
							disabled={syncingFolder || syncingWebdav}
							onclick={handleSaveFolderConfig}
							class="h-10"
						>
							{#if !savingFolderConfig}
								<Save class="size-4" />
							{/if}
							Guardar
						</Button>
						<Button
							variant="primary"
							loading={syncingFolder}
							disabled={savingFolderConfig || syncingWebdav}
							onclick={handleSyncFolder}
							class="h-10"
						>
							{#if !syncingFolder}
								<FolderSync class="size-4" />
							{/if}
							Sincronizar carpeta
						</Button>
					</div>
				</section>

				<!-- WebDAV -->
				<section class="space-y-3.5 rounded-lg border border-border-subtle bg-surface p-4 sm:p-5">
					<div class="flex items-center gap-2">
						<Cloud class="size-4 text-accent" />
						<h2 class="text-[15px] font-semibold text-text-primary">WebDAV (HTTPS opcional)</h2>
					</div>

					<div class="space-y-3">
						<div>
							<label for="webdav-url" class="mb-1.5 block text-[13px] font-medium text-text-secondary">
								URL HTTPS del servidor
							</label>
							<input
								id="webdav-url"
								type="url"
								bind:value={webdavUrl}
								placeholder="https://nube.ejemplo.com/remote.php/dav/files/usuario/ZeroVault"
								class="h-10 w-full rounded-lg border border-border-subtle bg-canvas px-3 font-mono text-[13px] text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
							/>
							{#if webdavIsInsecureHttp}
								<p class="mt-1.5 flex items-center gap-1.5 text-[12.5px] text-warning">
									<TriangleAlert class="size-3.5 shrink-0" />
									Usa siempre <code>https://</code> para proteger tus credenciales.
								</p>
							{/if}
						</div>

						<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
							<div>
								<label for="webdav-user" class="mb-1.5 block text-[13px] font-medium text-text-secondary">
									Usuario
								</label>
								<input
									id="webdav-user"
									type="text"
									bind:value={webdavUsername}
									autocomplete="username"
									placeholder="usuario"
									class="h-10 w-full rounded-lg border border-border-subtle bg-canvas px-3 text-[14px] text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
								/>
							</div>

							<div>
								<label for="webdav-pass" class="mb-1.5 block text-[13px] font-medium text-text-secondary">
									Contraseña o token
								</label>
								<div class="relative">
									<input
										id="webdav-pass"
										type={showWebdavPassword ? 'text' : 'password'}
										bind:value={webdavPassword}
										autocomplete="current-password"
										placeholder="••••••••••••"
										class="h-10 w-full rounded-lg border border-border-subtle bg-canvas pl-3 pr-10 font-mono text-[13px] text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none"
									/>
									<button
										type="button"
										onclick={() => (showWebdavPassword = !showWebdavPassword)}
										aria-label={showWebdavPassword ? 'Ocultar contraseña WebDAV' : 'Mostrar contraseña WebDAV'}
										class="absolute right-1.5 top-1/2 -translate-y-1/2 cursor-pointer rounded p-1.5 text-text-muted hover:text-text-primary"
									>
										{#if showWebdavPassword}
											<EyeOff class="size-4" />
										{:else}
											<Eye class="size-4" />
										{/if}
									</button>
								</div>
							</div>
						</div>
					</div>

					<div class="flex flex-wrap items-center justify-end gap-2">
						<Button
							variant="secondary"
							loading={savingFolderConfig}
							disabled={syncingFolder || syncingWebdav}
							onclick={handleSaveFolderConfig}
							class="h-10"
						>
							{#if !savingFolderConfig}
								<Save class="size-4" />
							{/if}
							Guardar
						</Button>
						<Button
							variant="primary"
							loading={syncingWebdav}
							disabled={savingFolderConfig || syncingFolder}
							onclick={handleSyncWebdav}
							class="h-10"
						>
							{#if !syncingWebdav}
								<Cloud class="size-4" />
							{/if}
							Sincronizar WebDAV
						</Button>
					</div>
				</section>
			</div>
		{/snippet}

		<!-- Tab 2: Carpeta / WebDAV (PC) -->
		{#if !useSimpleLayout && activeTab === 'storage'}
			{@render storageContent()}
		{/if}

		<!-- Tab 3: Conflictos -->
		{#if activeTab === 'conflicts' && conflicts.length > 0}
			<section class="space-y-4 rounded-lg border border-border-subtle bg-surface p-4 sm:p-5">
				<div class="space-y-1">
					<div class="flex items-center justify-between gap-2">
						<div class="flex items-center gap-2">
							<GitCompareArrows class="size-4 text-warning" />
							<h2 class="text-[15px] font-semibold text-text-primary">Conflictos pendientes</h2>
						</div>
						<span class="font-mono text-[12px] tabular-nums text-text-muted">
							{conflicts.length} {conflicts.length === 1 ? 'conflicto' : 'conflictos'}
						</span>
					</div>
					<p class="text-[13px] text-text-secondary">
						Elige qué versión conservar cuando un elemento se edita en dos dispositivos sin conexión.
					</p>
				</div>

				{#if conflicts.length === 0}
					<div class="flex flex-col items-center justify-center rounded-lg border border-dashed border-border-subtle bg-canvas/50 px-6 py-10 text-center">
						<div class="flex size-11 items-center justify-center rounded-md border border-secure/30 bg-secure-soft text-secure">
							<ShieldCheck class="size-5" />
						</div>
						<p class="mt-3 text-[15px] font-medium text-text-primary">Sin conflictos pendientes</p>
					</div>
				{:else}
					<ul class="space-y-2.5">
						{#each conflicts as conflict (conflict.id)}
							<li class="flex flex-col gap-3 rounded-lg border border-warning/35 bg-warning-soft/25 p-3.5 sm:flex-row sm:items-center sm:justify-between">
								<div class="min-w-0 space-y-1">
									<div class="flex flex-wrap items-center gap-2">
										<span class="inline-flex items-center gap-1 rounded-md border border-warning/40 bg-canvas/80 px-2 py-0.5 font-mono text-[11px] font-medium text-warning">
											{#if conflict.entityType === 'folder'}
												<Folder class="size-3" />
												Carpeta
											{:else}
												<GitCompareArrows class="size-3" />
												Elemento
											{/if}
										</span>
										<p class="truncate text-[15px] font-semibold text-text-primary">
											{conflict.localTitle ??
												conflict.remoteTitle ??
												conflict.localFolderName ??
												conflict.remoteFolderName ??
												'Sin título'}
										</p>
									</div>
									<div class="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[12.5px] text-text-secondary">
										<span>
											Equipo:
											<span class="font-mono text-text-primary" title={conflict.remotePeerId}>
												{formatPeerIdSnippet(conflict.remotePeerId)}
											</span>
										</span>
										<span>{formatTimestamp(conflict.detectedAt)}</span>
									</div>
								</div>

								<Button
									variant="secondary"
									onclick={() => openConflict(conflict)}
									class="h-10"
								>
									<GitCompareArrows class="size-4 text-warning" />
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

{#if qrFullscreenOpen && pairing && pairingDataUrl}
	<div
		class="fixed inset-0 z-50 flex flex-col items-center justify-center gap-4 bg-black/85 p-4 backdrop-blur-sm"
		role="dialog"
		aria-modal="true"
		aria-label="Código QR ampliado"
	>
		<div class="rounded-2xl bg-white p-5 shadow-2xl">
			<img
				src={pairingDataUrl}
				alt="Código QR de emparejamiento ZeroVault ampliado"
				style="image-rendering: pixelated; width: min(82vw, 72vh); height: min(82vw, 72vh);"
				class="block select-none object-contain"
			/>
		</div>
		<div class="flex flex-wrap items-center justify-center gap-3">
			{#if pairingSecondsLeft > 0}
				<span class="rounded-lg bg-black/70 px-3 py-1.5 font-mono text-sm font-medium tabular-nums text-white">
					Expira en {formatCountdown(pairingSecondsLeft)}
				</span>
			{/if}
			<Button variant="secondary" onclick={() => (qrFullscreenOpen = false)} class="h-10 px-5">
				Cerrar
			</Button>
		</div>
	</div>
{/if}

<style>
	.zv-sync-scroll {
		padding-top: max(16px, env(safe-area-inset-top, 0px));
		padding-bottom: max(20px, env(safe-area-inset-bottom, 0px));
	}

	@media (min-width: 768px) {
		.zv-sync-scroll {
			padding-top: 24px;
			padding-bottom: 24px;
		}
	}
</style>
