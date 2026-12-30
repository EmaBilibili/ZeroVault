<script lang="ts">
	import { tick } from 'svelte';
	import {
		Archive,
		ArrowLeft,
		CheckCircle2,
		ChevronDown,
		Eye,
		EyeOff,
		FolderOpen,
		HardDrive,
		Laptop,
		Lock,
		QrCode,
		Upload
	} from 'lucide-svelte';
	import BrandMark from '$lib/components/ui/BrandMark.svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import QrPairingScanner from '$lib/components/sync/QrPairingScanner.svelte';
	import {
		cloneVaultFromPeer,
		isTauriRuntime,
		restoreBackupAndOpen
	} from '$lib/ipc/client';
	import type { VaultStatus } from '$lib/types';
	import { getErrorMessage } from '$lib/utils/format';

	interface Props {
		onback: () => void;
		onunlocked: (status: VaultStatus) => void;
		onvaultSelected: (status: VaultStatus) => void;
		onpickVaultFile: () => void | Promise<void>;
	}

	let { onback, onunlocked, onvaultSelected, onpickVaultFile }: Props = $props();

	type OpenTab = 'pc' | 'backup' | 'file';

	const MAX_BACKUP_BYTES = 60 * 1024 * 1024; // 60 MiB

	let activeTab = $state<OpenTab>('pc');

	// Tab 1: Clone from PC via LAN pairing QR/code
	let pairingInput = $state('');
	let deviceName = $state('');
	let showDeviceName = $state(false);
	let pcMasterPassword = $state('');
	let showPcPassword = $state(false);
	let qrSuccessMsg = $state<string | null>(null);
	let cloning = $state(false);
	let pcError = $state<string | null>(null);
	let qrScanner = $state<QrPairingScanner | null>(null);
	let pcMasterPasswordInput = $state<HTMLInputElement | null>(null);

	// Tab 2: Restore encrypted .zvbak backup
	let backupFile = $state<File | null>(null);
	let backupPassword = $state('');
	let showBackupPassword = $state(false);
	let differentMasterPassword = $state(false);
	let backupMasterPassword = $state('');
	let showBackupMasterPassword = $state(false);
	let restoring = $state(false);
	let backupError = $state<string | null>(null);
	let backupFileInput = $state<HTMLInputElement | null>(null);

	// Tab 3: Open existing .vaultdb file
	let pickingVaultFile = $state(false);
	let fileError = $state<string | null>(null);

	const isBusy = $derived(cloning || restoring || pickingVaultFile);
	const canClone = $derived(
		!isBusy && pairingInput.trim().length > 0 && pcMasterPassword.length > 0
	);
	const canRestore = $derived(
		!isBusy &&
			backupFile !== null &&
			backupPassword.length > 0 &&
			(!differentMasterPassword || backupMasterPassword.length > 0)
	);

	function formatBytes(bytes: number): string {
		if (bytes < 1024) return `${bytes} B`;
		if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
		return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
	}

	function readFileAsBase64(file: File): Promise<string> {
		return new Promise((resolve, reject) => {
			const reader = new FileReader();
			reader.onload = () => {
				const result = typeof reader.result === 'string' ? reader.result : '';
				const commaIdx = result.indexOf(',');
				const base64 = commaIdx >= 0 ? result.slice(commaIdx + 1) : result;
				if (!base64) {
					reject(new Error('No se pudo leer el archivo seleccionado.'));
					return;
				}
				resolve(base64);
			};
			reader.onerror = () => reject(new Error('No se pudo leer el archivo seleccionado.'));
			reader.readAsDataURL(file);
		});
	}

	async function handleQrDecoded(payload: string): Promise<void> {
		pairingInput = payload;
		pcError = null;
		qrSuccessMsg = 'QR leído correctamente';
		await tick();
		pcMasterPasswordInput?.focus();
	}

	function handleQrScanError(): void {
		qrSuccessMsg = null;
		pcError = null;
	}

	function formatCloneError(err: unknown): string {
		const raw = getErrorMessage(err, 'No se pudo traer la bóveda desde tu PC.');
		const lower = raw.toLowerCase();

		if (
			lower.includes('expir') ||
			lower.includes('caduc') ||
			lower.includes('410') ||
			lower.includes('invalid token') ||
			lower.includes('token inválido') ||
			lower.includes('unauthorized')
		) {
			return 'El código de emparejamiento expiró o ya fue usado. Genera uno nuevo en tu PC e inténtalo de nuevo.';
		}
		if (
			lower.includes('fingerprint') ||
			lower.includes('huella') ||
			lower.includes('certificate') ||
			lower.includes('certificado') ||
			lower.includes('tls')
		) {
			return 'La huella de seguridad TLS no coincide con el código QR. Genera un código nuevo en tu PC y vuelve a intentarlo.';
		}
		if (
			lower.includes('contraseña') ||
			lower.includes('password') ||
			lower.includes('incorrect') ||
			lower.includes('invalid_key') ||
			lower.includes('wrong key') ||
			lower.includes('decrypt') ||
			lower.includes('descifrar') ||
			lower.includes('cipher')
		) {
			return 'Contraseña maestra incorrecta. Verifica que sea la misma contraseña que usas en tu PC.';
		}
		if (
			lower.includes('connect') ||
			lower.includes('timed out') ||
			lower.includes('timeout') ||
			lower.includes('unreachable') ||
			lower.includes('refused') ||
			lower.includes('network') ||
			lower.includes('dns') ||
			lower.includes('econn') ||
			lower.includes('no route') ||
			lower.includes('no se pudo conectar') ||
			lower.includes('firewall') ||
			lower.includes('error sending request') ||
			lower.includes('host')
		) {
			const baseMsg =
				'No se pudo conectar con tu PC. Comprueba que ambos estén en la misma red (Wi-Fi/Ethernet), que el servidor LAN esté activo y que el firewall de tu PC permita el puerto (ej. 8443/tcp).';
			const trimmedRaw = raw.trim();
			const detail = trimmedRaw.length > 260 ? `${trimmedRaw.slice(0, 260)}…` : trimmedRaw;
			return detail && detail !== baseMsg ? `${baseMsg}\nDetalle: ${detail}` : baseMsg;
		}
		return raw;
	}

	function formatBackupError(err: unknown): string {
		const raw = getErrorMessage(err, 'No se pudo restaurar el backup.');
		const lower = raw.toLowerCase();

		if (
			lower.includes('contraseña') ||
			lower.includes('password') ||
			lower.includes('decrypt') ||
			lower.includes('descifrar') ||
			lower.includes('cipher') ||
			lower.includes('mac')
		) {
			return 'No se pudo descifrar el backup o la bóveda. Revisa la contraseña ingresada.';
		}
		if (lower.includes('format') || lower.includes('magic') || lower.includes('corrupt')) {
			return 'El archivo seleccionado no parece ser un backup .zvbak válido de ZeroVault.';
		}
		return raw;
	}

	function switchTab(next: OpenTab): void {
		if (isBusy || activeTab === next) return;
		qrScanner?.stop();
		pcError = null;
		backupError = null;
		fileError = null;
		activeTab = next;
	}

	function handleBack(): void {
		if (isBusy) return;
		qrScanner?.stop();
		pcMasterPassword = '';
		backupPassword = '';
		backupMasterPassword = '';
		onback();
	}

	async function handleCloneSubmit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (!canClone) return;
		qrScanner?.stop();
		pcError = null;

		if (!isTauriRuntime()) {
			pcError = 'Esta función requiere ejecutar ZeroVault en la aplicación nativa.';
			return;
		}

		cloning = true;
		try {
			const status = await cloneVaultFromPeer(
				pairingInput.trim(),
				pcMasterPassword,
				undefined,
				deviceName.trim() || undefined
			);
			pcMasterPassword = '';
			pairingInput = '';
			qrSuccessMsg = null;
			if (status.unlocked) {
				onunlocked(status);
			} else if (status.hasVault) {
				onvaultSelected(status);
			} else {
				onunlocked(status);
			}
		} catch (err) {
			pcError = formatCloneError(err);
		} finally {
			cloning = false;
		}
	}

	function handleBackupFileSelected(e: Event): void {
		const input = e.currentTarget as HTMLInputElement;
		const file = input.files?.[0];
		input.value = '';
		if (!file) return;

		backupError = null;
		if (file.size === 0) {
			backupError = 'El archivo seleccionado está vacío.';
			backupFile = null;
			return;
		}
		if (file.size > MAX_BACKUP_BYTES) {
			backupError = 'El archivo supera el límite máximo permitido de 60 MiB.';
			backupFile = null;
			return;
		}
		backupFile = file;
	}

	async function handleRestoreSubmit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (!canRestore || !backupFile) return;
		backupError = null;

		if (!isTauriRuntime()) {
			backupError = 'Esta función requiere ejecutar ZeroVault en la aplicación nativa.';
			return;
		}

		restoring = true;
		try {
			const backupBase64 = await readFileAsBase64(backupFile);
			const status = await restoreBackupAndOpen({
				srcPath: null,
				backupBase64,
				backupPassword,
				masterPassword: differentMasterPassword ? backupMasterPassword : null
			});
			backupPassword = '';
			backupMasterPassword = '';
			backupFile = null;

			if (status.unlocked) {
				onunlocked(status);
			} else if (status.hasVault) {
				onvaultSelected(status);
			}
		} catch (err) {
			backupError = formatBackupError(err);
		} finally {
			restoring = false;
		}
	}

	async function handlePickVaultFile(): Promise<void> {
		if (isBusy) return;
		fileError = null;
		pickingVaultFile = true;
		try {
			await onpickVaultFile();
		} catch (err) {
			fileError = getErrorMessage(err, 'No se pudo seleccionar el archivo .vaultdb.');
		} finally {
			pickingVaultFile = false;
		}
	}
</script>

<main
	class="flex min-h-screen items-center justify-center overflow-x-hidden bg-canvas px-4 py-6 text-text-primary sm:py-8"
>
	<div class="w-full max-w-lg min-w-0 space-y-5">
		<!-- Top navigation + heading -->
		<div class="space-y-3">
			<button
				type="button"
				onclick={handleBack}
				disabled={isBusy}
				class="inline-flex min-h-[40px] cursor-pointer items-center gap-1.5 rounded-md px-2 py-1.5 text-xs font-medium text-text-secondary transition-colors hover:bg-surface hover:text-text-primary disabled:cursor-not-allowed disabled:opacity-50 sm:min-h-0"
			>
				<ArrowLeft class="h-4 w-4" />
				<span>Volver</span>
			</button>

			<div class="flex items-center gap-3">
				<div
					class="flex h-11 w-11 shrink-0 items-center justify-center rounded-lg border border-border-strong bg-surface"
				>
					<BrandMark size={26} />
				</div>
				<div class="min-w-0">
					<h1 class="text-xl font-semibold tracking-tight text-text-primary">
						Abrir bóveda existente
					</h1>
					<p class="text-xs text-text-secondary">
						Elige cómo quieres traer o abrir tu bóveda en este dispositivo.
					</p>
				</div>
			</div>
		</div>

		<!-- Main card -->
		<section
			class="min-w-0 overflow-hidden rounded-lg border border-border-strong bg-surface"
		>
			<!-- Mechanical flat underline tabs (100% safe at 360px) -->
			<div
				role="tablist"
				aria-label="Método para abrir bóveda"
				class="grid grid-cols-3 border-b border-border-subtle bg-canvas/50"
			>
				<button
					type="button"
					role="tab"
					aria-selected={activeTab === 'pc'}
					disabled={isBusy}
					onclick={() => switchTab('pc')}
					class="relative flex min-h-[56px] min-w-0 cursor-pointer flex-col items-center justify-center gap-0.5 border-b-2 px-1.5 py-2.5 text-center transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-accent/50 disabled:cursor-not-allowed disabled:opacity-60 sm:px-3 {activeTab ===
					'pc'
						? 'border-accent bg-surface text-text-primary'
						: 'border-transparent text-text-secondary hover:bg-surface-hover/50 hover:text-text-primary'}"
				>
					<div class="flex max-w-full items-center gap-1.5">
						<Laptop
							class="h-3.5 w-3.5 shrink-0 {activeTab === 'pc' ? 'text-accent' : 'text-text-muted'}"
						/>
						<span class="truncate text-xs font-medium">
							<span class="sm:hidden">Mi PC</span>
							<span class="hidden sm:inline">Desde mi PC</span>
						</span>
					</div>
					<span
						class="truncate font-mono text-[9px] tracking-[0.08em] uppercase {activeTab === 'pc'
							? 'text-accent'
							: 'text-text-muted'}"
					>
						<span class="sm:hidden">QR · REC</span>
						<span class="hidden sm:inline">RECOMENDADO</span>
					</span>
				</button>

				<button
					type="button"
					role="tab"
					aria-selected={activeTab === 'backup'}
					disabled={isBusy}
					onclick={() => switchTab('backup')}
					class="relative flex min-h-[56px] min-w-0 cursor-pointer flex-col items-center justify-center gap-0.5 border-b-2 border-l border-l-border-subtle px-1.5 py-2.5 text-center transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-accent/50 disabled:cursor-not-allowed disabled:opacity-60 sm:px-3 {activeTab ===
					'backup'
						? 'border-b-accent bg-surface text-text-primary'
						: 'border-b-transparent text-text-secondary hover:bg-surface-hover/50 hover:text-text-primary'}"
				>
					<div class="flex max-w-full items-center gap-1.5">
						<Archive
							class="h-3.5 w-3.5 shrink-0 {activeTab === 'backup'
								? 'text-accent'
								: 'text-text-muted'}"
						/>
						<span class="truncate text-xs font-medium">Backup</span>
					</div>
					<span
						class="truncate font-mono text-[9px] tracking-[0.06em] {activeTab === 'backup'
							? 'text-accent'
							: 'text-text-muted'}"
					>
						.zvbak
					</span>
				</button>

				<button
					type="button"
					role="tab"
					aria-selected={activeTab === 'file'}
					disabled={isBusy}
					onclick={() => switchTab('file')}
					class="relative flex min-h-[56px] min-w-0 cursor-pointer flex-col items-center justify-center gap-0.5 border-b-2 border-l border-l-border-subtle px-1.5 py-2.5 text-center transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-accent/50 disabled:cursor-not-allowed disabled:opacity-60 sm:px-3 {activeTab ===
					'file'
						? 'border-b-accent bg-surface text-text-primary'
						: 'border-b-transparent text-text-secondary hover:bg-surface-hover/50 hover:text-text-primary'}"
				>
					<div class="flex max-w-full items-center gap-1.5">
						<HardDrive
							class="h-3.5 w-3.5 shrink-0 {activeTab === 'file' ? 'text-accent' : 'text-text-muted'}"
						/>
						<span class="truncate text-xs font-medium">Archivo</span>
					</div>
					<span
						class="truncate font-mono text-[9px] tracking-[0.06em] {activeTab === 'file'
							? 'text-accent'
							: 'text-text-muted'}"
					>
						.vaultdb
					</span>
				</button>
			</div>

			<div class="p-4 sm:p-6">
				{#if activeTab === 'pc'}
					<!-- Tab 1: Clone from PC via QR / Pairing code -->
					<div role="tabpanel" class="space-y-4">
						<!-- Compact 3-step technical guide -->
						<div class="overflow-hidden rounded-md border border-border-subtle bg-canvas/60">
							<div
								class="border-b border-border-subtle px-3 py-1.5 font-mono text-[10px] font-medium tracking-[0.12em] text-text-muted uppercase"
							>
								Cómo funciona en 3 pasos
							</div>
							<ol class="divide-y divide-border-subtle text-xs leading-relaxed text-text-secondary">
								<li class="flex items-start gap-2.5 px-3 py-2">
									<span
										class="mt-0.5 shrink-0 font-mono text-[11px] font-semibold text-accent tabular-nums"
									>
										01
									</span>
									<span class="min-w-0">
										En tu PC, abre ZeroVault →
										<strong class="font-medium text-text-primary">
											Ajustes → Sincronización LAN
										</strong>
										y activa el servidor local.
									</span>
								</li>
								<li class="flex items-start gap-2.5 px-3 py-2">
									<span
										class="mt-0.5 shrink-0 font-mono text-[11px] font-semibold text-accent tabular-nums"
									>
										02
									</span>
									<span class="min-w-0">
										Pulsa
										<strong class="font-medium text-text-primary">
											«Generar código / QR de emparejamiento»
										</strong>.
									</span>
								</li>
								<li class="flex items-start gap-2.5 px-3 py-2">
									<span
										class="mt-0.5 shrink-0 font-mono text-[11px] font-semibold text-accent tabular-nums"
									>
										03
									</span>
									<span class="min-w-0 break-words">
										Escanea ese QR con la cámara o pega el código
										<code
											class="rounded border border-border-subtle bg-surface px-1 py-0.5 font-mono text-[10px] text-text-primary break-all"
										>
											ZVP2:... o zerovault-pair://...
										</code>
										aquí abajo.
									</span>
								</li>
							</ol>
						</div>

						<QrPairingScanner
							bind:this={qrScanner}
							disabled={cloning}
							ondecoded={(text) => void handleQrDecoded(text)}
							onerror={handleQrScanError}
						/>

						{#if qrSuccessMsg}
							<div
								class="flex items-center gap-2 rounded-md border border-secure/40 bg-secure-soft px-3 py-2 text-xs text-secure"
							>
								<CheckCircle2 class="h-4 w-4 shrink-0" />
								<span>{qrSuccessMsg}</span>
							</div>
						{/if}

						<form onsubmit={handleCloneSubmit} class="space-y-4">
							<!-- Pairing code / URI -->
							<div class="space-y-1.5">
								<label
									for="open-pairing-input"
									class="flex items-center gap-1.5 text-xs font-medium text-text-secondary"
								>
									<QrCode class="h-3.5 w-3.5 text-text-muted" />
									<span>Código de emparejamiento</span>
								</label>
								<textarea
									id="open-pairing-input"
									rows={3}
									bind:value={pairingInput}
									oninput={() => {
										if (!pairingInput.trim()) qrSuccessMsg = null;
									}}
									disabled={isBusy}
									placeholder="ZVP2:..., zerovault-pair://... o JSON de emparejamiento"
									class="w-full resize-none rounded-md border border-border-strong bg-surface-elevated px-3 py-2 font-mono text-xs text-text-primary placeholder:font-sans placeholder:text-text-muted focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent disabled:cursor-not-allowed disabled:opacity-60"
								></textarea>
							</div>

							<!-- Collapsible optional device name -->
							<div class="space-y-2">
								<button
									type="button"
									onclick={() => (showDeviceName = !showDeviceName)}
									class="inline-flex min-h-[36px] cursor-pointer items-center gap-1.5 text-[11px] font-medium text-text-muted transition-colors hover:text-text-secondary sm:min-h-0"
								>
									<ChevronDown
										class="h-3.5 w-3.5 transition-transform {showDeviceName ? 'rotate-180' : ''}"
									/>
									<span>Nombre de este dispositivo (opcional)</span>
								</button>

								{#if showDeviceName}
									<input
										id="open-device-name"
										type="text"
										bind:value={deviceName}
										disabled={isBusy}
										placeholder="Ej. Mi teléfono"
										class="min-h-[44px] w-full rounded-md border border-border-strong bg-surface-elevated px-3 text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent disabled:cursor-not-allowed disabled:opacity-60 sm:h-10 sm:min-h-0"
									/>
								{/if}
							</div>

							<!-- Master password -->
							<div class="space-y-1.5">
								<label for="open-pc-master-pw" class="block text-xs font-medium text-text-secondary">
									Contraseña maestra
								</label>
								<div class="relative">
									<Lock
										class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-text-muted"
									/>
									<input
										bind:this={pcMasterPasswordInput}
										id="open-pc-master-pw"
										type={showPcPassword ? 'text' : 'password'}
										bind:value={pcMasterPassword}
										autocomplete="current-password"
										disabled={isBusy}
										placeholder="Escribe tu contraseña maestra"
										class="min-h-[44px] w-full rounded-md border border-border-strong bg-surface-elevated pl-9 pr-11 text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent disabled:cursor-not-allowed disabled:opacity-60 sm:h-10 sm:min-h-0 sm:pr-10 {showPcPassword
											? 'font-mono'
											: ''}"
									/>
									<button
										type="button"
										onclick={() => (showPcPassword = !showPcPassword)}
										aria-label={showPcPassword ? 'Ocultar contraseña' : 'Mostrar contraseña'}
										class="absolute right-1 top-1/2 flex h-9 w-9 -translate-y-1/2 cursor-pointer items-center justify-center rounded-md text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary sm:right-1.5 sm:h-7 sm:w-7"
									>
										{#if showPcPassword}
											<EyeOff class="h-4 w-4" />
										{:else}
											<Eye class="h-4 w-4" />
										{/if}
									</button>
								</div>
								<p
									class="flex items-start gap-1.5 pt-0.5 text-[11px] leading-relaxed text-text-muted"
								>
									<Lock class="mt-0.5 h-3 w-3 shrink-0 text-secure" />
									<span>
										Tu contraseña maestra nunca se envía por la red: solo se usa en este dispositivo
										para verificar y abrir tu bóveda cifrada.
									</span>
								</p>
							</div>

							{#if pcError}
								<div
									role="alert"
									class="whitespace-pre-line break-words rounded-md border border-danger/40 bg-danger-soft px-3 py-2 text-xs leading-relaxed text-danger"
								>
									{pcError}
								</div>
							{/if}

							<Button
								type="submit"
								variant="primary"
								disabled={!canClone}
								loading={cloning}
								class="min-h-[44px] w-full sm:h-11"
							>
								{cloning ? 'Descargando bóveda cifrada y verificando…' : 'Traer y abrir bóveda'}
							</Button>
						</form>
					</div>
				{:else if activeTab === 'backup'}
					<!-- Tab 2: Restore encrypted .zvbak backup -->
					<div role="tabpanel" class="space-y-4">
						<p class="text-xs leading-relaxed text-text-secondary">
							Restaura un archivo de respaldo cifrado
							<code
								class="rounded border border-border-subtle bg-canvas px-1 py-0.5 font-mono text-[11px] text-text-primary"
							>
								.zvbak
							</code>
							exportado previamente desde ZeroVault (hasta 60 MiB).
						</p>

						<input
							bind:this={backupFileInput}
							type="file"
							accept=".zvbak,*/*"
							class="hidden"
							onchange={handleBackupFileSelected}
						/>

						<div
							class="flex flex-col items-center justify-center gap-2.5 rounded-lg border border-dashed border-border-strong bg-canvas/60 p-4 text-center"
						>
							{#if backupFile}
								<div
									class="flex h-10 w-10 items-center justify-center rounded-md border border-secure/40 bg-secure-soft text-secure"
								>
									<Archive class="h-5 w-5" />
								</div>
								<div class="min-w-0 max-w-full">
									<p class="truncate font-mono text-xs font-medium text-text-primary">
										{backupFile.name}
									</p>
									<p class="font-mono text-[11px] text-text-muted tabular-nums">
										{formatBytes(backupFile.size)}
									</p>
								</div>
								<Button
									type="button"
									variant="ghost"
									size="sm"
									disabled={isBusy}
									onclick={() => backupFileInput?.click()}
								>
									Cambiar archivo
								</Button>
							{:else}
								<div
									class="flex h-10 w-10 items-center justify-center rounded-md border border-border-subtle bg-surface-elevated text-text-secondary"
								>
									<Upload class="h-5 w-5" />
								</div>
								<p class="text-xs text-text-secondary">
									Selecciona tu archivo de respaldo cifrado (.zvbak)
								</p>
								<Button
									type="button"
									variant="secondary"
									disabled={isBusy}
									onclick={() => backupFileInput?.click()}
									class="min-h-[44px] sm:min-h-0"
								>
									<FolderOpen class="h-4 w-4" />
									Elegir archivo .zvbak
								</Button>
							{/if}
						</div>

						<form onsubmit={handleRestoreSubmit} class="space-y-4">
							<div class="space-y-1.5">
								<label for="open-backup-pw" class="block text-xs font-medium text-text-secondary">
									Contraseña del backup
								</label>
								<div class="relative">
									<Lock
										class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-text-muted"
									/>
									<input
										id="open-backup-pw"
										type={showBackupPassword ? 'text' : 'password'}
										bind:value={backupPassword}
										autocomplete="current-password"
										disabled={isBusy}
										placeholder="Contraseña con la que cifraste el backup"
										class="min-h-[44px] w-full rounded-md border border-border-strong bg-surface-elevated pl-9 pr-11 text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent disabled:cursor-not-allowed disabled:opacity-60 sm:h-10 sm:min-h-0 sm:pr-10 {showBackupPassword
											? 'font-mono'
											: ''}"
									/>
									<button
										type="button"
										onclick={() => (showBackupPassword = !showBackupPassword)}
										aria-label={showBackupPassword ? 'Ocultar contraseña' : 'Mostrar contraseña'}
										class="absolute right-1 top-1/2 flex h-9 w-9 -translate-y-1/2 cursor-pointer items-center justify-center rounded-md text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary sm:right-1.5 sm:h-7 sm:w-7"
									>
										{#if showBackupPassword}
											<EyeOff class="h-4 w-4" />
										{:else}
											<Eye class="h-4 w-4" />
										{/if}
									</button>
								</div>
							</div>

							<label
								class="flex min-h-[40px] cursor-pointer items-center gap-2.5 rounded-md px-1 py-0.5 text-xs text-text-secondary select-none sm:min-h-0"
							>
								<input
									type="checkbox"
									bind:checked={differentMasterPassword}
									disabled={isBusy}
									class="h-4 w-4 rounded border-border-strong bg-surface-elevated accent-accent"
								/>
								<span>La contraseña maestra de la bóveda es diferente</span>
							</label>

							{#if differentMasterPassword}
								<div class="space-y-1.5">
									<label
										for="open-backup-master-pw"
										class="block text-xs font-medium text-text-secondary"
									>
										Contraseña maestra de la bóveda
									</label>
									<div class="relative">
										<Lock
											class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-text-muted"
										/>
										<input
											id="open-backup-master-pw"
											type={showBackupMasterPassword ? 'text' : 'password'}
											bind:value={backupMasterPassword}
											autocomplete="current-password"
											disabled={isBusy}
											placeholder="Contraseña maestra para desbloquear la bóveda"
											class="min-h-[44px] w-full rounded-md border border-border-strong bg-surface-elevated pl-9 pr-11 text-sm text-text-primary placeholder:text-text-muted focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent disabled:cursor-not-allowed disabled:opacity-60 sm:h-10 sm:min-h-0 sm:pr-10 {showBackupMasterPassword
												? 'font-mono'
												: ''}"
										/>
										<button
											type="button"
											onclick={() => (showBackupMasterPassword = !showBackupMasterPassword)}
											aria-label={showBackupMasterPassword
												? 'Ocultar contraseña maestra'
												: 'Mostrar contraseña maestra'}
											class="absolute right-1 top-1/2 flex h-9 w-9 -translate-y-1/2 cursor-pointer items-center justify-center rounded-md text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary sm:right-1.5 sm:h-7 sm:w-7"
										>
											{#if showBackupMasterPassword}
												<EyeOff class="h-4 w-4" />
											{:else}
												<Eye class="h-4 w-4" />
											{/if}
										</button>
									</div>
								</div>
							{/if}

							{#if backupError}
								<div
									role="alert"
									class="rounded-md border border-danger/40 bg-danger-soft px-3 py-2 text-xs leading-relaxed text-danger"
								>
									{backupError}
								</div>
							{/if}

							<Button
								type="submit"
								variant="primary"
								disabled={!canRestore}
								loading={restoring}
								class="min-h-[44px] w-full sm:h-11"
							>
								{restoring ? 'Restaurando y verificando backup…' : 'Restaurar y abrir'}
							</Button>
						</form>
					</div>
				{:else}
					<!-- Tab 3: Open existing local .vaultdb file -->
					<div role="tabpanel" class="space-y-4">
						<div
							class="flex flex-col items-center gap-3 rounded-lg border border-border-subtle bg-canvas/60 px-4 py-6 text-center"
						>
							<div
								class="flex h-12 w-12 items-center justify-center rounded-md border border-border-strong bg-surface text-accent"
							>
								<HardDrive class="h-6 w-6" />
							</div>
							<p class="max-w-sm text-xs leading-relaxed text-text-secondary">
								Si ya tienes un archivo
								<code
									class="rounded border border-border-subtle bg-surface px-1 py-0.5 font-mono text-[11px] text-text-primary"
								>
									.vaultdb
								</code>
								en este dispositivo, selecciónalo directamente.
							</p>
							<Button
								type="button"
								variant="primary"
								loading={pickingVaultFile}
								disabled={isBusy}
								onclick={() => void handlePickVaultFile()}
								class="mt-1 min-h-[44px] w-full sm:h-11 sm:w-auto sm:px-6"
							>
								<FolderOpen class="h-4 w-4" />
								<span>Seleccionar archivo .vaultdb</span>
							</Button>
						</div>

						{#if fileError}
							<div
								role="alert"
								class="rounded-md border border-danger/40 bg-danger-soft px-3 py-2 text-xs leading-relaxed text-danger"
							>
								{fileError}
							</div>
						{/if}
					</div>
				{/if}
			</div>
		</section>
	</div>
</main>
