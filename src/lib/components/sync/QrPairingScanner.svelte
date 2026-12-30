<script lang="ts">
	import { onDestroy, tick } from 'svelte';
	import { Camera, Image as ImageIcon, ScanLine, X } from 'lucide-svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import { decodePairingQrBytes, isTauriRuntime } from '$lib/ipc/client';
	import { uiState } from '$lib/state/ui.svelte';
	import { getErrorMessage } from '$lib/utils/format';

	interface Props {
		disabled?: boolean;
		compact?: boolean;
		ondecoded: (pairingText: string) => void;
		onerror?: (message: string) => void;
	}

	let { disabled = false, compact = false, ondecoded, onerror }: Props = $props();

	const MAX_QR_IMAGE_BYTES = 20 * 1024 * 1024; // 20 MiB
	const MAX_RAW_LOSSLESS_BYTES = 6 * 1024 * 1024; // 6 MiB
	const MAX_QR_CANVAS_DIM = 2200;
	const QR_JPEG_QUALITY = 0.95;
	const LIVE_QR_SCAN_INTERVAL_MS = 400;
	const LIVE_QR_MAX_CANVAS_DIM = 1440;
	const LIVE_QR_JPEG_QUALITY = 0.92;
	const CAMERA_UNAVAILABLE_MSG =
		'No se pudo abrir la cámara en vivo. Puedes usar «Tomar foto del QR» o pegar el código manualmente.';

	interface DetectedBarcode {
		rawValue?: string;
	}

	interface BarcodeDetectorLike {
		detect(source: ImageBitmapSource): Promise<DetectedBarcode[]>;
	}

	interface BarcodeDetectorConstructor {
		new (options?: { formats?: string[] }): BarcodeDetectorLike;
		getSupportedFormats?: () => Promise<string[]>;
	}

	let decodingQr = $state(false);
	let decodingSource = $state<'camera' | 'gallery' | null>(null);
	let liveScanOpen = $state(false);
	let startingCamera = $state(false);
	let scanError = $state<string | null>(null);

	let qrCameraInput = $state<HTMLInputElement | null>(null);
	let qrGalleryInput = $state<HTMLInputElement | null>(null);
	let liveVideoEl = $state<HTMLVideoElement | null>(null);

	let liveStream: MediaStream | null = null;
	let liveScanTimer: ReturnType<typeof setTimeout> | null = null;
	let liveScanInFlight = false;
	let liveScanSessionId = 0;
	let liveBarcodeDetector: BarcodeDetectorLike | null = null;
	let liveBarcodeDetectorFailed = false;
	let liveFrameCount = 0;
	let liveCanvas: HTMLCanvasElement | null = null;
	let scanStatusText = $state('Escaneando QR en vivo…');

	function reportError(message: string): void {
		scanError = message;
		onerror?.(message);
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

	function drawSourceToJpegBase64(
		source: CanvasImageSource,
		width: number,
		height: number,
		maxDim = MAX_QR_CANVAS_DIM,
		quality = QR_JPEG_QUALITY,
		existingCanvas?: HTMLCanvasElement | null
	): string {
		if (!Number.isFinite(width) || !Number.isFinite(height) || width <= 0 || height <= 0) {
			throw new Error('Dimensiones de imagen inválidas.');
		}
		let targetW = Math.round(width);
		let targetH = Math.round(height);
		const maxSide = Math.max(width, height);
		if (maxSide > maxDim) {
			const scale = maxDim / maxSide;
			targetW = Math.max(1, Math.round(width * scale));
			targetH = Math.max(1, Math.round(height * scale));
		}

		const canvas = existingCanvas ?? document.createElement('canvas');
		canvas.width = targetW;
		canvas.height = targetH;
		const ctx = canvas.getContext('2d');
		if (!ctx) {
			throw new Error('Canvas 2D no disponible.');
		}
		// Fill white so transparent QR screenshots don't render with black backgrounds in JPEG
		ctx.fillStyle = '#ffffff';
		ctx.fillRect(0, 0, targetW, targetH);
		ctx.imageSmoothingEnabled = true;
		ctx.imageSmoothingQuality = 'high';
		ctx.drawImage(source, 0, 0, targetW, targetH);

		const dataUrl = canvas.toDataURL('image/jpeg', quality);
		const commaIdx = dataUrl.indexOf(',');
		const base64 = commaIdx >= 0 ? dataUrl.slice(commaIdx + 1) : '';
		if (!base64) {
			throw new Error('No se pudo exportar la imagen redimensionada.');
		}
		return base64;
	}

	function isValidPairingPayload(raw: string): boolean {
		const trimmed = raw.trim();
		if (!trimmed) return false;
		if (trimmed.startsWith('ZVP2:') || trimmed.startsWith('zvp2:')) {
			return trimmed.length > 20;
		}
		if (trimmed.startsWith('zerovault-pair://')) {
			return trimmed.length > 'zerovault-pair://'.length;
		}
		if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
			try {
				const parsed: unknown = JSON.parse(trimmed);
				if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
					const obj = parsed as Record<string, unknown>;
					return (
						typeof obj.address === 'string' &&
						obj.address.trim().length > 0 &&
						typeof obj.fingerprint === 'string' &&
						obj.fingerprint.trim().length > 0 &&
						typeof obj.token === 'string' &&
						obj.token.trim().length > 0
					);
				}
			} catch {
				return false;
			}
		}
		return false;
	}

	async function createBarcodeDetector(): Promise<BarcodeDetectorLike | null> {
		if (typeof window === 'undefined' || !('BarcodeDetector' in window)) {
			return null;
		}
		const Ctor = (window as unknown as { BarcodeDetector?: BarcodeDetectorConstructor })
			.BarcodeDetector;
		if (typeof Ctor !== 'function') return null;

		try {
			if (typeof Ctor.getSupportedFormats === 'function') {
				const formats = await Ctor.getSupportedFormats();
				if (Array.isArray(formats) && !formats.includes('qr_code')) {
					return null;
				}
			}
			return new Ctor({ formats: ['qr_code'] });
		} catch {
			try {
				return new Ctor();
			} catch {
				return null;
			}
		}
	}

	function stopLiveQrScanner(): void {
		liveScanSessionId += 1;
		if (liveScanTimer !== null) {
			clearTimeout(liveScanTimer);
			liveScanTimer = null;
		}
		if (liveStream) {
			for (const track of liveStream.getTracks()) {
				try {
					track.stop();
				} catch {
					// Ignore already stopped tracks
				}
			}
			liveStream = null;
		}
		if (liveVideoEl) {
			liveVideoEl.pause();
			liveVideoEl.srcObject = null;
		}
		liveBarcodeDetector = null;
		liveBarcodeDetectorFailed = false;
		liveFrameCount = 0;
		liveScanInFlight = false;
		startingCamera = false;
		liveScanOpen = false;
		scanStatusText = 'Escaneando QR en vivo…';
	}

	export function stop(): void {
		stopLiveQrScanner();
	}

	function handleLiveQrDetected(payload: string): void {
		stopLiveQrScanner();
		scanError = null;
		ondecoded(payload);
	}

	function scheduleNextLiveScan(sessionId: number): void {
		if (sessionId !== liveScanSessionId || !liveScanOpen) return;
		if (liveScanTimer !== null) {
			clearTimeout(liveScanTimer);
		}
		liveScanTimer = setTimeout(() => {
			liveScanTimer = null;
			void scanLiveQrFrame(sessionId);
		}, LIVE_QR_SCAN_INTERVAL_MS);
	}

	async function scanLiveQrFrame(sessionId: number): Promise<void> {
		if (sessionId !== liveScanSessionId || !liveScanOpen || liveScanInFlight) return;
		if (!liveStream || liveStream.getVideoTracks().every((t) => t.readyState === 'ended')) {
			stopLiveQrScanner();
			return;
		}

		const video = liveVideoEl;
		if (!video || video.readyState < 2 || video.videoWidth <= 0 || video.videoHeight <= 0) {
			scheduleNextLiveScan(sessionId);
			return;
		}

		liveScanInFlight = true;
		liveFrameCount += 1;
		let detectedPayload: string | null = null;
		try {
			if (liveBarcodeDetector && !liveBarcodeDetectorFailed) {
				try {
					const barcodes = await liveBarcodeDetector.detect(video);
					if (sessionId !== liveScanSessionId) return;
					for (const barcode of barcodes) {
						const raw = barcode.rawValue?.trim() ?? '';
						if (isValidPairingPayload(raw)) {
							detectedPayload = raw;
							break;
						}
					}
				} catch {
					liveBarcodeDetectorFailed = true;
				}
			}

			// Always fall back to Rust rqrr decoding even if BarcodeDetector exists and silently returns []
			// (common on Android WebViews without MLKit barcode module downloaded).
			const shouldRunRustDecoder =
				!liveBarcodeDetector || liveBarcodeDetectorFailed || liveFrameCount % 2 === 0;

			if (!detectedPayload && shouldRunRustDecoder && isTauriRuntime()) {
				try {
					if (!liveCanvas && typeof document !== 'undefined') {
						liveCanvas = document.createElement('canvas');
					}
					const frameBase64 = drawSourceToJpegBase64(
						video,
						video.videoWidth,
						video.videoHeight,
						LIVE_QR_MAX_CANVAS_DIM,
						LIVE_QR_JPEG_QUALITY,
						liveCanvas
					);
					const decoded = await decodePairingQrBytes(frameBase64);
					if (sessionId !== liveScanSessionId) return;
					const trimmed = decoded.trim();
					if (isValidPairingPayload(trimmed)) {
						detectedPayload = trimmed;
					}
				} catch {
					// No QR detected in this frame yet; continue scanning
				}
			}
		} finally {
			liveScanInFlight = false;
		}

		if (sessionId !== liveScanSessionId) return;
		if (detectedPayload) {
			handleLiveQrDetected(detectedPayload);
			return;
		}

		scheduleNextLiveScan(sessionId);
	}

	async function startLiveQrScanner(): Promise<void> {
		if (disabled || decodingQr || startingCamera || liveScanOpen) return;

		scanError = null;

		if (
			typeof navigator === 'undefined' ||
			!navigator.mediaDevices ||
			typeof navigator.mediaDevices.getUserMedia !== 'function'
		) {
			reportError(CAMERA_UNAVAILABLE_MSG);
			return;
		}

		liveScanSessionId += 1;
		const sessionId = liveScanSessionId;
		startingCamera = true;
		// Prevent Android background auto-lock from locking the vault during the CAMERA permission prompt
		uiState.suspendBackgroundLock(60_000);

		try {
			const stream = await navigator.mediaDevices.getUserMedia({
				video: {
					facingMode: { ideal: 'environment' },
					width: { ideal: 1920 },
					height: { ideal: 1080 }
				},
				audio: false
			});

			// Request continuous autofocus when supported by Android WebView / Camera2
			const videoTrack = stream.getVideoTracks()[0];
			if (videoTrack && typeof videoTrack.applyConstraints === 'function') {
				try {
					await videoTrack.applyConstraints({
						advanced: [{ focusMode: 'continuous' } as MediaTrackConstraintSet]
					});
				} catch {
					// Unsupported on some browsers/WebViews; continue normally
				}
			}

			if (sessionId !== liveScanSessionId) {
				for (const track of stream.getTracks()) {
					track.stop();
				}
				return;
			}

			liveStream = stream;
			liveScanOpen = true;
			startingCamera = false;

			await tick();
			if (sessionId !== liveScanSessionId || !liveVideoEl) {
				stopLiveQrScanner();
				return;
			}

			liveVideoEl.srcObject = stream;
			try {
				await liveVideoEl.play();
			} catch {
				// Autoplay attribute handles playback on WebViews where play() rejects transiently
			}

			if (sessionId !== liveScanSessionId) return;

			liveBarcodeDetector = await createBarcodeDetector();
			liveBarcodeDetectorFailed = false;
			liveFrameCount = 0;
			scanStatusText = liveBarcodeDetector
				? 'Escaneando QR en vivo (nativo + respaldo)…'
				: 'Escaneando QR en vivo (modo compatible)…';
			if (sessionId !== liveScanSessionId) return;

			scheduleNextLiveScan(sessionId);
		} catch (err) {
			if (sessionId === liveScanSessionId) {
				stopLiveQrScanner();
				const detail = err instanceof Error && err.name ? ` (${err.name})` : '';
				reportError(`${CAMERA_UNAVAILABLE_MSG}${detail}`);
			}
		} finally {
			uiState.resumeBackgroundLock();
			if (sessionId === liveScanSessionId) {
				startingCamera = false;
			}
		}
	}

	function loadHtmlImage(file: File): Promise<HTMLImageElement> {
		return new Promise((resolve, reject) => {
			const objectUrl = URL.createObjectURL(file);
			const img = new Image();
			img.onload = () => {
				URL.revokeObjectURL(objectUrl);
				resolve(img);
			};
			img.onerror = () => {
				URL.revokeObjectURL(objectUrl);
				reject(new Error('No se pudo decodificar la imagen en el navegador.'));
			};
			img.src = objectUrl;
		});
	}

	async function prepareQrImageBase64(file: File): Promise<string> {
		// Keep crisp lossless PNG/WebP screenshots untouched when reasonably sized
		if (
			(file.type === 'image/png' || file.type === 'image/webp') &&
			file.size > 0 &&
			file.size <= MAX_RAW_LOSSLESS_BYTES
		) {
			try {
				return await readFileAsBase64(file);
			} catch {
				// Fall through to canvas decode
			}
		}

		if (typeof document !== 'undefined') {
			try {
				if (typeof createImageBitmap === 'function') {
					const bitmap = await createImageBitmap(file);
					try {
						return drawSourceToJpegBase64(bitmap, bitmap.width, bitmap.height);
					} finally {
						bitmap.close();
					}
				}
			} catch {
				// Fall through to HTMLImageElement decoding
			}

			try {
				const img = await loadHtmlImage(file);
				return drawSourceToJpegBase64(
					img,
					img.naturalWidth || img.width,
					img.naturalHeight || img.height
				);
			} catch {
				// Fall through to raw base64 transfer
			}
		}

		return readFileAsBase64(file);
	}

	async function handleQrImageSelected(
		e: Event,
		source: 'camera' | 'gallery'
	): Promise<void> {
		const input = e.currentTarget as HTMLInputElement;
		const file = input.files?.[0];
		input.value = '';
		if (!file) {
			uiState.resumeBackgroundLock();
			return;
		}

		stopLiveQrScanner();
		scanError = null;

		if (file.size > MAX_QR_IMAGE_BYTES) {
			reportError('La imagen del QR es demasiado grande (máximo 20 MB).');
			return;
		}
		if (!isTauriRuntime()) {
			reportError('La lectura de QR requiere ejecutar ZeroVault en la aplicación nativa.');
			return;
		}

		decodingQr = true;
		decodingSource = source;
		try {
			const base64 = await prepareQrImageBase64(file);
			const decoded = await decodePairingQrBytes(base64);
			const trimmed = decoded.trim();
			if (!trimmed) {
				reportError('No se detectó ningún código QR válido en la imagen.');
				return;
			}
			scanError = null;
			ondecoded(trimmed);
		} catch (err) {
			reportError(
				getErrorMessage(
					err,
					'No se pudo leer el código QR de la imagen. Intenta con una foto más nítida o pega el código manualmente.'
				)
			);
		} finally {
			uiState.resumeBackgroundLock();
			decodingQr = false;
			decodingSource = null;
		}
	}

	$effect(() => {
		if (disabled && (liveScanOpen || startingCamera)) {
			stopLiveQrScanner();
		}
	});

	onDestroy(() => {
		stopLiveQrScanner();
	});
</script>

<!-- Hidden camera and gallery inputs for QR -->
<input
	bind:this={qrCameraInput}
	type="file"
	accept="image/*"
	capture="environment"
	class="hidden"
	onchange={(e) => handleQrImageSelected(e, 'camera')}
	oncancel={() => uiState.resumeBackgroundLock()}
/>
<input
	bind:this={qrGalleryInput}
	type="file"
	accept="image/*"
	class="hidden"
	onchange={(e) => handleQrImageSelected(e, 'gallery')}
	oncancel={() => uiState.resumeBackgroundLock()}
/>

<div class={compact ? 'space-y-2' : 'space-y-2.5'}>
	{#if liveScanOpen}
		<div
			class="overflow-hidden rounded-lg border border-accent/60 bg-black"
		>
			<div
				class="relative aspect-[4/3] w-full overflow-hidden bg-black {compact
					? 'max-h-56'
					: 'max-h-72'}"
			>
				<video
					bind:this={liveVideoEl}
					autoplay
					playsinline
					muted
					class="h-full w-full object-cover"
				></video>
				<!-- Guide frame overlay -->
				<div
					class="pointer-events-none absolute inset-0 flex flex-col items-center justify-center p-4"
				>
					<div
						class="relative rounded-lg border border-white/25 shadow-[0_0_0_9999px_rgba(0,0,0,0.5)] {compact
							? 'h-36 w-36 sm:h-40 sm:w-40'
							: 'h-44 w-44 sm:h-48 sm:w-48'}"
					>
						<span
							class="absolute -left-0.5 -top-0.5 rounded-tl-md border-l-2 border-t-2 border-accent {compact
								? 'h-5 w-5'
								: 'h-6 w-6'}"
						></span>
						<span
							class="absolute -right-0.5 -top-0.5 rounded-tr-md border-r-2 border-t-2 border-accent {compact
								? 'h-5 w-5'
								: 'h-6 w-6'}"
						></span>
						<span
							class="absolute -bottom-0.5 -left-0.5 rounded-bl-md border-b-2 border-l-2 border-accent {compact
								? 'h-5 w-5'
								: 'h-6 w-6'}"
						></span>
						<span
							class="absolute -bottom-0.5 -right-0.5 rounded-br-md border-b-2 border-r-2 border-accent {compact
								? 'h-5 w-5'
								: 'h-6 w-6'}"
						></span>
					</div>
					<p
						class="relative z-10 mt-3 rounded-md border border-white/20 bg-black/75 px-2.5 py-0.5 font-mono text-[10px] font-medium text-white"
					>
						Apunta al código QR de tu PC
					</p>
				</div>
			</div>
			<div
				class="flex flex-wrap items-center justify-between gap-2 border-t border-border-subtle bg-surface-elevated px-3 py-2"
			>
				<div class="flex min-w-0 items-center gap-2 text-xs text-text-secondary">
					<span class="h-2 w-2 shrink-0 animate-pulse rounded-[2px] bg-accent"></span>
					<span class="truncate font-mono text-[11px]">{scanStatusText}</span>
				</div>
				<Button type="button" variant="secondary" size="sm" onclick={stopLiveQrScanner}>
					<X class="h-3.5 w-3.5" />
					<span>Cerrar cámara</span>
				</Button>
			</div>
		</div>
	{:else}
		<Button
			type="button"
			variant="primary"
			loading={startingCamera}
			disabled={disabled || decodingQr}
			onclick={() => void startLiveQrScanner()}
			class={compact ? 'h-9 w-full text-xs' : 'h-11 w-full'}
		>
			{#if !startingCamera}
				<ScanLine class={compact ? 'h-3.5 w-3.5' : 'h-4 w-4'} />
			{/if}
			<span>{startingCamera ? 'Abriendo cámara…' : 'Escanear QR en vivo'}</span>
		</Button>
	{/if}

	<div class="grid gap-2 {compact ? 'grid-cols-2' : 'grid-cols-1 sm:grid-cols-2'}">
		<Button
			type="button"
			variant="secondary"
			loading={decodingQr && decodingSource === 'camera'}
			disabled={disabled || (decodingQr && decodingSource !== 'camera')}
			onclick={() => {
				stopLiveQrScanner();
				uiState.suspendBackgroundLock(180_000);
				qrCameraInput?.click();
			}}
			class={compact ? 'h-9 w-full px-2 text-xs' : 'h-10 w-full'}
		>
			{#if !(decodingQr && decodingSource === 'camera')}
				<Camera class="{compact ? 'h-3.5 w-3.5' : 'h-4 w-4'} shrink-0 text-text-secondary" />
			{/if}
			<span class="truncate">
				{decodingQr && decodingSource === 'camera'
					? 'Leyendo QR…'
					: compact
						? 'Tomar foto'
						: 'Tomar foto del QR'}
			</span>
		</Button>

		<Button
			type="button"
			variant="secondary"
			loading={decodingQr && decodingSource === 'gallery'}
			disabled={disabled || (decodingQr && decodingSource !== 'gallery')}
			onclick={() => {
				stopLiveQrScanner();
				uiState.suspendBackgroundLock(180_000);
				qrGalleryInput?.click();
			}}
			class={compact ? 'h-9 w-full px-2 text-xs' : 'h-10 w-full'}
		>
			{#if !(decodingQr && decodingSource === 'gallery')}
				<ImageIcon class="{compact ? 'h-3.5 w-3.5' : 'h-4 w-4'} shrink-0 text-text-secondary" />
			{/if}
			<span class="truncate">
				{decodingQr && decodingSource === 'gallery' ? 'Leyendo QR…' : 'Elegir imagen'}
			</span>
		</Button>
	</div>

	{#if scanError}
		<div
			role="alert"
			class="rounded-lg border border-danger/30 bg-danger-soft px-3 py-2 text-xs leading-relaxed text-danger"
		>
			{scanError}
		</div>
	{/if}
</div>
