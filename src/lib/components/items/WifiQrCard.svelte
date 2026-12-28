<script lang="ts">
	import { Eye, EyeOff, QrCode } from 'lucide-svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import { generateWifiQrSvg, isAppError } from '$lib/ipc/client';

	let {
		itemId,
		ssid
	}: {
		itemId: string;
		ssid: string;
	} = $props();

	let visible = $state(false);
	let loading = $state(false);
	let svg = $state<string | null>(null);
	let error = $state<string | null>(null);
	let loadedForId = $state<string | null>(null);

	let dataUrl = $derived(
		svg ? `data:image/svg+xml;utf8,${encodeURIComponent(svg)}` : null
	);

	// Reset cached QR when switching to a different Wi-Fi item so no stale QR is shown.
	$effect(() => {
		const currentId = itemId;
		if (loadedForId !== null && loadedForId !== currentId) {
			visible = false;
			svg = null;
			error = null;
			loadedForId = null;
		}
	});

	async function toggleQr(): Promise<void> {
		if (visible) {
			visible = false;
			return;
		}

		if (svg && loadedForId === itemId) {
			visible = true;
			return;
		}

		const targetId = itemId;
		loading = true;
		error = null;
		try {
			const result = await generateWifiQrSvg(targetId);
			if (targetId !== itemId) return;
			svg = result.svg;
			loadedForId = targetId;
			visible = true;
		} catch (err) {
			if (targetId !== itemId) return;
			error = isAppError(err)
				? err.message
				: 'No se pudo generar el código QR de la red Wi-Fi.';
		} finally {
			if (targetId === itemId) {
				loading = false;
			}
		}
	}
</script>

<div class="space-y-3 rounded-lg border border-border-subtle bg-surface/60 p-3.5">
	<div class="flex flex-wrap items-center justify-between gap-2">
		<div class="flex min-w-0 items-center gap-2.5">
			<div class="flex size-8 shrink-0 items-center justify-center rounded-md border border-info/30 bg-info/10 text-info">
				<QrCode class="size-4" />
			</div>
			<div class="min-w-0">
				<p class="truncate text-xs font-semibold text-text-primary">
					Código QR Wi-Fi
				</p>
				<p class="truncate text-[11px] text-text-secondary">
					{ssid ? `Red: ${ssid}` : 'Generado localmente sin conexión'}
				</p>
			</div>
		</div>

		<Button variant="secondary" size="sm" {loading} onclick={toggleQr}>
			{#if visible}
				<EyeOff class="size-3.5" />
				Ocultar QR
			{:else}
				<QrCode class="size-3.5" />
				Mostrar QR Wi-Fi
			{/if}
		</Button>
	</div>

	{#if error}
		<p class="rounded-lg border border-danger/40 bg-danger-soft px-3 py-2 text-xs text-danger">
			{error}
		</p>
	{/if}

	{#if visible && dataUrl}
		<div class="flex flex-col items-center gap-3 pt-1">
			<!-- Crisp white quiet-zone card for reliable phone camera scanning -->
			<div class="rounded-lg border border-border-strong bg-white p-3.5 sm:p-4">
				<img
					src={dataUrl}
					alt={`Código QR para conectarse a la red Wi-Fi ${ssid || 'guardada'}`}
					class="block h-44 w-44 select-none object-contain sm:h-48 sm:w-48"
				/>
			</div>
			<p class="max-w-xs text-center text-[11px] leading-relaxed text-text-secondary">
				Escanea con la cámara de tu celular para conectarte sin compartir la clave en texto
			</p>
		</div>
	{/if}
</div>
