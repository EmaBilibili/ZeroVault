<script lang="ts">
	import { onDestroy } from 'svelte';
	import { Check, Copy, RefreshCw, Sparkles } from 'lucide-svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import Modal from '$lib/components/ui/Modal.svelte';
	import Select from '$lib/components/ui/Select.svelte';
	import StrengthMeter from '$lib/components/ui/StrengthMeter.svelte';
	import {
		copySecret,
		generatePassphrase,
		generatePassword,
		isAppError
	} from '$lib/ipc/client';
	import { settingsState } from '$lib/state/settings.svelte';
	import { toastState } from '$lib/state/toast.svelte';
	import type { GeneratedSecret } from '$lib/types';

	let {
		open,
		onclose,
		onuse = null
	}: {
		open: boolean;
		onclose: () => void;
		onuse?: ((secret: string) => void) | null;
	} = $props();

	type GeneratorTab = 'password' | 'passphrase';

	let tab = $state<GeneratorTab>('password');

	// Password options
	let length = $state(20);
	let uppercase = $state(true);
	let lowercase = $state(true);
	let numbers = $state(true);
	let symbols = $state(true);
	let excludeAmbiguous = $state(true);

	// Passphrase options
	let words = $state(5);
	let separator = $state('-');
	let capitalize = $state(true);
	let includeNumber = $state(true);

	const separatorOptions = [
		{ value: '-', label: 'Guion (-)' },
		{ value: '_', label: 'Guion bajo (_)' },
		{ value: '.', label: 'Punto (.)' },
		{ value: ' ', label: 'Espacio ( )' }
	];

	let generated = $state<GeneratedSecret | null>(null);
	let loading = $state(false);
	let error = $state<string | null>(null);
	let copied = $state(false);
	let copiedTimer: ReturnType<typeof setTimeout> | null = null;
	let reqVersion = 0;

	type CharKind = 'letter' | 'digit' | 'symbol';

	function colorizeChars(value: string): { ch: string; kind: CharKind }[] {
		return [...value].map((ch) => {
			if (ch >= '0' && ch <= '9') return { ch, kind: 'digit' };
			if (/\p{L}/u.test(ch)) return { ch, kind: 'letter' };
			return { ch, kind: 'symbol' };
		});
	}

	let coloredChars = $derived(generated ? colorizeChars(generated.value) : []);

	let activeCharsetCount = $derived(
		(uppercase ? 1 : 0) + (lowercase ? 1 : 0) + (numbers ? 1 : 0) + (symbols ? 1 : 0)
	);

	function ensureAtLeastOne(
		field: 'uppercase' | 'lowercase' | 'numbers' | 'symbols',
		nextValue: boolean
	): void {
		if (!nextValue && activeCharsetCount <= 1) return;
		if (field === 'uppercase') uppercase = nextValue;
		if (field === 'lowercase') lowercase = nextValue;
		if (field === 'numbers') numbers = nextValue;
		if (field === 'symbols') symbols = nextValue;
	}

	async function regenerate(): Promise<void> {
		const version = ++reqVersion;
		loading = true;
		error = null;
		copied = false;
		try {
			const res =
				tab === 'password'
					? await generatePassword({
							length,
							uppercase,
							lowercase,
							numbers,
							symbols,
							excludeAmbiguous
						})
					: await generatePassphrase({
							words,
							separator,
							capitalize,
							includeNumber
						});
			if (version !== reqVersion) return;
			generated = res;
		} catch (err) {
			if (version !== reqVersion) return;
			error = isAppError(err) ? err.message : 'No se pudo generar la contraseña.';
		} finally {
			if (version === reqVersion) {
				loading = false;
			}
		}
	}

	$effect(() => {
		if (!open) return;
		// Track all generator inputs reactively
		void tab;
		void length;
		void uppercase;
		void lowercase;
		void numbers;
		void symbols;
		void excludeAmbiguous;
		void words;
		void separator;
		void capitalize;
		void includeNumber;
		void regenerate();
	});

	async function handleCopy(): Promise<void> {
		if (!generated) return;
		try {
			await copySecret(generated.value, 'password');
			copied = true;
			const secs = settingsState.current.clipboardClearSeconds;
			const suffix = secs > 0 ? ` — se limpiará en ${secs} s` : '';
			toastState.push(`Contraseña copiada${suffix}`, 'success');
			if (copiedTimer !== null) clearTimeout(copiedTimer);
			copiedTimer = setTimeout(() => {
				copied = false;
			}, 1800);
		} catch (err) {
			const msg = isAppError(err) ? err.message : 'No se pudo copiar la contraseña.';
			toastState.push(msg, 'error');
		}
	}

	function handleUse(): void {
		if (!generated || !onuse) return;
		onuse(generated.value);
		onclose();
	}

	onDestroy(() => {
		if (copiedTimer !== null) clearTimeout(copiedTimer);
	});
</script>

<Modal
	{open}
	title="Generador de contraseñas"
	subtitle="Generación criptográfica 100% local con estimación de entropía"
	maxWidth="md"
	{onclose}
>
	<div class="space-y-4">
		<!-- Tabs -->
		<div class="grid grid-cols-2 gap-1 rounded-lg border border-border-subtle bg-canvas p-1">
			<button
				type="button"
				onclick={() => (tab = 'password')}
				class="cursor-pointer rounded-md border px-2.5 py-2 text-xs font-medium transition-colors {tab === 'password'
					? 'border-border-strong bg-surface-elevated text-text-primary'
					: 'border-transparent text-text-secondary hover:text-text-primary'}"
			>
				Contraseña
			</button>
			<button
				type="button"
				onclick={() => (tab = 'passphrase')}
				class="cursor-pointer rounded-md border px-2.5 py-2 text-xs font-medium transition-colors {tab === 'passphrase'
					? 'border-border-strong bg-surface-elevated text-text-primary'
					: 'border-transparent text-text-secondary hover:text-text-primary'}"
			>
				Frase de paso
			</button>
		</div>

		<!-- Preview -->
		<div class="space-y-3 rounded-lg border border-border-subtle bg-canvas p-4">
			{#if error}
				<p class="text-xs text-danger">{error}</p>
			{:else}
				<div
					class="min-h-[3.25rem] break-all font-mono text-base font-medium leading-relaxed tracking-wide select-all"
					aria-live="polite"
				>
					{#each coloredChars as item, i (i)}
						<span
							class={item.kind === 'digit'
								? 'text-char-digit'
								: item.kind === 'symbol'
									? 'text-char-symbol'
									: 'text-char-letter'}
						>{item.ch}</span>
					{/each}
				</div>
			{/if}

			<div class="flex flex-wrap items-center justify-between gap-2 border-t border-border-subtle pt-2.5 text-[11px] text-text-muted">
				<span class="flex items-center gap-1.5 font-mono tabular-nums">
					<Sparkles class="size-3.5 text-accent" />
					{#if generated}
						~{Math.round(generated.entropyBits)} bits de entropía
					{:else}
						Calculando entropía...
					{/if}
				</span>
				<span class="flex items-center gap-3">
					<span class="inline-flex items-center gap-1"><span class="size-1.5 rounded-[1px] bg-char-letter"></span>Letras</span>
					<span class="inline-flex items-center gap-1"><span class="size-1.5 rounded-[1px] bg-char-digit"></span>Números</span>
					<span class="inline-flex items-center gap-1"><span class="size-1.5 rounded-[1px] bg-char-symbol"></span>Símbolos</span>
				</span>
			</div>

			{#if generated}
				<StrengthMeter password={generated.value} strength={generated.strength} />
			{/if}
		</div>

		<!-- Controls -->
		{#if tab === 'password'}
			<div class="space-y-4 rounded-lg border border-border-subtle bg-surface/60 p-3.5">
				<div>
					<div class="mb-2 flex items-center justify-between text-xs">
						<label for="gen-length" class="font-medium text-text-secondary">Longitud</label>
						<span class="rounded bg-canvas px-2 py-0.5 font-mono font-semibold text-text-primary tabular-nums border border-border-subtle">
							{length}
						</span>
					</div>
					<input
						id="gen-length"
						type="range"
						min={8}
						max={128}
						bind:value={length}
						class="w-full accent-accent"
					/>
					<div class="mt-1 flex justify-between font-mono text-[10px] text-text-muted tabular-nums">
						<span>8</span>
						<span>32</span>
						<span>64</span>
						<span>128</span>
					</div>
				</div>

				<div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
					<label class="flex cursor-pointer items-center gap-2.5 rounded-md border border-border-subtle bg-canvas/60 px-3 py-2 text-xs text-text-primary hover:bg-surface-hover">
						<input
							type="checkbox"
							checked={uppercase}
							onchange={(e) => ensureAtLeastOne('uppercase', e.currentTarget.checked)}
							class="accent-accent"
						/>
						<span>Mayúsculas (A–Z)</span>
					</label>
					<label class="flex cursor-pointer items-center gap-2.5 rounded-md border border-border-subtle bg-canvas/60 px-3 py-2 text-xs text-text-primary hover:bg-surface-hover">
						<input
							type="checkbox"
							checked={lowercase}
							onchange={(e) => ensureAtLeastOne('lowercase', e.currentTarget.checked)}
							class="accent-accent"
						/>
						<span>Minúsculas (a–z)</span>
					</label>
					<label class="flex cursor-pointer items-center gap-2.5 rounded-md border border-border-subtle bg-canvas/60 px-3 py-2 text-xs text-text-primary hover:bg-surface-hover">
						<input
							type="checkbox"
							checked={numbers}
							onchange={(e) => ensureAtLeastOne('numbers', e.currentTarget.checked)}
							class="accent-accent"
						/>
						<span>Números (0–9)</span>
					</label>
					<label class="flex cursor-pointer items-center gap-2.5 rounded-md border border-border-subtle bg-canvas/60 px-3 py-2 text-xs text-text-primary hover:bg-surface-hover">
						<input
							type="checkbox"
							checked={symbols}
							onchange={(e) => ensureAtLeastOne('symbols', e.currentTarget.checked)}
							class="accent-accent"
						/>
						<span>Símbolos (!@#$...)</span>
					</label>
				</div>

				<label class="flex cursor-pointer items-center gap-2.5 text-xs text-text-secondary hover:text-text-primary">
					<input type="checkbox" bind:checked={excludeAmbiguous} class="accent-accent" />
					<span>Excluir caracteres ambiguos (<span class="font-mono">0 O 1 l I</span>)</span>
				</label>
			</div>
		{:else}
			<div class="space-y-4 rounded-lg border border-border-subtle bg-surface/60 p-3.5">
				<div>
					<div class="mb-2 flex items-center justify-between text-xs">
						<label for="gen-words" class="font-medium text-text-secondary">Número de palabras</label>
						<span class="rounded bg-canvas px-2 py-0.5 font-mono font-semibold text-text-primary tabular-nums border border-border-subtle">
							{words}
						</span>
					</div>
					<input
						id="gen-words"
						type="range"
						min={3}
						max={12}
						bind:value={words}
						class="w-full accent-accent"
					/>
					<div class="mt-1 flex justify-between font-mono text-[10px] text-text-muted tabular-nums">
						<span>3</span>
						<span>6</span>
						<span>9</span>
						<span>12</span>
					</div>
				</div>

				<Select
					id="gen-separator"
					label="Separador"
					bind:value={separator}
					options={separatorOptions}
				/>

				<div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
					<label class="flex cursor-pointer items-center gap-2.5 rounded-md border border-border-subtle bg-canvas/60 px-3 py-2 text-xs text-text-primary hover:bg-surface-hover">
						<input type="checkbox" bind:checked={capitalize} class="accent-accent" />
						<span>Capitalizar palabras</span>
					</label>
					<label class="flex cursor-pointer items-center gap-2.5 rounded-md border border-border-subtle bg-canvas/60 px-3 py-2 text-xs text-text-primary hover:bg-surface-hover">
						<input type="checkbox" bind:checked={includeNumber} class="accent-accent" />
						<span>Incluir número</span>
					</label>
				</div>
			</div>
		{/if}
	</div>

	{#snippet footer()}
		<Button variant="secondary" onclick={regenerate} loading={loading}>
			<RefreshCw class="size-3.5" />
			Regenerar
		</Button>
		<Button variant={onuse ? 'secondary' : 'primary'} onclick={handleCopy} disabled={!generated}>
			{#if copied}
				<Check class="size-3.5 text-secure" />
				Copiada
			{:else}
				<Copy class="size-3.5" />
				Copiar
			{/if}
		</Button>
		{#if onuse}
			<Button variant="primary" onclick={handleUse} disabled={!generated}>
				Usar
			</Button>
		{/if}
	{/snippet}
</Modal>
