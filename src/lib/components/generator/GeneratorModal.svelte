<script lang="ts">
	import { onDestroy } from 'svelte';
	import { Check, Copy, Dices, RefreshCw } from 'lucide-svelte';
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
	let regenTick = $state(0);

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
			regenTick += 1;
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
	title="Generador"
	subtitle="Criptográfico local con estimación de entropía"
	maxWidth="md"
	{onclose}
>
	<div class="space-y-4">
		<!-- Segmented mode selector -->
		<div class="grid grid-cols-2 gap-1 rounded-lg border border-border-subtle bg-canvas p-1">
			<button
				type="button"
				onclick={() => (tab = 'password')}
				class="zv-press h-10 cursor-pointer rounded-md border px-3 text-[13.5px] font-medium {tab === 'password'
					? 'border-border-strong bg-surface-elevated text-text-primary'
					: 'border-transparent text-text-secondary hover:text-text-primary'}"
			>
				Contraseña
			</button>
			<button
				type="button"
				onclick={() => (tab = 'passphrase')}
				class="zv-press h-10 cursor-pointer rounded-md border px-3 text-[13.5px] font-medium {tab === 'passphrase'
					? 'border-border-strong bg-surface-elevated text-text-primary'
					: 'border-transparent text-text-secondary hover:text-text-primary'}"
			>
				Frase de paso
			</button>
		</div>

		<!-- Preview -->
		<div class="space-y-3 rounded-lg border border-border-subtle bg-canvas p-4">
			{#if error}
				<p class="text-[13px] text-danger">{error}</p>
			{:else}
				<div aria-live="polite">
					{#key regenTick}
						<div
							class="zv-pass-reveal min-h-[3.5rem] rounded-md break-all font-mono text-lg font-medium leading-relaxed tracking-wide select-all sm:text-xl"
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
					{/key}
				</div>
			{/if}

			{#if generated}
				<StrengthMeter password={generated.value} strength={generated.strength} />
			{/if}

			<div class="flex flex-wrap items-center justify-between gap-2 border-t border-border-subtle pt-2.5 text-[12px] text-text-muted">
				<span class="flex items-center gap-1.5 font-mono tabular-nums">
					<Dices class="size-3.5 text-accent" />
					{#if generated}
						~{Math.round(generated.entropyBits)} bits
					{:else}
						Calculando...
					{/if}
				</span>
				<span class="flex items-center gap-3">
					<span class="inline-flex items-center gap-1.5">
						<span class="size-2 rounded-[2px] bg-char-letter"></span>
						Letras
					</span>
					<span class="inline-flex items-center gap-1.5">
						<span class="size-2 rounded-[2px] bg-char-digit"></span>
						Números
					</span>
					<span class="inline-flex items-center gap-1.5">
						<span class="size-2 rounded-[2px] bg-char-symbol"></span>
						Símbolos
					</span>
				</span>
			</div>
		</div>

		<!-- Controls -->
		{#if tab === 'password'}
			<div class="space-y-4 rounded-lg border border-border-subtle bg-surface/60 p-4">
				<div>
					<div class="mb-2 flex items-center justify-between">
						<label for="gen-length" class="text-[14px] font-medium text-text-secondary">
							Longitud
						</label>
						<span class="min-w-[3rem] rounded-md border border-border-subtle bg-canvas px-2.5 py-0.5 text-center font-mono text-[15px] font-semibold tabular-nums text-text-primary">
							{length}
						</span>
					</div>
					<input
						id="gen-length"
						type="range"
						min={8}
						max={128}
						bind:value={length}
						class="h-6 w-full cursor-pointer accent-accent"
					/>
					<div class="mt-0.5 flex justify-between font-mono text-[11px] tabular-nums text-text-muted">
						<span>8</span>
						<span>32</span>
						<span>64</span>
						<span>128</span>
					</div>
				</div>

				<div class="grid grid-cols-2 gap-2">
					<label class="flex min-h-[42px] cursor-pointer items-center gap-2 rounded-md border border-border-subtle bg-canvas/70 px-3 text-[13.5px] text-text-primary transition-colors hover:bg-surface-hover">
						<input
							type="checkbox"
							checked={uppercase}
							onchange={(e) => ensureAtLeastOne('uppercase', e.currentTarget.checked)}
							class="size-4 shrink-0 accent-accent"
						/>
						<span class="truncate">Mayúsculas <span class="font-mono text-[12px] text-text-muted">A–Z</span></span>
					</label>
					<label class="flex min-h-[42px] cursor-pointer items-center gap-2 rounded-md border border-border-subtle bg-canvas/70 px-3 text-[13.5px] text-text-primary transition-colors hover:bg-surface-hover">
						<input
							type="checkbox"
							checked={lowercase}
							onchange={(e) => ensureAtLeastOne('lowercase', e.currentTarget.checked)}
							class="size-4 shrink-0 accent-accent"
						/>
						<span class="truncate">Minúsculas <span class="font-mono text-[12px] text-text-muted">a–z</span></span>
					</label>
					<label class="flex min-h-[42px] cursor-pointer items-center gap-2 rounded-md border border-border-subtle bg-canvas/70 px-3 text-[13.5px] text-text-primary transition-colors hover:bg-surface-hover">
						<input
							type="checkbox"
							checked={numbers}
							onchange={(e) => ensureAtLeastOne('numbers', e.currentTarget.checked)}
							class="size-4 shrink-0 accent-accent"
						/>
						<span class="truncate">Números <span class="font-mono text-[12px] text-text-muted">0–9</span></span>
					</label>
					<label class="flex min-h-[42px] cursor-pointer items-center gap-2 rounded-md border border-border-subtle bg-canvas/70 px-3 text-[13.5px] text-text-primary transition-colors hover:bg-surface-hover">
						<input
							type="checkbox"
							checked={symbols}
							onchange={(e) => ensureAtLeastOne('symbols', e.currentTarget.checked)}
							class="size-4 shrink-0 accent-accent"
						/>
						<span class="truncate">Símbolos <span class="font-mono text-[12px] text-text-muted">!@#</span></span>
					</label>
				</div>

				<label class="flex min-h-[40px] cursor-pointer items-center gap-2.5 text-[13px] text-text-secondary transition-colors hover:text-text-primary">
					<input type="checkbox" bind:checked={excludeAmbiguous} class="size-4 shrink-0 accent-accent" />
					<span>Evitar caracteres ambiguos (<span class="font-mono text-text-primary">0 O 1 l I</span>)</span>
				</label>
			</div>
		{:else}
			<div class="space-y-4 rounded-lg border border-border-subtle bg-surface/60 p-4">
				<div>
					<div class="mb-2 flex items-center justify-between">
						<label for="gen-words" class="text-[14px] font-medium text-text-secondary">
							Palabras
						</label>
						<span class="min-w-[3rem] rounded-md border border-border-subtle bg-canvas px-2.5 py-0.5 text-center font-mono text-[15px] font-semibold tabular-nums text-text-primary">
							{words}
						</span>
					</div>
					<input
						id="gen-words"
						type="range"
						min={3}
						max={12}
						bind:value={words}
						class="h-6 w-full cursor-pointer accent-accent"
					/>
					<div class="mt-0.5 flex justify-between font-mono text-[11px] tabular-nums text-text-muted">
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

				<div class="grid grid-cols-2 gap-2">
					<label class="flex min-h-[42px] cursor-pointer items-center gap-2 rounded-md border border-border-subtle bg-canvas/70 px-3 text-[13.5px] text-text-primary transition-colors hover:bg-surface-hover">
						<input type="checkbox" bind:checked={capitalize} class="size-4 shrink-0 accent-accent" />
						<span class="truncate">Capitalizar</span>
					</label>
					<label class="flex min-h-[42px] cursor-pointer items-center gap-2 rounded-md border border-border-subtle bg-canvas/70 px-3 text-[13.5px] text-text-primary transition-colors hover:bg-surface-hover">
						<input type="checkbox" bind:checked={includeNumber} class="size-4 shrink-0 accent-accent" />
						<span class="truncate">Con número</span>
					</label>
				</div>
			</div>
		{/if}
	</div>

	{#snippet footer()}
		<Button variant="secondary" onclick={regenerate} loading={loading} class="zv-press h-10 flex-1 sm:flex-none">
			{#if !loading}
				{#key regenTick}
					<span class="zv-spin-once">
						<RefreshCw class="size-4" />
					</span>
				{/key}
			{/if}
			Regenerar
		</Button>
		<Button
			variant={onuse ? 'secondary' : 'primary'}
			onclick={handleCopy}
			disabled={!generated}
			class="zv-press h-10 flex-1 sm:flex-none"
		>
			{#if copied}
				<span class="zv-copy-pop">
					<Check class="size-4" />
				</span>
				Copiada
			{:else}
				<Copy class="size-4" />
				Copiar
			{/if}
		</Button>
		{#if onuse}
			<Button variant="primary" onclick={handleUse} disabled={!generated} class="zv-press h-10 w-full sm:w-auto">
				Usar
			</Button>
		{/if}
	{/snippet}
</Modal>
