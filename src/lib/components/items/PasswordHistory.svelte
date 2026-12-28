<script lang="ts">
	import { onDestroy } from 'svelte';
	import { Check, ChevronDown, ChevronRight, Copy, Eye, EyeOff, History } from 'lucide-svelte';
	import { copySecret, isAppError } from '$lib/ipc/client';
	import { settingsState } from '$lib/state/settings.svelte';
	import { toastState } from '$lib/state/toast.svelte';
	import { formatTimestamp } from '$lib/utils/format';
	import type { PasswordHistoryEntry } from '$lib/types';

	let { entries }: { entries: PasswordHistoryEntry[] } = $props();

	let expanded = $state(false);
	let revealedMap = $state<Record<string, boolean>>({});
	let copiedKey = $state<string | null>(null);
	let copiedTimer: ReturnType<typeof setTimeout> | null = null;

	let sortedEntries = $derived(
		[...entries]
			.map((entry, idx) => ({ entry, key: `${entry.changedAt}-${idx}` }))
			.sort((a, b) => b.entry.changedAt - a.entry.changedAt)
	);

	function toggleExpanded(): void {
		expanded = !expanded;
		if (!expanded) {
			revealedMap = {};
		}
	}

	function toggleReveal(key: string): void {
		revealedMap = {
			...revealedMap,
			[key]: !revealedMap[key]
		};
	}

	async function handleCopy(password: string, key: string): Promise<void> {
		try {
			await copySecret(password, 'password');
			copiedKey = key;
			const secs = settingsState.current.clipboardClearSeconds;
			const suffix = secs > 0 ? ` — se limpiará en ${secs} s` : '';
			toastState.push(`Contraseña anterior copiada${suffix}`, 'success');
			if (copiedTimer !== null) clearTimeout(copiedTimer);
			copiedTimer = setTimeout(() => {
				copiedKey = null;
			}, 1800);
		} catch (err) {
			const msg = isAppError(err) ? err.message : 'No se pudo copiar la contraseña.';
			toastState.push(msg, 'error');
		}
	}

	$effect(() => {
		// Reset visibility whenever entries prop reference/length changes
		void entries.length;
		revealedMap = {};
	});

	onDestroy(() => {
		if (copiedTimer !== null) clearTimeout(copiedTimer);
	});
</script>

<div class="rounded-lg border border-border-subtle bg-surface-elevated">
	<button
		type="button"
		onclick={toggleExpanded}
		aria-expanded={expanded}
		class="flex w-full items-center justify-between gap-2 px-3 py-2.5 text-left text-xs font-medium text-text-secondary transition-colors hover:bg-surface-hover hover:text-text-primary {expanded ? 'rounded-t-lg' : 'rounded-lg'}"
	>
		<span class="flex items-center gap-2">
			<History class="size-3.5 text-text-muted" />
			<span>Historial de contraseñas</span>
			<span
				class="rounded-md border border-border-subtle bg-surface px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums text-text-muted"
			>
				{entries.length}
			</span>
		</span>
		{#if expanded}
			<ChevronDown class="size-4 text-text-muted" />
		{:else}
			<ChevronRight class="size-4 text-text-muted" />
		{/if}
	</button>

	{#if expanded}
		<div class="border-t border-border-subtle">
			{#if sortedEntries.length === 0}
				<p class="px-3 py-3 text-xs text-text-muted">
					No hay contraseñas anteriores guardadas.
				</p>
			{:else}
				<ul class="divide-y divide-border-subtle">
					{#each sortedEntries as { entry, key } (key)}
						<li class="flex items-center justify-between gap-2 px-3 py-2">
							<div class="min-w-0 flex-1">
								<p class="truncate font-mono text-xs text-text-primary select-all">
									{revealedMap[key] ? entry.password : '••••••••••••••••'}
								</p>
								<p class="mt-0.5 font-mono text-[10px] tabular-nums text-text-muted">
									{formatTimestamp(entry.changedAt)}
								</p>
							</div>
							<div class="flex shrink-0 items-center gap-1">
								<button
									type="button"
									onclick={() => toggleReveal(key)}
									class="rounded-md p-1.5 text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary"
									aria-label={revealedMap[key] ? 'Ocultar contraseña' : 'Mostrar contraseña'}
									title={revealedMap[key] ? 'Ocultar' : 'Mostrar'}
								>
									{#if revealedMap[key]}
										<EyeOff class="size-3.5" />
									{:else}
										<Eye class="size-3.5" />
									{/if}
								</button>
								<button
									type="button"
									onclick={() => handleCopy(entry.password, key)}
									class="rounded-md p-1.5 text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary"
									aria-label="Copiar contraseña anterior"
									title="Copiar"
								>
									{#if copiedKey === key}
										<Check class="size-3.5 text-secure" />
									{:else}
										<Copy class="size-3.5" />
									{/if}
								</button>
							</div>
						</li>
					{/each}
				</ul>
			{/if}
		</div>
	{/if}
</div>
