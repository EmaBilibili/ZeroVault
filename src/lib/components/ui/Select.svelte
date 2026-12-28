<script lang="ts">
	import { ChevronDown } from 'lucide-svelte';

	interface Option {
		value: string;
		label: string;
	}

	interface Props {
		value?: string;
		options: Option[];
		label?: string;
		disabled?: boolean;
		id?: string;
	}

	let {
		value = $bindable(''),
		options,
		label,
		disabled = false,
		id
	}: Props = $props();

	const fallbackId = `zv-select-${Math.random().toString(36).slice(2, 9)}`;
	const selectId = $derived(id ?? fallbackId);
</script>

<div class="flex flex-col gap-1.5">
	{#if label}
		<label for={selectId} class="text-xs font-medium text-text-secondary">
			{label}
		</label>
	{/if}
	<div class="relative">
		<select
			id={selectId}
			bind:value
			{disabled}
			class="h-9 w-full cursor-pointer appearance-none rounded-lg border border-border-strong bg-surface-elevated pl-3 pr-9 text-sm text-text-primary transition-colors hover:border-text-muted focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/30 disabled:cursor-not-allowed disabled:opacity-50"
		>
			{#each options as option (option.value)}
				<option value={option.value} class="bg-surface text-text-primary">
					{option.label}
				</option>
			{/each}
		</select>
		<ChevronDown
			class="pointer-events-none absolute right-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-text-muted"
		/>
	</div>
</div>
