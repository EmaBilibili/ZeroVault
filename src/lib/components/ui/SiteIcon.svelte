<script lang="ts">
	import {
		CreditCard,
		FileText,
		IdCard,
		KeyRound,
		Terminal,
		Wifi
	} from 'lucide-svelte';
	import type { ItemKind } from '$lib/types';
	import { itemKindLabel } from '$lib/utils/format';
	import { resolveSiteIcon } from '$lib/utils/site-icon';

	interface Props {
		kind: ItemKind;
		title: string;
		url?: string | null;
		size?: 'sm' | 'md' | 'lg';
		class?: string;
	}

	let { kind, title, url = null, size = 'md', class: className = '' }: Props = $props();

	const sizeConfig: Record<NonNullable<Props['size']>, { box: string; icon: string; text: string }> =
		{
			sm: {
				box: 'h-7 w-7 rounded-md',
				icon: 'h-3.5 w-3.5',
				text: 'text-[10px] tracking-tight'
			},
			md: {
				box: 'h-9 w-9 rounded-md',
				icon: 'h-4 w-4',
				text: 'text-xs tracking-tight'
			},
			lg: {
				box: 'h-11 w-11 rounded-lg',
				icon: 'h-5 w-5',
				text: 'text-sm tracking-tight'
			}
		};

	const kindPalette: Record<Exclude<ItemKind, 'login'>, string> = {
		note: 'bg-accent-soft text-accent border-accent/30',
		card: 'bg-secure-soft text-secure border-secure/30',
		identity: 'bg-info/15 text-info border-info/30',
		wifi: 'bg-info/15 text-info border-info/30',
		license: 'bg-warning-soft text-warning border-warning/30',
		sshKey: 'bg-surface-elevated text-text-primary border-border-strong'
	};

	let dims = $derived(sizeConfig[size]);
	let siteMeta = $derived(kind === 'login' ? resolveSiteIcon(url, title) : null);
	let badgeLabel = $derived(siteMeta ? siteMeta.label : itemKindLabel(kind));
</script>

{#if kind === 'login' && siteMeta}
	<div
		class="zv-monogram-badge inline-flex shrink-0 select-none items-center justify-center border font-mono font-semibold {dims.box} {dims.text} {siteMeta.bgClass} {siteMeta.fgClass} {siteMeta.borderClass} {className}"
		title={badgeLabel}
		aria-hidden="true"
	>
		<span>{siteMeta.monogram}</span>
	</div>
{:else}
	<div
		class="inline-flex shrink-0 select-none items-center justify-center border {dims.box} {kindPalette[
			kind === 'login' ? 'note' : kind
		]} {className}"
		title={badgeLabel}
		aria-hidden="true"
	>
		{#if kind === 'note'}
			<FileText class={dims.icon} />
		{:else if kind === 'card'}
			<CreditCard class={dims.icon} />
		{:else if kind === 'identity'}
			<IdCard class={dims.icon} />
		{:else if kind === 'wifi'}
			<Wifi class={dims.icon} />
		{:else if kind === 'license'}
			<KeyRound class={dims.icon} />
		{:else if kind === 'sshKey'}
			<Terminal class={dims.icon} />
		{:else}
			<FileText class={dims.icon} />
		{/if}
	</div>
{/if}

<style>
	/* Ensure crisp engraved-plate contrast on warm paper light theme */
	:global(:root[data-theme='light']) .zv-monogram-badge {
		background-color: var(--color-surface-elevated);
		color: var(--color-text-primary);
		border-color: var(--color-border-strong);
	}
</style>
