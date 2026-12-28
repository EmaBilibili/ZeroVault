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
				box: 'h-7 w-7 rounded-lg',
				icon: 'h-3.5 w-3.5',
				text: 'text-[10px] tracking-tight'
			},
			md: {
				box: 'h-9 w-9 rounded-lg',
				icon: 'h-4 w-4',
				text: 'text-xs tracking-tight'
			},
			lg: {
				box: 'h-11 w-11 rounded-xl',
				icon: 'h-5 w-5',
				text: 'text-sm tracking-tight'
			}
		};

	const kindPalette: Record<Exclude<ItemKind, 'login'>, string> = {
		note: 'bg-amber-500/15 text-amber-300 border-amber-400/25',
		card: 'bg-emerald-500/15 text-emerald-300 border-emerald-400/25',
		identity: 'bg-sky-500/15 text-sky-300 border-sky-400/25',
		wifi: 'bg-cyan-500/15 text-cyan-300 border-cyan-400/25',
		license: 'bg-violet-500/15 text-violet-300 border-violet-400/25',
		sshKey: 'bg-indigo-500/15 text-indigo-300 border-indigo-400/25'
	};

	let dims = $derived(sizeConfig[size]);
	let siteMeta = $derived(kind === 'login' ? resolveSiteIcon(url, title) : null);
	let badgeLabel = $derived(siteMeta ? siteMeta.label : itemKindLabel(kind));
</script>

{#if kind === 'login' && siteMeta}
	<div
		class="inline-flex shrink-0 select-none items-center justify-center border font-semibold {dims.box} {dims.text} {siteMeta.bgClass} {siteMeta.fgClass} {siteMeta.borderClass} {className}"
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
