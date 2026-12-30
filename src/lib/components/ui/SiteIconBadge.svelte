<script lang="ts">
	import { Award, CreditCard, FileText, IdCard, Terminal, Wifi } from 'lucide-svelte';
	import { faviconCache } from '$lib/state/favicons.svelte';
	import { settingsState } from '$lib/state/settings.svelte';
	import type { ItemKind } from '$lib/types';
	import { itemKindLabel } from '$lib/utils/format';
	import { resolveCardBrandIcon, resolveSiteIcon, type SiteIconMeta } from '$lib/utils/site-icon';

	interface Props {
		kind: ItemKind;
		title: string;
		primaryUrl?: string | null;
		size?: 'sm' | 'md' | 'lg';
		class?: string;
	}

	let { kind, title, primaryUrl = null, size = 'md', class: className = '' }: Props = $props();

	const sizeConfig: Record<
		NonNullable<Props['size']>,
		{ box: string; icon: string; svg: string; text: string }
	> = {
		sm: {
			box: 'h-9 w-9 rounded-lg',
			icon: 'h-4 w-4',
			svg: 'h-[18px] w-[18px]',
			text: 'text-[11px] tracking-tight'
		},
		md: {
			box: 'h-12 w-12 rounded-xl',
			icon: 'h-5 w-5',
			svg: 'h-6 w-6',
			text: 'text-sm tracking-tight'
		},
		lg: {
			box: 'h-14 w-14 rounded-2xl',
			icon: 'h-6 w-6',
			svg: 'h-7 w-7',
			text: 'text-base tracking-tight'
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

	function brandTone(hex: string): 'bright' | 'deep' | 'normal' {
		const clean = hex.replace('#', '');
		if (clean.length !== 6) return 'normal';
		const [r, g, b] = [0, 2, 4].map((offset) => {
			const v = parseInt(clean.slice(offset, offset + 2), 16) / 255;
			return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
		});
		const lum = 0.2126 * r + 0.7152 * g + 0.0722 * b;
		if (lum > 0.5) return 'bright';
		if (lum < 0.14) return 'deep';
		return 'normal';
	}

	let dims = $derived(sizeConfig[size]);
	let brandMeta = $derived<SiteIconMeta | null>(
		kind === 'login'
			? resolveSiteIcon(primaryUrl, title)
			: kind === 'card'
				? resolveCardBrandIcon(primaryUrl, title)
				: null
	);
	let badgeLabel = $derived(brandMeta ? brandMeta.label : itemKindLabel(kind));
	let tone = $derived(
		brandMeta && !brandMeta.useCurrentColor && brandMeta.brandHex
			? brandTone(brandMeta.brandHex)
			: 'normal'
	);

	let shouldFetchFavicon = $derived(
		kind === 'login' &&
			!brandMeta?.svgPath &&
			Boolean(settingsState.current.fetchSiteIcons) &&
			Boolean(primaryUrl && primaryUrl.trim())
	);
	let fetchedFavicon = $derived(shouldFetchFavicon ? faviconCache.get(primaryUrl) : null);

	$effect(() => {
		if (shouldFetchFavicon && primaryUrl) {
			faviconCache.ensure(primaryUrl);
		}
	});
</script>

{#if brandMeta?.svgPath}
	{#if brandMeta.useCurrentColor || !brandMeta.brandHex}
		<div
			class="inline-flex shrink-0 select-none items-center justify-center border bg-surface-hover text-text-primary border-border-strong {dims.box} {className}"
			title={badgeLabel}
			aria-hidden="true"
		>
			<svg viewBox="0 0 24 24" fill="currentColor" class={dims.svg} aria-hidden="true">
				<path d={brandMeta.svgPath} />
			</svg>
		</div>
	{:else}
		<div
			class="zv-brand-chip inline-flex shrink-0 select-none items-center justify-center border {tone === 'bright'
				? 'zv-brand-bright'
				: tone === 'deep'
					? 'zv-brand-deep'
					: ''} {dims.box} {className}"
			style="--zv-brand: {brandMeta.brandHex};"
			title={badgeLabel}
			aria-hidden="true"
		>
			<svg viewBox="0 0 24 24" fill="currentColor" class={dims.svg} aria-hidden="true">
				<path d={brandMeta.svgPath} />
			</svg>
		</div>
	{/if}
{:else if fetchedFavicon}
	<div
		class="inline-flex shrink-0 select-none items-center justify-center border border-border-subtle bg-surface-elevated {dims.box} {className}"
		title={badgeLabel}
		aria-hidden="true"
	>
		<img
			src={fetchedFavicon}
			alt=""
			class="rounded-sm object-contain {dims.svg}"
			loading="lazy"
			decoding="async"
		/>
	</div>
{:else if kind === 'login' && brandMeta}
	<div
		class="zv-monogram-chip inline-flex shrink-0 select-none items-center justify-center border font-mono font-semibold {dims.box} {dims.text} {brandMeta.bgClass} {brandMeta.fgClass} {brandMeta.borderClass} {className}"
		title={badgeLabel}
		aria-hidden="true"
	>
		<span>{brandMeta.monogram}</span>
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
			<Award class={dims.icon} />
		{:else if kind === 'sshKey'}
			<Terminal class={dims.icon} />
		{:else}
			<FileText class={dims.icon} />
		{/if}
	</div>
{/if}

<style>
	/* Adaptive brand chips: vivid on dark Graphite, crisp high-contrast on light Cream Paper */
	.zv-brand-chip {
		color: var(--zv-brand);
		background-color: color-mix(in srgb, var(--zv-brand) 14%, transparent);
		border-color: color-mix(in srgb, var(--zv-brand) 30%, transparent);
	}

	.zv-brand-chip.zv-brand-deep {
		color: color-mix(in srgb, var(--zv-brand) 66%, #f0ede6);
		background-color: color-mix(in srgb, var(--zv-brand) 22%, transparent);
		border-color: color-mix(in srgb, var(--zv-brand) 42%, transparent);
	}

	:global(:root[data-theme='light']) .zv-brand-chip {
		color: color-mix(in srgb, var(--zv-brand) 82%, #181715);
		background-color: color-mix(in srgb, var(--zv-brand) 13%, transparent);
		border-color: color-mix(in srgb, var(--zv-brand) 30%, transparent);
	}

	:global(:root[data-theme='light']) .zv-brand-chip.zv-brand-deep {
		color: var(--zv-brand);
		background-color: color-mix(in srgb, var(--zv-brand) 12%, transparent);
		border-color: color-mix(in srgb, var(--zv-brand) 28%, transparent);
	}

	:global(:root[data-theme='light']) .zv-brand-chip.zv-brand-bright {
		color: color-mix(in srgb, var(--zv-brand) 32%, #181715);
		background-color: color-mix(in srgb, var(--zv-brand) 28%, transparent);
		border-color: color-mix(in srgb, var(--zv-brand) 52%, #7d776c);
	}

	/* Ensure unmatched monogram fallback tiles stay legible on light Cream Paper */
	:global(:root[data-theme='light']) .zv-monogram-chip {
		background-color: var(--color-surface-elevated);
		color: var(--color-text-primary);
		border-color: var(--color-border-strong);
	}
</style>
