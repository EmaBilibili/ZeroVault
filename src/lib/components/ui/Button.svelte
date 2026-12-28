<script lang="ts">
	import type { Snippet } from 'svelte';
	import { Loader2 } from 'lucide-svelte';

	interface Props {
		variant?: 'primary' | 'secondary' | 'ghost' | 'danger';
		size?: 'sm' | 'md';
		type?: 'button' | 'submit' | 'reset';
		disabled?: boolean;
		loading?: boolean;
		class?: string;
		title?: string;
		onclick?: (e: MouseEvent) => void;
		children: Snippet;
	}

	let {
		variant = 'secondary',
		size = 'md',
		type = 'button',
		disabled = false,
		loading = false,
		class: className = '',
		title,
		onclick,
		children
	}: Props = $props();

	const variantClasses: Record<NonNullable<Props['variant']>, string> = {
		primary:
			'bg-accent text-white hover:bg-accent-hover border border-accent/80 shadow-sm shadow-accent/20 focus-visible:ring-accent/50',
		secondary:
			'bg-surface-elevated text-text-primary hover:bg-surface-hover border border-border-strong focus-visible:ring-accent/40',
		ghost:
			'bg-transparent text-text-secondary hover:text-text-primary hover:bg-surface-hover border border-transparent focus-visible:ring-accent/40',
		danger:
			'bg-danger-soft text-danger hover:bg-danger hover:text-white border border-danger/30 focus-visible:ring-danger/50'
	};

	const sizeClasses: Record<NonNullable<Props['size']>, string> = {
		sm: 'h-8 px-2.5 text-xs gap-1.5 rounded-lg',
		md: 'h-9 px-3.5 text-sm gap-2 rounded-lg'
	};
</script>

<button
	{type}
	{title}
	disabled={disabled || loading}
	{onclick}
	class="inline-flex shrink-0 cursor-pointer items-center justify-center font-medium transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 disabled:cursor-not-allowed disabled:opacity-50 {variantClasses[variant]} {sizeClasses[size]} {className}"
>
	{#if loading}
		<Loader2 class="{size === 'sm' ? 'h-3.5 w-3.5' : 'h-4 w-4'} animate-spin" />
	{/if}
	{@render children()}
</button>
