<script lang="ts" module>
	let modalStack: symbol[] = [];
</script>

<script lang="ts">
	import type { Snippet } from 'svelte';
	import { X } from 'lucide-svelte';

	interface Props {
		open: boolean;
		title: string;
		subtitle?: string;
		maxWidth?: 'sm' | 'md' | 'lg' | 'xl';
		onclose: () => void;
		children: Snippet;
		footer?: Snippet;
	}

	let {
		open,
		title,
		subtitle,
		maxWidth = 'md',
		onclose,
		children,
		footer
	}: Props = $props();

	const instanceToken = Symbol('modal');

	$effect(() => {
		if (!open) return;
		modalStack.push(instanceToken);
		return () => {
			modalStack = modalStack.filter((token) => token !== instanceToken);
		};
	});

	const widthClasses: Record<NonNullable<Props['maxWidth']>, string> = {
		sm: 'max-w-sm',
		md: 'max-w-lg',
		lg: 'max-w-2xl',
		xl: 'max-w-4xl'
	};

	const heightClasses = $derived(
		maxWidth === 'lg' || maxWidth === 'xl'
			? 'h-full max-h-full md:h-auto md:max-h-[90dvh]'
			: 'max-h-full md:max-h-[90dvh]'
	);

	function handleBackdropClick(e: MouseEvent): void {
		if (e.target === e.currentTarget) {
			onclose();
		}
	}

	function handleKeydown(e: KeyboardEvent): void {
		if (open && e.key === 'Escape' && modalStack[modalStack.length - 1] === instanceToken) {
			e.stopPropagation();
			onclose();
		}
	}
</script>

<svelte:window onkeydown={handleKeydown} />

{#if open}
	<div
		class="zv-modal-backdrop zv-backdrop-in fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-[2px]"
		role="presentation"
		onclick={handleBackdropClick}
	>
		<div
			role="dialog"
			aria-modal="true"
			aria-labelledby="modal-title"
			class="zv-modal-pop flex w-full flex-col overflow-hidden rounded-lg border border-border-strong bg-surface shadow-lg shadow-black/25 {heightClasses} {widthClasses[maxWidth]}"
		>
			<header
				class="flex items-center justify-between gap-3 border-b border-border-subtle px-4 py-3.5 sm:px-5 sm:py-4"
			>
				<div class="min-w-0">
					<h2
						id="modal-title"
						class="truncate text-[19px] font-semibold leading-tight tracking-tight text-text-primary md:text-[18px]"
					>
						{title}
					</h2>
					{#if subtitle}
						<p class="mt-0.5 text-[13px] leading-snug text-text-secondary">{subtitle}</p>
					{/if}
				</div>
				<button
					type="button"
					onclick={onclose}
					aria-label="Cerrar"
					class="flex h-10 w-10 shrink-0 cursor-pointer items-center justify-center rounded-md border border-transparent text-text-muted transition-colors hover:border-border-subtle hover:bg-surface-hover hover:text-text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/50"
				>
					<X class="h-5 w-5" />
				</button>
			</header>

			<div class="flex-1 overflow-x-hidden overflow-y-auto px-4 py-4 sm:px-5">
				{@render children()}
			</div>

			{#if footer}
				<footer
					class="flex flex-wrap items-center justify-end gap-2 border-t border-border-subtle bg-surface-elevated/70 px-4 py-3 sm:px-5"
				>
					{@render footer()}
				</footer>
			{/if}
		</div>
	</div>
{/if}

<style>
	.zv-modal-backdrop {
		padding-top: max(12px, env(safe-area-inset-top, 0px));
		padding-bottom: max(12px, env(safe-area-inset-bottom, 0px));
		padding-left: max(10px, env(safe-area-inset-left, 0px));
		padding-right: max(10px, env(safe-area-inset-right, 0px));
	}
</style>
