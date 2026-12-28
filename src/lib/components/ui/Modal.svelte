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
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs"
		role="presentation"
		onclick={handleBackdropClick}
	>
		<div
			role="dialog"
			aria-modal="true"
			aria-labelledby="modal-title"
			class="flex max-h-[90vh] w-full flex-col overflow-hidden rounded-2xl border border-border-subtle bg-surface shadow-2xl shadow-black/60 {widthClasses[maxWidth]}"
		>
			<header
				class="flex items-start justify-between gap-4 border-b border-border-subtle px-5 py-4"
			>
				<div class="min-w-0">
					<h2 id="modal-title" class="truncate text-base font-semibold text-text-primary">
						{title}
					</h2>
					{#if subtitle}
						<p class="mt-0.5 text-xs text-text-secondary">{subtitle}</p>
					{/if}
				</div>
				<button
					type="button"
					onclick={onclose}
					aria-label="Cerrar"
					class="flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded-lg text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/50"
				>
					<X class="h-4 w-4" />
				</button>
			</header>

			<div class="flex-1 overflow-y-auto px-5 py-4">
				{@render children()}
			</div>

			{#if footer}
				<footer
					class="flex items-center justify-end gap-2 border-t border-border-subtle bg-surface-elevated/60 px-5 py-3"
				>
					{@render footer()}
				</footer>
			{/if}
		</div>
	</div>
{/if}
