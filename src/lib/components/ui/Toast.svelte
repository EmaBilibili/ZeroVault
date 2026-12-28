<script lang="ts">
	import { AlertCircle, AlertTriangle, CheckCircle2, Info, X } from 'lucide-svelte';
	import { toastState, type ToastVariant } from '$lib/state/toast.svelte';

	const styleMap: Record<ToastVariant, { container: string; icon: string }> = {
		info: {
			container: 'border-border-strong border-l-2 border-l-info bg-surface-elevated text-text-primary',
			icon: 'text-info'
		},
		success: {
			container: 'border-border-strong border-l-2 border-l-secure bg-surface-elevated text-text-primary',
			icon: 'text-secure'
		},
		warning: {
			container: 'border-border-strong border-l-2 border-l-warning bg-surface-elevated text-text-primary',
			icon: 'text-warning'
		},
		error: {
			container: 'border-border-strong border-l-2 border-l-danger bg-surface-elevated text-text-primary',
			icon: 'text-danger'
		}
	};
</script>

{#if toastState.toasts.length > 0}
	<div
		class="pointer-events-none fixed right-3 bottom-[calc(var(--zv-mobile-nav-height,0px)+1rem)] left-3 z-[70] flex flex-col gap-2 sm:right-4 sm:bottom-4 sm:left-auto sm:w-full sm:max-w-sm"
		aria-live="polite"
		aria-atomic="false"
	>
		{#each toastState.toasts as toast (toast.id)}
			<div
				class="pointer-events-auto flex items-start gap-2.5 rounded-lg border px-3.5 py-2.5 shadow-md shadow-black/20 {styleMap[toast.variant].container}"
				role="status"
			>
				{#if toast.variant === 'success'}
					<CheckCircle2 class="mt-0.5 h-4 w-4 shrink-0 {styleMap[toast.variant].icon}" />
				{:else if toast.variant === 'warning'}
					<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0 {styleMap[toast.variant].icon}" />
				{:else if toast.variant === 'error'}
					<AlertCircle class="mt-0.5 h-4 w-4 shrink-0 {styleMap[toast.variant].icon}" />
				{:else}
					<Info class="mt-0.5 h-4 w-4 shrink-0 {styleMap[toast.variant].icon}" />
				{/if}
				<p class="min-w-0 flex-1 text-xs leading-relaxed text-text-primary">{toast.message}</p>
				<button
					type="button"
					onclick={() => toastState.dismiss(toast.id)}
					aria-label="Cerrar notificación"
					class="ml-1 flex h-6 w-6 shrink-0 cursor-pointer items-center justify-center rounded-md text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary sm:h-5 sm:w-5"
				>
					<X class="h-3.5 w-3.5" />
				</button>
			</div>
		{/each}
	</div>
{/if}
