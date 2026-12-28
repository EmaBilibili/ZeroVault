<script lang="ts">
	import { AlertCircle, AlertTriangle, CheckCircle2, Info, X } from 'lucide-svelte';
	import { toastState, type ToastVariant } from '$lib/state/toast.svelte';

	const styleMap: Record<ToastVariant, { container: string; icon: string }> = {
		info: {
			container: 'border-border-strong bg-surface-elevated text-text-primary',
			icon: 'text-info'
		},
		success: {
			container: 'border-secure/35 bg-surface-elevated text-text-primary',
			icon: 'text-secure'
		},
		warning: {
			container: 'border-warning/35 bg-surface-elevated text-text-primary',
			icon: 'text-warning'
		},
		error: {
			container: 'border-danger/35 bg-surface-elevated text-text-primary',
			icon: 'text-danger'
		}
	};
</script>

{#if toastState.toasts.length > 0}
	<div
		class="pointer-events-none fixed bottom-4 right-4 z-[70] flex max-w-sm flex-col gap-2"
		aria-live="polite"
		aria-atomic="false"
	>
		{#each toastState.toasts as toast (toast.id)}
			<div
				class="pointer-events-auto flex items-start gap-2.5 rounded-xl border px-3.5 py-2.5 shadow-xl shadow-black/50 {styleMap[toast.variant].container}"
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
				<p class="flex-1 text-xs leading-relaxed text-text-primary">{toast.message}</p>
				<button
					type="button"
					onclick={() => toastState.dismiss(toast.id)}
					aria-label="Cerrar notificación"
					class="ml-1 flex h-5 w-5 shrink-0 cursor-pointer items-center justify-center rounded text-text-muted transition-colors hover:bg-surface-hover hover:text-text-primary"
				>
					<X class="h-3.5 w-3.5" />
				</button>
			</div>
		{/each}
	</div>
{/if}
