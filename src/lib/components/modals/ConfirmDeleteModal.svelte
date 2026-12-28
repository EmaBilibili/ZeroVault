<script lang="ts">
	import { TriangleAlert } from 'lucide-svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import Modal from '$lib/components/ui/Modal.svelte';

	let {
		open,
		title,
		message,
		confirmLabel = 'Eliminar',
		loading = false,
		onconfirm,
		onclose
	}: {
		open: boolean;
		title: string;
		message: string;
		confirmLabel?: string;
		loading?: boolean;
		onconfirm: () => void;
		onclose: () => void;
	} = $props();
</script>

<Modal {open} {title} maxWidth="sm" {onclose}>
	<div class="flex items-start gap-3">
		<div class="flex size-9 shrink-0 items-center justify-center rounded-md border border-danger/30 bg-danger-soft text-danger">
			<TriangleAlert class="size-4" />
		</div>
		<p class="pt-0.5 text-sm leading-relaxed text-text-secondary">
			{message}
		</p>
	</div>

	{#snippet footer()}
		<Button variant="secondary" onclick={onclose} disabled={loading}>
			Cancelar
		</Button>
		<Button variant="danger" onclick={onconfirm} {loading}>
			{confirmLabel}
		</Button>
	{/snippet}
</Modal>
