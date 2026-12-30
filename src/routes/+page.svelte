<script lang="ts">
	import { onMount } from 'svelte';
	import QuickAccessView from '$lib/components/quick-access/QuickAccessView.svelte';
	import SimpleShell from '$lib/components/simple/SimpleShell.svelte';
	import { isTauriRuntime } from '$lib/ipc/client';

	let checkingWindow = $state(isTauriRuntime());
	let isQuickAccessWindow = $state(false);

	onMount(async () => {
		if (!isTauriRuntime()) {
			checkingWindow = false;
			return;
		}
		try {
			const { getCurrentWebviewWindow } = await import('@tauri-apps/api/webviewWindow');
			if (getCurrentWebviewWindow().label === 'quick-access') {
				isQuickAccessWindow = true;
			}
		} catch {
			// Fall through to main window if webviewWindow API unavailable
		} finally {
			checkingWindow = false;
		}
	});
</script>

{#if checkingWindow}
	<div class="fixed inset-0 bg-canvas"></div>
{:else if isQuickAccessWindow}
	<QuickAccessView />
{:else}
	<SimpleShell />
{/if}
