<script lang="ts">
	import '../app.css';
	import type { Snippet } from 'svelte';
	import { onMount } from 'svelte';
	import { themeState } from '$lib/state/theme.svelte';

	let { children }: { children: Snippet } = $props();

	onMount(() => {
		return themeState.init();
	});
</script>

{@render children()}
