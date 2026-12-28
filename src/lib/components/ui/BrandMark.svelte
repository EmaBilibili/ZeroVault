<script lang="ts">
	interface Props {
		size?: number;
		class?: string;
		variant?: 'default' | 'mono';
	}

	let { size = 28, class: className = '', variant = 'default' }: Props = $props();

	let accentColor = $derived(variant === 'default' ? 'var(--color-accent)' : 'currentColor');
</script>

<svg
	width={size}
	height={size}
	viewBox="0 0 32 32"
	fill="none"
	xmlns="http://www.w3.org/2000/svg"
	class="shrink-0 {className}"
	aria-hidden="true"
>
	<!-- Outer machined dial bezel -->
	<circle
		cx="16"
		cy="16"
		r="13.5"
		fill={variant === 'default' ? 'var(--color-surface-elevated)' : 'none'}
		stroke="currentColor"
		stroke-width="1.5"
		stroke-opacity="0.9"
	/>

	<!-- Precision radial dial ticks (minor) -->
	<g stroke="currentColor" stroke-width="1.05" stroke-linecap="butt" stroke-opacity="0.45">
		<line x1="21.5" y1="6.47" x2="22.5" y2="4.74" />
		<line x1="25.53" y1="10.5" x2="27.26" y2="9.5" />
		<line x1="25.53" y1="21.5" x2="27.26" y2="22.5" />
		<line x1="21.5" y1="25.53" x2="22.5" y2="27.26" />
		<line x1="10.5" y1="25.53" x2="9.5" y2="27.26" />
		<line x1="6.47" y1="21.5" x2="4.74" y2="22.5" />
		<line x1="6.47" y1="10.5" x2="4.74" y2="9.5" />
		<line x1="10.5" y1="6.47" x2="9.5" y2="4.74" />
	</g>

	<!-- Cardinal ticks (3, 6, 9 o'clock) -->
	<g stroke="currentColor" stroke-width="1.4" stroke-linecap="butt" stroke-opacity="0.82">
		<line x1="25.6" y1="16" x2="29" y2="16" />
		<line x1="16" y1="25.6" x2="16" y2="29" />
		<line x1="3" y1="16" x2="6.4" y2="16" />
	</g>

	<!-- 12 o'clock brass/amber vernier index -->
	<path d="M14.1 3.35H17.9L16 6.85Z" fill={accentColor} />

	<!-- Inner rotating tumbler dial -->
	<circle
		cx="16"
		cy="16"
		r="7.75"
		fill={variant === 'default' ? 'var(--color-surface)' : 'none'}
		stroke="currentColor"
		stroke-width="1.3"
		stroke-opacity="0.78"
	/>

	<!-- Circular & vertical mechanical keyway -->
	<circle cx="16" cy="14.55" r="2.25" fill={accentColor} />
	<path d="M14.75 16.05H17.25L17.65 20.25H14.35Z" fill={accentColor} />
</svg>
