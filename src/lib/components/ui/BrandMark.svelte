<script lang="ts">
	interface Props {
		size?: number;
		class?: string;
		variant?: 'default' | 'mono';
		/** Plays the mechanical vault-dial rotation + side-hinged door swing animation. */
		unlocking?: boolean;
	}

	let {
		size = 28,
		class: className = '',
		variant = 'default',
		unlocking = false
	}: Props = $props();

	let accentColor = $derived(variant === 'default' ? 'var(--color-accent)' : 'currentColor');
</script>

<div
	class="zv-brand-wrap inline-flex shrink-0 items-center justify-center {unlocking ? 'zv-unlocking' : ''} {className}"
	style="width: {size}px; height: {size}px;"
	aria-hidden="true"
>
	<!-- Inner warm vault chamber revealed as the door hinges open -->
	{#if variant === 'default'}
		<div class="zv-chamber" aria-hidden="true"></div>
	{/if}

	<!-- Outer static machined housing -->
	<svg
		width={size}
		height={size}
		viewBox="0 0 32 32"
		fill="none"
		xmlns="http://www.w3.org/2000/svg"
		class="zv-door-svg"
	>
		<!-- Outer machined vault frame -->
		<circle
			cx="16"
			cy="16"
			r="13.5"
			fill={variant === 'default' ? 'var(--color-surface-elevated)' : 'none'}
			stroke="currentColor"
			stroke-width="1.5"
			stroke-opacity="0.92"
		/>

		<!-- Side hinge pins (left side) -->
		{#if variant === 'default'}
			<rect x="1.8" y="10.8" width="1.6" height="3" rx="0.6" fill="currentColor" opacity="0.5" />
			<rect x="1.8" y="18.2" width="1.6" height="3" rx="0.6" fill="currentColor" opacity="0.5" />
		{/if}

		<!-- Rotating dial ring + ticks + brass vernier index -->
		<g class="zv-dial-ring">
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
				stroke-opacity="0.82"
			/>

			<!-- Circular & vertical mechanical keyway -->
			<circle cx="16" cy="14.55" r="2.25" fill={accentColor} />
			<path d="M14.75 16.05H17.25L17.65 20.25H14.35Z" fill={accentColor} />
		</g>
	</svg>
</div>

<style>
	.zv-brand-wrap {
		position: relative;
		perspective: 320px;
	}

	.zv-chamber {
		position: absolute;
		inset: 10%;
		border-radius: 9999px;
		background: radial-gradient(
			circle at 60% 50%,
			color-mix(in srgb, var(--color-accent) 55%, transparent) 0%,
			color-mix(in srgb, var(--color-accent) 18%, var(--color-canvas)) 55%,
			var(--color-canvas) 100%
		);
		border: 1.5px solid color-mix(in srgb, var(--color-accent) 58%, transparent);
		opacity: 0;
		transform: scale(0.88);
		pointer-events: none;
	}

	.zv-door-svg {
		position: relative;
		display: block;
		width: 100%;
		height: 100%;
		transform-origin: 8% 50%;
		transform-style: preserve-3d;
	}

	.zv-dial-ring {
		transform-origin: 16px 16px;
	}

	@keyframes zv-dial-spin {
		0% {
			transform: rotate(0deg);
		}
		22% {
			transform: rotate(-16deg);
		}
		100% {
			transform: rotate(90deg);
		}
	}

	@keyframes zv-door-swing {
		0% {
			transform: perspective(320px) rotateY(0deg);
			opacity: 1;
		}
		100% {
			transform: perspective(320px) rotateY(-82deg);
			opacity: 0.65;
		}
	}

	@keyframes zv-chamber-glow {
		0% {
			opacity: 0;
			transform: scale(0.86);
		}
		100% {
			opacity: 1;
			transform: scale(1.04);
		}
	}

	.zv-unlocking .zv-dial-ring {
		animation: zv-dial-spin 360ms cubic-bezier(0.22, 1, 0.36, 1) forwards;
	}

	.zv-unlocking .zv-door-svg {
		animation: zv-door-swing 460ms cubic-bezier(0.22, 1, 0.36, 1) 260ms forwards;
	}

	.zv-unlocking .zv-chamber {
		animation: zv-chamber-glow 420ms ease-out 220ms forwards;
	}

	@media (prefers-reduced-motion: reduce) {
		.zv-unlocking .zv-dial-ring,
		.zv-unlocking .zv-door-svg,
		.zv-unlocking .zv-chamber {
			animation: none;
		}
	}
</style>
