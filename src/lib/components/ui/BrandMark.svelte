<script lang="ts">
	interface Props {
		size?: number;
		class?: string;
		variant?: 'default' | 'mono';
		/** Plays the heavy 3D vault-dial rotation + thick steel door swing animation. */
		unlocking?: boolean;
	}

	let {
		size = 28,
		class: className = '',
		variant = 'default',
		unlocking = false
	}: Props = $props();

	let accentColor = $derived(variant === 'default' ? 'var(--color-accent)' : 'currentColor');
	let enable3d = $derived(variant === 'default' && (unlocking || size >= 56));
	// Scale extrusion depth proportionally to rendered icon size so large hero marks have real steel slab thickness
	let depthPx = $derived(Math.max(5, Math.round(size * 0.14)));
	let slices = $derived.by(() => {
		const steps = Math.max(8, Math.min(18, Math.round(depthPx * 1.15)));
		const midStart = Math.floor(steps * 0.42);
		const midEnd = Math.ceil(steps * 0.58);
		return Array.from({ length: steps }, (_, i) => {
			const ratio = (i + 1) / steps;
			const z = -(ratio * depthPx);
			const isRim = i >= midStart && i < midEnd;
			const isBack = i === steps - 1;
			return { i, z, ratio, isRim, isBack };
		});
	});
</script>

<div
	class="zv-brand-wrap inline-flex shrink-0 items-center justify-center {unlocking ? 'zv-unlocking' : ''} {className}"
	style="width: {size}px; height: {size}px;"
	aria-hidden="true"
>
	{#if enable3d}
		<!-- Fixed outer steel casing / vault socket (exact flush outer edge matching SVG r=13.5 + stroke) -->
		<div class="zv-socket" style="transform: translateZ(-{depthPx + 2}px);">
			<div class="zv-chamber"></div>
		</div>

		<!-- Left hinge barrels anchored in 3D space (no mixed z-index sorting conflicts) -->
		<div
			class="zv-hinge zv-hinge-top"
			style="transform: translateZ(-{Math.round(depthPx * 0.45)}px);"
		></div>
		<div
			class="zv-hinge zv-hinge-bottom"
			style="transform: translateZ(-{Math.round(depthPx * 0.45)}px);"
		></div>

		<!-- 3D swinging door assembly with dense solid-extruded steel thickness -->
		<div class="zv-door-pivot">
			<!-- Dense machined steel side-thickness layers (flush with SVG bezel outer edge at inset 5.47%) -->
			{#each slices as slice (slice.i)}
				<div
					class="zv-door-slab {slice.isRim ? 'zv-door-slab-rim' : ''} {slice.isBack ? 'zv-door-slab-back' : ''}"
					style="transform: translateZ({slice.z.toFixed(2)}px);"
				></div>
			{/each}

			<!-- Front face (dial + vernier + keyway) -->
			<svg
				width={size}
				height={size}
				viewBox="0 0 32 32"
				fill="none"
				xmlns="http://www.w3.org/2000/svg"
				class="zv-door-face"
			>
				<!-- Heavy machined vault door bezel -->
				<circle
					cx="16"
					cy="16"
					r="13.5"
					fill="var(--color-surface-elevated)"
					stroke="currentColor"
					stroke-width="1.5"
					stroke-opacity="0.92"
				/>
				<!-- Recessed inner ring groove -->
				<circle
					cx="16"
					cy="16"
					r="11.2"
					fill="none"
					stroke="currentColor"
					stroke-width="0.6"
					stroke-opacity="0.22"
				/>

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
						fill="var(--color-surface)"
						stroke="currentColor"
						stroke-width="1.3"
						stroke-opacity="0.82"
					/>

					<!-- Circular & vertical mechanical keyway -->
					<circle cx="16" cy="14.55" r="2.25" fill={accentColor} />
					<path d="M14.75 16.05H17.25L17.65 20.25H14.35Z" fill={accentColor} />
				</g>
			</svg>

			<!-- Subtle specular bevel highlight on the door edge as it turns -->
			<div class="zv-door-bevel"></div>
		</div>
	{:else if variant === 'default'}
		<svg
			width={size}
			height={size}
			viewBox="0 0 32 32"
			fill="none"
			xmlns="http://www.w3.org/2000/svg"
			class="block h-full w-full"
		>
			<circle
				cx="16"
				cy="16"
				r="13.5"
				fill="var(--color-surface-elevated)"
				stroke="currentColor"
				stroke-width="1.5"
				stroke-opacity="0.92"
			/>
			<circle
				cx="16"
				cy="16"
				r="11.2"
				fill="none"
				stroke="currentColor"
				stroke-width="0.6"
				stroke-opacity="0.22"
			/>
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
			<g stroke="currentColor" stroke-width="1.4" stroke-linecap="butt" stroke-opacity="0.82">
				<line x1="25.6" y1="16" x2="29" y2="16" />
				<line x1="16" y1="25.6" x2="16" y2="29" />
				<line x1="3" y1="16" x2="6.4" y2="16" />
			</g>
			<path d="M14.1 3.35H17.9L16 6.85Z" fill={accentColor} />
			<circle
				cx="16"
				cy="16"
				r="7.75"
				fill="var(--color-surface)"
				stroke="currentColor"
				stroke-width="1.3"
				stroke-opacity="0.82"
			/>
			<circle cx="16" cy="14.55" r="2.25" fill={accentColor} />
			<path d="M14.75 16.05H17.25L17.65 20.25H14.35Z" fill={accentColor} />
		</svg>
	{:else}
		<svg
			width={size}
			height={size}
			viewBox="0 0 32 32"
			fill="none"
			xmlns="http://www.w3.org/2000/svg"
			class="block h-full w-full"
		>
			<circle cx="16" cy="16" r="13.5" stroke="currentColor" stroke-width="1.5" stroke-opacity="0.9" />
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
			<g stroke="currentColor" stroke-width="1.4" stroke-linecap="butt" stroke-opacity="0.82">
				<line x1="25.6" y1="16" x2="29" y2="16" />
				<line x1="16" y1="25.6" x2="16" y2="29" />
				<line x1="3" y1="16" x2="6.4" y2="16" />
			</g>
			<path d="M14.1 3.35H17.9L16 6.85Z" fill="currentColor" />
			<circle cx="16" cy="16" r="7.75" stroke="currentColor" stroke-width="1.3" stroke-opacity="0.82" />
			<circle cx="16" cy="14.55" r="2.25" fill="currentColor" />
			<path d="M14.75 16.05H17.25L17.65 20.25H14.35Z" fill="currentColor" />
		</svg>
	{/if}
</div>

<style>
	.zv-brand-wrap {
		position: relative;
		perspective: 440px;
		transform-style: preserve-3d;
	}

	/* Fixed recessed vault frame behind the door (flush with SVG bezel outer edge r=14.25/32) */
	.zv-socket {
		position: absolute;
		inset: 5.5%;
		border-radius: 9999px;
		background: color-mix(in srgb, var(--color-canvas) 84%, #000 16%);
		border: 1.5px solid var(--color-border-strong);
		box-shadow: inset 0 0 20px rgba(0, 0, 0, 0.72);
		overflow: hidden;
		pointer-events: none;
	}

	.zv-chamber {
		position: absolute;
		inset: 0;
		border-radius: 9999px;
		background:
			radial-gradient(
				circle at 74% 50%,
				color-mix(in srgb, var(--color-accent) 68%, transparent) 0%,
				color-mix(in srgb, var(--color-accent) 24%, var(--color-canvas)) 48%,
				color-mix(in srgb, var(--color-canvas) 90%, #000 10%) 100%
			);
		opacity: 0;
		pointer-events: none;
	}

	/* Heavy side hinges anchored to left edge of casing */
	.zv-hinge {
		position: absolute;
		left: 2.2%;
		width: 4.8%;
		height: 11.5%;
		border-radius: 2px;
		background: linear-gradient(
			90deg,
			color-mix(in srgb, var(--color-border-strong) 80%, #000 20%) 0%,
			color-mix(in srgb, var(--color-text-secondary) 60%, var(--color-surface-elevated)) 55%,
			var(--color-border-subtle) 100%
		);
		border: 1px solid var(--color-border-strong);
		pointer-events: none;
	}
	.zv-hinge-top {
		top: 29.5%;
	}
	.zv-hinge-bottom {
		bottom: 29.5%;
	}

	/* Swinging 3D steel door slab pivoting exactly along the left bezel edge */
	.zv-door-pivot {
		position: relative;
		width: 100%;
		height: 100%;
		transform-origin: 5.5% 50%;
		transform-style: preserve-3d;
	}

	.zv-door-slab {
		position: absolute;
		inset: 5.47%;
		border-radius: 9999px;
		background: color-mix(in srgb, var(--color-surface-elevated) 78%, var(--color-canvas) 22%);
		border: 1.5px solid color-mix(in srgb, var(--color-text-primary) 26%, var(--color-border-strong) 74%);
		pointer-events: none;
	}

	/* Brushed brass locking-ring band along the center of the steel door thickness */
	.zv-door-slab-rim {
		background: color-mix(in srgb, var(--color-accent) 22%, var(--color-surface-elevated) 78%);
		border-color: color-mix(in srgb, var(--color-accent) 82%, var(--color-border-strong) 18%);
	}

	/* Darkened rear chamfer edge so the back of the slab reads solidly in perspective */
	.zv-door-slab-back {
		background: color-mix(in srgb, var(--color-canvas) 70%, #000 30%);
		border-color: color-mix(in srgb, var(--color-border-strong) 75%, #000 25%);
	}

	.zv-door-face {
		position: relative;
		display: block;
		width: 100%;
		height: 100%;
		backface-visibility: hidden;
	}

	.zv-door-bevel {
		position: absolute;
		inset: 5.47%;
		border-radius: 9999px;
		border: 1.2px solid color-mix(in srgb, var(--color-text-primary) 22%, transparent);
		pointer-events: none;
		opacity: 0;
	}

	.zv-dial-ring {
		transform-origin: 16px 16px;
	}

	@keyframes zv-dial-spin {
		0% {
			transform: rotate(0deg);
		}
		24% {
			transform: rotate(-18deg);
		}
		100% {
			transform: rotate(96deg);
		}
	}

	@keyframes zv-door-swing {
		0% {
			transform: rotateY(0deg);
		}
		100% {
			/* Stops around -58deg so both the dial face and heavy solid steel thickness read clearly in 3D */
			transform: rotateY(-58deg);
		}
	}

	@keyframes zv-chamber-glow {
		0% {
			opacity: 0;
		}
		100% {
			opacity: 1;
		}
	}

	@keyframes zv-bevel-sheen {
		0% {
			opacity: 0;
		}
		100% {
			opacity: 1;
		}
	}

	.zv-unlocking .zv-dial-ring {
		animation: zv-dial-spin 380ms cubic-bezier(0.22, 1, 0.36, 1) forwards;
	}

	.zv-unlocking .zv-door-pivot {
		animation: zv-door-swing 600ms cubic-bezier(0.22, 1, 0.36, 1) 240ms forwards;
	}

	.zv-unlocking .zv-chamber {
		animation: zv-chamber-glow 480ms ease-out 220ms forwards;
	}

	.zv-unlocking .zv-door-bevel {
		animation: zv-bevel-sheen 420ms ease-out 250ms forwards;
	}

	@media (prefers-reduced-motion: reduce) {
		.zv-unlocking .zv-dial-ring,
		.zv-unlocking .zv-door-pivot,
		.zv-unlocking .zv-chamber,
		.zv-unlocking .zv-door-bevel {
			animation: none;
		}
	}
</style>