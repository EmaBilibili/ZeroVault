<script lang="ts">
	import { ChevronRight, KeyRound, Lock, Plus } from 'lucide-svelte';
	import BrandMark from '$lib/components/ui/BrandMark.svelte';

	interface Props {
		oncreateNew: () => void;
		onopenExisting: () => void;
	}

	let { oncreateNew, onopenExisting }: Props = $props();
</script>

<main
	class="flex min-h-screen items-center justify-center overflow-x-hidden bg-canvas px-4 py-10 text-text-primary sm:py-12"
>
	<div class="w-full max-w-xl space-y-8">
		<!-- Brand header -->
		<header class="flex flex-col items-center text-center">
			<div
				class="mb-5 flex h-16 w-16 items-center justify-center rounded-lg border border-border-strong bg-surface"
			>
				<BrandMark size={40} />
			</div>

			<h1 class="text-3xl font-semibold tracking-tight text-text-primary">ZeroVault</h1>
			<p class="mt-2 max-w-sm text-sm leading-relaxed text-text-secondary">
				Tu bóveda cifrada, 100% tuya y sin nube.
			</p>

			<div
				class="mt-4 inline-flex items-center gap-2 rounded-md border border-border-subtle bg-surface px-3 py-1 font-mono text-[10px] font-medium tracking-[0.14em] text-text-muted uppercase tabular-nums"
			>
				<Lock class="h-3 w-3 shrink-0 text-secure" />
				<span>LOCAL · CIFRADO · SIN NUBE</span>
			</div>
		</header>

		<div class="border-t border-border-subtle"></div>

		<!-- Primary onboarding choices (instrument plates) -->
		<section
			aria-label="Opciones de inicio"
			class="grid grid-cols-1 gap-3 sm:grid-cols-2"
		>
			<button
				type="button"
				onclick={oncreateNew}
				class="group flex min-h-[148px] w-full cursor-pointer flex-col justify-between rounded-lg border border-border-strong bg-surface p-4 text-left transition-colors duration-150 hover:border-accent hover:bg-surface-elevated focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/50 sm:p-5"
			>
				<div class="flex items-start justify-between gap-3">
					<div class="flex items-center gap-2.5">
						<div
							class="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border border-border-strong bg-surface-elevated text-accent transition-colors group-hover:border-accent group-hover:bg-accent group-hover:text-accent-ink"
						>
							<Plus class="h-5 w-5" />
						</div>
						<span
							class="font-mono text-[10px] font-medium tracking-[0.14em] text-text-muted uppercase tabular-nums"
						>
							01 · CREAR
						</span>
					</div>
					<ChevronRight
						class="mt-1 h-4 w-4 shrink-0 text-text-muted transition-transform duration-150 group-hover:translate-x-0.5 group-hover:text-accent"
					/>
				</div>

				<div class="mt-5 space-y-1">
					<h2 class="text-base font-semibold tracking-tight text-text-primary">Nueva bóveda</h2>
					<p class="text-xs leading-relaxed text-text-secondary">
						Crea una bóveda nueva desde cero en este dispositivo.
					</p>
				</div>
			</button>

			<button
				type="button"
				onclick={onopenExisting}
				class="group flex min-h-[148px] w-full cursor-pointer flex-col justify-between rounded-lg border border-border-strong bg-surface p-4 text-left transition-colors duration-150 hover:border-accent hover:bg-surface-elevated focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/50 sm:p-5"
			>
				<div class="flex items-start justify-between gap-3">
					<div class="flex items-center gap-2.5">
						<div
							class="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border border-border-strong bg-surface-elevated text-text-primary transition-colors group-hover:border-accent group-hover:bg-accent group-hover:text-accent-ink"
						>
							<KeyRound class="h-4.5 w-4.5" />
						</div>
						<span
							class="font-mono text-[10px] font-medium tracking-[0.14em] text-text-muted uppercase tabular-nums"
						>
							02 · ABRIR
						</span>
					</div>
					<ChevronRight
						class="mt-1 h-4 w-4 shrink-0 text-text-muted transition-transform duration-150 group-hover:translate-x-0.5 group-hover:text-accent"
					/>
				</div>

				<div class="mt-5 space-y-1">
					<h2 class="text-base font-semibold tracking-tight text-text-primary">
						Abrir bóveda existente
					</h2>
					<p class="text-xs leading-relaxed text-text-secondary">
						Trae tu bóveda desde tu PC con un QR o abre un archivo existente.
					</p>
				</div>
			</button>
		</section>

		<!-- Technical footer spec line -->
		<footer class="flex items-center justify-center gap-3 text-center">
			<span class="h-px flex-1 bg-border-subtle"></span>
			<span class="font-mono text-[10px] tracking-[0.12em] text-text-muted uppercase tabular-nums">
				ARGON2ID · XCHACHA20-POLY1305
			</span>
			<span class="h-px flex-1 bg-border-subtle"></span>
		</footer>
	</div>
</main>
