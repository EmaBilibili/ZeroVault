<script lang="ts">
	import {
		ChevronRight,
		KeyRound,
		Lock,
		PlusCircle,
		ShieldCheck
	} from 'lucide-svelte';

	interface Props {
		oncreateNew: () => void;
		onopenExisting: () => void;
	}

	let { oncreateNew, onopenExisting }: Props = $props();
</script>

<main
	class="flex min-h-screen items-center justify-center bg-canvas px-4 py-8 text-text-primary"
>
	<div class="w-full max-w-xl space-y-8">
		<!-- Brand header -->
		<div class="flex flex-col items-center text-center">
			<div
				class="mb-4 flex h-16 w-16 items-center justify-center rounded-2xl border border-accent/30 bg-accent-soft text-accent shadow-lg shadow-accent/15"
			>
				<ShieldCheck class="h-8 w-8" />
			</div>
			<h1 class="text-3xl font-semibold tracking-tight text-text-primary">ZeroVault</h1>
			<p class="mt-2 max-w-sm text-sm text-text-secondary">
				Tu bóveda cifrada, 100% tuya y sin nube
			</p>
		</div>

		<!-- Primary onboarding choices -->
		<section
			aria-label="Opciones de inicio"
			class="grid grid-cols-1 gap-3.5 sm:grid-cols-2"
		>
			<button
				type="button"
				onclick={oncreateNew}
				class="group flex min-h-[144px] w-full cursor-pointer flex-col justify-between rounded-2xl border border-border-subtle bg-surface p-5 text-left shadow-xl shadow-black/40 transition-all duration-150 hover:border-accent/60 hover:bg-surface-elevated focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/50 active:scale-[0.99]"
			>
				<div class="flex items-start justify-between gap-3">
					<div
						class="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-accent/30 bg-accent-soft text-accent transition-colors group-hover:bg-accent group-hover:text-white"
					>
						<PlusCircle class="h-5 w-5" />
					</div>
					<ChevronRight
						class="mt-1 h-4 w-4 shrink-0 text-text-muted transition-transform duration-150 group-hover:translate-x-0.5 group-hover:text-accent"
					/>
				</div>
				<div class="mt-4 space-y-1">
					<h2 class="text-base font-semibold text-text-primary">Nueva bóveda</h2>
					<p class="text-xs leading-relaxed text-text-secondary">
						Crea una bóveda nueva desde cero en este dispositivo
					</p>
				</div>
			</button>

			<button
				type="button"
				onclick={onopenExisting}
				class="group flex min-h-[144px] w-full cursor-pointer flex-col justify-between rounded-2xl border border-border-subtle bg-surface p-5 text-left shadow-xl shadow-black/40 transition-all duration-150 hover:border-accent/60 hover:bg-surface-elevated focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/50 active:scale-[0.99]"
			>
				<div class="flex items-start justify-between gap-3">
					<div
						class="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-border-strong bg-surface-elevated text-text-primary transition-colors group-hover:border-accent/40 group-hover:bg-accent-soft group-hover:text-accent"
					>
						<KeyRound class="h-5 w-5" />
					</div>
					<ChevronRight
						class="mt-1 h-4 w-4 shrink-0 text-text-muted transition-transform duration-150 group-hover:translate-x-0.5 group-hover:text-accent"
					/>
				</div>
				<div class="mt-4 space-y-1">
					<h2 class="text-base font-semibold text-text-primary">Abrir bóveda existente</h2>
					<p class="text-xs leading-relaxed text-text-secondary">
						Trae tu bóveda desde tu PC con un QR o abre un archivo existente
					</p>
				</div>
			</button>
		</section>

		<!-- Subtle security badge -->
		<div class="flex justify-center">
			<div
				class="inline-flex items-center gap-2 rounded-full border border-border-subtle bg-surface/80 px-3.5 py-1.5 text-[11px] font-medium text-text-muted"
			>
				<Lock class="h-3 w-3 text-secure" />
				<span>Cifrado local · Cero nube</span>
			</div>
		</div>
	</div>
</main>
