<script lang="ts">
	import { estimatePasswordStrength, isTauriRuntime } from '$lib/ipc/client';
	import type { PasswordStrength } from '$lib/types';

	interface Props {
		password: string;
		strength?: PasswordStrength | null;
	}

	let { password, strength }: Props = $props();

	let computed = $state<PasswordStrength | null>(null);
	let requestId = 0;

	function offlineFallback(pw: string): PasswordStrength {
		const len = pw.length;
		let pool = 0;
		if (/[a-z]/.test(pw)) pool += 26;
		if (/[A-Z]/.test(pw)) pool += 26;
		if (/[0-9]/.test(pw)) pool += 10;
		if (/[^a-zA-Z0-9]/.test(pw)) pool += 32;
		const entropy = len > 0 && pool > 0 ? len * Math.log2(pool) : 0;

		let score = 0;
		if (entropy >= 80 || len >= 16) score = 4;
		else if (entropy >= 60 || len >= 12) score = 3;
		else if (entropy >= 40 || len >= 9) score = 2;
		else if (len >= 6) score = 1;

		const crackMap = [
			'instantáneo',
			'segundos a minutos',
			'horas a días',
			'meses a años',
			'siglos'
		];

		return {
			score,
			warning: score < 2 ? 'Contraseña fácil de adivinar.' : null,
			suggestions:
				score < 3 ? ['Usa más longitud y combina letras, números y símbolos.'] : [],
			crackTimeDisplay: crackMap[score]
		};
	}

	$effect(() => {
		const pw = password;
		if (strength !== undefined) {
			computed = null;
			return;
		}
		if (!pw) {
			computed = null;
			return;
		}

		const id = ++requestId;
		const timer = setTimeout(async () => {
			if (!isTauriRuntime()) {
				if (id === requestId) {
					computed = offlineFallback(pw);
				}
				return;
			}
			try {
				const res = await estimatePasswordStrength(pw);
				if (id === requestId) {
					computed = res;
				}
			} catch {
				if (id === requestId) {
					computed = offlineFallback(pw);
				}
			}
		}, 120);

		return () => clearTimeout(timer);
	});

	const active = $derived(strength !== undefined ? strength : computed);

	const meta = $derived.by(() => {
		if (!password || !active) {
			return { label: 'Sin contraseña', color: 'bg-border-strong', text: 'text-text-muted', score: 0 };
		}
		switch (Math.max(0, Math.min(4, active.score))) {
			case 0:
				return { label: 'Muy débil', color: 'bg-danger', text: 'text-danger', score: 1 };
			case 1:
				return { label: 'Débil', color: 'bg-danger', text: 'text-danger', score: 1 };
			case 2:
				return { label: 'Aceptable', color: 'bg-warning', text: 'text-warning', score: 2 };
			case 3:
				return { label: 'Fuerte', color: 'bg-secure', text: 'text-secure', score: 3 };
			default:
				return { label: 'Muy fuerte', color: 'bg-secure', text: 'text-secure', score: 4 };
		}
	});
</script>

{#if password}
	<div class="space-y-1.5">
		<div class="grid grid-cols-4 gap-1" aria-hidden="true">
			{#each [1, 2, 3, 4] as step (step)}
				<div
					class="h-1.5 rounded-[2px] transition-all duration-300 ease-out {step <= meta.score
						? meta.color
						: 'bg-border-subtle'}"
				></div>
			{/each}
		</div>

		<div class="flex flex-wrap items-center justify-between gap-2 text-[11px]">
			<span class="font-medium {meta.text}">{meta.label}</span>
			{#if active?.crackTimeDisplay}
				<span class="text-text-muted">
					Ruptura estimada:
					<span class="font-mono tabular-nums text-text-secondary">{active.crackTimeDisplay}</span>
				</span>
			{/if}
		</div>

		{#if active?.warning}
			<p class="text-[11px] leading-snug text-warning">{active.warning}</p>
		{/if}
		{#if active?.suggestions && active.suggestions.length > 0 && active.score < 3}
			<p class="text-[11px] leading-snug text-text-muted">{active.suggestions[0]}</p>
		{/if}
	</div>
{/if}
