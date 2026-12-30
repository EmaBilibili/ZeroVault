import { SvelteMap } from 'svelte/reactivity';
import { clearFaviconCache, fetchSiteFavicon, isTauriRuntime } from '$lib/ipc/client';
import { extractHostname } from '$lib/utils/format';

function normalizeDomainKey(raw: string | null | undefined): string | null {
	if (!raw || !raw.trim()) return null;
	const host =
		extractHostname(raw) ??
		raw
			.trim()
			.split(/[/?#:]/)[0]
			?.trim() ??
		'';
	const cleaned = host.toLowerCase().replace(/\.+$/, '');
	if (!cleaned || !cleaned.includes('.') || cleaned === 'localhost') return null;
	if (/^\d{1,3}(\.\d{1,3}){3}$/.test(cleaned) || cleaned.includes(':')) return null;
	if (/\.(local|internal|lan|home|arpa|onion|localhost)$/.test(cleaned)) return null;
	return cleaned;
}

class FaviconCacheStore {
	private cache = new SvelteMap<string, string | null>();
	private inFlight = new Map<string, Promise<void>>();
	private generation = 0;

	get(urlOrDomain: string | null | undefined): string | null {
		const key = normalizeDomainKey(urlOrDomain);
		if (!key) return null;
		return this.cache.get(key) ?? null;
	}

	ensure(urlOrDomain: string | null | undefined): void {
		if (!isTauriRuntime()) return;
		const key = normalizeDomainKey(urlOrDomain);
		if (!key) return;
		if (this.cache.has(key) || this.inFlight.has(key)) return;

		const gen = this.generation;
		const task = fetchSiteFavicon(key)
			.then((dataUrl) => {
				if (gen !== this.generation) return;
				this.cache.set(key, dataUrl && dataUrl.startsWith('data:image/png;base64,') ? dataUrl : null);
			})
			.catch(() => {
				if (gen !== this.generation) return;
				this.cache.set(key, null);
			})
			.finally(() => {
				this.inFlight.delete(key);
			});

		this.inFlight.set(key, task);
	}

	async clearAll(): Promise<number> {
		this.generation += 1;
		this.cache.clear();
		this.inFlight.clear();
		if (!isTauriRuntime()) return 0;
		return clearFaviconCache();
	}
}

export const faviconCache = new FaviconCacheStore();
