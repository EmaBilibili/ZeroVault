import type { SidebarFilter } from '$lib/state/ui.svelte';
import type { VaultItemSummary } from '$lib/types';
import { formatExpiryBadge } from './format';

export type SearchFilter =
	| SidebarFilter
	| 'identity'
	| 'wifi'
	| 'license'
	| 'sshKey'
	| 'expiring'
	| (string & {});

export function normalizeQuery(query: string): string {
	return query.trim().toLowerCase();
}

export function matchesSearch(item: VaultItemSummary, normalizedQuery: string): boolean {
	if (!normalizedQuery) return true;
	if (item.title.toLowerCase().includes(normalizedQuery)) return true;
	if (item.subtitle?.toLowerCase().includes(normalizedQuery)) return true;
	if (item.primaryUrl?.toLowerCase().includes(normalizedQuery)) return true;
	return item.tags.some((tag) => tag.toLowerCase().includes(normalizedQuery));
}

export function filterSummaries(
	summaries: VaultItemSummary[],
	filter: SearchFilter,
	folderId: string | null,
	tag: string | null,
	query: string
): VaultItemSummary[] {
	const q = normalizeQuery(query);

	return summaries.filter((item) => {
		const isTrashed = item.deletedAt !== null;

		if (filter === 'trash') {
			if (!isTrashed) return false;
		} else {
			if (isTrashed) return false;

			if (folderId !== null) {
				if (item.folderId !== folderId) return false;
			} else if (tag !== null) {
				if (!item.tags.includes(tag)) return false;
			} else {
				switch (filter) {
					case 'favorites':
						if (!item.favorite) return false;
						break;
					case 'login':
						if (item.kind !== 'login') return false;
						break;
					case 'note':
						if (item.kind !== 'note') return false;
						break;
					case 'card':
						if (item.kind !== 'card') return false;
						break;
					case 'identity':
						if (item.kind !== 'identity') return false;
						break;
					case 'wifi':
						if (item.kind !== 'wifi') return false;
						break;
					case 'license':
						if (item.kind !== 'license') return false;
						break;
					case 'sshKey':
						if (item.kind !== 'sshKey') return false;
						break;
					case 'expiring': {
						const badge = formatExpiryBadge(item.expiresAt, 30);
						if (!badge || badge.urgency === 'ok') return false;
						break;
					}
					case 'totp':
						if (!item.hasTotp) return false;
						break;
					case 'all':
					case 'audit':
						break;
				}
			}
		}

		return matchesSearch(item, q);
	});
}

export function collectTags(summaries: VaultItemSummary[]): { name: string; count: number }[] {
	const map = new Map<string, number>();
	for (const item of summaries) {
		if (item.deletedAt !== null) continue;
		for (const raw of item.tags) {
			const clean = raw.trim();
			if (!clean) continue;
			map.set(clean, (map.get(clean) ?? 0) + 1);
		}
	}
	return [...map.entries()]
		.map(([name, count]) => ({ name, count }))
		.sort((a, b) => a.name.localeCompare(b.name, 'es'));
}
