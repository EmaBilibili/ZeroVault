import type {
	Folder,
	QuickUnlockStatus,
	VaultItemDetail,
	VaultItemSummary,
	VaultProfile,
	VaultStatus
} from '$lib/types';

function cardExpiryToIso(expMonth?: string, expYear?: string): string | null {
	if (!expMonth || !expYear) return null;
	const m = Number(expMonth.trim());
	let y = Number(expYear.trim());
	if (!Number.isInteger(m) || m < 1 || m > 12 || !Number.isInteger(y)) return null;
	if (y < 100) y += 2000;
	if (y < 1900 || y > 2200) return null;
	const lastDay = new Date(y, m, 0).getDate();
	return `${y}-${String(m).padStart(2, '0')}-${String(lastDay).padStart(2, '0')}`;
}

class VaultState {
	status = $state<VaultStatus>({
		hasVault: false,
		vaultPath: null,
		unlocked: false,
		itemCount: 0,
		retryAfterSecs: 0,
		activeProfileId: null,
		quickUnlockAvailable: false
	});
	summaries = $state<VaultItemSummary[]>([]);
	folders = $state<Folder[]>([]);
	selectedItemId = $state<string | null>(null);
	selectedItemDetail = $state<VaultItemDetail | null>(null);
	expiringCount = $state(0);
	conflictCount = $state(0);
	conflictItemIds = $state<string[]>([]);
	profiles = $state<VaultProfile[]>([]);
	activeProfileId = $state<string | null>(null);
	quickUnlockStatus = $state<QuickUnlockStatus | null>(null);
	loading = $state(false);
	detailLoading = $state(false);

	get activeCount(): number {
		return this.summaries.filter((item) => item.deletedAt === null).length;
	}

	get trashedCount(): number {
		return this.summaries.filter((item) => item.deletedAt !== null).length;
	}

	get activeProfile(): VaultProfile | null {
		if (this.activeProfileId) {
			const byId = this.profiles.find((p) => p.id === this.activeProfileId);
			if (byId) return byId;
		}
		if (this.status.vaultPath) {
			const byPath = this.profiles.find((p) => p.path === this.status.vaultPath);
			if (byPath) return byPath;
		}
		return null;
	}

	setStatus(next: VaultStatus): void {
		this.status = next;
		if (next.activeProfileId !== undefined) {
			this.activeProfileId = next.activeProfileId ?? null;
		}
		if (!next.unlocked) {
			this.purgeSensitiveData();
		}
	}

	setVaultPath(path: string | null, hasVault = Boolean(path)): void {
		this.status = {
			...this.status,
			vaultPath: path,
			hasVault,
			retryAfterSecs: 0
		};
	}

	setExpiringCount(count: number): void {
		this.expiringCount = Math.max(0, count);
	}

	setProfiles(list: VaultProfile[]): void {
		this.profiles = [...list];
	}

	setActiveProfileId(id: string | null): void {
		this.activeProfileId = id;
	}

	setQuickUnlockStatus(next: QuickUnlockStatus | null): void {
		this.quickUnlockStatus = next;
	}

	setSummaries(list: VaultItemSummary[]): void {
		this.summaries = list;
		const activeCount = list.filter((item) => item.deletedAt === null).length;
		this.status = {
			...this.status,
			itemCount: activeCount
		};
	}

	setFolders(list: Folder[]): void {
		this.folders = list.filter((f) => f.deletedAt === null);
	}

	upsertFolderLocal(folder: Folder): void {
		const idx = this.folders.findIndex((f) => f.id === folder.id);
		if (idx >= 0) {
			this.folders = this.folders.map((f, i) => (i === idx ? folder : f));
		} else {
			this.folders = [...this.folders, folder];
		}
	}

	removeFolderLocal(folderId: string): void {
		this.folders = this.folders.filter((f) => f.id !== folderId);
		this.summaries = this.summaries.map((item) =>
			item.folderId === folderId ? { ...item, folderId: null } : item
		);
		if (this.selectedItemDetail?.payload.folderId === folderId) {
			this.selectedItemDetail = {
				...this.selectedItemDetail,
				payload: { ...this.selectedItemDetail.payload, folderId: null }
			};
		}
	}

	upsertSummaryFromDetail(detail: VaultItemDetail): void {
		const p = detail.payload;
		const subtitle =
			p.kind === 'login'
				? p.username || null
				: p.kind === 'card'
					? p.cardholder ||
						(p.cardNumber ? `•••• ${p.cardNumber.replace(/\D/g, '').slice(-4)}` : null)
					: p.kind === 'identity'
						? p.fullName || p.email || p.documentId || null
						: p.kind === 'wifi'
							? p.wifiSsid || null
							: p.kind === 'license'
								? p.productName || p.licensedTo || p.licenseEmail || null
								: p.kind === 'sshKey'
									? p.sshKeyType
										? p.sshFingerprint
											? `${p.sshKeyType} · ${p.sshFingerprint.slice(0, 16)}`
											: p.sshKeyType
										: p.sshFingerprint || null
									: p.notes
										? p.notes.replace(/\s+/g, ' ').trim().slice(0, 60) || null
										: null;

		const expiresAt =
			p.expiresAt || (p.kind === 'card' ? cardExpiryToIso(p.expMonth, p.expYear) : null);

		const summary: VaultItemSummary = {
			id: detail.id,
			kind: p.kind,
			title: p.title,
			subtitle,
			favorite: p.favorite,
			folderId: p.folderId,
			tags: [...p.tags],
			hasTotp: p.kind === 'login' && Boolean(p.totp?.secret),
			primaryUrl: p.kind === 'login' ? (p.urls?.[0] ?? null) : null,
			expiresAt,
			passkeyCount: p.passkeys?.length ?? 0,
			attachmentCount: p.attachments?.length ?? 0,
			updatedAt: detail.updatedAt,
			deletedAt: detail.deletedAt
		};

		const idx = this.summaries.findIndex((item) => item.id === detail.id);
		if (idx >= 0) {
			this.summaries = this.summaries.map((item, i) => (i === idx ? summary : item));
		} else {
			this.summaries = [summary, ...this.summaries];
		}
		this.status = {
			...this.status,
			itemCount: this.activeCount
		};
	}

	selectItem(id: string | null): void {
		this.selectedItemId = id;
		if (id === null) {
			this.selectedItemDetail = null;
		} else if (this.selectedItemDetail?.id !== id) {
			this.selectedItemDetail = null;
		}
	}

	/** Purges all decrypted vault data from reactive state immediately on lock (keeps profiles for unlock switcher). */
	purgeSensitiveData(): void {
		this.summaries = [];
		this.folders = [];
		this.selectedItemId = null;
		this.selectedItemDetail = null;
		this.expiringCount = 0;
		this.conflictCount = 0;
		this.conflictItemIds = [];
		this.quickUnlockStatus = null;
		this.loading = false;
		this.detailLoading = false;
		this.status = {
			...this.status,
			unlocked: false
		};
	}
}

export const vaultState = new VaultState();
