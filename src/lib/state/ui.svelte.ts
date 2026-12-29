import type { ItemKind } from '$lib/types';

export type SidebarFilter =
	| 'all'
	| 'favorites'
	| 'login'
	| 'note'
	| 'card'
	| 'identity'
	| 'wifi'
	| 'license'
	| 'sshKey'
	| 'expiring'
	| 'totp'
	| 'trash'
	| 'audit'
	| 'sync';

export type ActiveModal =
	| null
	| 'create-item'
	| 'edit-item'
	| 'generator'
	| 'import'
	| 'backup'
	| 'settings'
	| 'confirm-delete';

export type AuthScreen = 'unlock' | 'create';

class UiState {
	authScreen = $state<AuthScreen>('unlock');
	activeFilter = $state<SidebarFilter>('all');
	selectedFolderId = $state<string | null>(null);
	selectedTag = $state<string | null>(null);
	searchQuery = $state('');
	activeModal = $state<ActiveModal>(null);
	newItemKind = $state<ItemKind>('login');
	revealedFields = $state<Record<string, boolean>>({});
	mobileSidebarOpen = $state(false);
	/** Keeps UnlockView mounted while the mechanical vault-door unlock animation plays. */
	unlockAnimationActive = $state(false);
	/** Temporary timestamp (ms) until which mobile background auto-lock is suppressed (e.g. camera/file picker intents). */
	private suppressBackgroundLockUntil = 0;

	/** Temporarily suppresses mobile background auto-lock while an OS camera or file picker intent is active. */
	suspendBackgroundLock(durationMs = 180_000): void {
		const target = Date.now() + durationMs;
		if (target > this.suppressBackgroundLockUntil) {
			this.suppressBackgroundLockUntil = target;
		}
	}

	/** Re-enables mobile background auto-lock after a camera or file picker intent finishes. */
	resumeBackgroundLock(): void {
		this.suppressBackgroundLockUntil = 0;
	}

	isBackgroundLockSuspended(): boolean {
		if (this.suppressBackgroundLockUntil === 0) return false;
		if (Date.now() > this.suppressBackgroundLockUntil) {
			this.suppressBackgroundLockUntil = 0;
			return false;
		}
		return true;
	}

	setFilter(filter: SidebarFilter): void {
		this.activeFilter = filter;
		this.selectedFolderId = null;
		this.selectedTag = null;
		this.mobileSidebarOpen = false;
	}

	selectFolder(folderId: string): void {
		this.activeFilter = 'all';
		this.selectedFolderId = folderId;
		this.selectedTag = null;
		this.mobileSidebarOpen = false;
	}

	selectTag(tag: string): void {
		this.activeFilter = 'all';
		this.selectedFolderId = null;
		this.selectedTag = tag;
		this.mobileSidebarOpen = false;
	}

	setFieldRevealed(key: string, revealed: boolean): void {
		if (revealed) {
			this.revealedFields = { ...this.revealedFields, [key]: true };
		} else {
			const next = { ...this.revealedFields };
			delete next[key];
			this.revealedFields = next;
		}
	}

	clearRevealedFields(): void {
		this.revealedFields = {};
	}

	/** Resets UI view state and clears sensitive modal/reveal state on lock. */
	resetOnLock(): void {
		this.activeFilter = 'all';
		this.selectedFolderId = null;
		this.selectedTag = null;
		this.searchQuery = '';
		this.activeModal = null;
		this.revealedFields = {};
		this.mobileSidebarOpen = false;
		this.unlockAnimationActive = false;
		this.suppressBackgroundLockUntil = 0;
	}
}

export const uiState = new UiState();
