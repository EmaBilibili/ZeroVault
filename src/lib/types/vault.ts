export interface AppError {
	code: string;
	message: string;
}

export type VaultLockReason = 'manual' | 'inactivity' | 'tray';

export interface VaultLockedEvent {
	reason: VaultLockReason;
}

export interface VaultStatus {
	hasVault: boolean;
	vaultPath: string | null;
	unlocked: boolean;
	itemCount: number;
	retryAfterSecs: number;
	activeProfileId?: string | null;
	quickUnlockAvailable?: boolean;
}

export interface QuickUnlockStatus {
	supported: boolean;
	enabled: boolean;
	availableForCurrentVault: boolean;
	maxDays: number;
	expiresAtUnix: number | null;
	warning: string | null;
}

export interface ShortcutStatus {
	shortcut: string;
	registered: boolean;
	warning: string | null;
}

export interface PasswordStrength {
	score: number;
	warning: string | null;
	suggestions: string[];
	crackTimeDisplay: string;
}

export interface PasswordOptions {
	length: number;
	uppercase: boolean;
	lowercase: boolean;
	numbers: boolean;
	symbols: boolean;
	excludeAmbiguous: boolean;
}

export interface PassphraseOptions {
	words: number;
	separator: string;
	capitalize: boolean;
	includeNumber: boolean;
}

export interface GeneratedSecret {
	value: string;
	entropyBits: number;
	strength: PasswordStrength;
}
