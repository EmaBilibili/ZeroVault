import type { AuthorizedExtension } from './browser';
import type { SyncFolderConfig } from './sync';

export type CopySecretKind =
	| 'password'
	| 'username'
	| 'totp'
	| 'cvv'
	| 'pin'
	| 'card_number'
	| 'wifi_password'
	| 'license_key'
	| 'ssh_private_key'
	| 'ssh_passphrase'
	| 'custom'
	| 'other';

export interface VaultProfile {
	id: string;
	name: string;
	path: string;
	color: string;
	lastOpenedAt: number | null;
}

export interface AppSettings {
	recentVaultPath: string | null;
	autoLockMinutes: number;
	lockOnMinimize: boolean;
	clipboardClearSeconds: number;
	passwordHistoryLimit: number;
	quickAccessShortcut: string;
	quickUnlockEnabled: boolean;
	quickUnlockMaxDays: number;
	vaultProfiles: VaultProfile[];
	syncFolder?: SyncFolderConfig;
	syncPort?: number;
	authorizedExtensions?: AuthorizedExtension[];
	allowedChromiumExtensionIds?: string[];
	breachCheckEnabled?: boolean;
	attachmentMaxMb?: number;
	autoStartSyncServer: boolean;
	updateRepo: string | null;
	autoCheckUpdates: boolean;
	fetchSiteIcons?: boolean;
}

export interface AppSettingsPatch {
	recentVaultPath?: string | null;
	autoLockMinutes?: number;
	lockOnMinimize?: boolean;
	clipboardClearSeconds?: number;
	passwordHistoryLimit?: number;
	quickAccessShortcut?: string;
	quickUnlockEnabled?: boolean;
	quickUnlockMaxDays?: number;
	syncPort?: number;
	breachCheckEnabled?: boolean;
	attachmentMaxMb?: number;
	autoStartSyncServer?: boolean;
	updateRepo?: string | null;
	autoCheckUpdates?: boolean;
	fetchSiteIcons?: boolean;
}
