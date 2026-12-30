import type { AppSettings } from '$lib/types';

export const DEFAULT_SETTINGS: AppSettings = {
	recentVaultPath: null,
	autoLockMinutes: 5,
	lockOnMinimize: false,
	clipboardClearSeconds: 25,
	passwordHistoryLimit: 20,
	quickAccessShortcut: 'CommandOrControl+Shift+Space',
	quickUnlockEnabled: false,
	quickUnlockMaxDays: 7,
	vaultProfiles: [],
	breachCheckEnabled: false,
	attachmentMaxMb: 25,
	autoStartSyncServer: true,
	updateRepo: null,
	autoCheckUpdates: false,
	fetchSiteIcons: false
};

class SettingsState {
	current = $state<AppSettings>({ ...DEFAULT_SETTINGS, vaultProfiles: [] });
	loaded = $state(false);

	apply(next: AppSettings): void {
		this.current = {
			...DEFAULT_SETTINGS,
			...next,
			autoStartSyncServer:
				next.autoStartSyncServer ?? DEFAULT_SETTINGS.autoStartSyncServer,
			updateRepo: next.updateRepo ?? DEFAULT_SETTINGS.updateRepo,
			autoCheckUpdates: next.autoCheckUpdates ?? DEFAULT_SETTINGS.autoCheckUpdates,
			fetchSiteIcons: next.fetchSiteIcons ?? DEFAULT_SETTINGS.fetchSiteIcons,
			vaultProfiles: Array.isArray(next.vaultProfiles) ? [...next.vaultProfiles] : []
		};
		this.loaded = true;
	}

	reset(): void {
		this.current = { ...DEFAULT_SETTINGS, vaultProfiles: [] };
		this.loaded = false;
	}
}

export const settingsState = new SettingsState();
