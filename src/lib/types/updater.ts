export interface UpdateCheckResult {
	currentVersion: string;
	latestVersion: string | null;
	updateAvailable: boolean;
	platform: string;
	repo: string;
	notes: string | null;
	pubDate: string | null;
	assetUrl: string | null;
	assetSha256: string | null;
	signatureValid: boolean;
}

export interface UpdateInstallResult {
	installed: boolean;
	platform: string;
	version: string;
	message: string;
}
