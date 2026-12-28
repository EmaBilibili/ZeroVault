export interface AuthorizedExtension {
	id: string;
	browserName: string;
	extensionId: string;
	tokenHash: string;
	approvedAt: number;
	lastUsedAt: number | null;
}

export interface PendingPairingRequest {
	requestId: string;
	browserName: string;
	extensionId: string;
	verificationCode: string;
	requestedAt: number;
}

export interface BrowserInstallTarget {
	browser: string;
	installed: boolean;
	manifestPath: string;
	manifestWritten: boolean;
}

export interface NmhBridgeStatus {
	running: boolean;
	socketPath: string;
	nmhBinaryPath: string;
	nmhBinaryExists: boolean;
	browsers: BrowserInstallTarget[];
	authorizedExtensions: AuthorizedExtension[];
	pendingRequests: PendingPairingRequest[];
}

export interface AndroidAutofillQuery {
	packageName: string;
	sha256CertFingerprint: string;
	webDomain: string | null;
}

export interface AndroidAutofillCandidate {
	id: string;
	title: string;
	username: string | null;
	password: string | null;
	hasTotp: boolean;
}
