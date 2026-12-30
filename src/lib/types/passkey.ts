export type PasskeyAlgorithm = 'es256' | 'ed25519';

export interface PasskeyCredential {
	id: string;
	credentialIdB64url: string;
	rpId: string;
	rpName: string;
	userIdB64url: string;
	userName: string;
	userDisplayName: string;
	algorithm: PasskeyAlgorithm;
	/** Always stripped over WebView IPC; present only inside encrypted vault storage/CXF exports. */
	privateKeyPkcs8B64url?: string;
	publicKeySpkiB64url: string;
	signCount: number;
	createdAt: number;
	lastUsedAt: number | null;
}

export interface PasskeySummary {
	id: string;
	itemId: string;
	itemTitle: string;
	credentialIdB64url: string;
	rpId: string;
	userName: string;
	algorithm: PasskeyAlgorithm;
	signCount: number;
	createdAt: number;
	lastUsedAt: number | null;
}

export interface PendingPasskeyRequest {
	requestId: string;
	kind: 'create' | 'get' | string;
	rpId: string;
	origin: string;
	userName: string | null;
	matchingItemIds: string[];
	requestedAt: number;
}

export interface WebAuthnCreateResult {
	id: string;
	rawIdB64url: string;
	clientDataJsonB64url: string;
	attestationObjectB64url: string;
	publicKeySpkiB64url: string;
	algorithm: number;
}

export interface WebAuthnGetResult {
	id: string;
	rawIdB64url: string;
	clientDataJsonB64url: string;
	authenticatorDataB64url: string;
	signatureB64url: string;
	userHandleB64url: string;
}

export interface CxfImportResult {
	importedCount: number;
	skippedCount: number;
}
