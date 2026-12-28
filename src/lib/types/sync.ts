import type { VaultItemPayload } from './item';

export type SyncEntityType = 'item' | 'folder';

export type ConflictResolution = 'keepLocal' | 'keepRemote' | 'keepBoth';

export interface SyncRecord {
	entityType: SyncEntityType;
	entityId: string;
	encryptedPayloadB64: string;
	nonceB64: string;
	createdAt: number;
	updatedAt: number;
	deletedAt: number | null;
	rev: number;
	lastModifiedBy: string;
}

export interface SyncPeerInfo {
	peerId: string;
	name: string;
	address: string;
	tlsFingerprint: string;
	lastPulledRev: number;
	lastPushedRev: number;
	lastSyncedAt: number | null;
	canInitiateSync: boolean;
}

export interface SyncConflictDetail {
	id: string;
	entityType: SyncEntityType;
	entityId: string;
	remotePeerId: string;
	localTitle: string | null;
	remoteTitle: string | null;
	localPayload: VaultItemPayload | null;
	remotePayload: VaultItemPayload | null;
	localFolderName: string | null;
	remoteFolderName: string | null;
	localUpdatedAt: number | null;
	remoteUpdatedAt: number;
	remoteDeletedAt: number | null;
	detectedAt: number;
}

export interface PairingInfo {
	address: string;
	fingerprint: string;
	token: string;
	expiresAt: number;
	qrSvg: string;
	pairingUri: string;
}

export interface SyncServerStatus {
	running: boolean;
	bindAddress: string;
	addresses: string[];
	fingerprint: string | null;
	port: number;
}

export interface LanFirewallStatus {
	activeFirewall: string | null; // 'ufw' | 'firewalld' | null
	port: number;
	suggestedCommand: string | null;
}

export interface SyncSummary {
	pulled: number;
	pushed: number;
	conflictsDetected: number;
	syncedAt: number;
}

export interface SyncFolderConfig {
	enabled: boolean;
	folderPath: string | null;
	webdavUrl: string | null;
	webdavUsername: string | null;
}
