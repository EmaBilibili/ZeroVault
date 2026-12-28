import type { AttachmentMeta } from './attachment';
import type { PasskeyCredential } from './passkey';
import type { TotpConfig } from './totp';

export type ItemKind = 'login' | 'note' | 'card' | 'identity' | 'wifi' | 'license' | 'sshKey';

export type UrlMatchMode = 'baseDomain' | 'exactHost' | 'exactOrigin' | 'regex' | 'never';

export interface AndroidAppBinding {
	packageName: string;
	sha256CertFingerprint: string;
}

export interface CustomField {
	id: string;
	label: string;
	value: string;
	hidden: boolean;
}

export interface PasswordHistoryEntry {
	password: string;
	changedAt: number;
}

export interface VaultItemPayload {
	kind: ItemKind;
	title: string;
	favorite: boolean;
	folderId: string | null;
	tags: string[];
	notes: string;
	customFields: CustomField[];

	// Comunes v0.2 (opcionales)
	autoTypeSequence?: string;
	expiresAt?: string;

	// Solo si kind === 'login'
	username?: string;
	password?: string;
	passwordUpdatedAt?: number;
	passwordHistory?: PasswordHistoryEntry[];
	urls?: string[];
	urlMatchMode?: UrlMatchMode;
	androidApps?: AndroidAppBinding[];
	totp?: TotpConfig | null;

	// Solo si kind === 'card'
	cardholder?: string;
	cardNumber?: string;
	expMonth?: string;
	expYear?: string;
	cvv?: string;
	pin?: string;

	// Solo si kind === 'identity'
	fullName?: string;
	documentId?: string;
	email?: string;
	phone?: string;
	address?: string;
	birthDate?: string;

	// Solo si kind === 'wifi'
	wifiSsid?: string;
	wifiPassword?: string;
	wifiSecurity?: 'WPA3' | 'WPA2' | 'WEP' | 'nopass' | string;
	wifiHidden?: boolean;

	// Solo si kind === 'license'
	productName?: string;
	licenseKey?: string;
	licensedTo?: string;
	licenseEmail?: string;
	purchaseDate?: string;

	// Solo si kind === 'sshKey'
	sshPublicKey?: string;
	sshPrivateKey?: string;
	sshPassphrase?: string;
	sshFingerprint?: string;
	sshKeyType?: string;

	// v0.5 (opcionales)
	passkeys?: PasskeyCredential[];
	attachments?: AttachmentMeta[];
}

export interface VaultItemSummary {
	id: string;
	kind: ItemKind;
	title: string;
	subtitle: string | null;
	favorite: boolean;
	folderId: string | null;
	tags: string[];
	hasTotp: boolean;
	primaryUrl: string | null;
	expiresAt?: string | null;
	passkeyCount?: number;
	attachmentCount?: number;
	updatedAt: number;
	deletedAt: number | null;
}

export interface VaultItemDetail {
	id: string;
	payload: VaultItemPayload;
	createdAt: number;
	updatedAt: number;
	deletedAt: number | null;
}

export interface Folder {
	id: string;
	name: string;
	updatedAt: number;
	deletedAt: number | null;
}

export interface AutoTypeStatus {
	available: boolean;
	backend: string;
	sessionType: string;
	warning: string | null;
	canAutoInstall?: boolean;
	installCommand?: string | null;
	distroFamily?: string | null;
}

export type ExpiryStatus = 'expired' | 'expiringSoon';

export interface ExpiringItem {
	id: string;
	title: string;
	kind: ItemKind;
	expiresAt: string;
	daysRemaining: number;
	status: ExpiryStatus;
}

export interface WifiQrSvg {
	ssid: string;
	svg: string;
}
