export interface AuditItemRef {
	id: string;
	title: string;
	username: string | null;
}

export interface ReusedPasswordGroup {
	count: number;
	items: AuditItemRef[];
}

export interface PasswordAuditReport {
	score: number;
	totalLogins: number;
	weak: AuditItemRef[];
	reused: ReusedPasswordGroup[];
	old: AuditItemRef[];
}

export type ImportFormat = 'bitwardenJson' | 'bitwardenCsv' | 'browserCsv' | 'onePassword1Pux' | 'onePasswordCsv';
export type ExportFormat = 'json' | 'csv';

export interface ImportPreview {
	format: ImportFormat;
	totalCount: number;
	duplicateCount: number;
	sampleTitles: string[];
}

export interface ImportResult {
	importedCount: number;
	skippedCount: number;
}

export interface BreachedItemRef {
	id: string;
	title: string;
	username: string | null;
	breachCount: number;
}

export interface BreachCheckReport {
	checkedLogins: number;
	breached: BreachedItemRef[];
	checkedAt: number;
}
