export type TotpAlgorithm = 'SHA1' | 'SHA256' | 'SHA512';
export type TotpDigits = 6 | 8;

export interface TotpConfig {
	secret: string;
	algorithm: TotpAlgorithm;
	digits: TotpDigits;
	period: number;
	issuer?: string;
}

export interface TotpCode {
	code: string;
	remainingSeconds: number;
	period: number;
}

export interface ParsedTotpInput {
	secret: string;
	algorithm: TotpAlgorithm;
	digits: TotpDigits;
	period: number;
	issuer: string | null;
	accountName: string | null;
}
