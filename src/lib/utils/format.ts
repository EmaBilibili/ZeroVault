import type { CopySecretKind, ItemKind } from '$lib/types';

export function formatTimestamp(unixSeconds: number): string {
	if (!Number.isFinite(unixSeconds) || unixSeconds <= 0) {
		return '—';
	}
	return new Date(unixSeconds * 1000).toLocaleString('es', {
		dateStyle: 'medium',
		timeStyle: 'short'
	});
}

export function formatDate(unixSeconds: number): string {
	if (!Number.isFinite(unixSeconds) || unixSeconds <= 0) {
		return '—';
	}
	return new Date(unixSeconds * 1000).toLocaleDateString('es', {
		dateStyle: 'medium'
	});
}

export function formatCardNumber(raw: string): string {
	const digits = raw.replace(/\D/g, '');
	return digits.replace(/(.{4})/g, '$1 ').trim();
}

export function maskCardNumber(raw: string): string {
	const digits = raw.replace(/\D/g, '');
	if (digits.length === 0) return '••••';
	if (digits.length <= 4) return digits;
	const lastFour = digits.slice(-4);
	const maskedCount = digits.length - 4;
	const masked = `${'•'.repeat(maskedCount)}${lastFour}`;
	return masked.replace(/(.{4})/g, '$1 ').trim();
}

export function stripCardNumber(raw: string): string {
	return raw.replace(/\s+/g, '');
}

export function formatTotpCode(code: string): string {
	const clean = code.replace(/\s+/g, '');
	const mid = Math.ceil(clean.length / 2);
	return clean.length >= 6 ? `${clean.slice(0, mid)} ${clean.slice(mid)}` : clean;
}

export function basename(path: string | null): string {
	if (!path) return 'Sin bóveda';
	const parts = path.split(/[/\\]/);
	return parts[parts.length - 1] || path;
}

export function isSafeHttpUrl(raw: string): boolean {
	if (!raw || !raw.trim()) return false;
	try {
		const parsed = new URL(raw.trim());
		return parsed.protocol === 'http:' || parsed.protocol === 'https:';
	} catch {
		return false;
	}
}

export function extractHostname(raw: string | null | undefined): string | null {
	if (!raw || !raw.trim()) return null;
	try {
		const candidate = raw.trim();
		const parsed = new URL(candidate);
		if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
			return null;
		}
		return parsed.hostname.replace(/^www\./i, '');
	} catch {
		return null;
	}
}

export function getInitials(title: string): string {
	const clean = title.trim();
	if (!clean) return '?';
	const parts = clean.split(/[\s\-_./]+/).filter(Boolean);
	if (parts.length >= 2) {
		return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
	}
	return clean.slice(0, 2).toUpperCase();
}

export interface ExpiryBadge {
	label: string;
	urgency: 'expired' | 'soon' | 'ok';
	daysRemaining: number;
}

export function itemKindLabel(kind: ItemKind): string {
	switch (kind) {
		case 'login':
			return 'Inicio de sesión';
		case 'note':
			return 'Nota segura';
		case 'card':
			return 'Tarjeta';
		case 'identity':
			return 'Identidad';
		case 'wifi':
			return 'Wi-Fi';
		case 'license':
			return 'Licencia';
		case 'sshKey':
			return 'Clave SSH';
		default:
			return 'Elemento';
	}
}

export function formatExpiryBadge(
	expiresAt: string | null | undefined,
	warningDays = 30
): ExpiryBadge | null {
	if (!expiresAt) return null;
	const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(expiresAt.trim());
	if (!match) return null;

	const year = Number(match[1]);
	const month = Number(match[2]);
	const day = Number(match[3]);
	if (month < 1 || month > 12 || day < 1 || day > 31) return null;

	const target = new Date(year, month - 1, day);
	if (
		target.getFullYear() !== year ||
		target.getMonth() !== month - 1 ||
		target.getDate() !== day
	) {
		return null;
	}

	const now = new Date();
	const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
	const msPerDay = 86_400_000;
	const daysRemaining = Math.round((target.getTime() - today.getTime()) / msPerDay);

	if (daysRemaining < 0) {
		const ago = Math.abs(daysRemaining);
		return {
			label: ago === 1 ? 'Venció hace 1 día' : `Venció hace ${ago} días`,
			urgency: 'expired',
			daysRemaining
		};
	}

	if (daysRemaining === 0) {
		return {
			label: 'Vence hoy',
			urgency: 'expired',
			daysRemaining
		};
	}

	if (daysRemaining === 1) {
		return {
			label: 'Vence mañana',
			urgency: 'soon',
			daysRemaining
		};
	}

	if (daysRemaining <= warningDays) {
		return {
			label: `Vence en ${daysRemaining} días`,
			urgency: 'soon',
			daysRemaining
		};
	}

	const formattedDate = target.toLocaleDateString('es', { dateStyle: 'medium' });
	return {
		label: `Vence ${formattedDate}`,
		urgency: 'ok',
		daysRemaining
	};
}

export function getCopyToastLabel(kind: CopySecretKind, clearSeconds: number): string {
	const suffix =
		clearSeconds > 0 ? ` — se limpiará en ${clearSeconds} s` : '';

	switch (kind) {
		case 'password':
			return `Contraseña copiada${suffix}`;
		case 'username':
			return 'Usuario copiado al portapapeles';
		case 'totp':
			return `Código 2FA copiado${suffix}`;
		case 'cvv':
			return `CVV copiado${suffix}`;
		case 'pin':
			return `PIN copiado${suffix}`;
		case 'card_number':
			return `Número de tarjeta copiado${suffix}`;
		case 'wifi_password':
			return `Contraseña Wi-Fi copiada${suffix}`;
		case 'license_key':
			return `Clave de licencia copiada${suffix}`;
		case 'ssh_private_key':
			return `Clave privada SSH copiada${suffix}`;
		case 'ssh_passphrase':
			return `Passphrase SSH copiada${suffix}`;
		case 'custom':
			return `Campo copiado${suffix}`;
		default:
			return `Copiado${suffix}`;
	}
}

export function formatCountdown(seconds: number): string {
	const safe = Math.max(0, Math.ceil(seconds));
	if (safe < 60) return `${safe} s`;
	const mins = Math.floor(safe / 60);
	const rem = safe % 60;
	return rem > 0 ? `${mins} m ${rem} s` : `${mins} m`;
}

export function getErrorMessage(err: unknown, fallback = 'Ocurrió un error inesperado.'): string {
	if (
		typeof err === 'object' &&
		err !== null &&
		'message' in err &&
		typeof (err as { message: unknown }).message === 'string'
	) {
		return (err as { message: string }).message;
	}
	if (err instanceof Error && err.message) return err.message;
	if (typeof err === 'string' && err.trim()) return err;
	return fallback;
}
