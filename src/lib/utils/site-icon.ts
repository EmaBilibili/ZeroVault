import { extractHostname, getInitials } from './format';

export interface SiteIconMeta {
	label: string;
	monogram: string;
	bgClass: string;
	fgClass: string;
	borderClass: string;
}

interface BrandRule {
	domains: readonly string[];
	titleKeywords: readonly string[];
	meta: SiteIconMeta;
}

// Specific subdomains (e.g. aws.amazon.com) MUST appear before broader parent domains (amazon.com).
// 100% offline deterministic lookup — zero network calls or external URLs.
const BRAND_RULES: readonly BrandRule[] = [
	{
		domains: ['aws.amazon.com', 'signin.aws.amazon.com', 'console.aws.amazon.com', 'amazonaws.com'],
		titleKeywords: ['aws', 'amazon web services'],
		meta: {
			label: 'AWS',
			monogram: 'AW',
			bgClass: 'bg-amber-500/15',
			fgClass: 'text-amber-300',
			borderClass: 'border-amber-400/30'
		}
	},
	{
		domains: ['github.com', 'gist.github.com', 'github.io'],
		titleKeywords: ['github'],
		meta: {
			label: 'GitHub',
			monogram: 'GH',
			bgClass: 'bg-zinc-500/20',
			fgClass: 'text-zinc-100',
			borderClass: 'border-zinc-400/30'
		}
	},
	{
		domains: ['gitlab.com'],
		titleKeywords: ['gitlab'],
		meta: {
			label: 'GitLab',
			monogram: 'GL',
			bgClass: 'bg-orange-500/15',
			fgClass: 'text-orange-300',
			borderClass: 'border-orange-400/30'
		}
	},
	{
		domains: ['google.com', 'gmail.com', 'accounts.google.com', 'youtube.com', 'google.es'],
		titleKeywords: ['google', 'gmail', 'youtube'],
		meta: {
			label: 'Google',
			monogram: 'G',
			bgClass: 'bg-sky-500/15',
			fgClass: 'text-sky-300',
			borderClass: 'border-sky-400/30'
		}
	},
	{
		domains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'microsoftonline.com'],
		titleKeywords: ['microsoft', 'outlook', 'office 365'],
		meta: {
			label: 'Microsoft',
			monogram: 'MS',
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		}
	},
	{
		domains: ['apple.com', 'icloud.com'],
		titleKeywords: ['apple', 'icloud'],
		meta: {
			label: 'Apple',
			monogram: 'AP',
			bgClass: 'bg-slate-400/15',
			fgClass: 'text-slate-100',
			borderClass: 'border-slate-300/30'
		}
	},
	{
		domains: [
			'amazon.com',
			'amazon.es',
			'amazon.com.mx',
			'amazon.com.ar',
			'amazon.com.br',
			'amazon.co.uk',
			'amazon.de',
			'amazon.fr'
		],
		titleKeywords: ['amazon'],
		meta: {
			label: 'Amazon',
			monogram: 'AZ',
			bgClass: 'bg-amber-600/15',
			fgClass: 'text-amber-200',
			borderClass: 'border-amber-500/30'
		}
	},
	{
		domains: ['proton.me', 'protonmail.com', 'protonmail.ch'],
		titleKeywords: ['proton', 'protonmail'],
		meta: {
			label: 'Proton',
			monogram: 'PM',
			bgClass: 'bg-violet-500/20',
			fgClass: 'text-violet-300',
			borderClass: 'border-violet-400/30'
		}
	},
	{
		domains: ['discord.com', 'discordapp.com'],
		titleKeywords: ['discord'],
		meta: {
			label: 'Discord',
			monogram: 'DC',
			bgClass: 'bg-indigo-500/20',
			fgClass: 'text-indigo-300',
			borderClass: 'border-indigo-400/35'
		}
	},
	{
		domains: ['steampowered.com', 'steamcommunity.com'],
		titleKeywords: ['steam'],
		meta: {
			label: 'Steam',
			monogram: 'ST',
			bgClass: 'bg-cyan-700/25',
			fgClass: 'text-cyan-200',
			borderClass: 'border-cyan-500/30'
		}
	},
	{
		domains: ['reddit.com'],
		titleKeywords: ['reddit'],
		meta: {
			label: 'Reddit',
			monogram: 'RD',
			bgClass: 'bg-orange-600/15',
			fgClass: 'text-orange-300',
			borderClass: 'border-orange-500/30'
		}
	},
	{
		domains: ['cloudflare.com'],
		titleKeywords: ['cloudflare'],
		meta: {
			label: 'Cloudflare',
			monogram: 'CF',
			bgClass: 'bg-orange-500/15',
			fgClass: 'text-orange-200',
			borderClass: 'border-orange-400/30'
		}
	},
	{
		domains: ['stripe.com'],
		titleKeywords: ['stripe'],
		meta: {
			label: 'Stripe',
			monogram: 'SP',
			bgClass: 'bg-indigo-500/20',
			fgClass: 'text-indigo-200',
			borderClass: 'border-indigo-400/30'
		}
	},
	{
		domains: ['paypal.com'],
		titleKeywords: ['paypal'],
		meta: {
			label: 'PayPal',
			monogram: 'PP',
			bgClass: 'bg-blue-600/20',
			fgClass: 'text-blue-200',
			borderClass: 'border-blue-500/30'
		}
	},
	{
		domains: ['netflix.com'],
		titleKeywords: ['netflix'],
		meta: {
			label: 'Netflix',
			monogram: 'N',
			bgClass: 'bg-red-600/20',
			fgClass: 'text-red-300',
			borderClass: 'border-red-500/35'
		}
	},
	{
		domains: ['spotify.com'],
		titleKeywords: ['spotify'],
		meta: {
			label: 'Spotify',
			monogram: 'SY',
			bgClass: 'bg-emerald-500/15',
			fgClass: 'text-emerald-300',
			borderClass: 'border-emerald-400/30'
		}
	},
	{
		domains: [
			'mercadolibre.com',
			'mercadolibre.com.ar',
			'mercadolibre.com.mx',
			'mercadolibre.com.co',
			'mercadolibre.com.cl',
			'mercadolibre.com.pe',
			'mercadolibre.cl',
			'mercadolibre.com.uy',
			'mercadolivre.com.br',
			'mercadopago.com',
			'mercadopago.com.ar',
			'mercadopago.com.mx'
		],
		titleKeywords: ['mercadolibre', 'mercado libre', 'mercadolivre', 'mercadopago', 'mercado pago'],
		meta: {
			label: 'MercadoLibre',
			monogram: 'ML',
			bgClass: 'bg-yellow-400/15',
			fgClass: 'text-yellow-200',
			borderClass: 'border-yellow-400/30'
		}
	},
	{
		domains: ['linkedin.com'],
		titleKeywords: ['linkedin'],
		meta: {
			label: 'LinkedIn',
			monogram: 'IN',
			bgClass: 'bg-sky-600/20',
			fgClass: 'text-sky-200',
			borderClass: 'border-sky-500/30'
		}
	},
	{
		domains: ['x.com', 'twitter.com'],
		titleKeywords: ['twitter'],
		meta: {
			label: 'X / Twitter',
			monogram: 'X',
			bgClass: 'bg-neutral-500/20',
			fgClass: 'text-neutral-100',
			borderClass: 'border-neutral-400/30'
		}
	},
	{
		domains: ['twitch.tv'],
		titleKeywords: ['twitch'],
		meta: {
			label: 'Twitch',
			monogram: 'TW',
			bgClass: 'bg-purple-500/20',
			fgClass: 'text-purple-300',
			borderClass: 'border-purple-400/35'
		}
	},
	{
		domains: ['notion.so', 'notion.site'],
		titleKeywords: ['notion'],
		meta: {
			label: 'Notion',
			monogram: 'NT',
			bgClass: 'bg-stone-500/20',
			fgClass: 'text-stone-100',
			borderClass: 'border-stone-400/30'
		}
	},
	{
		domains: ['figma.com'],
		titleKeywords: ['figma'],
		meta: {
			label: 'Figma',
			monogram: 'FG',
			bgClass: 'bg-fuchsia-500/15',
			fgClass: 'text-fuchsia-300',
			borderClass: 'border-fuchsia-400/30'
		}
	},
	{
		domains: ['vercel.com'],
		titleKeywords: ['vercel'],
		meta: {
			label: 'Vercel',
			monogram: 'VC',
			bgClass: 'bg-zinc-500/20',
			fgClass: 'text-white',
			borderClass: 'border-zinc-400/35'
		}
	},
	{
		domains: ['linear.app'],
		titleKeywords: ['linear'],
		meta: {
			label: 'Linear',
			monogram: 'LN',
			bgClass: 'bg-indigo-500/20',
			fgClass: 'text-indigo-200',
			borderClass: 'border-indigo-400/35'
		}
	},
	{
		domains: ['digitalocean.com'],
		titleKeywords: ['digitalocean', 'digital ocean'],
		meta: {
			label: 'DigitalOcean',
			monogram: 'DO',
			bgClass: 'bg-blue-500/20',
			fgClass: 'text-blue-200',
			borderClass: 'border-blue-400/35'
		}
	},
	{
		domains: ['slack.com'],
		titleKeywords: ['slack'],
		meta: {
			label: 'Slack',
			monogram: 'SL',
			bgClass: 'bg-pink-500/15',
			fgClass: 'text-pink-200',
			borderClass: 'border-pink-400/30'
		}
	},
	{
		domains: ['dropbox.com'],
		titleKeywords: ['dropbox'],
		meta: {
			label: 'Dropbox',
			monogram: 'DB',
			bgClass: 'bg-sky-500/20',
			fgClass: 'text-sky-200',
			borderClass: 'border-sky-400/30'
		}
	},
	{
		domains: ['bitwarden.com'],
		titleKeywords: ['bitwarden'],
		meta: {
			label: 'Bitwarden',
			monogram: 'BW',
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		}
	}
];

interface FallbackPalette {
	bgClass: string;
	fgClass: string;
	borderClass: string;
}

const FALLBACK_PALETTES: readonly FallbackPalette[] = [
	{
		bgClass: 'bg-indigo-500/15',
		fgClass: 'text-indigo-300',
		borderClass: 'border-indigo-400/25'
	},
	{
		bgClass: 'bg-emerald-500/15',
		fgClass: 'text-emerald-300',
		borderClass: 'border-emerald-400/25'
	},
	{
		bgClass: 'bg-sky-500/15',
		fgClass: 'text-sky-300',
		borderClass: 'border-sky-400/25'
	},
	{
		bgClass: 'bg-amber-500/15',
		fgClass: 'text-amber-300',
		borderClass: 'border-amber-400/25'
	},
	{
		bgClass: 'bg-violet-500/15',
		fgClass: 'text-violet-300',
		borderClass: 'border-violet-400/25'
	},
	{
		bgClass: 'bg-teal-500/15',
		fgClass: 'text-teal-300',
		borderClass: 'border-teal-400/25'
	},
	{
		bgClass: 'bg-rose-500/15',
		fgClass: 'text-rose-300',
		borderClass: 'border-rose-400/25'
	},
	{
		bgClass: 'bg-cyan-500/15',
		fgClass: 'text-cyan-300',
		borderClass: 'border-cyan-400/25'
	}
];

function normalizeHostCandidate(raw: string | null | undefined): string | null {
	if (!raw || !raw.trim()) return null;
	const fromUrl = extractHostname(raw);
	if (fromUrl) return fromUrl.toLowerCase();

	const trimmed = raw.trim().toLowerCase();
	if (trimmed.includes('://')) return null;

	const hostPart = trimmed.split(/[/?#:]/)[0]?.replace(/^www\./, '').trim();
	if (!hostPart || !hostPart.includes('.')) return null;
	return hostPart;
}

function hostMatchesDomain(host: string, domain: string): boolean {
	return host === domain || host.endsWith(`.${domain}`);
}

function hashString(input: string): number {
	// FNV-1a 32-bit hash for deterministic offline color selection.
	let hash = 0x811c9dc5;
	for (let i = 0; i < input.length; i += 1) {
		hash ^= input.charCodeAt(i);
		hash = Math.imul(hash, 0x01000193);
	}
	return hash >>> 0;
}

function matchBrandByHost(host: string): SiteIconMeta | null {
	for (const rule of BRAND_RULES) {
		if (rule.domains.some((domain) => hostMatchesDomain(host, domain))) {
			return rule.meta;
		}
	}
	return null;
}

function matchBrandByTitle(title: string): SiteIconMeta | null {
	const normalized = title.trim().toLowerCase();
	if (!normalized) return null;

	const tokens = normalized.split(/[^a-z0-9]+/).filter(Boolean);
	if (normalized === 'x' || tokens.includes('x.com')) {
		const xRule = BRAND_RULES.find((r) => r.meta.label === 'X / Twitter');
		if (xRule) return xRule.meta;
	}

	for (const rule of BRAND_RULES) {
		for (const kw of rule.titleKeywords) {
			if (kw.includes(' ')) {
				if (normalized.includes(kw)) return rule.meta;
			} else if (tokens.includes(kw)) {
				return rule.meta;
			}
		}
	}
	return null;
}

/**
 * Returns deterministic, 100% offline brand/monogram metadata for a site URL or title.
 * Never makes network requests or returns external URLs.
 */
export function resolveSiteIcon(
	primaryUrl: string | null | undefined,
	title = ''
): SiteIconMeta {
	const host = normalizeHostCandidate(primaryUrl);
	if (host) {
		const byHost = matchBrandByHost(host);
		if (byHost) return byHost;
	}

	const byTitle = matchBrandByTitle(title);
	if (byTitle) return byTitle;

	const seed = (host || title.trim().toLowerCase() || '?');
	const palette = FALLBACK_PALETTES[hashString(seed) % FALLBACK_PALETTES.length];
	const label = title.trim() || host || 'Sitio';
	const monogram = getInitials(title.trim() || host || '?');

	return {
		label,
		monogram,
		bgClass: palette.bgClass,
		fgClass: palette.fgClass,
		borderClass: palette.borderClass
	};
}
