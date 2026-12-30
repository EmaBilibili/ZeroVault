import {
	// Gaming
	siActivision,
	siBattledotnet,
	siChessdotcom,
	siCurseforge,
	siDiscord,
	siEa,
	siEpicgames,
	siGogdotcom,
	siItchdotio,
	siKick,
	siLeagueoflegends,
	siPlaystation,
	siRiotgames,
	siRoblox,
	siRockstargames,
	siSteam,
	siSupercell,
	siTeamspeak,
	siTwitch,
	siUbisoft,
	siUnity,
	siValorant,
	// Social
	siBluesky,
	siFacebook,
	siInstagram,
	siMessenger,
	siPinterest,
	siReddit,
	siSignal,
	siSnapchat,
	siTelegram,
	siThreads,
	siTiktok,
	siWhatsapp,
	siX,
	// Media / Streaming
	siApplemusic,
	siAppletv,
	siCrunchyroll,
	siDazn,
	siDeezer,
	siHbomax,
	siNetflix,
	siParamountplus,
	siPlex,
	siSoundcloud,
	siSpotify,
	siYoutube,
	siYoutubemusic,
	// Tech / Cloud / Email / Security
	si1password,
	siApple,
	siBitwarden,
	siBrave,
	siDropbox,
	siExpressvpn,
	siFirefox,
	siGmail,
	siGoogle,
	siGooglecloud,
	siGoogledrive,
	siGooglegemini,
	siIcloud,
	siKaspersky,
	siMega,
	siMeta,
	siNordvpn,
	siNvidia,
	siProton,
	siProtonmail,
	siProtonvpn,
	siSamsung,
	siSony,
	siSurfshark,
	siTplink,
	// Dev / AI / Productivity
	siAnaconda,
	siAnthropic,
	siAppwrite,
	siAtlassian,
	siAutodesk,
	siBitbucket,
	siClaude,
	siCloudflare,
	siCoursera,
	siCursor,
	siDeepseek,
	siDigitalocean,
	siDocker,
	siDuolingo,
	siElevenlabs,
	siFigma,
	siFirebase,
	siFiverr,
	siFreelancer,
	siGithub,
	siGitlab,
	siGodaddy,
	siHackthebox,
	siHostinger,
	siHuggingface,
	siJetbrains,
	siJira,
	siLinear,
	siMedium,
	siMistralai,
	siMongodb,
	siNamecheap,
	siNetlify,
	siNotion,
	siNpm,
	siObsidian,
	siPerplexity,
	siPostman,
	siStripe,
	siSubstack,
	siSupabase,
	siTodoist,
	siTrello,
	siTryhackme,
	siUdemy,
	siUpwork,
	siVercel,
	siWordpress,
	siZapier,
	siZoom,
	// Finance / Shopping / Services
	siAirbnb,
	siAliexpress,
	siAmericanexpress,
	siBinance,
	siBookingdotcom,
	siCashapp,
	siCoinbase,
	siEbay,
	siEtsy,
	siIndeed,
	siKofi,
	siMastercard,
	siMercadopago,
	siMovistar,
	siNubank,
	siPatreon,
	siPaypal,
	siRevolut,
	siShopify,
	siUber,
	siUbereats,
	siVenmo,
	siVisa,
	siWise
} from 'simple-icons';
import { extractHostname, getInitials } from './format';

export interface SiteIconMeta {
	label: string;
	monogram: string;
	bgClass: string;
	fgClass: string;
	borderClass: string;
	svgPath?: string;
	brandHex?: string;
	useCurrentColor?: boolean;
}

interface SimpleIconDef {
	path: string;
	hex: string;
}

interface BrandRule {
	domains: readonly string[];
	titleKeywords: readonly string[];
	/** Safe unambiguous keywords (>= 5 chars) allowed to match inside compound titles like "FacebookAccounts". */
	substringKeywords?: readonly string[];
	/** Marks card networks / payment brands eligible to replace the generic card icon on kind === 'card'. */
	isPaymentBrand?: boolean;
	meta: SiteIconMeta;
}

function hexLuminance(hex: string): number {
	const clean = hex.replace('#', '');
	if (clean.length !== 6) return 0.5;
	const channels = [0, 2, 4].map((offset) => {
		const v = parseInt(clean.slice(offset, offset + 2), 16) / 255;
		return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
	});
	return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
}

/**
 * Neutral/achromatic very dark (#000000, #181717, #191919, #313131, #212C42) or
 * near-white (#FFFFFF, #F8F8F5) logos must adapt via currentColor so they stay crisp
 * on both dark Graphite and light Cream Paper themes.
 */
function shouldUseCurrentColor(hex: string): boolean {
	const clean = hex.replace('#', '').toLowerCase();
	const r = parseInt(clean.slice(0, 2), 16);
	const g = parseInt(clean.slice(2, 4), 16);
	const b = parseInt(clean.slice(4, 6), 16);
	const max = Math.max(r, g, b);
	const min = Math.min(r, g, b);
	const spread = max - min;
	const lum = hexLuminance(clean);
	// Pure/near black, dark charcoal/slate grays, or achromatic near-white.
	if (lum > 0.85 && spread < 40) return true;
	if (lum < 0.04 && spread < 40) return true;
	return false;
}

function iconMeta(
	label: string,
	monogram: string,
	icon: SimpleIconDef,
	fallback: { bgClass: string; fgClass: string; borderClass: string },
	overrides?: { brandHex?: string; useCurrentColor?: boolean }
): SiteIconMeta {
	const hex = (overrides?.brandHex ?? `#${icon.hex}`).toUpperCase();
	const useCurrentColor = overrides?.useCurrentColor ?? shouldUseCurrentColor(hex);
	return {
		label,
		monogram,
		bgClass: useCurrentColor ? 'bg-surface-hover' : fallback.bgClass,
		fgClass: useCurrentColor ? 'text-text-primary' : fallback.fgClass,
		borderClass: useCurrentColor ? 'border-border-strong' : fallback.borderClass,
		svgPath: icon.path,
		brandHex: useCurrentColor ? undefined : hex,
		useCurrentColor
	};
}

// Specific subdomains (e.g. aws.amazon.com, mail.google.com, music.youtube.com) MUST appear
// before broader parent domains (amazon.com, google.com, youtube.com).
// 100% offline deterministic lookup — zero network calls or external URLs.
const BRAND_RULES: readonly BrandRule[] = [
	// ── Gaming ───────────────────────────────────────────────────────────────
	{
		domains: ['battle.net', 'blizzard.com', 'blizzard.net', 'account.battle.net'],
		titleKeywords: ['battle.net', 'battle', 'battlenet', 'blizzard', 'bnet'],
		substringKeywords: ['blizzard', 'battlenet', 'battle.net'],
		meta: iconMeta('Battle.net', 'BN', siBattledotnet, {
			bgClass: 'bg-sky-500/15',
			fgClass: 'text-sky-300',
			borderClass: 'border-sky-400/30'
		})
	},
	{
		domains: ['steampowered.com', 'steamcommunity.com', 'store.steampowered.com'],
		titleKeywords: ['steam', 'steampowered', 'steamcommunity'],
		substringKeywords: ['steampowered', 'steamcommunity'],
		meta: iconMeta('Steam', 'ST', siSteam, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['epicgames.com', 'store.epicgames.com'],
		titleKeywords: ['epic games', 'epicgames', 'epic'],
		substringKeywords: ['epicgames'],
		meta: iconMeta('Epic Games', 'EG', siEpicgames, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['playvalorant.com'],
		titleKeywords: ['valorant'],
		substringKeywords: ['valorant'],
		meta: iconMeta('Valorant', 'VL', siValorant, {
			bgClass: 'bg-rose-500/15',
			fgClass: 'text-rose-300',
			borderClass: 'border-rose-400/30'
		})
	},
	{
		domains: ['leagueoflegends.com'],
		titleKeywords: ['league of legends', 'leagueoflegends', 'lol'],
		substringKeywords: ['leagueoflegends'],
		meta: iconMeta('League of Legends', 'LL', siLeagueoflegends, {
			bgClass: 'bg-amber-500/15',
			fgClass: 'text-amber-300',
			borderClass: 'border-amber-400/30'
		})
	},
	{
		domains: ['riotgames.com', 'auth.riotgames.com'],
		titleKeywords: ['riot games', 'riotgames', 'riot'],
		substringKeywords: ['riotgames'],
		meta: iconMeta('Riot Games', 'RG', siRiotgames, {
			bgClass: 'bg-red-500/15',
			fgClass: 'text-red-300',
			borderClass: 'border-red-400/30'
		})
	},
	{
		domains: ['ea.com', 'origin.com'],
		titleKeywords: ['ea', 'electronic arts', 'origin'],
		meta: iconMeta('EA', 'EA', siEa, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['ubisoft.com', 'ubi.com', 'ubisoftconnect.com'],
		titleKeywords: ['ubisoft', 'uplay'],
		substringKeywords: ['ubisoft'],
		meta: iconMeta('Ubisoft', 'UB', siUbisoft, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['rockstargames.com', 'socialclub.rockstargames.com'],
		titleKeywords: ['rockstar games', 'rockstargames', 'rockstar'],
		substringKeywords: ['rockstargames', 'rockstar'],
		meta: iconMeta('Rockstar Games', 'R*', siRockstargames, {
			bgClass: 'bg-amber-500/15',
			fgClass: 'text-amber-300',
			borderClass: 'border-amber-400/30'
		})
	},
	{
		domains: ['gog.com'],
		titleKeywords: ['gog', 'gog.com'],
		meta: iconMeta('GOG', 'GO', siGogdotcom, {
			bgClass: 'bg-purple-500/15',
			fgClass: 'text-purple-300',
			borderClass: 'border-purple-400/30'
		})
	},
	{
		domains: ['playstation.com', 'sonyentertainmentnetwork.com'],
		titleKeywords: ['playstation', 'psn', 'ps4', 'ps5'],
		substringKeywords: ['playstation'],
		meta: iconMeta('PlayStation', 'PS', siPlaystation, {
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		})
	},
	{
		domains: ['xbox.com', 'xboxlive.com'],
		titleKeywords: ['xbox'],
		meta: {
			label: 'Xbox',
			monogram: 'XB',
			bgClass: 'bg-emerald-500/15',
			fgClass: 'text-emerald-300',
			borderClass: 'border-emerald-400/30'
		}
	},
	{
		domains: ['nintendo.com', 'nintendo.net', 'nintendo.es'],
		titleKeywords: ['nintendo'],
		substringKeywords: ['nintendo'],
		meta: {
			label: 'Nintendo',
			monogram: 'NN',
			bgClass: 'bg-red-500/15',
			fgClass: 'text-red-300',
			borderClass: 'border-red-400/30'
		}
	},
	{
		domains: ['twitch.tv'],
		titleKeywords: ['twitch'],
		substringKeywords: ['twitch'],
		meta: iconMeta('Twitch', 'TW', siTwitch, {
			bgClass: 'bg-purple-500/20',
			fgClass: 'text-purple-300',
			borderClass: 'border-purple-400/35'
		})
	},
	{
		domains: ['kick.com'],
		titleKeywords: ['kick'],
		meta: iconMeta('Kick', 'KK', siKick, {
			bgClass: 'bg-lime-500/15',
			fgClass: 'text-lime-300',
			borderClass: 'border-lime-400/30'
		})
	},
	{
		domains: ['discord.com', 'discordapp.com', 'discord.gg'],
		titleKeywords: ['discord'],
		substringKeywords: ['discord'],
		meta: iconMeta('Discord', 'DC', siDiscord, {
			bgClass: 'bg-indigo-500/20',
			fgClass: 'text-indigo-300',
			borderClass: 'border-indigo-400/35'
		})
	},
	{
		domains: ['itch.io'],
		titleKeywords: ['itch.io', 'itchio', 'itch'],
		substringKeywords: ['itch.io'],
		meta: iconMeta('Itch.io', 'IT', siItchdotio, {
			bgClass: 'bg-rose-500/15',
			fgClass: 'text-rose-300',
			borderClass: 'border-rose-400/30'
		})
	},
	{
		domains: ['roblox.com'],
		titleKeywords: ['roblox'],
		substringKeywords: ['roblox'],
		meta: iconMeta('Roblox', 'RB', siRoblox, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['teamspeak.com', 'myteamspeak.com'],
		titleKeywords: ['teamspeak', 'team speak'],
		substringKeywords: ['teamspeak'],
		meta: iconMeta('TeamSpeak', 'TS', siTeamspeak, {
			bgClass: 'bg-sky-500/15',
			fgClass: 'text-sky-300',
			borderClass: 'border-sky-400/30'
		})
	},
	{
		domains: ['unity.com', 'unity3d.com'],
		titleKeywords: ['unity'],
		meta: iconMeta('Unity', 'UN', siUnity, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['supercell.com'],
		titleKeywords: ['supercell', 'clash royale', 'brawl stars'],
		substringKeywords: ['supercell'],
		meta: iconMeta('Supercell', 'SC', siSupercell, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['activision.com', 'callofduty.com'],
		titleKeywords: ['activision', 'call of duty'],
		substringKeywords: ['activision'],
		meta: iconMeta('Activision', 'AC', siActivision, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['curseforge.com'],
		titleKeywords: ['curseforge'],
		substringKeywords: ['curseforge'],
		meta: iconMeta('CurseForge', 'CF', siCurseforge, {
			bgClass: 'bg-orange-500/15',
			fgClass: 'text-orange-300',
			borderClass: 'border-orange-400/30'
		})
	},
	{
		domains: ['chess.com'],
		titleKeywords: ['chess.com', 'chess'],
		meta: iconMeta('Chess.com', 'CH', siChessdotcom, {
			bgClass: 'bg-emerald-500/15',
			fgClass: 'text-emerald-300',
			borderClass: 'border-emerald-400/30'
		})
	},

	// ── Social ───────────────────────────────────────────────────────────────
	{
		domains: ['messenger.com'],
		titleKeywords: ['messenger'],
		substringKeywords: ['messenger'],
		meta: iconMeta('Messenger', 'MG', siMessenger, {
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		})
	},
	{
		domains: ['facebook.com', 'fb.com', 'm.facebook.com'],
		titleKeywords: ['facebook', 'fb'],
		substringKeywords: ['facebook'],
		meta: iconMeta('Facebook', 'FB', siFacebook, {
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		})
	},
	{
		domains: ['instagram.com'],
		titleKeywords: ['instagram', 'ig'],
		substringKeywords: ['instagram'],
		meta: iconMeta('Instagram', 'IG', siInstagram, {
			bgClass: 'bg-pink-500/15',
			fgClass: 'text-pink-300',
			borderClass: 'border-pink-400/30'
		})
	},
	{
		domains: ['x.com', 'twitter.com', 'mobile.twitter.com'],
		titleKeywords: ['twitter', 'x.com'],
		substringKeywords: ['twitter'],
		meta: iconMeta('X / Twitter', 'X', siX, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['tiktok.com'],
		titleKeywords: ['tiktok', 'tik tok'],
		substringKeywords: ['tiktok'],
		meta: iconMeta('TikTok', 'TT', siTiktok, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['reddit.com', 'old.reddit.com'],
		titleKeywords: ['reddit'],
		substringKeywords: ['reddit'],
		meta: iconMeta('Reddit', 'RD', siReddit, {
			bgClass: 'bg-orange-600/15',
			fgClass: 'text-orange-300',
			borderClass: 'border-orange-500/30'
		})
	},
	{
		domains: ['pinterest.com', 'pinterest.es', 'pin.it'],
		titleKeywords: ['pinterest'],
		substringKeywords: ['pinterest'],
		meta: iconMeta('Pinterest', 'PI', siPinterest, {
			bgClass: 'bg-red-500/15',
			fgClass: 'text-red-300',
			borderClass: 'border-red-400/30'
		})
	},
	{
		domains: ['linkedin.com'],
		titleKeywords: ['linkedin'],
		substringKeywords: ['linkedin'],
		meta: {
			label: 'LinkedIn',
			monogram: 'IN',
			bgClass: 'bg-sky-600/20',
			fgClass: 'text-sky-200',
			borderClass: 'border-sky-500/30'
		}
	},
	{
		domains: ['whatsapp.com', 'web.whatsapp.com'],
		titleKeywords: ['whatsapp'],
		substringKeywords: ['whatsapp'],
		meta: iconMeta('WhatsApp', 'WA', siWhatsapp, {
			bgClass: 'bg-emerald-500/15',
			fgClass: 'text-emerald-300',
			borderClass: 'border-emerald-400/30'
		})
	},
	{
		domains: ['telegram.org', 'web.telegram.org', 't.me'],
		titleKeywords: ['telegram'],
		substringKeywords: ['telegram'],
		meta: iconMeta('Telegram', 'TG', siTelegram, {
			bgClass: 'bg-sky-500/15',
			fgClass: 'text-sky-300',
			borderClass: 'border-sky-400/30'
		})
	},
	{
		domains: ['snapchat.com'],
		titleKeywords: ['snapchat'],
		substringKeywords: ['snapchat'],
		meta: iconMeta('Snapchat', 'SC', siSnapchat, {
			bgClass: 'bg-yellow-400/15',
			fgClass: 'text-yellow-300',
			borderClass: 'border-yellow-400/30'
		})
	},
	{
		domains: ['threads.net', 'threads.com'],
		titleKeywords: ['threads'],
		substringKeywords: ['threads'],
		meta: iconMeta('Threads', 'TH', siThreads, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['bsky.app', 'bsky.social'],
		titleKeywords: ['bluesky', 'bsky'],
		substringKeywords: ['bluesky'],
		meta: iconMeta('Bluesky', 'BS', siBluesky, {
			bgClass: 'bg-sky-500/15',
			fgClass: 'text-sky-300',
			borderClass: 'border-sky-400/30'
		})
	},
	{
		domains: ['signal.org'],
		titleKeywords: ['signal'],
		meta: iconMeta('Signal', 'SG', siSignal, {
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		})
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

	// ── Media / Streaming ────────────────────────────────────────────────────
	{
		domains: ['netflix.com'],
		titleKeywords: ['netflix'],
		substringKeywords: ['netflix'],
		meta: iconMeta('Netflix', 'N', siNetflix, {
			bgClass: 'bg-red-600/20',
			fgClass: 'text-red-300',
			borderClass: 'border-red-500/35'
		})
	},
	{
		domains: ['spotify.com', 'open.spotify.com'],
		titleKeywords: ['spotify'],
		substringKeywords: ['spotify'],
		meta: iconMeta('Spotify', 'SY', siSpotify, {
			bgClass: 'bg-emerald-500/15',
			fgClass: 'text-emerald-300',
			borderClass: 'border-emerald-400/30'
		})
	},
	{
		domains: ['music.youtube.com'],
		titleKeywords: ['youtube music', 'youtubemusic', 'yt music'],
		substringKeywords: ['youtubemusic'],
		meta: iconMeta('YouTube Music', 'YM', siYoutubemusic, {
			bgClass: 'bg-red-500/15',
			fgClass: 'text-red-300',
			borderClass: 'border-red-400/30'
		})
	},
	{
		domains: ['youtube.com', 'youtu.be'],
		titleKeywords: ['youtube'],
		substringKeywords: ['youtube'],
		meta: iconMeta('YouTube', 'YT', siYoutube, {
			bgClass: 'bg-red-500/15',
			fgClass: 'text-red-300',
			borderClass: 'border-red-400/30'
		})
	},
	{
		domains: ['crunchyroll.com'],
		titleKeywords: ['crunchyroll'],
		substringKeywords: ['crunchyroll'],
		meta: iconMeta('Crunchyroll', 'CR', siCrunchyroll, {
			bgClass: 'bg-orange-500/15',
			fgClass: 'text-orange-300',
			borderClass: 'border-orange-400/30'
		})
	},
	{
		domains: ['dazn.com'],
		titleKeywords: ['dazn'],
		substringKeywords: ['dazn'],
		meta: iconMeta('DAZN', 'DZ', siDazn, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['soundcloud.com'],
		titleKeywords: ['soundcloud'],
		substringKeywords: ['soundcloud'],
		meta: iconMeta('SoundCloud', 'SC', siSoundcloud, {
			bgClass: 'bg-orange-500/15',
			fgClass: 'text-orange-300',
			borderClass: 'border-orange-400/30'
		})
	},
	{
		domains: ['music.apple.com'],
		titleKeywords: ['apple music', 'applemusic'],
		substringKeywords: ['applemusic'],
		meta: iconMeta('Apple Music', 'AM', siApplemusic, {
			bgClass: 'bg-rose-500/15',
			fgClass: 'text-rose-300',
			borderClass: 'border-rose-400/30'
		})
	},
	{
		domains: ['tv.apple.com'],
		titleKeywords: ['apple tv', 'appletv'],
		substringKeywords: ['appletv'],
		meta: iconMeta('Apple TV', 'AT', siAppletv, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['max.com', 'hbomax.com', 'hbo.com'],
		titleKeywords: ['hbomax', 'hbo max', 'hbo'],
		substringKeywords: ['hbomax'],
		meta: iconMeta('HBO Max', 'HM', siHbomax, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['paramountplus.com'],
		titleKeywords: ['paramount', 'paramount+', 'paramount plus'],
		substringKeywords: ['paramount'],
		meta: iconMeta('Paramount+', 'P+', siParamountplus, {
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		})
	},
	{
		domains: ['disneyplus.com'],
		titleKeywords: ['disney+', 'disney plus', 'disneyplus', 'disney'],
		substringKeywords: ['disney'],
		meta: {
			label: 'Disney+',
			monogram: 'D+',
			bgClass: 'bg-blue-600/20',
			fgClass: 'text-blue-200',
			borderClass: 'border-blue-500/30'
		}
	},
	{
		domains: ['plex.tv'],
		titleKeywords: ['plex'],
		meta: iconMeta('Plex', 'PX', siPlex, {
			bgClass: 'bg-amber-500/15',
			fgClass: 'text-amber-300',
			borderClass: 'border-amber-400/30'
		})
	},
	{
		domains: ['deezer.com'],
		titleKeywords: ['deezer'],
		substringKeywords: ['deezer'],
		meta: iconMeta('Deezer', 'DZ', siDeezer, {
			bgClass: 'bg-purple-500/15',
			fgClass: 'text-purple-300',
			borderClass: 'border-purple-400/30'
		})
	},
	{
		domains: ['primevideo.com'],
		titleKeywords: ['prime video', 'primevideo'],
		substringKeywords: ['primevideo'],
		meta: {
			label: 'Prime Video',
			monogram: 'PV',
			bgClass: 'bg-sky-500/15',
			fgClass: 'text-sky-300',
			borderClass: 'border-sky-400/30'
		}
	},

	// ── Tech / Cloud / Email / Security ──────────────────────────────────────
	{
		domains: ['mail.google.com', 'gmail.com'],
		titleKeywords: ['gmail'],
		substringKeywords: ['gmail'],
		meta: iconMeta('Gmail', 'GM', siGmail, {
			bgClass: 'bg-red-500/15',
			fgClass: 'text-red-300',
			borderClass: 'border-red-400/30'
		})
	},
	{
		domains: ['drive.google.com'],
		titleKeywords: ['google drive', 'googledrive'],
		substringKeywords: ['googledrive'],
		meta: iconMeta('Google Drive', 'GD', siGoogledrive, {
			bgClass: 'bg-sky-500/15',
			fgClass: 'text-sky-300',
			borderClass: 'border-sky-400/30'
		})
	},
	{
		domains: ['gemini.google.com'],
		titleKeywords: ['gemini'],
		substringKeywords: ['gemini'],
		meta: iconMeta('Gemini', 'GM', siGooglegemini, {
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		})
	},
	{
		domains: ['cloud.google.com', 'console.cloud.google.com'],
		titleKeywords: ['google cloud', 'gcp'],
		substringKeywords: ['googlecloud'],
		meta: iconMeta('Google Cloud', 'GC', siGooglecloud, {
			bgClass: 'bg-sky-500/15',
			fgClass: 'text-sky-300',
			borderClass: 'border-sky-400/30'
		})
	},
	{
		domains: ['google.com', 'accounts.google.com', 'google.es', 'google.com.ar', 'google.com.mx'],
		titleKeywords: ['google'],
		substringKeywords: ['google'],
		meta: iconMeta('Google', 'G', siGoogle, {
			bgClass: 'bg-sky-500/15',
			fgClass: 'text-sky-300',
			borderClass: 'border-sky-400/30'
		})
	},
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
		substringKeywords: ['amazon'],
		meta: {
			label: 'Amazon',
			monogram: 'AZ',
			bgClass: 'bg-amber-600/15',
			fgClass: 'text-amber-200',
			borderClass: 'border-amber-500/30'
		}
	},
	{
		domains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'microsoftonline.com'],
		titleKeywords: ['microsoft', 'outlook', 'office 365', 'hotmail', 'onedrive'],
		substringKeywords: ['microsoft', 'outlook', 'hotmail', 'onedrive'],
		meta: {
			label: 'Microsoft',
			monogram: 'MS',
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		}
	},
	{
		domains: ['icloud.com'],
		titleKeywords: ['icloud'],
		substringKeywords: ['icloud'],
		meta: iconMeta('iCloud', 'IC', siIcloud, {
			bgClass: 'bg-sky-500/15',
			fgClass: 'text-sky-300',
			borderClass: 'border-sky-400/30'
		})
	},
	{
		domains: ['apple.com', 'appleid.apple.com'],
		titleKeywords: ['apple'],
		meta: iconMeta('Apple', 'AP', siApple, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['vpn.proton.me', 'protonvpn.com'],
		titleKeywords: ['protonvpn', 'proton vpn'],
		substringKeywords: ['protonvpn'],
		meta: iconMeta('Proton VPN', 'PV', siProtonvpn, {
			bgClass: 'bg-emerald-500/15',
			fgClass: 'text-emerald-300',
			borderClass: 'border-emerald-400/30'
		})
	},
	{
		domains: ['mail.proton.me', 'protonmail.com', 'protonmail.ch'],
		titleKeywords: ['protonmail', 'proton mail'],
		substringKeywords: ['protonmail'],
		meta: iconMeta('Proton Mail', 'PM', siProtonmail, {
			bgClass: 'bg-violet-500/20',
			fgClass: 'text-violet-300',
			borderClass: 'border-violet-400/30'
		})
	},
	{
		domains: ['proton.me', 'account.proton.me'],
		titleKeywords: ['proton'],
		substringKeywords: ['proton'],
		meta: iconMeta('Proton', 'PR', siProton, {
			bgClass: 'bg-violet-500/20',
			fgClass: 'text-violet-300',
			borderClass: 'border-violet-400/30'
		})
	},
	{
		domains: ['samsung.com', 'account.samsung.com'],
		titleKeywords: ['samsung'],
		substringKeywords: ['samsung'],
		meta: iconMeta('Samsung', 'SM', siSamsung, {
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		})
	},
	{
		domains: ['dropbox.com'],
		titleKeywords: ['dropbox'],
		substringKeywords: ['dropbox'],
		meta: iconMeta('Dropbox', 'DB', siDropbox, {
			bgClass: 'bg-sky-500/20',
			fgClass: 'text-sky-200',
			borderClass: 'border-sky-400/30'
		})
	},
	{
		domains: ['mega.nz', 'mega.io'],
		titleKeywords: ['mega'],
		meta: iconMeta('MEGA', 'MG', siMega, {
			bgClass: 'bg-red-500/15',
			fgClass: 'text-red-300',
			borderClass: 'border-red-400/30'
		})
	},
	{
		domains: ['1password.com'],
		titleKeywords: ['1password', 'onepassword'],
		substringKeywords: ['1password'],
		meta: iconMeta('1Password', '1P', si1password, {
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		})
	},
	{
		domains: ['bitwarden.com', 'vault.bitwarden.com'],
		titleKeywords: ['bitwarden'],
		substringKeywords: ['bitwarden'],
		meta: iconMeta('Bitwarden', 'BW', siBitwarden, {
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		})
	},
	{
		domains: ['kaspersky.com', 'my.kaspersky.com'],
		titleKeywords: ['kaspersky'],
		substringKeywords: ['kaspersky'],
		meta: iconMeta('Kaspersky', 'KP', siKaspersky, {
			bgClass: 'bg-teal-500/15',
			fgClass: 'text-teal-300',
			borderClass: 'border-teal-400/30'
		})
	},
	{
		domains: ['starlink.com'],
		titleKeywords: ['starlink'],
		substringKeywords: ['starlink'],
		meta: {
			label: 'Starlink',
			monogram: 'SL',
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		}
	},
	{
		domains: ['logitech.com', 'logi.com'],
		titleKeywords: ['logitech'],
		substringKeywords: ['logitech'],
		meta: {
			label: 'Logitech',
			monogram: 'LG',
			bgClass: 'bg-cyan-500/15',
			fgClass: 'text-cyan-300',
			borderClass: 'border-cyan-400/30'
		}
	},
	{
		domains: ['tp-link.com', 'tplinkcloud.com', 'tplinkwifi.net'],
		titleKeywords: ['tp-link', 'tplink'],
		substringKeywords: ['tplink', 'tp-link'],
		meta: iconMeta('TP-Link', 'TP', siTplink, {
			bgClass: 'bg-cyan-500/15',
			fgClass: 'text-cyan-300',
			borderClass: 'border-cyan-400/30'
		})
	},
	{
		domains: ['sony.com'],
		titleKeywords: ['sony'],
		meta: iconMeta('Sony', 'SN', siSony, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['meta.com', 'accountscenter.meta.com'],
		titleKeywords: ['meta'],
		meta: iconMeta('Meta', 'MT', siMeta, {
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		})
	},
	{
		domains: ['nvidia.com'],
		titleKeywords: ['nvidia', 'geforce'],
		substringKeywords: ['nvidia'],
		meta: iconMeta('NVIDIA', 'NV', siNvidia, {
			bgClass: 'bg-lime-500/15',
			fgClass: 'text-lime-300',
			borderClass: 'border-lime-400/30'
		})
	},
	{
		domains: ['brave.com'],
		titleKeywords: ['brave'],
		meta: iconMeta('Brave', 'BR', siBrave, {
			bgClass: 'bg-orange-500/15',
			fgClass: 'text-orange-300',
			borderClass: 'border-orange-400/30'
		})
	},
	{
		domains: ['mozilla.org', 'accounts.firefox.com'],
		titleKeywords: ['firefox', 'mozilla'],
		substringKeywords: ['firefox', 'mozilla'],
		meta: iconMeta('Firefox', 'FF', siFirefox, {
			bgClass: 'bg-orange-500/15',
			fgClass: 'text-orange-300',
			borderClass: 'border-orange-400/30'
		})
	},
	{
		domains: ['nordvpn.com', 'my.nordaccount.com'],
		titleKeywords: ['nordvpn', 'nordaccount'],
		substringKeywords: ['nordvpn'],
		meta: iconMeta('NordVPN', 'NV', siNordvpn, {
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		})
	},
	{
		domains: ['expressvpn.com'],
		titleKeywords: ['expressvpn'],
		substringKeywords: ['expressvpn'],
		meta: iconMeta('ExpressVPN', 'EV', siExpressvpn, {
			bgClass: 'bg-red-500/15',
			fgClass: 'text-red-300',
			borderClass: 'border-red-400/30'
		})
	},
	{
		domains: ['surfshark.com'],
		titleKeywords: ['surfshark'],
		substringKeywords: ['surfshark'],
		meta: iconMeta('Surfshark', 'SS', siSurfshark, {
			bgClass: 'bg-teal-500/15',
			fgClass: 'text-teal-300',
			borderClass: 'border-teal-400/30'
		})
	},

	// ── Dev / AI / Productivity ──────────────────────────────────────────────
	{
		domains: ['github.com', 'gist.github.com', 'github.io'],
		titleKeywords: ['github'],
		substringKeywords: ['github'],
		meta: iconMeta('GitHub', 'GH', siGithub, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['gitlab.com'],
		titleKeywords: ['gitlab'],
		substringKeywords: ['gitlab'],
		meta: iconMeta('GitLab', 'GL', siGitlab, {
			bgClass: 'bg-orange-500/15',
			fgClass: 'text-orange-300',
			borderClass: 'border-orange-400/30'
		})
	},
	{
		domains: ['bitbucket.org'],
		titleKeywords: ['bitbucket'],
		substringKeywords: ['bitbucket'],
		meta: iconMeta('Bitbucket', 'BB', siBitbucket, {
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		})
	},
	{
		domains: ['openai.com', 'chatgpt.com', 'platform.openai.com'],
		titleKeywords: ['openai', 'chatgpt'],
		substringKeywords: ['openai', 'chatgpt'],
		meta: {
			label: 'OpenAI',
			monogram: 'AI',
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		}
	},
	{
		domains: ['claude.ai'],
		titleKeywords: ['claude'],
		substringKeywords: ['claude'],
		meta: iconMeta('Claude', 'CL', siClaude, {
			bgClass: 'bg-orange-500/15',
			fgClass: 'text-orange-300',
			borderClass: 'border-orange-400/30'
		})
	},
	{
		domains: ['anthropic.com', 'console.anthropic.com'],
		titleKeywords: ['anthropic'],
		substringKeywords: ['anthropic'],
		meta: iconMeta('Anthropic', 'AN', siAnthropic, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['cursor.com', 'cursor.sh'],
		titleKeywords: ['cursor'],
		meta: iconMeta('Cursor', 'CR', siCursor, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['perplexity.ai'],
		titleKeywords: ['perplexity'],
		substringKeywords: ['perplexity'],
		meta: iconMeta('Perplexity', 'PX', siPerplexity, {
			bgClass: 'bg-cyan-500/15',
			fgClass: 'text-cyan-300',
			borderClass: 'border-cyan-400/30'
		})
	},
	{
		domains: ['huggingface.co'],
		titleKeywords: ['hugging face', 'huggingface'],
		substringKeywords: ['huggingface'],
		meta: iconMeta('Hugging Face', 'HF', siHuggingface, {
			bgClass: 'bg-yellow-500/15',
			fgClass: 'text-yellow-300',
			borderClass: 'border-yellow-400/30'
		})
	},
	{
		domains: ['deepseek.com', 'chat.deepseek.com'],
		titleKeywords: ['deepseek'],
		substringKeywords: ['deepseek'],
		meta: iconMeta('DeepSeek', 'DS', siDeepseek, {
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		})
	},
	{
		domains: ['mistral.ai', 'console.mistral.ai'],
		titleKeywords: ['mistral'],
		substringKeywords: ['mistral'],
		meta: iconMeta('Mistral AI', 'MI', siMistralai, {
			bgClass: 'bg-amber-500/15',
			fgClass: 'text-amber-300',
			borderClass: 'border-amber-400/30'
		})
	},
	{
		domains: ['cloudflare.com', 'dash.cloudflare.com'],
		titleKeywords: ['cloudflare'],
		substringKeywords: ['cloudflare'],
		meta: iconMeta('Cloudflare', 'CF', siCloudflare, {
			bgClass: 'bg-orange-500/15',
			fgClass: 'text-orange-200',
			borderClass: 'border-orange-400/30'
		})
	},
	{
		domains: ['vercel.com'],
		titleKeywords: ['vercel'],
		substringKeywords: ['vercel'],
		meta: iconMeta('Vercel', 'VC', siVercel, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['netlify.com', 'app.netlify.com'],
		titleKeywords: ['netlify'],
		substringKeywords: ['netlify'],
		meta: iconMeta('Netlify', 'NL', siNetlify, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['supabase.com', 'supabase.io'],
		titleKeywords: ['supabase'],
		substringKeywords: ['supabase'],
		meta: iconMeta('Supabase', 'SB', siSupabase, {
			bgClass: 'bg-emerald-500/15',
			fgClass: 'text-emerald-300',
			borderClass: 'border-emerald-400/30'
		})
	},
	{
		domains: ['firebase.google.com', 'console.firebase.google.com'],
		titleKeywords: ['firebase'],
		substringKeywords: ['firebase'],
		meta: iconMeta('Firebase', 'FB', siFirebase, {
			bgClass: 'bg-orange-500/15',
			fgClass: 'text-orange-300',
			borderClass: 'border-orange-400/30'
		})
	},
	{
		domains: ['mongodb.com', 'cloud.mongodb.com'],
		titleKeywords: ['mongodb', 'mongo'],
		substringKeywords: ['mongodb'],
		meta: iconMeta('MongoDB', 'MD', siMongodb, {
			bgClass: 'bg-emerald-500/15',
			fgClass: 'text-emerald-300',
			borderClass: 'border-emerald-400/30'
		})
	},
	{
		domains: ['appwrite.io', 'cloud.appwrite.io'],
		titleKeywords: ['appwrite'],
		substringKeywords: ['appwrite'],
		meta: iconMeta('Appwrite', 'AW', siAppwrite, {
			bgClass: 'bg-rose-500/15',
			fgClass: 'text-rose-300',
			borderClass: 'border-rose-400/30'
		})
	},
	{
		domains: ['jetbrains.com', 'account.jetbrains.com'],
		titleKeywords: ['jetbrains'],
		substringKeywords: ['jetbrains'],
		meta: iconMeta('JetBrains', 'JB', siJetbrains, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['notion.so', 'notion.site'],
		titleKeywords: ['notion'],
		substringKeywords: ['notion'],
		meta: iconMeta('Notion', 'NT', siNotion, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['obsidian.md'],
		titleKeywords: ['obsidian'],
		substringKeywords: ['obsidian'],
		meta: iconMeta('Obsidian', 'OB', siObsidian, {
			bgClass: 'bg-violet-500/15',
			fgClass: 'text-violet-300',
			borderClass: 'border-violet-400/30'
		})
	},
	{
		domains: ['canva.com'],
		titleKeywords: ['canva'],
		substringKeywords: ['canva'],
		meta: {
			label: 'Canva',
			monogram: 'CV',
			bgClass: 'bg-cyan-500/15',
			fgClass: 'text-cyan-300',
			borderClass: 'border-cyan-400/30'
		}
	},
	{
		domains: ['figma.com'],
		titleKeywords: ['figma'],
		substringKeywords: ['figma'],
		meta: iconMeta('Figma', 'FG', siFigma, {
			bgClass: 'bg-orange-500/15',
			fgClass: 'text-orange-300',
			borderClass: 'border-orange-400/30'
		})
	},
	{
		domains: ['linear.app'],
		titleKeywords: ['linear'],
		meta: iconMeta('Linear', 'LN', siLinear, {
			bgClass: 'bg-indigo-500/20',
			fgClass: 'text-indigo-200',
			borderClass: 'border-indigo-400/35'
		})
	},
	{
		domains: ['digitalocean.com'],
		titleKeywords: ['digitalocean', 'digital ocean'],
		substringKeywords: ['digitalocean'],
		meta: iconMeta('DigitalOcean', 'DO', siDigitalocean, {
			bgClass: 'bg-blue-500/20',
			fgClass: 'text-blue-200',
			borderClass: 'border-blue-400/35'
		})
	},
	{
		domains: ['docker.com', 'hub.docker.com'],
		titleKeywords: ['docker'],
		substringKeywords: ['docker'],
		meta: iconMeta('Docker', 'DK', siDocker, {
			bgClass: 'bg-indigo-500/15',
			fgClass: 'text-indigo-300',
			borderClass: 'border-indigo-400/30'
		})
	},
	{
		domains: ['npmjs.com'],
		titleKeywords: ['npm'],
		meta: iconMeta('npm', 'NP', siNpm, {
			bgClass: 'bg-red-500/15',
			fgClass: 'text-red-300',
			borderClass: 'border-red-400/30'
		})
	},
	{
		domains: ['stripe.com', 'dashboard.stripe.com'],
		titleKeywords: ['stripe'],
		substringKeywords: ['stripe'],
		isPaymentBrand: true,
		meta: iconMeta('Stripe', 'SP', siStripe, {
			bgClass: 'bg-indigo-500/20',
			fgClass: 'text-indigo-200',
			borderClass: 'border-indigo-400/30'
		})
	},
	{
		domains: ['zapier.com'],
		titleKeywords: ['zapier'],
		substringKeywords: ['zapier'],
		meta: iconMeta('Zapier', 'ZP', siZapier, {
			bgClass: 'bg-orange-500/15',
			fgClass: 'text-orange-300',
			borderClass: 'border-orange-400/30'
		})
	},
	{
		domains: ['autodesk.com', 'accounts.autodesk.com'],
		titleKeywords: ['autodesk', 'autocad'],
		substringKeywords: ['autodesk'],
		meta: iconMeta('Autodesk', 'AD', siAutodesk, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['udemy.com'],
		titleKeywords: ['udemy'],
		substringKeywords: ['udemy'],
		meta: iconMeta('Udemy', 'UD', siUdemy, {
			bgClass: 'bg-purple-500/15',
			fgClass: 'text-purple-300',
			borderClass: 'border-purple-400/30'
		})
	},
	{
		domains: ['coursera.org'],
		titleKeywords: ['coursera'],
		substringKeywords: ['coursera'],
		meta: iconMeta('Coursera', 'CO', siCoursera, {
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		})
	},
	{
		domains: ['duolingo.com'],
		titleKeywords: ['duolingo'],
		substringKeywords: ['duolingo'],
		meta: iconMeta('Duolingo', 'DL', siDuolingo, {
			bgClass: 'bg-emerald-500/15',
			fgClass: 'text-emerald-300',
			borderClass: 'border-emerald-400/30'
		})
	},
	{
		domains: ['fiverr.com'],
		titleKeywords: ['fiverr'],
		substringKeywords: ['fiverr'],
		meta: iconMeta('Fiverr', 'FV', siFiverr, {
			bgClass: 'bg-emerald-500/15',
			fgClass: 'text-emerald-300',
			borderClass: 'border-emerald-400/30'
		})
	},
	{
		domains: ['freelancer.com'],
		titleKeywords: ['freelancer'],
		substringKeywords: ['freelancer'],
		meta: iconMeta('Freelancer', 'FL', siFreelancer, {
			bgClass: 'bg-sky-500/15',
			fgClass: 'text-sky-300',
			borderClass: 'border-sky-400/30'
		})
	},
	{
		domains: ['upwork.com'],
		titleKeywords: ['upwork'],
		substringKeywords: ['upwork'],
		meta: iconMeta('Upwork', 'UW', siUpwork, {
			bgClass: 'bg-emerald-500/15',
			fgClass: 'text-emerald-300',
			borderClass: 'border-emerald-400/30'
		})
	},
	{
		domains: ['hackthebox.com', 'app.hackthebox.com'],
		titleKeywords: ['hack the box', 'hackthebox', 'htb'],
		substringKeywords: ['hackthebox'],
		meta: iconMeta('Hack The Box', 'HB', siHackthebox, {
			bgClass: 'bg-lime-500/15',
			fgClass: 'text-lime-300',
			borderClass: 'border-lime-400/30'
		})
	},
	{
		domains: ['tryhackme.com'],
		titleKeywords: ['tryhackme', 'try hack me', 'thm'],
		substringKeywords: ['tryhackme'],
		meta: iconMeta('TryHackMe', 'TM', siTryhackme, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['anaconda.com', 'anaconda.org'],
		titleKeywords: ['anaconda'],
		substringKeywords: ['anaconda'],
		meta: iconMeta('Anaconda', 'AN', siAnaconda, {
			bgClass: 'bg-emerald-500/15',
			fgClass: 'text-emerald-300',
			borderClass: 'border-emerald-400/30'
		})
	},
	{
		domains: ['elevenlabs.io'],
		titleKeywords: ['elevenlabs', 'eleven labs'],
		substringKeywords: ['elevenlabs'],
		meta: iconMeta('ElevenLabs', 'EL', siElevenlabs, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['atlassian.com', 'id.atlassian.com'],
		titleKeywords: ['atlassian'],
		substringKeywords: ['atlassian'],
		meta: iconMeta('Atlassian', 'AT', siAtlassian, {
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		})
	},
	{
		domains: ['jira.com'],
		titleKeywords: ['jira'],
		meta: iconMeta('Jira', 'JR', siJira, {
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		})
	},
	{
		domains: ['trello.com'],
		titleKeywords: ['trello'],
		substringKeywords: ['trello'],
		meta: iconMeta('Trello', 'TR', siTrello, {
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		})
	},
	{
		domains: ['postman.com'],
		titleKeywords: ['postman'],
		substringKeywords: ['postman'],
		meta: iconMeta('Postman', 'PM', siPostman, {
			bgClass: 'bg-orange-500/15',
			fgClass: 'text-orange-300',
			borderClass: 'border-orange-400/30'
		})
	},
	{
		domains: ['wordpress.com', 'wordpress.org'],
		titleKeywords: ['wordpress'],
		substringKeywords: ['wordpress'],
		meta: iconMeta('WordPress', 'WP', siWordpress, {
			bgClass: 'bg-sky-500/15',
			fgClass: 'text-sky-300',
			borderClass: 'border-sky-400/30'
		})
	},
	{
		domains: ['medium.com'],
		titleKeywords: ['medium'],
		meta: iconMeta('Medium', 'MD', siMedium, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['substack.com'],
		titleKeywords: ['substack'],
		substringKeywords: ['substack'],
		meta: iconMeta('Substack', 'SS', siSubstack, {
			bgClass: 'bg-orange-500/15',
			fgClass: 'text-orange-300',
			borderClass: 'border-orange-400/30'
		})
	},
	{
		domains: ['zoom.us', 'zoom.com'],
		titleKeywords: ['zoom'],
		meta: iconMeta('Zoom', 'ZM', siZoom, {
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		})
	},
	{
		domains: ['todoist.com'],
		titleKeywords: ['todoist'],
		substringKeywords: ['todoist'],
		meta: iconMeta('Todoist', 'TD', siTodoist, {
			bgClass: 'bg-red-500/15',
			fgClass: 'text-red-300',
			borderClass: 'border-red-400/30'
		})
	},
	{
		domains: ['namecheap.com'],
		titleKeywords: ['namecheap'],
		substringKeywords: ['namecheap'],
		meta: iconMeta('Namecheap', 'NC', siNamecheap, {
			bgClass: 'bg-orange-500/15',
			fgClass: 'text-orange-300',
			borderClass: 'border-orange-400/30'
		})
	},
	{
		domains: ['godaddy.com'],
		titleKeywords: ['godaddy', 'go daddy'],
		substringKeywords: ['godaddy'],
		meta: iconMeta('GoDaddy', 'GD', siGodaddy, {
			bgClass: 'bg-cyan-500/15',
			fgClass: 'text-cyan-300',
			borderClass: 'border-cyan-400/30'
		})
	},
	{
		domains: ['hostinger.com', 'hostinger.es', 'hostinger.com.ar'],
		titleKeywords: ['hostinger'],
		substringKeywords: ['hostinger'],
		meta: iconMeta('Hostinger', 'HS', siHostinger, {
			bgClass: 'bg-purple-500/15',
			fgClass: 'text-purple-300',
			borderClass: 'border-purple-400/30'
		})
	},

	// ── Finance / Shopping / Services ────────────────────────────────────────
	{
		domains: [
			'mercadopago.com',
			'mercadopago.com.ar',
			'mercadopago.com.mx',
			'mercadopago.com.br',
			'mercadopago.com.co',
			'mercadopago.cl',
			'mercadopago.com.uy',
			'mercadopago.com.pe'
		],
		titleKeywords: ['mercadopago', 'mercado pago'],
		substringKeywords: ['mercadopago'],
		isPaymentBrand: true,
		meta: iconMeta('Mercado Pago', 'MP', siMercadopago, {
			bgClass: 'bg-sky-500/15',
			fgClass: 'text-sky-300',
			borderClass: 'border-sky-400/30'
		})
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
			'mercadolivre.com.br'
		],
		titleKeywords: ['mercadolibre', 'mercado libre', 'mercadolivre'],
		substringKeywords: ['mercadolibre', 'mercadolivre'],
		isPaymentBrand: true,
		meta: iconMeta(
			'Mercado Libre',
			'ML',
			siMercadopago,
			{
				bgClass: 'bg-yellow-400/15',
				fgClass: 'text-yellow-300',
				borderClass: 'border-yellow-400/30'
			},
			{ brandHex: '#FFE600', useCurrentColor: false }
		)
	},
	{
		domains: ['paypal.com'],
		titleKeywords: ['paypal'],
		substringKeywords: ['paypal'],
		isPaymentBrand: true,
		meta: iconMeta('PayPal', 'PP', siPaypal, {
			bgClass: 'bg-blue-600/20',
			fgClass: 'text-blue-200',
			borderClass: 'border-blue-500/30'
		})
	},
	{
		domains: ['binance.com', 'accounts.binance.com'],
		titleKeywords: ['binance'],
		substringKeywords: ['binance'],
		isPaymentBrand: true,
		meta: iconMeta('Binance', 'BN', siBinance, {
			bgClass: 'bg-yellow-500/15',
			fgClass: 'text-yellow-300',
			borderClass: 'border-yellow-400/30'
		})
	},
	{
		domains: ['coinbase.com'],
		titleKeywords: ['coinbase'],
		substringKeywords: ['coinbase'],
		isPaymentBrand: true,
		meta: iconMeta('Coinbase', 'CB', siCoinbase, {
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		})
	},
	{
		domains: ['wise.com', 'transferwise.com'],
		titleKeywords: ['wise', 'transferwise'],
		substringKeywords: ['transferwise'],
		isPaymentBrand: true,
		meta: iconMeta('Wise', 'WS', siWise, {
			bgClass: 'bg-lime-500/15',
			fgClass: 'text-lime-300',
			borderClass: 'border-lime-400/30'
		})
	},
	{
		domains: ['revolut.com'],
		titleKeywords: ['revolut'],
		substringKeywords: ['revolut'],
		isPaymentBrand: true,
		meta: iconMeta('Revolut', 'RV', siRevolut, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['nubank.com.br', 'nu.com.mx', 'nu.com.co'],
		titleKeywords: ['nubank'],
		substringKeywords: ['nubank'],
		isPaymentBrand: true,
		meta: iconMeta('Nubank', 'NU', siNubank, {
			bgClass: 'bg-purple-500/15',
			fgClass: 'text-purple-300',
			borderClass: 'border-purple-400/30'
		})
	},
	{
		domains: ['visa.com'],
		titleKeywords: ['visa'],
		isPaymentBrand: true,
		meta: iconMeta('Visa', 'VS', siVisa, {
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		})
	},
	{
		domains: ['mastercard.com'],
		titleKeywords: ['mastercard', 'master card'],
		substringKeywords: ['mastercard'],
		isPaymentBrand: true,
		meta: iconMeta('Mastercard', 'MC', siMastercard, {
			bgClass: 'bg-red-500/15',
			fgClass: 'text-red-300',
			borderClass: 'border-red-400/30'
		})
	},
	{
		domains: ['americanexpress.com', 'amex.com'],
		titleKeywords: ['american express', 'americanexpress', 'amex'],
		substringKeywords: ['americanexpress'],
		isPaymentBrand: true,
		meta: iconMeta('American Express', 'AX', siAmericanexpress, {
			bgClass: 'bg-sky-500/15',
			fgClass: 'text-sky-300',
			borderClass: 'border-sky-400/30'
		})
	},
	{
		domains: ['cash.app'],
		titleKeywords: ['cash app', 'cashapp'],
		substringKeywords: ['cashapp'],
		isPaymentBrand: true,
		meta: iconMeta('Cash App', 'CA', siCashapp, {
			bgClass: 'bg-emerald-500/15',
			fgClass: 'text-emerald-300',
			borderClass: 'border-emerald-400/30'
		})
	},
	{
		domains: ['venmo.com'],
		titleKeywords: ['venmo'],
		substringKeywords: ['venmo'],
		isPaymentBrand: true,
		meta: iconMeta('Venmo', 'VN', siVenmo, {
			bgClass: 'bg-sky-500/15',
			fgClass: 'text-sky-300',
			borderClass: 'border-sky-400/30'
		})
	},
	{
		domains: ['ebay.com', 'ebay.es'],
		titleKeywords: ['ebay'],
		meta: iconMeta('eBay', 'EB', siEbay, {
			bgClass: 'bg-red-500/15',
			fgClass: 'text-red-300',
			borderClass: 'border-red-400/30'
		})
	},
	{
		domains: ['aliexpress.com', 'aliexpress.us'],
		titleKeywords: ['aliexpress', 'ali express'],
		substringKeywords: ['aliexpress'],
		meta: iconMeta('AliExpress', 'AE', siAliexpress, {
			bgClass: 'bg-red-500/15',
			fgClass: 'text-red-300',
			borderClass: 'border-red-400/30'
		})
	},
	{
		domains: ['ubereats.com'],
		titleKeywords: ['uber eats', 'ubereats'],
		substringKeywords: ['ubereats'],
		meta: iconMeta('Uber Eats', 'UE', siUbereats, {
			bgClass: 'bg-emerald-500/15',
			fgClass: 'text-emerald-300',
			borderClass: 'border-emerald-400/30'
		})
	},
	{
		domains: ['uber.com', 'auth.uber.com'],
		titleKeywords: ['uber'],
		meta: iconMeta('Uber', 'UB', siUber, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['airbnb.com', 'airbnb.es', 'airbnb.com.ar'],
		titleKeywords: ['airbnb'],
		substringKeywords: ['airbnb'],
		meta: iconMeta('Airbnb', 'AB', siAirbnb, {
			bgClass: 'bg-rose-500/15',
			fgClass: 'text-rose-300',
			borderClass: 'border-rose-400/30'
		})
	},
	{
		domains: ['shopify.com', 'myshopify.com'],
		titleKeywords: ['shopify'],
		substringKeywords: ['shopify'],
		meta: iconMeta('Shopify', 'SH', siShopify, {
			bgClass: 'bg-emerald-500/15',
			fgClass: 'text-emerald-300',
			borderClass: 'border-emerald-400/30'
		})
	},
	{
		domains: ['etsy.com'],
		titleKeywords: ['etsy'],
		meta: iconMeta('Etsy', 'ET', siEtsy, {
			bgClass: 'bg-orange-500/15',
			fgClass: 'text-orange-300',
			borderClass: 'border-orange-400/30'
		})
	},
	{
		domains: ['booking.com'],
		titleKeywords: ['booking', 'booking.com'],
		substringKeywords: ['booking'],
		meta: iconMeta('Booking.com', 'BK', siBookingdotcom, {
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		})
	},
	{
		domains: ['patreon.com'],
		titleKeywords: ['patreon'],
		substringKeywords: ['patreon'],
		meta: iconMeta('Patreon', 'PT', siPatreon, {
			bgClass: 'bg-surface-hover',
			fgClass: 'text-text-primary',
			borderClass: 'border-border-strong'
		})
	},
	{
		domains: ['ko-fi.com'],
		titleKeywords: ['ko-fi', 'kofi'],
		substringKeywords: ['ko-fi'],
		meta: iconMeta('Ko-fi', 'KF', siKofi, {
			bgClass: 'bg-orange-500/15',
			fgClass: 'text-orange-300',
			borderClass: 'border-orange-400/30'
		})
	},
	{
		domains: ['movistar.com', 'movistar.es', 'movistar.com.ar', 'movistar.com.co', 'movistar.cl'],
		titleKeywords: ['movistar'],
		substringKeywords: ['movistar'],
		meta: iconMeta('Movistar', 'MV', siMovistar, {
			bgClass: 'bg-sky-500/15',
			fgClass: 'text-sky-300',
			borderClass: 'border-sky-400/30'
		})
	},
	{
		domains: ['indeed.com'],
		titleKeywords: ['indeed'],
		substringKeywords: ['indeed'],
		meta: iconMeta('Indeed', 'ID', siIndeed, {
			bgClass: 'bg-blue-500/15',
			fgClass: 'text-blue-300',
			borderClass: 'border-blue-400/30'
		})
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

function findRuleByHost(host: string, paymentOnly = false): BrandRule | null {
	for (const rule of BRAND_RULES) {
		if (paymentOnly && !rule.isPaymentBrand) continue;
		if (rule.domains.some((domain) => hostMatchesDomain(host, domain))) {
			return rule;
		}
	}
	return null;
}

function findRuleByTitle(title: string, paymentOnly = false): BrandRule | null {
	const normalized = title.trim().toLowerCase();
	if (!normalized) return null;

	const tokens = normalized.split(/[^a-z0-9]+/).filter(Boolean);
	const compact = normalized.replace(/[^a-z0-9.+-]+/g, '');

	if (
		!paymentOnly &&
		(normalized === 'x' ||
			tokens.includes('x.com') ||
			normalized.startsWith('x /') ||
			normalized.startsWith('x -') ||
			normalized.startsWith('x account') ||
			normalized.startsWith('x cuenta'))
	) {
		const xRule = BRAND_RULES.find((r) => r.meta.label === 'X / Twitter');
		if (xRule) return xRule;
	}

	// Pass 1: exact token or multi-word phrase match.
	for (const rule of BRAND_RULES) {
		if (paymentOnly && !rule.isPaymentBrand) continue;
		for (const kw of rule.titleKeywords) {
			if (kw.includes(' ') || kw.includes('.') || kw.includes('+') || kw.includes('-')) {
				if (normalized.includes(kw)) return rule;
			} else if (tokens.includes(kw)) {
				return rule;
			}
		}
	}

	// Pass 2: safe unambiguous substring match (>= 5 chars) for compound titles like "FacebookAccounts".
	for (const rule of BRAND_RULES) {
		if (paymentOnly && !rule.isPaymentBrand) continue;
		if (!rule.substringKeywords) continue;
		for (const kw of rule.substringKeywords) {
			if (kw.length >= 5 && (normalized.includes(kw) || compact.includes(kw))) {
				return rule;
			}
		}
	}

	return null;
}

/**
 * Returns a matching payment/card-network brand (Visa, Mastercard, Amex, Mercado Pago, PayPal, etc.)
 * for `kind === 'card'`, or `null` so generic cards render the Lucide `CreditCard` icon.
 */
export function resolveCardBrandIcon(
	primaryUrl: string | null | undefined,
	title = ''
): SiteIconMeta | null {
	const host = normalizeHostCandidate(primaryUrl);
	if (host) {
		const byHost = findRuleByHost(host, true);
		if (byHost) return byHost.meta;
	}
	const byTitle = findRuleByTitle(title, true);
	return byTitle ? byTitle.meta : null;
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
		const byHost = findRuleByHost(host);
		if (byHost) return byHost.meta;
	}

	const byTitle = findRuleByTitle(title);
	if (byTitle) return byTitle.meta;

	const seed = host || title.trim().toLowerCase() || '?';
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
