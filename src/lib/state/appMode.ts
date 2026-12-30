import { createSubscriber } from 'svelte/reactivity';
import { themeState } from '$lib/state/theme.svelte';

export const IS_SIMPLE_MODE = import.meta.env.VITE_APP_MODE === 'simple';

export type SimpleFontScale = 'normal' | 'large' | 'xlarge';

const FONT_SCALE_STORAGE_KEY = 'zv-simple-font-scale';
const THEME_STORAGE_KEY = 'zv_theme';

function isValidFontScale(value: unknown): value is SimpleFontScale {
	return value === 'normal' || value === 'large' || value === 'xlarge';
}

function readInitialFontScale(): SimpleFontScale {
	const fallback: SimpleFontScale = IS_SIMPLE_MODE ? 'large' : 'normal';
	if (typeof localStorage === 'undefined') return fallback;
	try {
		const stored = localStorage.getItem(FONT_SCALE_STORAGE_KEY);
		if (isValidFontScale(stored)) return stored;
	} catch {
		// Ignore storage access errors (private browsing / restricted webview)
	}
	return fallback;
}

function applyFontScaleAttribute(scale: SimpleFontScale): void {
	if (!IS_SIMPLE_MODE || typeof document === 'undefined') return;
	document.documentElement.dataset.zvFont = scale;
}

class SimpleFontScaleState {
	private value: SimpleFontScale = readInitialFontScale();
	private notify: (() => void) | null = null;
	private subscribe = createSubscriber((update) => {
		this.notify = update;
		return () => {
			if (this.notify === update) {
				this.notify = null;
			}
		};
	});

	get current(): SimpleFontScale {
		this.subscribe();
		return this.value;
	}

	set(scale: SimpleFontScale): void {
		if (!isValidFontScale(scale)) return;
		this.value = scale;
		if (typeof localStorage !== 'undefined') {
			try {
				localStorage.setItem(FONT_SCALE_STORAGE_KEY, scale);
			} catch {
				// Ignore storage quota or access errors
			}
		}
		applyFontScaleAttribute(scale);
		this.notify?.();
	}

	init(): void {
		this.value = readInitialFontScale();
		applyFontScaleAttribute(this.value);
		this.notify?.();
	}
}

export const simpleFontScale = new SimpleFontScaleState();

/**
 * Sets the warm paper light theme as the first-launch default in ZeroVault Fácil,
 * without overriding an explicit preference already stored in `zv_theme`.
 */
export function applySimpleDefaultTheme(): void {
	if (!IS_SIMPLE_MODE || typeof localStorage === 'undefined') return;
	try {
		const stored = localStorage.getItem(THEME_STORAGE_KEY);
		if (stored === 'dark' || stored === 'light' || stored === 'system') {
			return;
		}
	} catch {
		// If storage cannot be read, still apply light theme for the current session
	}
	themeState.setPreference('light');
}
