import { createSubscriber } from 'svelte/reactivity';

export type SimpleFontScale = 'normal' | 'large' | 'xlarge';

const ADVANCED_MODE_STORAGE_KEY = 'zv-advanced-mode';
const FONT_SCALE_STORAGE_KEY = 'zv-simple-font-scale';

function readInitialAdvancedMode(): boolean {
	if (typeof localStorage === 'undefined') return false;
	try {
		return localStorage.getItem(ADVANCED_MODE_STORAGE_KEY) === 'true';
	} catch {
		// Ignore storage access errors (private browsing / restricted webview)
		return false;
	}
}

class AdvancedModeState {
	private value: boolean = readInitialAdvancedMode();
	private notify: (() => void) | null = null;
	private subscribe = createSubscriber((update) => {
		this.notify = update;
		return () => {
			if (this.notify === update) {
				this.notify = null;
			}
		};
	});

	get enabled(): boolean {
		this.subscribe();
		return this.value;
	}

	init(): void {
		this.value = readInitialAdvancedMode();
		this.notify?.();
	}

	set(enabled: boolean): void {
		const next = Boolean(enabled);
		this.value = next;
		if (typeof localStorage !== 'undefined') {
			try {
				localStorage.setItem(ADVANCED_MODE_STORAGE_KEY, next ? 'true' : 'false');
			} catch {
				// Ignore storage quota or access errors
			}
		}
		this.notify?.();
	}

	toggle(): void {
		this.set(!this.value);
	}
}

export const advancedMode = new AdvancedModeState();

function isValidFontScale(value: unknown): value is SimpleFontScale {
	return value === 'normal' || value === 'large' || value === 'xlarge';
}

function isMobileViewport(): boolean {
	const mobileUa =
		typeof navigator !== 'undefined' && /Android|iPhone|iPad|Mobile/i.test(navigator.userAgent);
	const narrowViewport = typeof window !== 'undefined' && window.innerWidth < 768;
	return mobileUa || narrowViewport;
}

function readInitialFontScale(): SimpleFontScale {
	const fallback: SimpleFontScale = isMobileViewport() ? 'large' : 'normal';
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
	if (typeof document === 'undefined') return;
	if (scale === 'large' || scale === 'xlarge') {
		document.documentElement.dataset.zvFont = scale;
	} else {
		delete document.documentElement.dataset.zvFont;
	}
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
