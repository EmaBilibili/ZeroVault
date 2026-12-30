import { isTauriRuntime, setAndroidSystemBars } from '$lib/ipc/client';

export type ThemePreference = 'dark' | 'light' | 'system';

const STORAGE_KEY = 'zv_theme';

function isValidPreference(value: unknown): value is ThemePreference {
	return value === 'dark' || value === 'light' || value === 'system';
}

function readInitialPreference(): ThemePreference {
	if (typeof localStorage === 'undefined') return 'system';
	try {
		const stored = localStorage.getItem(STORAGE_KEY);
		if (isValidPreference(stored)) return stored;
	} catch {
		// Ignore storage access errors (private browsing / restricted webview)
	}
	return 'system';
}

function readSystemPrefersDark(): boolean {
	if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return true;
	return window.matchMedia('(prefers-color-scheme: dark)').matches;
}

class ThemeState {
	preference = $state<ThemePreference>(readInitialPreference());
	private systemDark = $state<boolean>(readSystemPrefersDark());

	resolved = $derived<'dark' | 'light'>(
		this.preference === 'system' ? (this.systemDark ? 'dark' : 'light') : this.preference
	);

	private applyTheme(theme: 'dark' | 'light'): void {
		if (typeof document === 'undefined') return;
		const root = document.documentElement;
		root.dataset.theme = theme;
		root.classList.remove('dark', 'light');
		root.classList.add(theme);
		if (
			typeof navigator !== 'undefined' &&
			isTauriRuntime() &&
			/Android/i.test(navigator.userAgent)
		) {
			void setAndroidSystemBars(theme === 'light').catch(() => {});
		}
	}

	setPreference(pref: ThemePreference): void {
		this.preference = pref;
		if (pref === 'system') {
			this.systemDark = readSystemPrefersDark();
		}
		if (typeof localStorage !== 'undefined') {
			try {
				localStorage.setItem(STORAGE_KEY, pref);
			} catch {
				// Ignore storage quota or access errors
			}
		}
		this.applyTheme(this.resolved);
	}

	init(): () => void {
		const stored = readInitialPreference();
		this.preference = stored;

		if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
			this.applyTheme(this.resolved);
			return () => {};
		}

		const mediaQuery = window.matchMedia('(prefers-color-scheme: dark)');
		this.systemDark = mediaQuery.matches;
		this.applyTheme(this.resolved);

		const handleChange = (event: MediaQueryListEvent): void => {
			this.systemDark = event.matches;
			if (this.preference === 'system') {
				this.applyTheme(this.resolved);
			}
		};

		if (typeof mediaQuery.addEventListener === 'function') {
			mediaQuery.addEventListener('change', handleChange);
			return () => mediaQuery.removeEventListener('change', handleChange);
		}

		mediaQuery.addListener(handleChange);
		return () => mediaQuery.removeListener(handleChange);
	}
}

export const themeState = new ThemeState();
