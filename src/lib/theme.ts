export type Theme = "dark" | "light";

export const THEME_COLORS = { dark: "#1b1917", light: "#f6f1e7" } as const;
export const THEME_STORAGE_KEY = "theme";

function storedTheme(): Theme | null {
	try {
		const value = localStorage.getItem(THEME_STORAGE_KEY);
		return value === "light" || value === "dark" ? value : null;
	} catch {
		return null;
	}
}

export function resolveTheme(): Theme {
	return (
		storedTheme() ??
		(matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark")
	);
}

export function paintTheme(root: HTMLElement, theme: Theme): void {
	root.classList.toggle("light", theme === "light");
	root.dataset.theme = theme;
	root.querySelector('meta[name="theme-color"]')?.setAttribute(
		"content",
		THEME_COLORS[theme],
	);
}

export function chooseTheme(theme: Theme): void {
	paintTheme(document.documentElement, theme);
	try {
		localStorage.setItem(THEME_STORAGE_KEY, theme);
	} catch {
		// The choice still applies when storage is unavailable.
	}
}

export function followSystemTheme(): void {
	matchMedia("(prefers-color-scheme: light)").addEventListener(
		"change",
		() => {
			if (!storedTheme())
				paintTheme(document.documentElement, resolveTheme());
		},
	);
}
