const withAlpha = (name) => ({ opacityValue }) =>
	opacityValue === undefined
		? `var(${name})`
		: `color-mix(in srgb, var(${name}) calc(${opacityValue} * 100%), transparent)`;

/** @type {import('tailwindcss').Config} */
export default {
	content: ['./src/**/*.{astro,html,js,ts}'],
	theme: {
		extend: {
			fontFamily: {
				sans: ['Geist Variable', 'system-ui', 'sans-serif'],
				mono: ['JetBrains Mono Variable', 'monospace'],
			},
			spacing: { header: '80px', footer: '130px' },
			colors: {
				background: withAlpha('--color-background'),
				surface: withAlpha('--surface'),
				text: withAlpha('--color-text'),
				muted: withAlpha('--muted'),
				border: withAlpha('--color-border'),
				line: withAlpha('--line'),
				accent: withAlpha('--accent'),
				alert: withAlpha('--alert'),
				purple: withAlpha('--color-purple'),
				tag: withAlpha('--color-tag'),
			},
		},
	},
};
