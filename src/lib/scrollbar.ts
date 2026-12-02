import { ClickScrollPlugin, OverlayScrollbars } from "overlayscrollbars";

OverlayScrollbars.plugin(ClickScrollPlugin);
OverlayScrollbars(
	{ target: document.body, elements: { viewport: document.body } },
	{
		overflow: { x: "visible", y: "scroll" },
		scrollbars: {
			theme: "os-theme-site os-theme-page",
			autoHide: "never",
			clickScroll: matchMedia("(prefers-reduced-motion: reduce)").matches
				? "instant"
				: () => ({ clickScrollDistance: 0 }),
		},
	},
);
