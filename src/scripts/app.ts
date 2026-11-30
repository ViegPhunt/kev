type Entry = {
	cveID: string;
	vendorProject: string;
	product: string;
	vulnerabilityName: string;
	dateAdded: string;
	shortDescription: string;
	requiredAction: string;
	dueDate: string;
	knownRansomwareCampaignUse?: string;
	forensicTriage?: string;
	notes?: string;
	cwes?: string[];
};
type Catalog = {
	catalogVersion: string;
	dateReleased: string;
	count: number;
	vulnerabilities: Entry[];
};
const form = document.querySelector<HTMLFormElement>("#search-form")!;
const input = document.querySelector<HTMLInputElement>("#cve-input")!;
const result = document.querySelector<HTMLElement>("#result")!;
const startingNote = document.querySelector<HTMLElement>("#starting-note")!;
const status = document.querySelector<HTMLElement>("#data-status")!;
const themeToggle = document.querySelector<HTMLButtonElement>("#theme-toggle")!;
let catalogPromise: Promise<Catalog> | null = null;

function element<K extends keyof HTMLElementTagNameMap>(
	tag: K,
	className = "",
	content = "",
): HTMLElementTagNameMap[K] {
	const node = document.createElement(tag);
	node.className = className;
	node.textContent = content;
	return node;
}
function section(title: string, text: string): HTMLElement {
	const box = element("section", "detail-block");
	box.append(
		element("h3", "", title),
		element("p", "", text || "Không có dữ liệu"),
	);
	return box;
}
function fact(label: string, value: string, tone = ""): HTMLElement {
	const box = element("div", `fact ${tone}`);
	box.append(
		element("span", "fact-label", label),
		element("strong", "fact-value", value || "Không rõ"),
	);
	return box;
}
function date(value: string): string {
	if (!value) return "Không rõ";
	const parsed = new Date(`${value.slice(0, 10)}T00:00:00Z`);
	return Number.isNaN(parsed.getTime())
		? value
		: new Intl.DateTimeFormat("vi-VN", {
				day: "2-digit",
				month: "2-digit",
				year: "numeric",
				timeZone: "UTC",
			}).format(parsed);
}
function loadCatalog(): Promise<Catalog> {
	if (!catalogPromise)
		catalogPromise = fetch("/catalog.json")
			.then((response) => {
				if (!response.ok)
					throw new Error(
						"Không thể tải dữ liệu KEV. Vui lòng thử lại sau.",
					);
				return response.json() as Promise<Catalog>;
			})
			.catch((error) => {
				catalogPromise = null;
				throw error;
			});
	return catalogPromise;
}
function showMessage(title: string, detail: string): void {
	result.replaceChildren();
	const box = element("div", "message-panel");
	box.append(element("h2", "", title), element("p", "", detail));
	result.append(box);
	result.hidden = false;
}
function extractRelated(entry: Entry): string[] {
	const ids = entry.shortDescription.match(/\bCVE-\d{4}-\d{4,19}\b/gi) ?? [];
	return [...new Set(ids.map((id) => id.toUpperCase()))].filter(
		(id) => id !== entry.cveID,
	);
}
function render(entry: Entry, catalog: Catalog): void {
	result.replaceChildren();
	const head = element("div", "result-head");
	const titleGroup = element("div");
	titleGroup.append(
		element("p", "eyebrow", "KEV RECORD / " + entry.cveID),
		element("h2", "result-title", entry.vulnerabilityName),
	);
	const brand = element(
		"p",
		"product-line",
		`${entry.vendorProject} / ${entry.product}`,
	);
	titleGroup.append(brand);
	head.append(titleGroup, element("span", "record-pill", "IN KEV CATALOG"));
	result.append(head);

	const facts = element("div", "facts");
	facts.append(
		fact("NGÀY ĐƯỢC THÊM", date(entry.dateAdded)),
		fact("HẠN XỬ LÝ", date(entry.dueDate)),
		fact(
			"RANSOMWARE",
			entry.knownRansomwareCampaignUse || "Không rõ",
			entry.knownRansomwareCampaignUse?.toLowerCase() === "known"
				? "fact-alert"
				: "",
		),
		fact(
			"FORENSIC TRIAGE",
			entry.forensicTriage || "Không rõ",
			entry.forensicTriage?.toLowerCase() === "yes" ? "fact-alert" : "",
		),
	);
	result.append(facts);

	const details = element("div", "details");
	const primary = element("div", "primary-details");
	primary.append(
		section("Mô tả", entry.shortDescription),
		section("Hành động cần thực hiện", entry.requiredAction),
	);
	const secondary = element("aside", "secondary-details");
	secondary.append(
		section("CWE", entry.cwes?.join(", ") || "Không có dữ liệu"),
	);
	if (entry.notes?.trim()) secondary.append(section("Ghi chú", entry.notes));
	details.append(primary, secondary);
	result.append(details);

	const related = extractRelated(entry);
	if (related.length) {
		const relatedBox = element("section", "related");
		relatedBox.append(
			element("p", "eyebrow", "CONNECTIONS"),
			element("h3", "", "CVE được nhắc trong mô tả"),
			element(
				"p",
				"related-explain",
				"Các mã dưới đây xuất hiện trong mô tả của bản ghi này. Quan hệ cụ thể cần được đọc trong ngữ cảnh mô tả.",
			),
		);
		const list = element("div", "related-list");
		const known = new Set(
			catalog.vulnerabilities.map((item) => item.cveID),
		);
		for (const id of related) {
			const item = element("div", "related-item");
			if (known.has(id)) {
				const link = element("a", "related-link", id);
				link.href = `/?cve=${encodeURIComponent(id)}`;
				item.append(
					link,
					element("span", "related-status", "Có trong KEV"),
				);
			} else
				item.append(
					element("span", "related-id", id),
					element("span", "related-status", "Không có bản ghi KEV"),
				);
			list.append(item);
		}
		relatedBox.append(list);
		result.append(relatedBox);
	}
	result.hidden = false;
}
async function search(raw: string): Promise<void> {
	const id = raw.trim().toUpperCase();
	input.value = id;
	startingNote.hidden = true;
	if (!/^CVE-\d{4}-\d{4,19}$/.test(id)) {
		showMessage(
			"Mã CVE chưa hợp lệ",
			"Nhập mã theo dạng CVE-YYYY-NNNN, ví dụ CVE-2026-46300.",
		);
		return;
	}
	showMessage("Đang tra cứu…", "Đang tải danh mục KEV.");
	try {
		const catalog = await loadCatalog();
		status.textContent = `Dữ liệu phát hành: ${date(catalog.dateReleased)} · ${catalog.count.toLocaleString("vi-VN")} bản ghi`;
		const entry = catalog.vulnerabilities.find((item) => item.cveID === id);
		if (entry) render(entry, catalog);
		else
			showMessage(
				"Không có trong danh mục KEV hiện tại",
				`${id} không có bản ghi trong bộ dữ liệu đang sử dụng. Điều này không có nghĩa CVE không tồn tại.`,
			);
	} catch (error) {
		showMessage(
			"Không thể tra cứu",
			error instanceof Error ? error.message : "Vui lòng thử lại sau.",
		);
	}
}
form.addEventListener("submit", (event) => {
	event.preventDefault();
	const id = input.value.trim().toUpperCase();
	history.pushState({}, "", id ? `/?cve=${encodeURIComponent(id)}` : "/");
	void search(id);
});
document
	.querySelector<HTMLButtonElement>("#example-link")!
	.addEventListener("click", () => {
		input.value = "CVE-2026-46300";
		form.requestSubmit();
	});
window.addEventListener("popstate", () => {
	const id = new URLSearchParams(location.search).get("cve");
	if (id) void search(id);
	else {
		result.hidden = true;
		startingNote.hidden = false;
		input.value = "";
	}
});

function setTheme(theme: "light" | "dark"): void {
	document.documentElement.dataset.theme = theme;
	themeToggle.textContent = theme === "dark" ? "☼" : "☾";
	themeToggle.setAttribute(
		"aria-label",
		theme === "dark"
			? "Chuyển sang giao diện sáng"
			: "Chuyển sang giao diện tối",
	);
	try {
		localStorage.setItem("viegphunt-kev-theme", theme);
	} catch {
		/* storage unavailable */
	}
}
let saved: string | null = null;
try {
	saved = localStorage.getItem("viegphunt-kev-theme");
} catch {
	/* storage unavailable */
}
setTheme(
	saved === "light" || saved === "dark"
		? saved
		: matchMedia("(prefers-color-scheme: light)").matches
			? "light"
			: "dark",
);
themeToggle.addEventListener("click", () =>
	setTheme(
		document.documentElement.dataset.theme === "dark" ? "light" : "dark",
	),
);
const initial = new URLSearchParams(location.search).get("cve");
if (initial) void search(initial);
