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
const dataStatus = document.querySelector<HTMLElement>("#data-status")!;
const refreshed = document.querySelector<HTMLElement>("#refreshed")!;
let catalogPromise: Promise<Catalog> | null = null;
let activeSearch = 0;
const CVE_PATTERN = /^CVE-\d{4}-\d{4,19}$/;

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
	const box = element("section");
	box.append(
		element("h3", "mb-3 text-lg font-bold tracking-[-0.03em]", title),
		element("p", "m-0 whitespace-pre-wrap break-words", text || "Không có dữ liệu"),
	);
	return box;
}
function fact(label: string, value: string, tone = ""): HTMLElement {
	const box = element("div", "min-w-0 bg-surface p-5");
	box.append(
		element("span", "block text-xs tracking-[0.06em] text-muted", label),
		element("strong", `mt-1.5 block text-base leading-[1.3] ${tone}`, value || "Không rõ"),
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
			.then((catalog) => {
				refreshed.textContent = `Refreshed ${new Date().toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })}`;
				return catalog;
			})
			.catch((error) => {
				catalogPromise = null;
				throw error;
			});
	return catalogPromise;
}
function messagePanel(title: string, detail: string): HTMLElement {
	const box = element("div", "rounded-[0.7rem] border border-solid border-line bg-surface p-8");
	box.append(
		element("h2", "mb-2 text-xl font-bold", title),
		element("p", "m-0 text-muted", detail),
	);
	return box;
}
function showMessage(title: string, detail: string): void {
	result.replaceChildren(messagePanel(title, detail));
	result.hidden = false;
}
function extractRelated(entry: Entry): string[] {
	const ids = entry.shortDescription.match(/\bCVE-\d{4}-\d{4,19}\b/gi) ?? [];
	return [...new Set(ids.map((id) => id.toUpperCase()))].filter(
		(id) => id !== entry.cveID,
	);
}
function addRelation(related: Map<string, Set<string>>, from: string, to: string): void {
	if (!related.has(from)) related.set(from, new Set());
	related.get(from)!.add(to);
}
function render(entry: Entry, known: Set<string>, relations: Map<string, Set<string>>): HTMLElement {
	const record = element("article", "border-0 border-b border-solid border-line pb-12 last:border-b-0 last:pb-0");
	const head = element("div", "mb-8 flex flex-col items-start justify-between gap-4 min-[761px]:flex-row min-[761px]:gap-8");
	const titleGroup = element("div");
	titleGroup.append(
		element("p", "mb-2.5 flex items-center gap-2.5 text-xs font-bold tracking-[0.1em] text-accent lg:text-sm", "KEV RECORD / " + entry.cveID),
		element("h2", "m-0 max-w-[750px] text-2xl font-bold leading-[1.2] tracking-[-0.04em] [text-wrap:balance] lg:text-[2rem]", entry.vulnerabilityName),
	);
	const brand = element(
		"p",
		"mb-0 mt-3 text-muted",
		`${entry.vendorProject} / ${entry.product}`,
	);
	titleGroup.append(brand);
	head.append(titleGroup, element("span", "shrink-0 rounded-full border border-solid border-accent px-2.5 py-1.5 text-xs tracking-[0.04em] text-accent", "IN KEV CATALOG"));
	record.append(head);

	const facts = element("div", "grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-solid border-line bg-line min-[761px]:grid-cols-4");
	facts.append(
		fact("NGÀY ĐƯỢC THÊM", date(entry.dateAdded)),
		fact("HẠN XỬ LÝ", date(entry.dueDate)),
		fact(
			"RANSOMWARE",
			entry.knownRansomwareCampaignUse || "Không rõ",
			entry.knownRansomwareCampaignUse?.toLowerCase() === "known"
				? "text-alert"
				: "",
		),
		fact(
			"FORENSIC TRIAGE",
			entry.forensicTriage || "Không rõ",
			entry.forensicTriage?.toLowerCase() === "yes" ? "text-alert" : "",
		),
	);
	record.append(facts);

	const details = element("div", "mt-12 grid grid-cols-1 gap-8 min-[761px]:grid-cols-[minmax(0,1.5fr)_minmax(260px,0.85fr)] min-[761px]:gap-12");
	const primary = element("div", "space-y-10");
	primary.append(
		section("Mô tả", entry.shortDescription),
		section("Hành động cần thực hiện", entry.requiredAction),
	);
	const secondary = element("aside", "space-y-10 border-0 border-t border-solid border-line pt-8 text-[0.95rem] text-muted min-[761px]:border-l min-[761px]:border-t-0 min-[761px]:py-0 min-[761px]:pl-8");
	secondary.append(
		section("CWE", entry.cwes?.join(", ") || "Không có dữ liệu"),
	);
	if (entry.notes?.trim()) secondary.append(section("Ghi chú", entry.notes));
	details.append(primary, secondary);
	record.append(details);

	const related = [...(relations.get(entry.cveID) ?? [])];
	if (related.length) {
		const relatedBox = element("section", "mt-12 border-0 border-t border-solid border-line pt-8");
		relatedBox.append(
			element("p", "mb-2 flex items-center text-xs font-bold tracking-[0.1em] text-accent lg:text-sm", "CONNECTIONS"),
			element("h3", "m-0 text-xl font-bold tracking-[-0.03em]", "CVE liên quan qua mô tả"),
			element(
				"p",
				"mb-5 mt-1.5 text-muted",
				"Quan hệ được xác định khi một bản ghi KEV nhắc mã CVE khác trong mô tả. Đọc mô tả để xác định chiều và ngữ cảnh.",
			),
		);
		const list = element("div", "grid gap-2");
		for (const id of related) {
			const item = element("div", "flex flex-col items-start justify-between gap-1 rounded-[0.55rem] border border-solid border-line bg-surface px-5 py-4 min-[501px]:flex-row min-[501px]:items-center min-[501px]:gap-4");
			if (known.has(id)) {
				const link = element("a", "font-mono font-bold text-accent underline-offset-[0.2em]", id);
				link.href = `/?cve=${encodeURIComponent(id)}`;
				item.append(
					link,
					element("span", "text-left text-[0.8rem] text-muted min-[501px]:text-right", "Có trong KEV"),
				);
			} else
				item.append(
					element("span", "font-mono font-bold", id),
					element("span", "text-left text-[0.8rem] text-muted min-[501px]:text-right", "Không có bản ghi KEV"),
				);
			list.append(item);
		}
		relatedBox.append(list);
		record.append(relatedBox);
	}
	return record;
}
async function search(raw: string): Promise<void> {
	const searchId = ++activeSearch;
	const ids = [...new Set(raw.trim().toUpperCase().split(/[,\s]+/).filter(Boolean))];
	input.value = ids.join(", ");
	startingNote.hidden = true;
	if (!ids.length) {
		showMessage("Chưa nhập mã CVE", "Nhập một hoặc nhiều mã CVE để tra cứu.");
		return;
	}
	const invalid = ids.filter((id) => !CVE_PATTERN.test(id));
	if (invalid.length) {
		showMessage(
			"Mã CVE chưa hợp lệ",
			`${invalid.join(", ")} không đúng dạng CVE-YYYY-NNNN.`,
		);
		return;
	}
	showMessage("Đang tra cứu…", "Đang tải danh mục KEV.");
	try {
		const catalog = await loadCatalog();
		if (searchId !== activeSearch) return;
		dataStatus.textContent = `Dữ liệu phát hành: ${date(catalog.dateReleased)} - ${catalog.count.toLocaleString("vi-VN")} bản ghi`;
		const entries = new Map(catalog.vulnerabilities.map((entry) => [entry.cveID, entry]));
		const known = new Set(entries.keys());
		const relations = new Map<string, Set<string>>();
		for (const entry of catalog.vulnerabilities) {
			for (const id of extractRelated(entry)) {
				addRelation(relations, entry.cveID, id);
				addRelation(relations, id, entry.cveID);
			}
		}
		const matches = [...new Set([...ids, ...ids.flatMap((id) => [...(relations.get(id) ?? [])])])];
		result.replaceChildren(...matches.map((id) => {
			const entry = entries.get(id);
			return entry
				? render(entry, known, relations)
				: messagePanel(id, "Không có bản ghi trong danh mục KEV hiện tại. Điều này không có nghĩa CVE không tồn tại.");
		}));
		result.hidden = false;
	} catch (error) {
		if (searchId !== activeSearch) return;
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
window.addEventListener("popstate", () => {
	const id = new URLSearchParams(location.search).get("cve");
	if (id) void search(id);
	else {
		activeSearch++;
		result.hidden = true;
		startingNote.hidden = false;
		input.value = "";
	}
});

const initial = new URLSearchParams(location.search).get("cve");
if (initial) void search(initial);
