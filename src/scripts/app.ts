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
		element("p", "m-0 whitespace-pre-wrap break-words", text || "No data available"),
	);
	return box;
}
function renderNotes(text: string): HTMLDetailsElement {
	const notes = element("details");
	const summary = element("summary", "notes-summary cursor-pointer text-lg font-bold tracking-[-0.03em]");
	summary.append(element("span", "notes-icon"), document.createTextNode("Additional Notes"));
	const content = element("div", "mt-3 space-y-2 whitespace-pre-wrap break-words");
	notes.append(
		summary,
		content,
	);
	let offset = 0;
	for (const match of text.matchAll(/https?:\/\/[^\s<>"']+/gi)) {
		const url = match[0].replace(/[;,]+$/, "");
		let href: URL;
		try {
			href = new URL(url);
		} catch {
			continue;
		}
		if (href.protocol !== "http:" && href.protocol !== "https:") continue;
		const prefix = text.slice(offset, match.index).replace(/^\s*;+|;+\s*$/g, "").trim();
		if (prefix) content.append(element("p", "m-0", prefix));
		const link = element("a", "block break-all text-accent underline underline-offset-[0.2em]", url);
		link.href = href.href;
		content.append(link);
		offset = match.index + match[0].length;
	}
	const remaining = text.slice(offset).replace(/^\s*;+/, "").trim();
	if (remaining) content.append(element("p", "m-0", remaining));
	return notes;
}
function fact(label: string, value: string, tone = ""): HTMLElement {
	const box = element("div", "min-w-0 bg-surface p-5");
	box.append(
		element("span", "block text-xs tracking-[0.06em] text-muted", label),
		element("strong", `mt-1.5 block text-base leading-[1.3] ${tone}`, value || "Unknown"),
	);
	return box;
}
function date(value: string): string {
	if (!value) return "Unknown";
	const parsed = new Date(`${value.slice(0, 10)}T00:00:00Z`);
	return Number.isNaN(parsed.getTime())
		? value
		: new Intl.DateTimeFormat("en-GB", {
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
						"Could not load the KEV catalog. Please try again later.",
					);
				return response.json() as Promise<Catalog>;
			})
			.then((catalog) => {
				refreshed.textContent = `Refreshed ${new Date().toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })}`;
				dataStatus.textContent = `Released ${date(catalog.dateReleased)} - ${catalog.count.toLocaleString("en-GB")} records`;
				return catalog;
			})
			.catch((error) => {
				catalogPromise = null;
				refreshed.textContent = "Refresh failed";
				dataStatus.textContent = "Could not load the KEV catalog";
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
function render(entry: Entry): HTMLElement {
	const record = element("article", "border-0 border-b border-solid border-line pb-12 last:border-b-0 last:pb-0");
	const titleGroup = element("div", "mb-8");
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
	record.append(titleGroup);

	const facts = element("div", "grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-solid border-line bg-line min-[761px]:grid-cols-4");
	facts.append(
		fact("DATE ADDED", date(entry.dateAdded)),
		fact("DUE DATE", date(entry.dueDate)),
		fact(
			"RANSOMWARE",
			entry.knownRansomwareCampaignUse || "Unknown",
			entry.knownRansomwareCampaignUse?.toLowerCase() === "known"
				? "text-alert"
				: "",
		),
		fact(
			"FORENSIC TRIAGE",
			entry.forensicTriage || "Unknown",
			entry.forensicTriage?.toLowerCase() === "yes" ? "text-alert" : "",
		),
	);
	record.append(facts);

	const details = element("div", "mt-12 space-y-10");
	details.append(
		section("CWE", entry.cwes?.join(", ") || "No data available"),
		section("Description", entry.shortDescription),
		section("Required action", entry.requiredAction),
	);
	if (entry.notes?.trim()) details.append(renderNotes(entry.notes));
	record.append(details);
	return record;
}
async function search(raw: string): Promise<void> {
	const ids = [...new Set(raw.trim().toUpperCase().split(/[,\s]+/).filter(Boolean))];
	if (!ids.length) return;
	const searchId = ++activeSearch;
	input.value = ids.join(", ");
	startingNote.hidden = true;
	const invalid = ids.filter((id) => !CVE_PATTERN.test(id));
	if (invalid.length) {
		showMessage(
			"Invalid CVE ID",
			`${invalid.join(", ")} must use the CVE-YYYY-NNNN format.`,
		);
		return;
	}
	showMessage("Searching…", "Loading the KEV catalog.");
	try {
		const catalog = await loadCatalog();
		if (searchId !== activeSearch) return;
		const entries = new Map(catalog.vulnerabilities.map((entry) => [entry.cveID, entry]));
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
				? render(entry)
				: messagePanel(id, "The current KEV catalog has no record for this CVE.");
		}));
		result.hidden = false;
	} catch (error) {
		if (searchId !== activeSearch) return;
		showMessage(
			"Search failed",
			error instanceof Error ? error.message : "Please try again later.",
		);
	}
}
form.addEventListener("submit", (event) => {
	event.preventDefault();
	const id = input.value.trim().toUpperCase();
	if (!/[^,\s]/.test(id)) return;
	history.pushState({}, "", `/?cve=${encodeURIComponent(id)}`);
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
void loadCatalog().catch(() => {});
if (initial) void search(initial);
