import { readFile, writeFile } from "node:fs/promises";
import { validateCatalog } from "./catalog.mjs";

const feed =
	"https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const target = new URL("../data/catalog.json", import.meta.url);
const response = await fetch(feed, {
	headers: { "User-Agent": "ViegPhunt-KEV-Lookup/1.0" },
	signal: AbortSignal.timeout(45000),
});
if (!response.ok) throw new Error(`CISA feed returned HTTP ${response.status}`);
const next = validateCatalog(await response.json());
let previous;
try {
	previous = validateCatalog(JSON.parse(await readFile(target, "utf8")));
} catch {
	/* first download */
}
if (previous && new Date(next.dateReleased) < new Date(previous.dateReleased))
	throw new Error("Feed is older than the current snapshot");
if (
	previous &&
	previous.catalogVersion === next.catalogVersion &&
	JSON.stringify(previous) === JSON.stringify(next)
)
	console.log("Catalog unchanged");
else {
	await writeFile(target, `${JSON.stringify(next, null, "\t")}\n`);
	console.log(
		`Updated catalog to ${next.catalogVersion} (${next.count} records)`,
	);
}
