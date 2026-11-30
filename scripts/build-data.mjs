import { readFile, mkdir, writeFile } from "node:fs/promises";
import { validateCatalog } from "./catalog.mjs";

const data = validateCatalog(
	JSON.parse(
		await readFile(
			new URL("../data/catalog.json", import.meta.url),
			"utf8",
		),
	),
);
const catalog = {
	catalogVersion: data.catalogVersion,
	dateReleased: data.dateReleased,
	count: data.count,
	vulnerabilities: data.vulnerabilities.map(
		({
			cveID,
			vendorProject,
			product,
			vulnerabilityName,
			dateAdded,
			shortDescription,
			requiredAction,
			dueDate,
			knownRansomwareCampaignUse,
			forensicTriage,
			notes,
			cwes,
		}) => ({
			cveID,
			vendorProject,
			product,
			vulnerabilityName,
			dateAdded,
			shortDescription,
			requiredAction,
			dueDate,
			knownRansomwareCampaignUse,
			forensicTriage,
			notes,
			cwes,
		}),
	),
};
await mkdir(new URL("../public/", import.meta.url), { recursive: true });
await writeFile(
	new URL("../public/catalog.json", import.meta.url),
	JSON.stringify(catalog),
);
console.log(
	`Prepared ${catalog.count} KEV records (${catalog.catalogVersion})`,
);
