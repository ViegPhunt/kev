export function validateCatalog(data) {
	if (
		!data ||
		typeof data !== "object" ||
		!Array.isArray(data.vulnerabilities) ||
		!data.dateReleased ||
		!data.catalogVersion
	)
		throw new Error("Invalid CISA KEV catalog structure");
	const seen = new Set();
	for (const item of data.vulnerabilities) {
		if (
			!/^CVE-\d{4}-\d{4,19}$/.test(item.cveID ?? "") ||
			seen.has(item.cveID)
		)
			throw new Error(`Invalid or duplicate CVE ID: ${item.cveID}`);
		seen.add(item.cveID);
	}
	if (data.count !== data.vulnerabilities.length)
		throw new Error("Catalog count mismatch");
	return data;
}
