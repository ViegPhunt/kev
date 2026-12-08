export function formatDate(value: string): string {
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

export function formatCatalogStatus({ dateReleased, count }: { dateReleased: string; count: number }): string {
	return `Released ${formatDate(dateReleased)} - ${count.toLocaleString("en-GB")} records`;
}
