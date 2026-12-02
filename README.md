# KEV Lookup

Independent, static CVE lookup site for `kev.viegphunt.me`. It uses the CISA KEV JSON feed and does not depend on the `kev-data` repository at runtime.

## Local development

Requires Node.js 22 or newer.

```sh
npm install
npm run dev
npm run format
```

`data/catalog.json` is the last known good snapshot. `npm run build` validates and compacts it into `public/catalog.json` before Astro builds the site. To refresh manually, run `npm run update-data`; this fetches the CISA feed and replaces the snapshot only after validation.

## Site structure

The shared site chrome follows the folder structure of `viegphunt.me`:

- `src/components/layout/`: header, footer, and theme toggle.
- `src/icons/social/`: footer icons.
- `src/lib/`: theme, scrollbar, and wordmark behavior.
- `src/styles/globals.css`: shared colors and site chrome; `site.css`: KEV page styles.
- `src/pages/index.astro`: the single page and its document shell. No separate base layout is needed.

The two repositories build independently. When the main site's shared styles or components change, copy the corresponding updates here and adapt links to the subdomain.

## Deployment

The GitHub Actions workflow runs on pushes to `main`, hourly, or by manual dispatch. It refreshes the snapshot, builds, and deploys to GitHub Pages. Set the repository's Pages source to **GitHub Actions** and its custom domain to `kev.viegphunt.me`. At your DNS provider, create `CNAME kev → viegphunt.github.io`.

The workflow retains the existing snapshot if a scheduled download fails and reports the failure. The deployed page displays the catalog release date. If the feed changes, the workflow commits the new snapshot to this repository.

## Data and scope

The lookup accepts an exact CVE ID. Related CVEs are IDs explicitly mentioned in that entry's `shortDescription`; this is not a claim that they belong to the same campaign. When a related ID is also in KEV, selecting it opens its record. Data is published under CC0 1.0. The UI intentionally omits a source credit, while the repository documents the data provenance and license. No CISA or DHS marks are used.
