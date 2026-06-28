# iPhone surveillance self-check (in-browser, fully local)

A static website that lets a non-technical person check their iPhone for signs of
**interpersonal / intimate-partner surveillance**, by analysing an iOS **sysdiagnose**
(or, later, a local backup) — **entirely in the browser**. No data ever leaves the
device: there is no server, no network call after the page loads, no cookies, no
analytics. The page is served from static hosting (GitHub Pages) only to deliver the
code; the analysis runs on your machine.

## What it does

1. You generate a `sysdiagnose` on the iPhone and save it to Files (guide in-app).
2. You drop the `sysdiagnose_….tar.gz` onto the page.
3. The browser **streams** the archive, **pre-filters** it (a 243 MB archive contains
   only ~300 KB of relevant files), computes a **SHA-256** of the input and of each
   examined file, parses the relevant artifacts, and shows a plain-language result with
   a 3-level indicator and a clear "this is an indication, not a proof" disclaimer.
4. You can download a self-contained HTML report and a ZIP bundle (report + execution
   log with hashes, suitable for law enforcement + the analysed files).

## Status

Usable end-to-end and deployable. Implemented and verified (in Node and in a real
browser):

- **Streaming pipeline** (`src/pipeline/`): single-pass gunzip → untar → allow-list
  pre-filter, with streaming SHA-256/SHA-1 of the original bytes. Verified on a real
  243 MB sysdiagnose: hash matches `shasum -a 256`, peak memory ~146 MB (the full
  archive is never buffered).
- **Artifact parsers + 3-level result**: remote-management profiles, monitoring apps
  across sources, sensitive permissions (TCC.db + WAL via vendored SQLite/WASM),
  pairing/backup history. FR/EN, factual finding text.
- **Results UI** (`src/ui/`, `src/app.js`): sober pastel-pink theme, findings grouped
  by category, supportive disclaimer + next steps, provenance, raw-data view, an
  in-app "how to get this file" guide.
- **Reports** (`src/report/`): a self-contained localized HTML report (print to PDF),
  a technical execution log with per-file SHA-256, and a ZIP bundle (report +
  execution log + findings.json + hash manifest + the examined files).

Deferred: a lazy unified-log (tracev3) scan for backup/companion events.

### Build step

Two data sources are imported as plain `.js` modules rather than fetched, because the
strict CSP (`connect-src 'none'`) blocks every network request — including the
JSON-module and WebAssembly fetches the browser would otherwise make. A tiny build
turns the editable JSON and the vendored SQLite WASM into committed `.js` modules:

```sh
npm run build:data   # regenerate after editing any i18n JSON or the app list
npm run check        # build + validate the app list + assert no-network
```

The generated files (`src/i18n/*.data.js`, `src/analysis/surveillance-apps.data.js`,
`vendor/sql.js/sql-wasm.wasm.base64.js`) are committed so the site needs no build to
serve.

## Design principles

- **Local-only & auditable.** A strict CSP (`connect-src 'none'`) blocks network
  access; all libraries are vendored, never loaded from a CDN.
- **Structured findings.** Parsers emit `{ code, severity, params, sourceFile }`, never
  prose — so internationalisation (FR/EN at launch) and a raw-data view come for free.
- **Memory-safe by streaming.** Nothing relies on loading the whole archive.

## Development

```sh
# Run the streaming pipeline against a real archive (Node 18+):
node test/run-pipeline.mjs "/path/to/sysdiagnose_….tar.gz"

# Serve the site locally (any static server), e.g.:
python3 -m http.server 8000   # then open http://localhost:8000
```

The forensic logic is ported from a Python research module (`Surveillance.py`, master's
thesis, University of Lausanne); that module is an internal reference only.

## Deployment

The site is fully static. A GitHub Actions workflow
(`.github/workflows/deploy.yml`) validates the app list, runs the no-network guard,
checks the generated files are up to date, and deploys to GitHub Pages on every push
to `main`. To enable it: in the repository settings, set **Pages → Build and
deployment → Source** to **GitHub Actions**. A `.nojekyll` file keeps Pages from
touching any path. No secrets or build environment are required.

## License

MIT.
