# HANDOFF — iPhone surveillance self-check (in-browser, fully local)

Read this top-to-bottom before writing code. It captures the goal, the locked
decisions, what is built and **verified on real data**, everything learned (including
non-obvious gotchas), and the remaining work in priority order.

---

## 1. What this project is

A **static website (GitHub Pages)** that lets a **non-technical, possibly frightened**
person check their iPhone for signs of **interpersonal / intimate-partner surveillance**.
It ports a Python forensic module to **in-browser JavaScript** so there is no install,
no CLI, no server.

The forensic logic is ported from `/Users/julieleroy/Desktop/iLEAPP_TM/scripts/artifacts/Surveillance.py`
(~1944 lines; master's thesis, University of Lausanne). **That file is an internal
porting reference only.**

### Hard constraints (non-negotiable)
- **100% local.** No network after page load. No cookies, no localStorage, no analytics.
  Enforced by a strict CSP in `index.html` (`connect-src 'none'`). All libs are vendored.
- **Open source**, MIT.
- Computes **SHA-256** of the input and of each examined file; produces a
  **law-enforcement-ready execution log**.
- **Memory-safe**: a sysdiagnose is ~243 MB but only ~300 KB is relevant — stream +
  pre-filter, never buffer the whole archive.
- **Easy i18n** (FR + EN shipped; more via JSON files).
- Results **more explained than the raw tool**: a **3-level indicator**
  (none / few / several) + a strong **"indication, not proof"** disclaimer + next steps.

### Decisions LOCKED with the user (do not relitigate)
1. **Never write the word "iLEAPP"** in the website, report, or logs. Refer to it
   generically ("forensic analysis of the diagnostic file"). See memory `no-ileapp-mention`.
2. **Findings are purely factual.** The ONLY interpretation allowed is the severity
   level. Do not editorialize in finding text (no "this is a strong sign", "someone could
   have…"). The disclaimer + next-steps are general guidance and are fine.
3. Result tone: **supportive but factual**, generic placeholders for help resources.
4. **Self-contained HTML report** (printable to PDF). ZIP bundle adds exec log +
   analyzed files + hash manifest.
5. **FR default + EN**, switchable in-memory (no persistence).
6. **Two inputs**: sysdiagnose `.tar.gz` (primary) and iOS **backup** — but **backup is
   scoped to readable plaintext files only** (Info.plist installed-apps + metadata;
   Status/Manifest plists). **No Manifest.db fileID resolution, no decryption.** The
   sysdiagnose path covers the deep artifacts.
7. **Lazy tracev3 / unified-log scan is DEFERRED to the end** (task 6). Do it last.
8. UI must be **sober, clean, not over-complicated**, warm **pastel-pink** light theme.

Full original plan: `/Users/julieleroy/.claude/plans/i-want-to-help-tidy-ullman.md`.
Memory dir: `/Users/julieleroy/.claude/projects/-Users-julieleroy-Desktop-TM-iOS-Surveillance-WebInterface/memory/`.

---

## 2. Test data (this machine)

- **Sysdiagnose** (243 MB, iOS 17.5.1, a heavily-monitored device — great positive case):
  `/Volumes/T7-013/data/iPhone 11/sysdiagnose_2026.05.16_19-02-56+0200_iPhone-OS_iPhone_21F90.tar.gz`
  - SHA-256 (verified == `shasum -a 256`): `f354adc22e777d2b50481b9ee3244481d482f39452b05121c40b870123324292`
- **Backup** (ENCRYPTED — `IsEncrypted=1`):
  `/Volumes/T7-013/data/iPhone 11/00008030-00160D411A69802E`
  - Info.plist is **plaintext XML** even though encrypted → installed apps + metadata readable.

This device legitimately contains **FamiSafe** (Wondershare parental-control, MDM-managed)
and **Life360**. Expected result on both inputs: **LEVEL: SEVERAL**.

---

## 3. How to run / verify (Node 20, no build step)

`package.json` has `"type": "module"`. Test harnesses live in `test/`:

```sh
node test/run-pipeline.mjs     "<sysdiagnose.tar.gz>"   # streaming, hash, kept files, peak RSS
node test/run-text-parsers.mjs "<sysdiagnose.tar.gz>"   # lockdownd + mobile_installation
node test/run-tcc.mjs          "<sysdiagnose.tar.gz>"   # sql.js + WAL merge + TCC
node test/run-bplist.mjs       "<sysdiagnose.tar.gz>"   # binary plist parser
node test/run-backup.mjs       "<backup folder>"        # backup reader
node test/run-analysis.mjs sysdiagnose "<sysdiagnose.tar.gz>"   # full analysis + 3-level
node test/run-analysis.mjs backup      "<backup folder>"
node tools/validate-app-list.mjs                        # validate the app list JSON
```

Serve the site (for browser testing — SEE §6, NOT yet browser-verified):
```sh
python3 -m http.server 8000   # then open http://localhost:8000
```

---

## 4. Architecture & directory map

```
index.html                     # shell, strict CSP, loads sql-wasm.js (classic) + app.js (module)
package.json                   # type:module
src/
  app.js                       # browser entry: tabs, lang switch, runs analysis, renders results
  pipeline/                    # GENERIC streaming primitives (no acquisition knowledge)
    hashing.js                 # pure-JS streaming SHA-256 + SHA-1 (Web Crypto can't stream)
    tar.js                     # streaming tar reader w/ keep/skip predicate (PAX + GNU longnames)
    gunzip.js                  # DecompressionStream('gzip') wrapper + streamToAsyncIterable
  sysdiagnose/                 # SYSDIAGNOSE-specific
    prefilter.js               # allow-list (which files to collect / scan-tracev3 / skip)
    extract.js                 # extractSysdiagnose(rawStream) -> {input{sha256,sha1,size}, files Map, stats}
    collect.js                 # analyzeSysdiagnoseAsync(extract) -> {findings, raw, sources}
  backup/                      # BACKUP-specific (readable files only)
    reader.js                  # readBackup(source) -> {encrypted, metadata, installedApps, provenance}
    collect.js                 # analyzeBackup(reader) -> {findings, ...}
  parsers/                     # SHARED low-level format parsers (no acquisition knowledge)
    util.js                    # decodeText, splitLines, strBetween, cocoa/unix/date->ISO
    bplist.js                  # binary plist (bplist00)
    xmlplist.js                # XML plist (hand-rolled, no DOM)
    plist.js                   # dispatch bplist vs xml
    sqlite.js                  # sql.js loader (browser global / node require) + queryAll/openDatabase
    apply-wal.js               # merge SQLite -wal into the db image BEFORE sql.js opens it
    tcc-sqlite.js              # TCC.db -> sensitive permission grants
    lockdownd-log.js           # pairing/backup host names, set-values, trust, AMB spawn
    mobile-installation.js     # installed-app inventory (events + broad bundle-id scan)
    ps.js                      # running third-party apps from ps.txt (by .app display name)
  analysis/                    # SHARED analysis
    reference-data.js          # SEV levels, SENSITIVE_TCC_SERVICES, LOCATION_AUTH_STATUS, payload labels
    app-list.js                # loads data/surveillance-apps.json (JSON import!), matchers
    findings.js                # FINDING_CATALOG (code -> severity+category), finding(), dedupeFindings()
    level.js                   # computeLevel(findings) -> {level, counts}
  i18n/
    index.js                   # t(), tFinding(), tLevel(), tCategory(), setLang(), onLangChange()
    fr.json, en.json           # all UI + level + category + finding strings (factual)
  ui/
    dom.js                     # el()/clear() DOM helpers
    results.js                 # renderResults(container, analysis, handlers)
    styles.css                 # pastel-pink light theme
data/
  surveillance-apps.json       # MAINTAINED stalkerware/parental/locator app list
  surveillance-apps.schema.json
tools/validate-app-list.mjs    # CI validation (no deps)
vendor/sql.js/                 # sql-wasm.js (browser <script>), sql-wasm.cjs (node), sql-wasm.wasm, LICENSE
test/                          # node harnesses (above)
```

**Structured-findings rule (central):** parsers/collectors emit
`{ code, severity, category, params, sourceFile }` — NEVER user-facing prose. The i18n
layer maps `(code, params)` → localized text. This gives clean i18n AND a raw-data view.

---

## 5. What is DONE and VERIFIED (tasks 1–5, 7)

All verified against the real sysdiagnose and/or backup above.

- **Streaming pipeline** — gunzip→untar→allow-list, single reader hashes raw chunks then
  feeds the decompressor with backpressure (NO `tee` — tee buffered the whole 243 MB).
  Verified: SHA-256 matches `shasum`, 20 files kept of 1420 entries, **peak RSS 146 MB**.
- **Text parsers** — lockdownd (caught paired "MacBook Air de Julie" + LastBackupComputerName),
  mobile_installation, ps.txt (caught running "FamiSafe Kids", "Life360").
- **bplist** — parsed MDM.plist (FamiSafe server), MDMAppManagement (managed apps), stubs.
- **TCC + WAL merge** — `apply-wal.js` is ESSENTIAL: the recent grants live in the 1.2 MB
  `-wal`, not the 77 KB main DB. Caught Life360→Motion, FamiSafe→Mic/Motion/Photos.
- **Backup reader** — encrypted detection, Info.plist installed apps + device/backup
  metadata (works on the encrypted sample).
- **App list** — `data/surveillance-apps.json` (restructured, maintainable) + schema +
  validator + matcher (by bundleId AND display name; MDM vendor markers).
- **Analysis + 3-level** — both inputs → **SEVERAL**. Sysdiagnose: 16 findings incl. apps
  confirmed across 4 sources (mdm_managed/installed/running/tcc). Backup: 2 findings from
  Info.plist alone.
- **i18n** — FR/EN, factual finding text with `{param}` substitution. Verified both langs.

---

## 6. UI + REPORTS — DONE and browser-verified (tasks 8 & 9)

The UI and the report layer have now been **run and verified in a real browser** (Chrome
149). Two CSP bugs were found and fixed during that verification — see the new gotchas in
§8. The flow (level banner, factual findings by category, disclaimer, next steps,
provenance, raw-data, FR/EN switch, the "how to get this file" guide, and the HTML report)
all render correctly; sql.js/TCC runs under the strict CSP; the HTML report, execution
log, and ZIP bundle all generate on the real sysdiagnose with correct per-file SHA-256 and
no forbidden module name. Deploy infra (GitHub Pages workflow + CI guards) is in place.

Remaining real work: **task 6 (lazy tracev3) only** — deferred (see §7.D). Optional polish:
drag-and-drop for the backup tab; deeper a11y.

### Historical note — what §6 used to warn about (now resolved)

The UI was written but un-run; the risks below were exactly the two that bit, and are fixed:

**Must do first:** serve and open in a browser; run a sysdiagnose through it and confirm:
- the level banner, factual findings grouped by category, disclaimer, next-steps,
  provenance (`details`), and raw-data (`details`) all render;
- the FR/EN switch re-renders;
- the backup-folder tab (`<input webkitdirectory>`) works.

**Known browser risks to check (untested):**
- **JSON module imports** (`import x from './…json' with { type: 'json' }`) are used in
  `i18n/index.js` and `analysis/app-list.js`. Needs Chrome ≥123 / Safari ≥17.4. If a
  target browser is older, convert those `.json` to `.js` (`export default {…}`) — keep
  the `.json` as the editable source + a tiny build step, OR just ship `.js`.
- **sql.js**: `index.html` loads `vendor/sql.js/sql-wasm.js` as a classic `<script>` so it
  sets `globalThis.initSqlJs`. `src/parsers/sqlite.js` uses that global in the browser and
  `createRequire(...sql-wasm.cjs)` in Node. WASM compile needs `'wasm-unsafe-eval'` — it is
  already in the CSP. Confirm TCC parsing works in-browser (first real sql.js browser run).
- **CSP**: if you add anything, remember `connect-src 'none'` blocks ALL fetch/XHR. Load
  data via JS/JSON imports or `<script>`, never `fetch()`.

---

## 7. REMAINING TASKS (priority order)

### A. Finish task 8 — Results UI (browser-verify + polish)
- Browser-test the whole flow (above). Fix whatever breaks.
- Add a small **onboarding / "how to get this file"** entry point (can be a link/modal;
  full guide is task 10). The `ui.guideLink` string already exists.
- Optional: drag-and-drop for the backup tab (currently only the sysdiagnose dropzone has
  drag handlers; backup uses the folder picker).
- Accessibility pass (focus states, `aria` on tabs, color contrast of sev dots).

### B. Task 9 — Reports: self-contained HTML report + execution log + ZIP bundle
- **Execution log** (`src/report/exec-log.js`): text + JSON for law enforcement. Include:
  tool name + version + (later) source commit; UTC run time; input filename/size/**SHA-256**
  (+ SHA-1); the allow-list applied; every examined file with its **SHA-256** and parse
  outcome; each finding (code + params + sourceFile); explicit "processing was 100% local,
  original bytes unmodified" statements. NO "iLEAPP".
  - Note: the sysdiagnose `extract.files` Map already has per-file `sha256`. The backup
    reader exposes `provenance.metaFiles` (per-file SHA-256 of Status/Manifest/Info plists).
- **Self-contained HTML report** (`src/report/html-report.js`): one HTML file, all CSS +
  data inlined, localized (pass current lang), containing the level, findings + factual
  explanations, disclaimer, next steps, and a provenance block. User prints to PDF.
  - Reuse the i18n strings (`tFinding`, `tLevel`, etc.) so report == screen.
- **ZIP bundle** (`src/report/bundle-zip.js`): vendor **fflate** (download to `vendor/`,
  like sql.js). Always include `report.html`, `execution-log.txt`, `findings.json`, the
  small **analyzed files** (sysdiagnose `extract.files` bytes; backup metadata plists), and
  `hash-manifest.txt`. Optional checkbox to include the ORIGINAL archive (re-stream from the
  on-disk `File`, do NOT buffer) — default OFF on mobile with a size warning.
- Wire the buttons: `results.js` already calls `handlers.onReport` / `handlers.onBundle`;
  implement them in `app.js`. (`resultHandlers()` currently only does `onReset`.)

### C. Task 10 — Onboarding + sharing + deploy
- **Sysdiagnose generation guide** page/section (localized, illustrated): trigger combo
  (Vol-Up + Vol-Down + Side ~1s), wait ~10 min, then **Settings → Privacy & Security →
  Analytics & Improvements → Analytics Data → sysdiagnose_… → Share → Save to Files →**
  open the site in Safari → **Browse** → pick it. THIS on-device path (no Mac) is the
  linchpin — verify it on a real iPhone.
- Secondary: AirDrop-to-Mac; an iOS Shortcut that just OPENS the site URL; a QR code.
- Backup guide (Finder/iTunes/iMazing) — short.
- GitHub Pages deploy: it's all static; just push. Add a GitHub Action that runs
  `tools/validate-app-list.mjs` and (ideally) a no-network assertion test.

### D. Task 6 — Lazy tracev3 / unified-log scan (DEFERRED, do LAST)
- Feasibility ALREADY CONFIRMED: the backup/companion launchd messages have no format
  string → stored as **literal UTF-8** in the tracev3. Raw `grep` found `BackupAgent2` (6×),
  `mobilebackup2` (6×), `CUBonjourDevice` in a 9.9 MB Persist file. Some live inside LZ4
  `bv41` blocks (180 in one file).
- Plan: `src/parsers/lz4.js` (LZ4 block decoder) + `src/parsers/tracev3-lazy.js`: walk
  tracev3 chunks, LZ4-decompress `0x600D`/`bv41` chunks, string-scan for ~6 known prefixes
  (`Successfully spawned BackupAgent2[`, `exited due to exit(`+`mobilebackup2`,
  `Bonjour unauth peer found/lost`, `CLink: Found/Lost CUBonjourDevice`), slice out
  pid/duration/computer/transport. Timestamps best-effort + labeled "approximate".
- The pipeline ALREADY routes tracev3 to `onTracev3({name, bytes})` one file at a time and
  frees the bytes after — wire the scanner there (see `sysdiagnose/extract.js`). Add finding
  codes `unified_log_backup_event` / `unified_log_companion` (already in FINDING_CATALOG)
  and FR/EN strings (NOT yet in fr.json/en.json — add them).
- Reference logic: `Surveillance.py` `_query_backup_events`, `_parse_companion_message`,
  `_str_between`, `_BACKUP_*_PREFIX` (~lines 1375–1764).

---

## 8. Key learnings & gotchas (don't rediscover these)

- **CSP `connect-src 'none'` blocks BOTH JSON-module imports AND sql.js's WASM fetch.**
  This was the §6 unknown, and the original assumption ("JSON imports are governed by
  `script-src`, allowed") was WRONG in Chromium. Two fixes, both keeping `connect-src
  'none'` intact (it's a locked privacy decision — do NOT relax it):
  1. `tools/build-data.mjs` turns the editable JSON (i18n + app list) into committed
     `.js` modules (`export default …`) that the app imports instead. `npm run build:data`.
  2. The same build base64-inlines `vendor/sql.js/sql-wasm.wasm` into a `.js` module;
     `src/parsers/sqlite.js` feeds those bytes to sql.js via Emscripten's `wasmBinary`
     option, so SQLite never fetches. (Node still reads the `.wasm` from disk.)
  Symptom if you regress: a blank page (i18n empty) or "both async and sync fetching of
  the wasm failed". Note sql.js memoizes `initSqlJsPromise` globally — the FIRST call's
  config wins, so a failed probe poisons later calls until reload.
- **After editing any i18n JSON or the app list, re-run `npm run build:data`** or the UI
  shows literal keys like `report.localNote`. CI enforces this (generated files must be
  in sync) via `.github/workflows/deploy.yml`.
- **`[hidden]` loses to component `display`.** `.dropzone{display:flex}` overrode the UA
  `[hidden]` rule, so both dropzones showed. Fixed with a global `[hidden]{display:none
  !important}` in styles.css.
- **fflate `mtime`** must be 1980–2099; `0` (1970) throws. We pass a fixed in-range date.

- **Don't `tee()` the file stream.** The fast hash branch races ahead and tee buffers the
  whole archive (peaked 369 MB). One reader hashes each raw chunk then `await writer.write()`
  into `DecompressionStream` — backpressure throttles to the parser's pace (peak 146 MB).
- **SQLite WAL is mandatory.** TCC.db's recent grants are in the `-wal`, not the main file.
  `apply-wal.js` replays committed frames (matching WAL header salts, last-write-wins, db
  size from the final commit) into the page image before sql.js opens it. The prefilter
  keeps `TCC.db`, `TCC.db-wal`, `TCC.db-shm`.
- **sql.js is UMD**, and under `"type":"module"` Node parses `sql-wasm.js` as ESM so its
  `module.exports` branch never runs (`initSqlJs` undefined). Fix: Node `require`s a `.cjs`
  copy; browser loads it as a classic `<script>` → `globalThis.initSqlJs`. Both already set up.
- **CSP blocks `fetch`.** Load JSON via `import … with { type: 'json' }` (governed by
  `script-src`, allowed), never `fetch()`.
- **ps.txt > mobile_installation.log** for current apps: it shows RUNNING third-party apps
  by readable `.app` name (and plugins), catching apps even if the install log rotated.
  Note ps.txt also lists relocated system apps under `/var/containers/Bundle/Application` —
  rely on the app-list match to filter (only known apps flag).
- **Encrypted backups**: `Manifest.db` + file contents are ciphertext, but `Info.plist` is
  plaintext XML and lists installed apps (`Applications` dict keys + `Installed Applications`)
  + device/backup metadata. That's the entire in-scope backup value.
- **Apple plists are mixed**: MCState plists + Manifest/Status (backup) are BINARY; backup
  Info.plist is XML. Use `parsers/plist.js` which dispatches.
- **tar**: Apple's archive uses PAX (`x` typeflag, `path=` record) and sometimes GNU `L`
  long names — `tar.js` handles both. `*` in the allow-list means `.*` (matches `/`), like
  iLEAPP's fnmatch.

---

## 9. Task tracker (harness TaskList)

Done: 1 (scaffold), 2 (pipeline), 3 (text parsers), 4 (bplist+TCC), 5 (backup, readable
scope), 7 (analysis layer), 8 (UI — browser-verified), 9 (reports — HTML report + exec log
+ ZIP bundle, verified on real data), 10 (onboarding guide + GitHub Pages deploy workflow +
CI guards). Pending: **6 (lazy tracev3) — the only remaining feature, DEFERRED.**

The site is deployable now (static + `.github/workflows/deploy.yml`). The next agent's job
is task 6 only (see §7.D), plus optional polish (backup drag-drop, deeper a11y). New test
harness: `node test/run-report.mjs <sysdiagnose|backup> <path>`. Always `npm run check`
before committing.
