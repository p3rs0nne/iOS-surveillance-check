// Parser for ps.txt (sysdiagnose) — the process list at capture time.
//
// ps.txt is a better "what's actually on this phone" source than the installation
// log for our purpose: it shows the processes RUNNING at capture, with the full
// executable path, which exposes third-party apps by their human-readable bundle
// name (e.g. ".../FamiSafe Kids.app/FamiSafe Kids", ".../Life360.app/Life360") and
// their plugins (".../ParentControlLocationPush_Kid.appex/..."). A running
// monitoring app is a stronger signal than a mere install record.
//
// We extract, per third-party app bundle, the app display name and the running
// executables/plugins seen. Apple-signed system apps live under /System and are
// skipped; user apps live under /var/containers/Bundle/Application/<UUID>/Name.app.
// Returns normalised data only (the app-list match happens in the analysis layer).

import { splitLines } from './util.js';

const APP_RE = /\/(?:private\/)?var\/containers\/Bundle\/Application\/[0-9A-Fa-f-]+\/([^/]+?)\.app\/(.*)$/;

export function parsePs(bytes, sourceFile) {
  const lines = splitLines(bytes);
  // appName -> { appName, executables:Set, hasPlugins:bool }
  const apps = new Map();

  for (const line of lines) {
    const m = APP_RE.exec(line);
    if (!m) continue;
    const appName = m[1];                 // e.g. "FamiSafe Kids", "Life360"
    const tail = m[2].split(/\s/)[0];     // path within the .app (may be a plugin)
    let rec = apps.get(appName);
    if (!rec) { rec = { appName, executables: new Set(), pluginCount: 0 }; apps.set(appName, rec); }
    rec.executables.add(tail);
    if (/\.appex\//.test(tail)) rec.pluginCount++;
  }

  // Flatten Sets for easy serialisation.
  const runningApps = [...apps.values()].map((a) => ({
    appName: a.appName,
    executables: [...a.executables],
    pluginCount: a.pluginCount,
  }));

  return { sourceFile, runningApps };
}
