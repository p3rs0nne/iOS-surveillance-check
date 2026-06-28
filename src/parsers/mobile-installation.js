// Parser for mobile_installation.log — installed-app inventory (NEW; not in the
// original Python module). iOS records every app install/uninstall here. We extract
// the bundle identifiers and the most recent action per app, so the analysis layer
// can cross-reference them against the maintained stalkerware-app list.
//
// Line shape (observed):
//   Thu Apr 30 10:48:17 2026 [291] <notice> (...) -[MIInstaller performInstallation
//   WithError:]: Install Successful for (System:com.apple.Magnifier) [Distributor…]
//
// Returns normalised data only (no findings, no app-list knowledge here).

import { splitLines } from './util.js';

const LEADING_TS = /^([A-Z][a-z]{2} [A-Z][a-z]{2}\s+\d+ \d{2}:\d{2}:\d{2} \d{4})/;
const INSTALL_RE = /Install Successful for \((User|System):([A-Za-z0-9_.\-]+)\)/;
const UNINSTALL_RE = /Uninstall(?:ing| Successful for)?[^\n]*?\b(?:User|System)?:?\s*([A-Za-z0-9_]+(?:\.[A-Za-z0-9_\-]+){1,})/i;

function tsToIso(line) {
  const m = LEADING_TS.exec(line);
  if (!m) return '';
  const d = new Date(m[1]);
  return isNaN(d.getTime()) ? '' : d.toISOString();
}

export function parseMobileInstallation(bytes, sourceFile) {
  const lines = splitLines(bytes);
  // bundleId -> { domain, lastAction, lastTimestamp, installs, uninstalls }
  const apps = new Map();
  const seenBundleIds = new Set();

  const touch = (bundleId, domain) => {
    let rec = apps.get(bundleId);
    if (!rec) { rec = { bundleId, domain: domain || '', lastAction: '', lastTimestamp: '', installs: 0, uninstalls: 0 }; apps.set(bundleId, rec); }
    if (domain && !rec.domain) rec.domain = domain;
    return rec;
  };

  // Broad pass: every reverse-DNS token mentioned anywhere (>=3 segments to cut
  // noise). Lower confidence than an explicit install event, but catches apps
  // installed before this log rotation. The matcher only ever flags exact known IDs.
  const MENTION_RE = /[A-Za-z0-9_]+(?:\.[A-Za-z0-9_-]+){2,}/g;
  const text = lines.join('\n');
  let mm;
  while ((mm = MENTION_RE.exec(text)) !== null) seenBundleIds.add(mm[0]);

  for (const line of lines) {
    const im = INSTALL_RE.exec(line);
    if (im) {
      const domain = im[1];
      const bundleId = im[2];
      seenBundleIds.add(bundleId);
      const rec = touch(bundleId, domain);
      rec.installs++;
      rec.lastAction = 'installed';
      rec.lastTimestamp = tsToIso(line) || rec.lastTimestamp;
      continue;
    }
    if (/Uninstall/i.test(line)) {
      const um = UNINSTALL_RE.exec(line);
      if (um) {
        const bundleId = um[1];
        seenBundleIds.add(bundleId);
        const rec = touch(bundleId, '');
        rec.uninstalls++;
        rec.lastAction = 'uninstalled';
        rec.lastTimestamp = tsToIso(line) || rec.lastTimestamp;
      }
    }
  }

  return { sourceFile, apps, seenBundleIds: [...seenBundleIds] };
}
