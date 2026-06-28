// Backup analysis: turn the readable-files reader result into findings.
//
// In scope (per project decision) we only have the installed-app inventory and
// device/backup metadata. We flag installed apps that match the maintained list;
// everything else (TCC, account stores, …) is covered by the sysdiagnose path.

import { matchBundleId } from '../analysis/app-list.js';
import { finding, dedupeFindings } from '../analysis/findings.js';

export function analyzeBackup(reader) {
  const findings = [];
  const apps = [];

  for (const bundleId of reader.installedApps) {
    const entry = matchBundleId(bundleId);
    if (!entry) continue;
    findings.push(finding('monitoring_app_present',
      { app: entry.names[0], bundleId, category: entry.category, sources: ['installed'] },
      'Info.plist'));
    apps.push({ app: entry.names[0], bundleId, sources: 'installed (backup)' });
  }

  const examinedFiles = Object.entries((reader.provenance && reader.provenance.metaFiles) || {})
    .map(([name, sha256]) => ({ name, sha256, size: 0 }));

  return {
    kind: 'backup',
    encrypted: reader.encrypted,
    metadata: reader.metadata,
    examinedFiles,
    findings: dedupeFindings(findings),
    raw: { apps, permissions: [], remote: [], pairing: [] },
    sources: ['Info.plist', 'Manifest.plist', 'Status.plist'],
    provenance: reader.provenance,
  };
}
