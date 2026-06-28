// Sysdiagnose analysis: run every parser over the extracted files and assemble the
// structured findings, the per-category raw rows (for the raw-data view), and the
// list of source files. No user-facing prose here — only finding codes + params.

import { parsePlist } from '../parsers/plist.js';
import { parseTcc } from '../parsers/tcc-sqlite.js';
import { parseLockdowndLog } from '../parsers/lockdownd-log.js';
import { parseMobileInstallation } from '../parsers/mobile-installation.js';
import { parsePs } from '../parsers/ps.js';
import { matchBundleId, matchAppName, findMdmMarker } from '../analysis/app-list.js';
import { finding, dedupeFindings, CATEGORY } from '../analysis/findings.js';

// Recursively collect values whose key matches (case-insensitive substring).
function findKeyValues(obj, keyNeedle, out = []) {
  if (obj && typeof obj === 'object') {
    if (!Array.isArray(obj)) {
      for (const [k, v] of Object.entries(obj)) {
        if (k.toLowerCase().includes(keyNeedle.toLowerCase())) out.push(v);
        findKeyValues(v, keyNeedle, out);
      }
    } else {
      for (const v of obj) findKeyValues(v, keyNeedle, out);
    }
  }
  return out;
}

function truthy(v) {
  if (v && typeof v === 'object' && 'preference' in v) v = v.preference;
  return v === true || ['1', 'true', 'yes'].includes(String(v).toLowerCase());
}

function hostFromUrl(url) {
  const m = /^https?:\/\/([^/]+)/i.exec(String(url || ''));
  return m ? m[1] : String(url || '');
}

export function analyzeSysdiagnose(extract) {
  const findings = [];
  const sources = new Set();
  const raw = { apps: [], permissions: [], remote: [], pairing: [] };
  const tccTasks = []; // async TCC parse(s), awaited by the caller

  const files = extract.files;
  const find = (suffix) => { for (const [n, f] of files) if (n.endsWith(suffix)) return f; return null; };
  const all = (suffix) => { const r = []; for (const [n, f] of files) if (n.endsWith(suffix)) r.push(f); return r; };

  // --- App detections gathered across sources, then consolidated per app ---
  const appHits = new Map(); // key -> { app, bundleId, sources:Set }
  const noteApp = (entry, bundleId, src, sourceFile) => {
    const key = (entry && entry.names[0]) || bundleId;
    let rec = appHits.get(key);
    if (!rec) { rec = { app: (entry && entry.names[0]) || bundleId, bundleId: bundleId || '', category: entry && entry.category, sources: new Set(), sourceFiles: new Set() }; appHits.set(key, rec); }
    rec.sources.add(src);
    if (sourceFile) rec.sourceFiles.add(sourceFile);
    if (bundleId && !rec.bundleId) rec.bundleId = bundleId;
  };

  // --- Remote management (MDM.plist, MDMAppManagement, stubs, Truth, EffectiveUserSettings) ---
  const mdm = find('MCState/Shared/MDM.plist');
  if (mdm) {
    sources.add(mdm.name);
    const obj = parsePlist(mdm.bytes);
    if (obj && typeof obj === 'object') {
      const server = hostFromUrl(obj.ServerURL || obj.CheckInURL || '');
      findings.push(finding('mdm_enrolled', { server, profileId: obj.ManagingProfileIdentifier || '' }, mdm.name));
      raw.remote.push({ type: 'MDM enrollment', detail: `server=${server}; id=${obj.ManagingProfileIdentifier || ''}`, source: mdm.name });
      const marker = findMdmMarker(JSON.stringify(obj));
      if (marker) findings.push(finding('mdm_vendor_marker', { marker, server }, mdm.name));
    }
  }

  const mdmApps = find('MCState/Shared/MDMAppManagement.plist');
  if (mdmApps) {
    sources.add(mdmApps.name);
    const obj = parsePlist(mdmApps.bytes);
    const managed = (obj && obj.metadataByBundleID) || {};
    for (const bundleId of Object.keys(managed)) {
      const entry = matchBundleId(bundleId);
      raw.remote.push({ type: 'MDM-managed app', detail: bundleId, source: mdmApps.name });
      if (entry) {
        findings.push(finding('mdm_managed_monitoring_app', { app: entry.names[0], bundleId }, mdmApps.name));
        noteApp(entry, bundleId, 'mdm_managed', mdmApps.name);
      }
    }
  }

  const stubs = all('.stub');
  if (stubs.length) {
    for (const s of stubs) sources.add(s.name);
    findings.push(finding('config_profile_present', { count: stubs.length }, stubs[0].name));
    raw.remote.push({ type: 'Configuration profiles', detail: `${stubs.length} profile stub(s)`, source: 'MCState' });
  }

  for (const t of all('Truth.plist')) {
    const obj = parsePlist(t.bytes);
    if (obj && findKeyValues(obj, 'forceEncryptedBackup').some(truthy)) {
      sources.add(t.name);
      findings.push(finding('force_encrypted_backup', {}, t.name));
      raw.remote.push({ type: 'Restriction', detail: 'forceEncryptedBackup', source: t.name });
      break;
    }
  }
  for (const e of all('EffectiveUserSettings.plist')) {
    const obj = parsePlist(e.bytes);
    if (obj && findKeyValues(obj, 'vpn').length) {
      sources.add(e.name);
      findings.push(finding('vpn_profile', {}, e.name));
      raw.remote.push({ type: 'Restriction', detail: 'VPN governed by profile', source: e.name });
      break;
    }
  }

  // --- Sensitive permissions (TCC.db + WAL) ---
  const tcc = find('Accessibility/TCC.db');
  if (tcc) {
    const wal = find('Accessibility/TCC.db-wal');
    sources.add(tcc.name);
    // parseTcc is async (sql.js); collect the task and let the caller await it.
    tccTasks.push((async () => {
      const r = await parseTcc(tcc.bytes, wal ? wal.bytes : null, tcc.name);
      for (const g of r.grants) {
        raw.permissions.push({ app: g.client, permission: g.service, access: g.access, source: tcc.name });
        if (!g.allowed) continue;
        const entry = matchBundleId(g.client);
        if (entry) {
          findings.push(finding('monitoring_app_permission', { app: entry.names[0], bundleId: g.client, permission: g.service }, tcc.name));
          noteApp(entry, g.client, 'tcc', tcc.name);
        }
      }
    })());
  }

  // --- Installed / running apps ---
  for (const mi of all('mobile_installation.log.0').concat(all('mobile_installation.log.1'))) {
    sources.add(mi.name);
    const r = parseMobileInstallation(mi.bytes, mi.name);
    for (const id of r.seenBundleIds) {
      const entry = matchBundleId(id);
      if (entry) noteApp(entry, id, 'installed', mi.name);
    }
  }
  const ps = find('/ps.txt');
  if (ps) {
    sources.add(ps.name);
    const r = parsePs(ps.bytes, ps.name);
    for (const a of r.runningApps) {
      const entry = matchAppName(a.appName);
      if (entry) noteApp(entry, '', 'running', ps.name);
    }
  }

  // --- Pairing & backup (lockdownd.log) ---
  for (const ld of all('MobileLockdown/lockdownd.log').concat(all('MobileLockdown/lockdownd.log.1'))) {
    sources.add(ld.name);
    const r = parseLockdowndLog(ld.bytes, ld.name);
    for (const h of r.hostNames) raw.pairing.push({ type: 'Paired computer', detail: h, source: ld.name });
    if (r.hostNames.length > 1) findings.push(finding('paired_computers_multiple', { hosts: r.hostNames }, ld.name));
    else if (r.hostNames.length === 1) findings.push(finding('paired_computer', { host: r.hostNames[0] }, ld.name));
    if (r.imazingSeen) findings.push(finding('imazing_paired', {}, ld.name));
    if (r.backupSpawns.length || r.setValues.some((s) => s.key === 'LastBackupComputerName')) {
      const host = (r.setValues.find((s) => s.key === 'LastBackupComputerName') || {}).value || '';
      findings.push(finding('local_backup_performed', { host }, ld.name));
      raw.pairing.push({ type: 'Local backup', detail: host || 'AppleMobileBackup spawn', source: ld.name });
    }
  }

  return { findings, raw, sources, appHits, tccTasks };
}

export async function analyzeSysdiagnoseAsync(extract) {
  const { findings, raw, sources, appHits, tccTasks } = analyzeSysdiagnose(extract);
  await Promise.all(tccTasks);

  // Consolidated per-app "present" finding (merges installed/running/mdm/tcc sources).
  for (const rec of appHits.values()) {
    findings.push(finding('monitoring_app_present',
      { app: rec.app, bundleId: rec.bundleId, category: rec.category, sources: [...rec.sources] },
      [...rec.sourceFiles][0] || ''));
    raw.apps.push({ app: rec.app, bundleId: rec.bundleId, sources: [...rec.sources].join(', ') });
  }

  return {
    kind: 'sysdiagnose',
    input: extract.input,
    examinedFiles: [...extract.files.values()].map((f) => ({ name: f.name, sha256: f.sha256, size: f.size })),
    findings: dedupeFindings(findings),
    raw,
    sources: [...sources],
  };
}
