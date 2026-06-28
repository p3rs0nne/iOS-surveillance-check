// iOS local-backup reader (iTunes / Finder / iMazing) — readable files only.
//
// Scope (v1): we read only the plaintext metadata that is available WITHOUT
// decrypting the backup:
//   Status.plist   - backup state, date, version
//   Manifest.plist - IsEncrypted flag, lockdown info
//   Info.plist     - installed applications + device metadata (XML, plaintext even
//                    when the backup is encrypted)
//
// Reading the actual backed-up artifact files (TCC.db, account stores, …) means
// resolving Manifest.db (SQLite) -> hashed fileIDs, and for encrypted backups also
// deriving keys from the keybag + passcode. That is deliberately OUT OF SCOPE for
// now; the sysdiagnose path covers those artifacts. A backup here contributes the
// installed-app inventory and device/backup metadata, which is valuable on its own
// and works even when the backup is encrypted.
//
// `source` is a small adapter the caller provides:
//   source.read(relPath)  -> Promise<Uint8Array | null>   (relPath like "Info.plist")
//   — keeps this module env-agnostic (Node fs / browser File).

import { parsePlist } from '../parsers/plist.js';
import { sha256 } from '../pipeline/hashing.js';

function plistVal(obj, key, fallback = '') {
  return obj && obj[key] != null ? obj[key] : fallback;
}

export async function readBackup(source, opts = {}) {
  const { onProgress } = opts;
  const report = (phase, extra = {}) => onProgress && onProgress({ phase, ...extra });

  report('reading');
  const [statusBytes, manifestBytes, infoBytes] = await Promise.all([
    source.read('Status.plist'),
    source.read('Manifest.plist'),
    source.read('Info.plist'),
  ]);

  const status = statusBytes ? parsePlist(statusBytes) : null;
  const manifest = manifestBytes ? parsePlist(manifestBytes) : null;
  const info = infoBytes ? parsePlist(infoBytes) : null;

  if (!info && !manifest) {
    throw new Error('Not a recognisable iOS backup (no Info.plist / Manifest.plist).');
  }

  const encrypted = !!plistVal(manifest, 'IsEncrypted', false);

  // Installed apps: union of Info.plist "Applications" keys (third-party bundles
  // that shipped with iTunesMetadata) and the "Installed Applications" array.
  const appsDict = (info && info.Applications) || {};
  const installedApps = new Set(Object.keys(appsDict));
  for (const id of (info && info['Installed Applications']) || []) installedApps.add(id);

  const metadata = {
    deviceName: plistVal(info, 'Device Name'),
    productVersion: plistVal(info, 'Product Version'),
    productType: plistVal(info, 'Product Type'),
    serialNumber: plistVal(info, 'Serial Number'),
    targetIdentifier: plistVal(info, 'Target Identifier'),
    iTunesVersion: plistVal(info, 'iTunes Version'),
    lastBackupDate: toIso(plistVal(info, 'Last Backup Date', null)),
    backupDate: toIso(plistVal(status, 'Date', null)),
    backupState: plistVal(status, 'BackupState'),
    isFullBackup: plistVal(status, 'IsFullBackup'),
    version: plistVal(status, 'Version'),
  };

  // Per-file hashes for the provenance log (the metadata files we read).
  const metaFiles = {};
  if (statusBytes) metaFiles['Status.plist'] = sha256(statusBytes);
  if (manifestBytes) metaFiles['Manifest.plist'] = sha256(manifestBytes);
  if (infoBytes) metaFiles['Info.plist'] = sha256(infoBytes);

  return {
    kind: 'backup',
    encrypted,
    metadata,
    installedApps: [...installedApps],
    provenance: { metaFiles },   // per-file SHA-256 of the metadata we read
    stats: { encrypted, installedAppCount: installedApps.size },
  };
}

function toIso(v) {
  if (!v) return '';
  if (v instanceof Date) return isNaN(v.getTime()) ? '' : v.toISOString();
  const d = new Date(v);
  return isNaN(d.getTime()) ? String(v) : d.toISOString();
}
