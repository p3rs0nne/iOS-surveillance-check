// Test the backup reader against a real iOS backup folder.
// Usage: node test/run-backup.mjs "/path/to/<UDID backup folder>"

import fs from 'node:fs';
import path from 'node:path';
import { readBackup } from '../src/backup/reader.js';

const dir = process.argv[2];
if (!dir) { console.error('usage: node test/run-backup.mjs <backup folder>'); process.exit(1); }

// fs-based source adapter (the browser supplies a File-based one).
const source = {
  async read(relPath) {
    const p = path.join(dir, relPath);
    try { return new Uint8Array(fs.readFileSync(p)); }
    catch { return null; }
  },
};

const r = await readBackup(source, { onProgress: () => {} });

console.log('=== backup ===');
console.log('  encrypted        :', r.encrypted);
console.log('  device           :', r.metadata.deviceName, '/', r.metadata.productType, '/ iOS', r.metadata.productVersion);
console.log('  serial / target  :', r.metadata.serialNumber, '/', r.metadata.targetIdentifier);
console.log('  backup date      :', r.metadata.backupDate, '| last backup:', r.metadata.lastBackupDate);
console.log('  installed apps   :', r.stats.installedAppCount);
console.log('  app bundle ids   :', r.installedApps);
console.log('  resolved files   :', r.stats.resolved);
for (const f of r.files.values()) console.log('    ', f.logical, '<-', f.relativePath, `(${f.bytes.length} B)`);
console.log('  provenance hashes:', r.provenance.metaFiles);
