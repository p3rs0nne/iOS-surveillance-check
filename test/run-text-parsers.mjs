// Test the text parsers against a real sysdiagnose by reusing the pipeline to
// extract the files, then parsing the relevant ones.
//
// Usage: node test/run-text-parsers.mjs "/path/to/sysdiagnose_….tar.gz"

import fs from 'node:fs';
import { Readable } from 'node:stream';
import { extractSysdiagnose } from '../src/sysdiagnose/extract.js';
import { parseLockdowndLog } from '../src/parsers/lockdownd-log.js';
import { parseMobileInstallation } from '../src/parsers/mobile-installation.js';

const path = process.argv[2];
if (!path) { console.error('usage: node test/run-text-parsers.mjs <file.tar.gz>'); process.exit(1); }

const result = await extractSysdiagnose(Readable.toWeb(fs.createReadStream(path)));

function find(suffix) {
  for (const [name, f] of result.files) if (name.endsWith(suffix)) return f;
  return null;
}

const ld = find('MobileLockdown/lockdownd.log');
if (ld) {
  const r = parseLockdowndLog(ld.bytes, ld.name);
  console.log('=== lockdownd.log ===');
  console.log('  host names    :', r.hostNames);
  console.log('  imazing seen  :', r.imazingSeen);
  console.log('  pairings      :', r.pairings.length);
  console.log('  set values    :', r.setValues.map((s) => `${s.actor} ${s.key}=${s.value}`).slice(0, 6));
  console.log('  trusted hosts :', r.trustedHosts.map((t) => t.client));
  console.log('  backup spawns :', r.backupSpawns.length);
}

const mi = find('mobile_installation.log.0');
if (mi) {
  const r = parseMobileInstallation(mi.bytes, mi.name);
  console.log('\n=== mobile_installation.log.0 ===');
  console.log('  bundle ids seen :', r.seenBundleIds.length);
  console.log('  apps with events:', r.apps.size);
  const user = [...r.apps.values()].filter((a) => a.domain === 'User');
  console.log('  User-domain apps:', user.length);
  console.log('  sample User apps:', user.slice(0, 12).map((a) => `${a.bundleId}(${a.lastAction})`));
}
