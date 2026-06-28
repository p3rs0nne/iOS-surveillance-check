// End-to-end analysis: extract/read an input, run the collector, compute the level.
// Usage:
//   node test/run-analysis.mjs sysdiagnose "/path/to/sysdiagnose_….tar.gz"
//   node test/run-analysis.mjs backup      "/path/to/<UDID backup folder>"

import fs from 'node:fs';
import path from 'node:path';
import { Readable } from 'node:stream';
import { extractSysdiagnose } from '../src/sysdiagnose/extract.js';
import { analyzeSysdiagnoseAsync } from '../src/sysdiagnose/collect.js';
import { readBackup } from '../src/backup/reader.js';
import { analyzeBackup } from '../src/backup/collect.js';
import { computeLevel } from '../src/analysis/level.js';

const [kind, target] = process.argv.slice(2);
if (!kind || !target) { console.error('usage: node test/run-analysis.mjs <sysdiagnose|backup> <path>'); process.exit(1); }

let result;
if (kind === 'sysdiagnose') {
  const extract = await extractSysdiagnose(Readable.toWeb(fs.createReadStream(target)));
  result = await analyzeSysdiagnoseAsync(extract);
  console.log('input sha256:', extract.input.sha256);
} else {
  const source = { async read(rel) { try { return new Uint8Array(fs.readFileSync(path.join(target, rel))); } catch { return null; } } };
  const reader = await readBackup(source);
  result = analyzeBackup(reader);
  console.log('encrypted:', result.encrypted, '| device:', result.metadata.deviceName, result.metadata.productVersion);
}

const { level, counts } = computeLevel(result.findings);
console.log(`\n=== LEVEL: ${level.toUpperCase()} ===  (high=${counts.high} medium=${counts.medium} info=${counts.info} total=${counts.total})\n`);
console.log('=== findings ===');
for (const f of result.findings) {
  console.log(`  [sev ${f.severity}] ${f.code}  ${JSON.stringify(f.params)}`);
}
console.log('\n=== sources used ===');
for (const s of result.sources) console.log('  ' + s);
