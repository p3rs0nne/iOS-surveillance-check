// Node harness: run the streaming pipeline against a real sysdiagnose .tar.gz and
// report the kept files, the input hash, and peak memory. Proves the pre-filter
// streams (memory stays small) and that hashing matches `shasum -a 256`.
//
// Usage: node test/run-pipeline.mjs "/path/to/sysdiagnose_….tar.gz"

import fs from 'node:fs';
import { Readable } from 'node:stream';
import { extractSysdiagnose } from '../src/sysdiagnose/extract.js';

const path = process.argv[2];
if (!path) { console.error('usage: node test/run-pipeline.mjs <file.tar.gz>'); process.exit(1); }

let peakRss = 0;
const peakTimer = setInterval(() => {
  const rss = process.memoryUsage().rss;
  if (rss > peakRss) peakRss = rss;
}, 50);

const t0 = Date.now();
const webStream = Readable.toWeb(fs.createReadStream(path));

let lastLog = 0;
const result = await extractSysdiagnose(webStream, {
  onProgress: (p) => {
    const now = Date.now();
    if (now - lastLog > 1000) {
      lastLog = now;
      const rss = (process.memoryUsage().rss / 1048576).toFixed(0);
      process.stdout.write(`\r  ${p.phase} entries=${p.entriesSeen ?? '-'} kept=${p.filesKept ?? '-'} tracev3=${p.tracev3Scanned ?? '-'} rss=${rss}MB   `);
    }
  },
  onTracev3: ({ name, bytes }) => {
    // Milestone 1: just measure. The real signature scan lands in tracev3-lazy.js.
  },
});

clearInterval(peakTimer);
const secs = ((Date.now() - t0) / 1000).toFixed(1);

console.log('\n');
console.log('=== input ===');
console.log('  size      ', result.input.size, 'bytes', `(${(result.input.size / 1048576).toFixed(1)} MB)`);
console.log('  sha256    ', result.input.sha256);
console.log('  sha1      ', result.input.sha1);
console.log('=== stats ===');
console.log('  entries   ', result.stats.entriesSeen);
console.log('  kept      ', result.stats.filesKept);
console.log('  tracev3   ', result.stats.tracev3Scanned);
console.log('  skipped   ', result.stats.skipped);
console.log('  time      ', secs, 's');
console.log('  peak RSS  ', (peakRss / 1048576).toFixed(0), 'MB');
console.log('=== kept files ===');
for (const f of result.files.values()) {
  console.log(`  ${String(f.size).padStart(8)}  ${f.sha256.slice(0, 16)}…  ${f.name}`);
}
