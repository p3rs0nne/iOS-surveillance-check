// Test the bplist parser on the real MDM/profile plists.
// Usage: node test/run-bplist.mjs "/path/to/sysdiagnose_….tar.gz"

import fs from 'node:fs';
import { Readable } from 'node:stream';
import { extractSysdiagnose } from '../src/sysdiagnose/extract.js';
import { parseBPlist } from '../src/parsers/bplist.js';

const path = process.argv[2];
const result = await extractSysdiagnose(Readable.toWeb(fs.createReadStream(path)));
const find = (s) => { for (const [n, f] of result.files) if (n.endsWith(s)) return f; return null; };

function show(label, suffix, depth = 2) {
  const f = find(suffix);
  if (!f) { console.log(`\n[${label}] absent`); return; }
  const obj = parseBPlist(f.bytes);
  console.log(`\n[${label}] ${f.name.split('/').pop()} (${f.size} B) ->`,
    obj === null ? 'PARSE FAILED' : '');
  if (obj) console.log(preview(obj, depth));
}

function preview(o, depth, indent = '  ') {
  const seen = JSON.stringify(o, (k, v) => {
    if (v instanceof Uint8Array) return `<data ${v.length}B>`;
    if (v instanceof Date) return v.toISOString();
    return v;
  }, 2);
  return seen.length > 1500 ? seen.slice(0, 1500) + '\n  …(truncated)' : seen;
}

show('MDM', 'MCState/Shared/MDM.plist');
show('MDMAppManagement', 'MCState/Shared/MDMAppManagement.plist');
show('a stub', '.stub');
show('ProfileTruth', 'MCState/Shared/ProfileTruth.plist');
