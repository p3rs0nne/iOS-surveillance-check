// Test sql.js + WAL merge + TCC reader on a real sysdiagnose.
// Usage: node test/run-tcc.mjs "/path/to/sysdiagnose_….tar.gz"

import fs from 'node:fs';
import { Readable } from 'node:stream';
import { extractSysdiagnose } from '../src/sysdiagnose/extract.js';
import { parseTcc } from '../src/parsers/tcc-sqlite.js';

const path = process.argv[2];
if (!path) { console.error('usage: node test/run-tcc.mjs <file.tar.gz>'); process.exit(1); }

const result = await extractSysdiagnose(Readable.toWeb(fs.createReadStream(path)));
const find = (s) => { for (const [n, f] of result.files) if (n.endsWith(s)) return f; return null; };

const db = find('Accessibility/TCC.db');
const wal = find('Accessibility/TCC.db-wal');
console.log('TCC.db:', db ? db.size + ' bytes' : 'absent', '| WAL:', wal ? wal.size + ' bytes' : 'none');

const r = await parseTcc(db.bytes, wal ? wal.bytes : null, db.name);
console.log('sensitive grants:', r.grants.length);
for (const g of r.grants) {
  console.log(`  ${g.allowed ? '●' : '○'} ${g.service.padEnd(10)} ${g.access.padEnd(12)} ${g.client}  ${g.lastModified}`);
}
