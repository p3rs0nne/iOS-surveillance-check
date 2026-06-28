// End-to-end report generation: analyse an input, then build the execution log,
// the self-contained HTML report, and the ZIP bundle — writing them to a temp dir
// so they can be inspected. Mirrors the other harnesses.
//
// Usage:
//   node test/run-report.mjs sysdiagnose "/path/to/sysdiagnose_….tar.gz"
//   node test/run-report.mjs backup      "/path/to/<UDID backup folder>"

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { extractSysdiagnose } from '../src/sysdiagnose/extract.js';
import { analyzeSysdiagnoseAsync } from '../src/sysdiagnose/collect.js';
import { readBackup } from '../src/backup/reader.js';
import { analyzeBackup } from '../src/backup/collect.js';
import { buildExecLog } from '../src/report/exec-log.js';
import { buildHtmlReport } from '../src/report/html-report.js';
import { buildBundle } from '../src/report/bundle-zip.js';

const [kind, target] = process.argv.slice(2);
if (!kind || !target) { console.error('usage: node test/run-report.mjs <sysdiagnose|backup> <path>'); process.exit(1); }

let analysis;
let fileBytes = null;
if (kind === 'sysdiagnose') {
  const extract = await extractSysdiagnose(Readable.toWeb(fs.createReadStream(target)));
  analysis = await analyzeSysdiagnoseAsync(extract);
  analysis.inputName = path.basename(target);
  fileBytes = extract.files;
} else {
  const source = { async read(rel) { try { return new Uint8Array(fs.readFileSync(path.join(target, rel))); } catch { return null; } } };
  analysis = analyzeBackup(await readBackup(source));
}

const execLog = buildExecLog(analysis);
const reportHtml = buildHtmlReport(analysis);
const zip = buildBundle(analysis, { reportHtml, execLog, fileBytes });

const out = fs.mkdtempSync(path.join(os.tmpdir(), 'surveillance-report-'));
fs.writeFileSync(path.join(out, 'report.html'), reportHtml);
fs.writeFileSync(path.join(out, 'execution-log.txt'), execLog.text);
fs.writeFileSync(path.join(out, 'findings.json'), JSON.stringify(execLog.json, null, 2));
fs.writeFileSync(path.join(out, 'bundle.zip'), zip);

// Guard the locked constraint: the underlying module must never be named.
const leak = /ileapp/i.test(reportHtml) || /ileapp/i.test(execLog.text);

console.log('findings:        ', analysis.findings.length);
console.log('report bytes:    ', reportHtml.length);
console.log('bundle bytes:    ', zip.length);
console.log('no-name leak ok: ', !leak);
console.log('written to:      ', out);
if (leak) { console.error('FAIL: forbidden module name present in output'); process.exit(1); }
