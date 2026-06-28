// Build the downloadable evidence bundle (.zip), entirely in-memory, no network.
//
// Always contains:
//   report.html         - the self-contained, localized report (print to PDF)
//   execution-log.txt    - the technical, language-independent record
//   findings.json        - the structured findings + log JSON (machine-readable)
//   hash-manifest.txt    - SHA-256 of the input and of every examined file
//   analyzed-files/...    - the small examined files themselves, when their bytes
//                          are available (sysdiagnose path). Verifiers can re-hash
//                          them against the manifest.
//
// fflate is vendored (vendor/fflate/), like sql.js — never from a CDN.

import { zipSync, strToU8 } from '../../vendor/fflate/fflate.module.js';
import { TOOL_NAME, TOOL_VERSION } from './version.js';

// Lay a nested path (e.g. "sysdiagnose_…/logs/Accessibility/TCC.db") under a folder,
// keeping it readable but safe (no leading slashes, no "..").
function safeUnder(folder, name) {
  const clean = String(name).replace(/^\/+/, '').replace(/\.\.+/g, '_');
  return `${folder}/${clean}`;
}

// analysis  : the analysis result object.
// reportHtml: the string from buildHtmlReport(analysis).
// execLog   : { text, json } from buildExecLog(analysis).
// fileBytes : optional Map<name, Uint8Array> of examined-file bytes (sysdiagnose
//             extract.files). When present, the files are embedded.
export function buildBundle(analysis, { reportHtml, execLog, fileBytes } = {}) {
  const files = {};

  files['report.html'] = strToU8(reportHtml || '');
  files['execution-log.txt'] = strToU8(execLog ? execLog.text : '');
  files['findings.json'] = strToU8(JSON.stringify(execLog ? execLog.json : analysis, null, 2));

  // Hash manifest.
  const man = [];
  man.push(`${TOOL_NAME} v${TOOL_VERSION} — SHA-256 hash manifest`);
  man.push(`Generated (UTC): ${new Date().toISOString()}`);
  man.push('');
  if (analysis.input && analysis.input.sha256) {
    man.push('INPUT');
    man.push(`  ${analysis.input.sha256}  ${analysis.inputName || '(input file)'}`);
    man.push('');
  }
  man.push('EXAMINED FILES');
  for (const f of analysis.examinedFiles || []) {
    man.push(`  ${f.sha256 || '(no hash)'}  ${f.name}`);
  }
  man.push('');
  files['hash-manifest.txt'] = strToU8(man.join('\n'));

  // Embed the examined-file bytes when we have them.
  if (fileBytes && fileBytes.size) {
    for (const [name, rec] of fileBytes) {
      const bytes = rec && rec.bytes ? rec.bytes : rec; // accept {bytes} or raw Uint8Array
      if (bytes && bytes.length != null) files[safeUnder('analyzed-files', name)] = bytes;
    }
  }

  // Fixed in-range mtime (fflate requires 1980–2099) keeps the archive
  // deterministic; level 6 is a good size/speed balance.
  return zipSync(files, { level: 6, mtime: new Date('1980-01-01T00:00:00Z') });
}
