// Execution log for a record / law enforcement.
//
// Deliberately English + technical and language-independent (the human-facing,
// localized output is the HTML report). States only facts: tool identity, the input
// and per-file SHA-256 hashes, the findings (code + params + source), the app-list
// version, and explicit statements that processing was local and non-destructive.
// Never names the underlying forensic module.

import { TOOL_NAME, TOOL_VERSION } from './version.js';
import { computeLevel } from '../analysis/level.js';
import { listVersion } from '../analysis/app-list.js';

function sevName(s) { return s === 3 ? 'HIGH' : s === 2 ? 'MEDIUM' : 'INFO'; }

export function buildExecLog(analysis) {
  const now = new Date().toISOString();
  const { level, counts } = computeLevel(analysis.findings);

  // --- Machine-readable JSON ---
  const json = {
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    generatedUtc: now,
    processing: {
      location: 'local-browser',
      dataTransmitted: false,
      originalBytesModified: false,
    },
    inputType: analysis.kind,
    input: analysis.input || null,
    device: analysis.metadata || null,
    encrypted: analysis.encrypted ?? null,
    appListVersion: listVersion(),
    level,
    counts,
    examinedFiles: analysis.examinedFiles || [],
    findings: analysis.findings.map((f) => ({
      code: f.code, severity: f.severity, severityName: sevName(f.severity),
      category: f.category, params: f.params, sourceFile: f.sourceFile,
    })),
    sources: analysis.sources || [],
  };

  // --- Human-readable text ---
  const L = [];
  L.push(`${TOOL_NAME} — Execution log`);
  L.push(`Tool version: ${TOOL_VERSION}`);
  L.push(`Generated (UTC): ${now}`);
  L.push('Processing: performed entirely locally in the web browser. No data was');
  L.push('transmitted to any server. The original input bytes were not modified.');
  L.push(`Reference app-list version: ${listVersion()}`);
  L.push('');

  L.push('INPUT');
  L.push(`  Type: ${analysis.kind}`);
  if (analysis.input) {
    if (analysis.inputName) L.push(`  Name: ${analysis.inputName}`);
    if (analysis.input.size) L.push(`  Size: ${analysis.input.size} bytes`);
    if (analysis.input.sha256) L.push(`  SHA-256: ${analysis.input.sha256}`);
    if (analysis.input.sha1) L.push(`  SHA-1:   ${analysis.input.sha1}`);
  }
  if (analysis.metadata) {
    const m = analysis.metadata;
    L.push(`  Device: ${[m.deviceName, m.productType].filter(Boolean).join(' / ')}`);
    if (m.productVersion) L.push(`  iOS: ${m.productVersion}`);
    if (m.serialNumber) L.push(`  Serial: ${m.serialNumber}`);
    if (m.backupDate) L.push(`  Backup date: ${m.backupDate}`);
    if (analysis.encrypted != null) L.push(`  Backup encrypted: ${analysis.encrypted}`);
  }
  L.push('');

  const files = analysis.examinedFiles || [];
  L.push(`FILES EXAMINED (${files.length})`);
  for (const f of files) {
    L.push(`  ${f.sha256 || '(no hash)'}  ${String(f.size || '').padStart(9)}  ${f.name}`);
  }
  L.push('');

  L.push(`ASSESSMENT`);
  L.push(`  Level: ${level.toUpperCase()} (HIGH=${counts.high} MEDIUM=${counts.medium} INFO=${counts.info})`);
  L.push('  Note: the only interpretation is this coarse level; every line below is a');
  L.push('  factual observation, not a conclusion.');
  L.push('');

  L.push(`FINDINGS (${analysis.findings.length})`);
  for (const f of analysis.findings) {
    L.push(`  [${sevName(f.severity)}] ${f.code}  ${JSON.stringify(f.params)}`);
    if (f.sourceFile) L.push(`        source: ${f.sourceFile}`);
  }
  L.push('');

  L.push('SOURCES');
  for (const s of analysis.sources || []) L.push(`  ${s}`);
  L.push('');

  return { text: L.join('\n'), json };
}
