// CI guard: the whole promise of this tool is that nothing about the phone ever
// leaves the device. This asserts that promise stays true:
//   1. index.html keeps the strict CSP (connect-src 'none', no remote sources).
//   2. No application code (src/) makes a network call or references a remote URL.
//
// Vendored libraries (vendor/) are excluded — they are audited on import and loaded
// locally; the CSP is what actually neutralises any stray fetch in them at runtime.

import { readFileSync, readdirSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, relative } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const problems = [];

// --- 1. CSP in index.html ---
const html = readFileSync(join(root, 'index.html'), 'utf8');
const cspMatch = html.match(/Content-Security-Policy"[^>]*content="([^"]+)"/i);
if (!cspMatch) {
  problems.push('index.html: no Content-Security-Policy meta tag found');
} else {
  const csp = cspMatch[1];
  const require = (needle, why) => { if (!csp.includes(needle)) problems.push(`CSP missing "${needle}" (${why})`); };
  require("default-src 'none'", 'deny-by-default');
  require("connect-src 'none'", 'no network (fetch/XHR/WebSocket)');
  if (/https?:\/\//.test(csp)) problems.push('CSP references a remote URL — all sources must be self/local');
}

// --- 2. No network calls or remote URLs in src/ ---
const BANNED = [
  [/\bfetch\s*\(/, 'fetch() call'],
  [/\bXMLHttpRequest\b/, 'XMLHttpRequest'],
  [/\bnew\s+WebSocket\b/, 'WebSocket'],
  [/\bnavigator\.sendBeacon\b/, 'sendBeacon'],
  [/\bEventSource\b/, 'EventSource'],
  [/\bimport\s+[^;]*['"]https?:\/\//, 'import from a remote URL'],
  [/['"]https?:\/\/(?!localhost|127\.0\.0\.1)/, 'hard-coded remote URL'],
];

function* walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) yield* walk(p);
    else if (/\.(js|mjs|html)$/.test(name)) yield p;
  }
}

// Strip line/block comments so explanatory prose mentioning "fetch" doesn't trip us.
function stripComments(code) {
  return code.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');
}

for (const file of walk(join(root, 'src'))) {
  const code = stripComments(readFileSync(file, 'utf8'));
  code.split('\n').forEach((line, i) => {
    for (const [re, label] of BANNED) {
      if (re.test(line)) problems.push(`${relative(root, file)}:${i + 1}: ${label} — ${line.trim().slice(0, 80)}`);
    }
  });
}

// --- 3. The internal reference module is never named on the public surface ---
// (Locked project decision: index.html + everything under src/ is served publicly.)
for (const file of [join(root, 'index.html'), ...walk(join(root, 'src'))]) {
  const text = readFileSync(file, 'utf8');
  if (/ileapp/i.test(text)) problems.push(`${relative(root, file)}: must not name the internal reference module`);
}

if (problems.length) {
  console.error('NO-NETWORK CHECK FAILED:\n' + problems.map((p) => '  - ' + p).join('\n'));
  process.exit(1);
}
console.log('no-network check passed: strict CSP present, no network calls in src/.');
