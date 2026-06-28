// Validate data/surveillance-apps.json against its schema's core rules.
// Lightweight (no external dependency) so it can run in CI. Exits non-zero on error.
//
// Usage: node tools/validate-app-list.mjs

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const data = JSON.parse(fs.readFileSync(path.join(root, '../data/surveillance-apps.json'), 'utf8'));

const errors = [];
const CATEGORIES = ['stalkerware', 'parental-control', 'family-locator'];
const VISIBILITY = ['covert', 'overt'];
const BUNDLE_RE = /^[A-Za-z0-9_.-]+$/;

if (data.schemaVersion !== 1) errors.push('schemaVersion must be 1');
if (typeof data.listVersion !== 'string') errors.push('listVersion must be a string');
if (!Array.isArray(data.apps)) errors.push('apps must be an array');
if (!Array.isArray(data.mdmMarkers)) errors.push('mdmMarkers must be an array');

const seenBundleIds = new Map();
(data.apps || []).forEach((app, i) => {
  const where = `apps[${i}] (${(app.names || ['?'])[0]})`;
  if (!Array.isArray(app.names) || app.names.length < 1) errors.push(`${where}: names must be a non-empty array`);
  if (!Array.isArray(app.bundleIds)) errors.push(`${where}: bundleIds must be an array`);
  if (!CATEGORIES.includes(app.category)) errors.push(`${where}: invalid category "${app.category}"`);
  if (!VISIBILITY.includes(app.visibility)) errors.push(`${where}: invalid visibility "${app.visibility}"`);
  for (const id of app.bundleIds || []) {
    if (!BUNDLE_RE.test(id)) errors.push(`${where}: bundleId "${id}" has invalid characters`);
    if (seenBundleIds.has(id)) errors.push(`${where}: duplicate bundleId "${id}" (also in ${seenBundleIds.get(id)})`);
    else seenBundleIds.set(id, where);
  }
});

if (errors.length) {
  console.error(`✗ surveillance-apps.json: ${errors.length} problem(s):`);
  for (const e of errors) console.error('  - ' + e);
  process.exit(1);
}
console.log(`✓ surveillance-apps.json valid: ${data.apps.length} apps, ${seenBundleIds.size} bundle IDs, list ${data.listVersion}`);
