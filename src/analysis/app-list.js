// Loader + matcher for the maintained stalkerware-app list.
//
// The list lives in /data/surveillance-apps.json and is the editable source. Under
// our strict CSP (`connect-src 'none'`) Chromium blocks JSON-module imports, so we
// import the *generated* `.data.js` sibling produced by `npm run build:data`. We
// IMPORT it locally; we never fetch() (the CSP blocks all network).
//
// Exposes matchers used by both the sysdiagnose and backup collectors:
//   matchBundleId(id)   -> app entry | null
//   matchAppName(name)  -> app entry | null   (e.g. a ".app" display name from ps.txt)
//   mdmMarkers()        -> string[]           (vendor substrings to scan MDM blobs)

import appData from './surveillance-apps.data.js';

const byBundleId = new Map();
const byName = new Map();

for (const app of appData.apps) {
  for (const id of app.bundleIds || []) byBundleId.set(id, app);
  for (const name of app.names || []) byName.set(name.toLowerCase(), app);
}

export function matchBundleId(bundleId) {
  if (!bundleId) return null;
  return byBundleId.get(bundleId) || null;
}

export function matchAppName(name) {
  if (!name) return null;
  return byName.get(String(name).toLowerCase()) || null;
}

// Scan an arbitrary text blob (e.g. a serialised MDM profile) for a known vendor
// marker. Returns the marker found, or ''.
export function findMdmMarker(text) {
  const blob = String(text).toLowerCase();
  for (const marker of appData.mdmMarkers) if (blob.includes(marker)) return marker;
  return '';
}

export function mdmMarkers() {
  return appData.mdmMarkers.slice();
}

export function listVersion() {
  return appData.listVersion;
}

export function appData_() {
  return appData;
}
