// Tiny internationalisation engine.
//
// Strings live in per-language JSON files (fr.json, en.json), imported locally
// (the strict CSP forbids fetch). Default language is French; selection is kept in
// memory only — no cookie, no localStorage — to honour the "nothing is stored"
// promise. Adding a language = add a JSON file and register it in LANGUAGES below.
//
// We import the *generated* `.data.js` siblings, not the `.json` directly: under our
// CSP (`connect-src 'none'`) Chromium blocks JSON-module imports, so `npm run
// build:data` turns each JSON into a plain ESM module. Edit the JSON, then rebuild.

import fr from './fr.data.js';
import en from './en.data.js';

const LANGUAGES = { fr, en };
const DEFAULT_LANG = 'fr';

let current = DEFAULT_LANG;
const listeners = new Set();

export function availableLanguages() {
  return Object.keys(LANGUAGES).map((code) => ({ code, name: LANGUAGES[code].langName }));
}

export function getLang() { return current; }

export function setLang(code) {
  if (LANGUAGES[code] && code !== current) {
    current = code;
    for (const fn of listeners) fn(current);
  }
}

export function onLangChange(fn) { listeners.add(fn); return () => listeners.delete(fn); }

// Look up a dotted key path in the current language (e.g. "ui.analyzing").
export function t(path) {
  const parts = path.split('.');
  let node = LANGUAGES[current];
  for (const p of parts) {
    if (node == null) return path;
    node = node[p];
  }
  return node == null ? path : node;
}

// Substitute {name} placeholders. Array values are joined with ", ".
function substitute(template, params) {
  return String(template).replace(/\{(\w+)\}/g, (_, key) => {
    const v = params[key];
    if (v == null) return '';
    return Array.isArray(v) ? v.join(', ') : String(v);
  });
}

// Localise a finding: returns { title, detail } with params substituted.
export function tFinding(finding) {
  const node = (LANGUAGES[current].findings || {})[finding.code] || {};
  // Translate known source labels inside the params for nicer detail text.
  const params = { ...finding.params };
  if (Array.isArray(params.sources)) {
    const labels = LANGUAGES[current].ui.sourceLabels || {};
    params.sources = params.sources.map((s) => labels[s] || s);
  }
  return {
    title: node.title || finding.code,
    detail: node.detail ? substitute(node.detail, params) : '',
  };
}

export function tLevel(level) {
  return LANGUAGES[current].levels[level] || { label: level, desc: '' };
}

export function tCategory(code) {
  return (LANGUAGES[current].categories || {})[code] || code;
}
