// Self-contained, localized HTML report (the user prints it to PDF).
//
// Everything is inlined — CSS and data — so the file works offline with nothing
// external. It mirrors the on-screen result (same i18n strings, same factual
// findings, same disclaimer) so the report == the screen. The only interpretation
// is the coarse level; finding text stays factual. The underlying module is never
// named.

import { t, tFinding, tLevel, tCategory, getLang } from '../i18n/index.js';
import { computeLevel } from '../analysis/level.js';
import { CATEGORY } from '../analysis/findings.js';
import { TOOL_NAME, TOOL_VERSION } from './version.js';

const CATEGORY_ORDER = [
  CATEGORY.REMOTE_MANAGEMENT, CATEGORY.APPS, CATEGORY.PERMISSIONS,
  CATEGORY.ACCOUNTS, CATEGORY.PAIRING_BACKUP, CATEGORY.UNIFIED_LOG,
];

const SEV_NAME = { 3: 'high', 2: 'medium', 1: 'info' };

function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function human(n) {
  if (!n) return '';
  if (n > 1048576) return (n / 1048576).toFixed(1) + ' MB';
  if (n > 1024) return (n / 1024).toFixed(1) + ' KB';
  return n + ' B';
}

// Returns a complete HTML document string for the given analysis, in the current
// display language.
export function buildHtmlReport(analysis) {
  const lang = getLang();
  const { level, counts } = computeLevel(analysis.findings);
  const lv = tLevel(level);
  const generated = new Date().toISOString();

  const parts = [];

  // --- Findings grouped by category ---
  const findingsHtml = [];
  if (analysis.findings.length === 0) {
    findingsHtml.push(`<div class="card"><p>${esc(t('ui.nothingFound'))}</p>` +
      `<p class="muted small">${esc(t('ui.nothingFoundNote'))}</p></div>`);
  } else {
    for (const cat of CATEGORY_ORDER) {
      const items = analysis.findings.filter((f) => f.category === cat);
      if (!items.length) continue;
      const rows = items.map((f) => {
        const loc = tFinding(f);
        const detail = loc.detail ? `<div class="detail">${esc(loc.detail)}</div>` : '';
        return `<div class="finding"><span class="dot ${SEV_NAME[f.severity]}"></span>` +
          `<div><div class="ftitle">${esc(loc.title)}</div>${detail}</div></div>`;
      }).join('');
      findingsHtml.push(`<div class="card"><h3>${esc(tCategory(cat))}</h3>${rows}</div>`);
    }
  }

  // --- Next steps ---
  const steps = (t('nextSteps.items') || []).map((s) => `<li>${esc(s)}</li>`).join('');

  // --- Provenance ---
  const prov = [];
  if (analysis.input) {
    if (analysis.inputName) prov.push(provRow(t('ui.inputName') || 'File', analysis.inputName));
    if (analysis.input.sha256) prov.push(provRow(t('ui.inputHash'), analysis.input.sha256, true));
    if (analysis.input.size) prov.push(provRow(t('ui.inputSize'), human(analysis.input.size)));
  }
  if (analysis.metadata) {
    const m = analysis.metadata;
    const dev = [m.deviceName, m.productType].filter(Boolean).join(' · ');
    if (dev) prov.push(provRow(t('ui.device'), dev));
    if (m.productVersion) prov.push(provRow(t('ui.iosVersion'), m.productVersion));
    if (m.backupDate) prov.push(provRow(t('ui.backupDate'), m.backupDate));
  }
  prov.push(provRow(t('ui.analyzedAt'), generated));

  const examined = (analysis.examinedFiles || []).map((f) =>
    `<tr><td class="mono small">${esc(f.sha256 || '')}</td><td class="small">${esc(f.name)}</td></tr>`).join('');

  // --- Assemble ---
  parts.push(`<!DOCTYPE html><html lang="${esc(lang)}"><head><meta charset="utf-8">`);
  parts.push(`<meta name="viewport" content="width=device-width, initial-scale=1">`);
  parts.push(`<title>${esc(TOOL_NAME)}</title>`);
  parts.push(`<style>${REPORT_CSS}</style></head><body>`);

  parts.push(`<header><h1>${esc(t('ui.appTitle'))}</h1>` +
    `<p class="muted small">${esc(TOOL_NAME)} v${esc(TOOL_VERSION)} — ${esc(generated)}</p></header>`);

  parts.push(`<div class="banner level-${esc(level)}">` +
    `<div class="badge">${level === 'none' ? '✓' : level === 'few' ? '!' : '⚠'}</div>` +
    `<div><div class="blabel">${esc(lv.label)}</div><div class="bdesc">${esc(lv.desc)}</div></div></div>`);

  parts.push(`<div class="card disclaimer"><strong>${esc(t('disclaimer.title'))}</strong>` +
    `<p class="muted">${esc(t('disclaimer.body'))}</p></div>`);

  if (analysis.kind === 'backup' && analysis.encrypted) {
    parts.push(`<div class="card note">${esc(t('ui.encryptedBackupNote'))}</div>`);
  }

  parts.push(`<h2>${esc(t('ui.findingsTitle'))}</h2>`);
  parts.push(findingsHtml.join(''));

  parts.push(`<div class="card"><h3>${esc(t('nextSteps.title'))}</h3><ul>${steps}</ul></div>`);

  parts.push(`<div class="card"><h3>${esc(t('ui.provenanceTitle'))}</h3>${prov.join('')}`);
  if (examined) {
    parts.push(`<table class="files"><thead><tr><th>SHA-256</th><th>${esc(t('ui.fileColumn') || 'File')}</th></tr></thead><tbody>${examined}</tbody></table>`);
  }
  parts.push(`<p class="muted small">${esc(t('report.localNote'))}</p></div>`);

  parts.push(`</body></html>`);
  return parts.join('\n');
}

function provRow(k, v, mono) {
  return `<div class="prow"><span class="pk">${esc(k)}</span>` +
    `<span class="pv${mono ? ' mono' : ''}">${esc(v)}</span></div>`;
}

// Trimmed, self-contained stylesheet — same warm, calm palette as the site.
const REPORT_CSS = `
:root{--bg:#fdf6f5;--panel:#fff;--text:#3b343b;--muted:#8a7d84;--rose:#d98aa0;
--rose-strong:#c2607c;--rose-soft:#f7e3e8;--border:#f0d9de}
*{box-sizing:border-box}
body{margin:0;padding:2rem;max-width:820px;margin:0 auto;background:var(--bg);
color:var(--text);font:16px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
h1{color:var(--rose-strong);font-size:1.4rem;margin:0 0 .2rem}
h2{font-size:1.15rem;margin:1.6rem 0 .6rem}
h3{font-size:1rem;margin:0 0 .6rem}
.muted{color:var(--muted)}.small{font-size:.85em}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}
.card{background:var(--panel);border:1px solid var(--border);border-radius:14px;
padding:1.1rem 1.25rem;margin:.8rem 0}
.banner{display:flex;gap:1rem;align-items:center;border-radius:16px;padding:1.1rem 1.25rem;margin:1rem 0}
.banner .badge{width:44px;height:44px;border-radius:50%;display:flex;align-items:center;
justify-content:center;font-size:1.4rem;color:#fff;flex:0 0 auto}
.level-none{background:#eef7ee}.level-none .badge{background:#5fa672}
.level-few{background:#fdf3e6}.level-few .badge{background:#d9942f}
.level-several{background:var(--rose-soft)}.level-several .badge{background:var(--rose-strong)}
.blabel{font-weight:600;font-size:1.05rem}.bdesc{color:var(--muted)}
.disclaimer{border-color:var(--rose)}
.note{background:var(--rose-soft);border-color:var(--rose)}
.finding{display:flex;gap:.6rem;padding:.5rem 0;border-top:1px solid var(--border)}
.finding:first-of-type{border-top:0}
.dot{width:10px;height:10px;border-radius:50%;margin-top:.45rem;flex:0 0 auto}
.dot.high{background:var(--rose-strong)}.dot.medium{background:#d9942f}.dot.info{background:#9bb3c9}
.ftitle{font-weight:600}.detail{color:var(--muted);font-size:.92em}
ul{margin:.2rem 0;padding-left:1.2rem}li{margin:.25rem 0}
.prow{display:flex;gap:1rem;padding:.2rem 0}.pk{color:var(--muted);min-width:150px}
.pv{flex:1}
table.files{width:100%;border-collapse:collapse;margin-top:.8rem}
table.files th{text-align:left;color:var(--muted);font-weight:600;border-bottom:1px solid var(--border);padding:.3rem .4rem}
table.files td{padding:.25rem .4rem;border-bottom:1px solid var(--border);vertical-align:top}
@media print{body{background:#fff;padding:0}.card,.banner{break-inside:avoid}}
`;
