// Render the analysis result: the 3-level indicator, the factual findings grouped by
// category, the disclaimer, the next steps, the provenance block, and a raw-data
// toggle. All text comes from the i18n layer; the only interpretation shown is the
// severity level.

import { el, clear } from './dom.js';
import { t, tFinding, tLevel, tCategory, getLang } from '../i18n/index.js';
import { computeLevel, LEVEL } from '../analysis/level.js';
import { CATEGORY } from '../analysis/findings.js';

const CATEGORY_ORDER = [
  CATEGORY.REMOTE_MANAGEMENT, CATEGORY.APPS, CATEGORY.PERMISSIONS,
  CATEGORY.ACCOUNTS, CATEGORY.PAIRING_BACKUP, CATEGORY.UNIFIED_LOG,
];

const SEV_CLASS = { 3: 'sev-high', 2: 'sev-medium', 1: 'sev-info' };

export function renderResults(container, analysis, handlers = {}) {
  clear(container);
  const { level, counts } = computeLevel(analysis.findings);

  // --- Level banner ---
  const lv = tLevel(level);
  container.appendChild(el('div', { class: `level-banner level-${level}` }, [
    el('div', { class: 'level-badge' }, [levelIcon(level)]),
    el('div', {}, [
      el('div', { class: 'level-label' }, lv.label),
      el('div', { class: 'level-desc' }, lv.desc),
    ]),
  ]));

  // --- Disclaimer ---
  container.appendChild(el('div', { class: 'card disclaimer' }, [
    el('strong', {}, t('disclaimer.title')),
    el('p', { class: 'muted' }, t('disclaimer.body')),
  ]));

  // Encrypted-backup note.
  if (analysis.kind === 'backup' && analysis.encrypted) {
    container.appendChild(el('div', { class: 'card note' }, t('ui.encryptedBackupNote')));
  }

  // --- Findings ---
  container.appendChild(el('h2', {}, t('ui.findingsTitle')));
  if (analysis.findings.length === 0) {
    container.appendChild(el('div', { class: 'card' }, [
      el('p', {}, t('ui.nothingFound')),
      el('p', { class: 'muted small' }, t('ui.nothingFoundNote')),
    ]));
  } else {
    for (const cat of CATEGORY_ORDER) {
      const items = analysis.findings.filter((f) => f.category === cat);
      if (!items.length) continue;
      const list = el('div', { class: 'card' }, [el('h3', {}, tCategory(cat))]);
      for (const f of items) {
        const loc = tFinding(f);
        list.appendChild(el('div', { class: 'finding' }, [
          el('span', { class: `sev-dot ${SEV_CLASS[f.severity]}`, title: `severity ${f.severity}` }),
          el('div', {}, [
            el('div', { class: 'finding-title' }, loc.title),
            loc.detail ? el('div', { class: 'finding-detail muted' }, loc.detail) : null,
          ]),
        ]));
      }
      container.appendChild(list);
    }
  }

  // --- Next steps ---
  const steps = t('nextSteps.items') || [];
  container.appendChild(el('div', { class: 'card next-steps' }, [
    el('h3', {}, t('nextSteps.title')),
    el('ul', {}, steps.map((s) => el('li', {}, s))),
  ]));

  // --- Provenance ---
  container.appendChild(renderProvenance(analysis));

  // --- Actions (report / bundle / new analysis) ---
  const actions = el('div', { class: 'actions' }, [
    handlers.onReport ? el('button', { class: 'btn primary', onClick: handlers.onReport }, t('ui.downloadReport')) : null,
    handlers.onBundle ? el('button', { class: 'btn', onClick: handlers.onBundle }, t('ui.downloadBundle')) : null,
    handlers.onReset ? el('button', { class: 'btn ghost', onClick: handlers.onReset }, t('ui.newAnalysis')) : null,
  ]);
  container.appendChild(actions);

  // --- Raw-data toggle ---
  container.appendChild(renderRaw(analysis));
}

function renderProvenance(analysis) {
  const rows = [];
  const add = (k, v) => { if (v) rows.push(el('div', { class: 'prov-row' }, [el('span', { class: 'prov-k' }, k), el('span', { class: 'prov-v mono' }, String(v))])); };
  if (analysis.input) {
    add(t('ui.inputHash'), analysis.input.sha256);
    add(t('ui.inputSize'), human(analysis.input.size));
  }
  if (analysis.metadata) {
    add(t('ui.device'), [analysis.metadata.deviceName, analysis.metadata.productType].filter(Boolean).join(' · '));
    add(t('ui.iosVersion'), analysis.metadata.productVersion);
    add(t('ui.backupDate'), analysis.metadata.backupDate);
  }
  add(t('ui.analyzedAt'), new Date().toISOString());
  return el('details', { class: 'card prov' }, [
    el('summary', {}, t('ui.provenanceTitle')),
    el('div', {}, rows),
    el('div', { class: 'prov-sources muted small' }, (analysis.sources || []).join('\n')),
  ]);
}

function renderRaw(analysis) {
  const pre = el('pre', {}, JSON.stringify({ findings: analysis.findings, raw: analysis.raw }, null, 2));
  return el('details', { class: 'card raw' }, [
    el('summary', {}, t('ui.rawToggle')),
    pre,
  ]);
}

function levelIcon(level) {
  if (level === LEVEL.NONE) return el('span', { class: 'icon' }, '✓');
  if (level === LEVEL.FEW) return el('span', { class: 'icon' }, '!');
  return el('span', { class: 'icon' }, '⚠');
}

function human(n) {
  if (n > 1048576) return (n / 1048576).toFixed(1) + ' MB';
  if (n > 1024) return (n / 1024).toFixed(1) + ' KB';
  return n + ' B';
}
