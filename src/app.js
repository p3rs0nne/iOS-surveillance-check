// Browser entry point: input handling (sysdiagnose file / backup folder), language
// switching, and rendering the results. All analysis runs locally; no network.

import { extractSysdiagnose } from './sysdiagnose/extract.js';
import { analyzeSysdiagnoseAsync } from './sysdiagnose/collect.js';
import { readBackup } from './backup/reader.js';
import { analyzeBackup } from './backup/collect.js';
import { renderResults } from './ui/results.js';
import { buildHtmlReport } from './report/html-report.js';
import { buildExecLog } from './report/exec-log.js';
import { buildBundle } from './report/bundle-zip.js';
import { t, getLang, setLang, onLangChange, availableLanguages } from './i18n/index.js';

const $ = (id) => document.getElementById(id);

const dzSys = $('dropzone-sysdiagnose');
const dzBak = $('dropzone-backup');
const inputSection = $('input-section');
const statusSection = $('status');
const statusText = $('status-text');
const progress = $('progress');
const resultsSection = $('results');

let lastAnalysis = null; // keep for re-render on language change
let lastFiles = null;    // examined-file bytes (sysdiagnose) for the ZIP bundle

// --- Static translations + language switch ---------------------------------

function applyI18n() {
  document.documentElement.lang = getLang();
  for (const node of document.querySelectorAll('[data-i18n]')) {
    node.textContent = t(node.getAttribute('data-i18n'));
  }
  buildLangSwitch();
}

function buildLangSwitch() {
  const host = $('lang-switch');
  host.textContent = '';
  const langs = availableLanguages();
  langs.forEach((l, i) => {
    const btn = document.createElement('button');
    btn.className = 'lang-btn' + (l.code === getLang() ? ' active' : '');
    btn.textContent = l.code.toUpperCase();
    btn.title = l.name;
    btn.addEventListener('click', () => setLang(l.code));
    host.appendChild(btn);
    if (i < langs.length - 1) host.appendChild(document.createTextNode(' · '));
  });
}

onLangChange(() => {
  applyI18n();
  if (lastAnalysis) renderResults(resultsSection, lastAnalysis, resultHandlers());
});

// --- "How to get this file" guide ------------------------------------------

const guideDialog = $('guide-dialog');

function buildGuide() {
  const host = $('guide-content');
  host.textContent = '';
  const h = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };

  host.appendChild(h('h2', null, t('guide.title')));
  host.appendChild(h('p', 'muted', t('guide.intro')));
  const ol = document.createElement('ol');
  for (const step of t('guide.steps') || []) ol.appendChild(h('li', null, step));
  host.appendChild(ol);
  host.appendChild(h('p', 'note-inline', t('guide.note')));
  host.appendChild(h('h3', null, t('guide.backupTitle')));
  host.appendChild(h('p', 'muted', t('guide.backupBody')));
}

$('guide-link').addEventListener('click', () => {
  buildGuide();
  if (typeof guideDialog.showModal === 'function') guideDialog.showModal();
  else guideDialog.setAttribute('open', '');
});
$('guide-close').addEventListener('click', () => guideDialog.close());
guideDialog.addEventListener('click', (e) => { if (e.target === guideDialog) guideDialog.close(); });

// --- Tabs ------------------------------------------------------------------

$('tab-sysdiagnose').addEventListener('click', () => switchTab('sysdiagnose'));
$('tab-backup').addEventListener('click', () => switchTab('backup'));

function switchTab(which) {
  const sys = which === 'sysdiagnose';
  $('tab-sysdiagnose').classList.toggle('active', sys);
  $('tab-backup').classList.toggle('active', !sys);
  $('tab-sysdiagnose').setAttribute('aria-selected', String(sys));
  $('tab-backup').setAttribute('aria-selected', String(!sys));
  dzSys.hidden = !sys;
  dzBak.hidden = sys;
}

// --- Input wiring ----------------------------------------------------------

$('file-sysdiagnose').addEventListener('change', (e) => {
  if (e.target.files[0]) analyzeSysdiagnoseFile(e.target.files[0]);
});
$('file-backup').addEventListener('change', (e) => {
  if (e.target.files.length) analyzeBackupFolder(e.target.files);
});

for (const dz of [dzSys]) {
  dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('over'); });
  dz.addEventListener('dragleave', () => dz.classList.remove('over'));
  dz.addEventListener('drop', (e) => {
    e.preventDefault(); dz.classList.remove('over');
    if (e.dataTransfer.files[0]) analyzeSysdiagnoseFile(e.dataTransfer.files[0]);
  });
}

// --- Analysis flows --------------------------------------------------------

function begin() {
  inputSection.hidden = true;
  resultsSection.hidden = true;
  statusSection.hidden = false;
  progress.removeAttribute('value');
}

function fail(err) {
  statusText.textContent = t('ui.errorPrefix') + ' ' + err;
}

async function analyzeSysdiagnoseFile(file) {
  begin();
  statusText.textContent = t('ui.reading');
  try {
    const extract = await extractSysdiagnose(file.stream(), {
      onProgress: (p) => {
        statusText.textContent = p.phase === 'reading'
          ? `${t('ui.reading')} ${human(p.bytesRead)}`
          : `${t('ui.analyzing')} (${p.filesKept || 0})`;
      },
    });
    if (extract.stats.filesKept === 0) { fail(t('ui.notRecognized')); return; }
    const analysis = await analyzeSysdiagnoseAsync(extract);
    analysis.inputName = file.name;
    lastFiles = extract.files; // Map<name, {bytes,...}> for the bundle
    show(analysis);
  } catch (err) {
    fail(err.message || String(err));
  }
}

async function analyzeBackupFolder(fileList) {
  begin();
  statusText.textContent = t('ui.analyzing');
  try {
    // Map each file's relative path (without the top folder) to the File object.
    const byRel = new Map();
    for (const f of fileList) {
      const rel = (f.webkitRelativePath || f.name).split('/').slice(1).join('/');
      byRel.set(rel, f);
    }
    const source = {
      async read(rel) {
        const f = byRel.get(rel) || [...byRel.entries()].find(([k]) => k.endsWith('/' + rel) || k === rel)?.[1];
        if (!f) return null;
        return new Uint8Array(await f.arrayBuffer());
      },
    };
    const reader = await readBackup(source);
    const analysis = analyzeBackup(reader);
    lastFiles = null; // backup reader keeps only metadata hashes, not bytes
    show(analysis);
  } catch (err) {
    fail(err.message || String(err));
  }
}

function show(analysis) {
  lastAnalysis = analysis;
  statusSection.hidden = true;
  resultsSection.hidden = false;
  renderResults(resultsSection, analysis, resultHandlers());
}

function resultHandlers() {
  return {
    onReport: () => {
      const html = buildHtmlReport(lastAnalysis);
      download(new Blob([html], { type: 'text/html' }), reportBaseName() + '.html');
    },
    onBundle: () => {
      const execLog = buildExecLog(lastAnalysis);
      const reportHtml = buildHtmlReport(lastAnalysis);
      const zip = buildBundle(lastAnalysis, { reportHtml, execLog, fileBytes: lastFiles });
      download(new Blob([zip], { type: 'application/zip' }), reportBaseName() + '.zip');
    },
    onReset: () => {
      lastAnalysis = null;
      lastFiles = null;
      resultsSection.hidden = true;
      inputSection.hidden = false;
      $('file-sysdiagnose').value = '';
      $('file-backup').value = '';
    },
  };
}

// A stable, descriptive base name for the downloaded report/bundle.
function reportBaseName() {
  const date = new Date().toISOString().slice(0, 10);
  return `iphone-check-${date}`;
}

// Trigger a local download of a Blob. Uses an object URL + a synthetic anchor
// click; this is a local save, not a network request, so the strict CSP allows it.
function download(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}

function human(n) {
  if (n > 1048576) return (n / 1048576).toFixed(1) + ' MB';
  if (n > 1024) return (n / 1024).toFixed(1) + ' KB';
  return n + ' B';
}

applyI18n();
