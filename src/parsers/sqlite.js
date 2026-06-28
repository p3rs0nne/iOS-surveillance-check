// sql.js loader (vendored WASM, never from a CDN) + a tiny open() helper that
// merges a WAL before handing the bytes to SQLite.
//
// Works in the browser (locateFile -> relative vendored URL) and in Node (absolute
// path), so the same code runs under the test harness and in production.

import { mergeWal } from './apply-wal.js';

let sqlPromise = null;

async function loadInitSqlJs() {
  const base = new URL('../../vendor/sql.js/', import.meta.url);
  const wasmUrl = new URL('sql-wasm.wasm', base);
  const isNode = typeof process !== 'undefined' && process.versions && process.versions.node;

  // sql-wasm.js is a UMD bundle. In the browser it is loaded once via a <script>
  // tag (see index.html), which sets globalThis.initSqlJs. In Node we require the
  // CommonJS copy. Either way we end up with the initSqlJs factory.
  let initSqlJs = globalThis.initSqlJs;
  if (!initSqlJs && isNode) {
    const { createRequire } = await import('node:module');
    const require = createRequire(import.meta.url);
    initSqlJs = require('../../vendor/sql.js/sql-wasm.cjs');
  }
  if (typeof initSqlJs !== 'function') {
    throw new Error('sql.js (initSqlJs) not available; ensure sql-wasm.js is loaded.');
  }

  // Node can read the .wasm from disk (locateFile -> filesystem path). The browser
  // cannot: our CSP (`connect-src 'none'`) blocks fetch/XHR, so Emscripten's default
  // fetch of the .wasm fails. Instead we hand SQLite the bytes directly via
  // `wasmBinary`, decoded from a base64-inlined module — keeping everything local.
  if (isNode) {
    return initSqlJs({ locateFile: () => fileURLToPath(wasmUrl) });
  }
  const { default: b64 } = await import('../../vendor/sql.js/sql-wasm.wasm.base64.js');
  return initSqlJs({ wasmBinary: base64ToBytes(b64) });
}

function base64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function fileURLToPath(url) {
  // Minimal file:// -> path (avoids importing node:url in the browser build).
  let p = decodeURIComponent(new URL(url).pathname);
  if (/^\/[A-Za-z]:/.test(p)) p = p.slice(1); // Windows drive
  return p;
}

export function getSql() {
  if (!sqlPromise) sqlPromise = loadInitSqlJs();
  return sqlPromise;
}

// Open a database from its main-file bytes plus optional WAL/SHM bytes.
// Returns a sql.js Database. Caller must db.close() when done.
export async function openDatabase(dbBytes, walBytes) {
  const SQL = await getSql();
  const merged = mergeWal(dbBytes, walBytes);
  return new SQL.Database(merged);
}

// Convenience: run a query and return an array of plain row objects.
export function queryAll(db, sql, params = []) {
  const stmt = db.prepare(sql);
  try {
    stmt.bind(params);
    const rows = [];
    while (stmt.step()) rows.push(stmt.getAsObject());
    return rows;
  } finally {
    stmt.free();
  }
}

export function tableExists(db, name) {
  const rows = queryAll(db, "SELECT 1 FROM sqlite_master WHERE type IN ('table','view') AND name = ?", [name]);
  return rows.length > 0;
}

export function columnExists(db, table, column) {
  try {
    const rows = queryAll(db, `PRAGMA table_info(${quoteId(table)})`);
    return rows.some((r) => r.name === column);
  } catch {
    return false;
  }
}

export function quoteId(id) {
  return '"' + String(id).replace(/"/g, '""') + '"';
}
