// TCC.db reader — sensitive privacy permissions.
//
// Ported from _read_tcc / _tcc_access_label in the forensic reference module. Reads
// the `access` table for the surveillance-relevant services (microphone, camera,
// photos, motion, location) and decodes the access value the same standard way:
//   modern schema (auth_value column): 0=Not allowed, 2=Allowed, 3=Limited
//   legacy schema (allowed column)   : 0=Not allowed, 1=Allowed
//
// Returns normalised per-grant records; the analysis layer aggregates per app and
// applies the stalkerware-app list.

import { openDatabase, queryAll, tableExists, columnExists, quoteId } from './sqlite.js';
import { SENSITIVE_TCC_SERVICES } from '../analysis/reference-data.js';
import { unixToUtc } from './util.js';

function accessLabel(rawValue, hasAuthValue) {
  if (rawValue == null) return '';
  if (hasAuthValue) return ({ 0: 'Not allowed', 2: 'Allowed', 3: 'Limited' })[rawValue] || String(rawValue);
  return ({ 0: 'Not allowed', 1: 'Allowed' })[rawValue] || String(rawValue);
}

export async function parseTcc(dbBytes, walBytes, sourceFile) {
  const db = await openDatabase(dbBytes, walBytes);
  try {
    if (!tableExists(db, 'access')) return { sourceFile, grants: [] };

    const hasAuthValue = columnExists(db, 'access', 'auth_value');
    const hasLastModified = columnExists(db, 'access', 'last_modified');
    const accessColumn = hasAuthValue ? 'auth_value' : 'allowed';
    const cols = (hasLastModified ? ['last_modified'] : []).concat(['client', 'service', accessColumn]);

    const services = Object.keys(SENSITIVE_TCC_SERVICES);
    const placeholders = services.map(() => '?').join(', ');
    const sql = `SELECT ${cols.map(quoteId).join(', ')} FROM access `
      + `WHERE service IN (${placeholders}) ORDER BY client, service`;

    const grants = [];
    for (const row of queryAll(db, sql, services)) {
      const rawAccess = row[accessColumn];
      const allowed = (hasAuthValue && (rawAccess === 2 || rawAccess === 3))
        || (!hasAuthValue && rawAccess === 1);
      grants.push({
        client: row.client,
        service: String(row.service).replace('kTCCService', ''),
        serviceKey: row.service,
        access: accessLabel(rawAccess, hasAuthValue),
        allowed,
        lastModified: hasLastModified ? unixToUtc(row.last_modified) : '',
        sourceFile,
      });
    }
    return { sourceFile, grants };
  } finally {
    db.close();
  }
}
