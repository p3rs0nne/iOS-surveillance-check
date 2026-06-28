// Derive the 3-level indicator from the findings' severities.
//
// This is the only place the tool turns facts into a coarse "level". It deliberately
// stays coarse and is always shown next to the full fact list and a "this is an
// indication, not a proof" disclaimer (the parser/collectors never assign a verdict).
//
//   'none'    — nothing of note was found
//   'few'     — a few elements worth reviewing (low/medium signals, nothing strong)
//   'several' — several elements; encourage seeking help
//
// Rule: any HIGH severity, or two or more MEDIUM, => 'several'. A single MEDIUM, or
// only INFO-level facts => 'few'. No findings => 'none'.

import { SEV } from './reference-data.js';

export const LEVEL = { NONE: 'none', FEW: 'few', SEVERAL: 'several' };

export function computeLevel(findings) {
  let high = 0, medium = 0, info = 0;
  for (const f of findings) {
    if (f.severity === SEV.HIGH) high++;
    else if (f.severity === SEV.MEDIUM) medium++;
    else info++;
  }

  let level;
  if (findings.length === 0) level = LEVEL.NONE;
  else if (high > 0 || medium >= 2) level = LEVEL.SEVERAL;
  else if (medium === 1 || info > 0) level = LEVEL.FEW;
  else level = LEVEL.NONE;

  return { level, counts: { high, medium, info, total: findings.length } };
}
