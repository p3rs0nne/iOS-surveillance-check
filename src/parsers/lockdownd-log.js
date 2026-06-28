// Parser for lockdownd.log — pairing and local-backup traces.
//
// Ported from _read_lockdown_pairing in Surveillance.py. Extracts, from the plain
// text log: handle_pair host identifiers (trusted computer names / SystemBUID /
// HostID), host-set values written by a connected computer (last backup computer
// name/type/date), explicit "host is trusted" lines, and the AppleMobileBackup ->
// com.apple.mobilebackup2 spawn that marks a Finder/iTunes backup.
//
// Returns normalised facts (no user-facing prose); findings.js turns them into
// localized findings. `rawRows` is kept for the raw-data view.

import { splitLines, cocoaToUtc } from './util.js';

const TS_RE = /^(\d{2}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)/;
const PREPARE_RE = /handle_pair:\s*Preparing to pair for\s+(.+?)\s*\./;
const FIELD_RE = /^\s*(HostName|SystemBUID|HostID|MarketingName)\s*=\s*"?([^";]+)"?/;
const SET_RE = /handle_set_value:\s*(.+?)\s+attempting to set\s+\[([^\]]*)\]:\[([^\]]+)\]\s+to\s+\[([^\]]*)\]/i;
const TRUST_RE = /handle_is_host_trusted:\s*Host client\s+(\S+)\s+is trusted/i;
const AMB_RE = /AppleMobileBackup\s+attempting to spawn\s+com\.apple\.mobilebackup/i;

const INTERESTING_SET_KEYS = new Set([
  'LastBackupComputerName', 'LastBackupComputerType', 'LastiTunesBackupDate',
  'HostName', 'SystemBUID',
]);

export function parseLockdowndLog(bytes, sourceFile) {
  const lines = splitLines(bytes);
  const pairings = [];     // { actor, timestamp, HostName, MarketingName, SystemBUID, HostID }
  const setValues = [];    // { actor, key, value, timestamp }
  const trustedHosts = []; // { client, timestamp }
  const backupSpawns = []; // { timestamp }
  const hostNames = new Set();
  let imazingSeen = false;

  let currentActor = '';
  let currentTs = '';
  let inBlock = false;
  let depth = 0;
  let block = null;
  const seenPair = new Set();
  const seenTrust = new Set();
  let ambSeen = false;

  const emit = (b) => {
    const key = [b.SystemBUID, b.HostName, b.actor].join('|');
    if (seenPair.has(key)) return;
    seenPair.add(key);
    if (b.HostName) hostNames.add(b.HostName);
    pairings.push(b);
  };

  for (const line of lines) {
    const tsm = TS_RE.exec(line);
    if (tsm) currentTs = tsm[1];

    const prep = PREPARE_RE.exec(line);
    if (prep) {
      currentActor = prep[1].trim();
      if (/imazing/i.test(currentActor)) imazingSeen = true;
    }

    if (!inBlock && line.includes('handle_pair: Pair message: {')) {
      inBlock = true; depth = 1;
      block = { actor: currentActor, timestamp: currentTs };
      continue;
    }

    if (inBlock) {
      const fm = FIELD_RE.exec(line);
      if (fm && !(fm[1] in block)) block[fm[1]] = fm[2].trim();
      // Track brace depth so cert lines containing '}' don't end the block early.
      for (const ch of line) { if (ch === '{') depth++; else if (ch === '}') depth--; }
      if (depth <= 0) { inBlock = false; emit(block); block = null; }
      continue;
    }

    const sm = SET_RE.exec(line);
    if (sm && INTERESTING_SET_KEYS.has(sm[3])) {
      const actor = sm[1].trim();
      const key = sm[3];
      let value = sm[4].trim();
      if (key === 'LastiTunesBackupDate') value = cocoaToUtc(value);
      if ((key === 'LastBackupComputerName' || key === 'HostName') && value) hostNames.add(value);
      setValues.push({ actor, key, value, timestamp: currentTs });
      continue;
    }

    const tm = TRUST_RE.exec(line);
    if (tm) {
      const client = tm[1];
      if (!seenTrust.has(client)) { seenTrust.add(client); trustedHosts.push({ client, timestamp: currentTs }); }
      continue;
    }

    if (AMB_RE.test(line) && !ambSeen) {
      ambSeen = true;
      backupSpawns.push({ timestamp: currentTs });
    }
  }

  return {
    sourceFile,
    pairings,
    setValues,
    trustedHosts,
    backupSpawns,
    hostNames: [...hostNames].filter(Boolean),
    imazingSeen,
  };
}
