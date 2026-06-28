// Merge a SQLite WAL (write-ahead log) into the main database image.
//
// sql.js loads only the main .db file; any pages still living in the -wal sidecar
// (very common in a sysdiagnose, where TCC.db ships with a large uncheckpointed
// WAL) would otherwise be invisible. iOS keeps recent permission grants in the WAL,
// so missing it would mean missing exactly the data we care about.
//
// We reconstruct the committed database the way SQLite would on checkpoint: replay
// valid frames (matching the WAL header salts), last-write-wins per page, and take
// the database size from the final commit frame. Best-effort, read-only.
//
// SQLite WAL format: 32-byte header, then frames of [24-byte frame header + page].

const WAL_MAGIC_LE = 0x377f0682;
const WAL_MAGIC_BE = 0x377f0683;

function be32(b, o) { return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0; }

export function mergeWal(dbBytes, walBytes) {
  if (!walBytes || walBytes.length < 32) return dbBytes;

  const magic = be32(walBytes, 0);
  if (magic !== WAL_MAGIC_LE && magic !== WAL_MAGIC_BE) return dbBytes; // not a WAL
  let pageSize = be32(walBytes, 8);
  if (pageSize === 1) pageSize = 65536;
  if (!pageSize || (pageSize & (pageSize - 1)) !== 0) return dbBytes; // not power of two
  const salt1 = be32(walBytes, 16);
  const salt2 = be32(walBytes, 20);

  const frameHdr = 24;
  const frameSize = frameHdr + pageSize;

  // Replay frames; buffer each transaction and only commit on a commit frame.
  const committedPages = new Map(); // pageNo -> Uint8Array(pageSize)
  let dbSizePages = 0;
  let pending = new Map();
  let off = 32;
  while (off + frameSize <= walBytes.length) {
    const pageNo = be32(walBytes, off);
    const commitSize = be32(walBytes, off + 4);
    const fSalt1 = be32(walBytes, off + 8);
    const fSalt2 = be32(walBytes, off + 12);
    if (fSalt1 !== salt1 || fSalt2 !== salt2) break; // end of valid frames
    const pageData = walBytes.subarray(off + frameHdr, off + frameSize);
    pending.set(pageNo, pageData);
    if (commitSize !== 0) {
      // Commit: fold pending into committed, record final db size.
      for (const [p, d] of pending) committedPages.set(p, d);
      dbSizePages = commitSize;
      pending = new Map();
    }
    off += frameSize;
  }

  if (committedPages.size === 0) return dbBytes;

  // Build the merged image. Size = max(dbSize from commit, original, highest page).
  let maxPage = dbSizePages;
  for (const p of committedPages.keys()) if (p > maxPage) maxPage = p;
  const origPages = Math.floor(dbBytes.length / pageSize);
  if (origPages > maxPage) maxPage = origPages;

  const out = new Uint8Array(maxPage * pageSize);
  out.set(dbBytes.subarray(0, Math.min(dbBytes.length, out.length)), 0);
  for (const [pageNo, data] of committedPages) {
    if (pageNo < 1) continue;
    out.set(data, (pageNo - 1) * pageSize);
  }
  // If the final commit shrank the db, truncate to it.
  if (dbSizePages > 0 && dbSizePages * pageSize <= out.length) {
    return out.subarray(0, dbSizePages * pageSize);
  }
  return out;
}
