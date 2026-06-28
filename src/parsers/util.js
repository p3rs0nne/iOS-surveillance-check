// Small shared parser helpers: text decoding, timestamp conversions, byte slicing.

const utf8 = new TextDecoder('utf-8', { fatal: false });

// Decode bytes (or pass through a string) to text, tolerating UTF-16/Latin-1.
export function decodeText(value) {
  if (value == null) return '';
  if (typeof value === 'string') return value;
  if (value instanceof Uint8Array) {
    // Heuristic: a BOM or many NULs suggests UTF-16.
    if (value.length >= 2 && ((value[0] === 0xff && value[1] === 0xfe) || (value[0] === 0xfe && value[1] === 0xff))) {
      const le = value[0] === 0xff;
      return new TextDecoder(le ? 'utf-16le' : 'utf-16be', { fatal: false }).decode(value);
    }
    return utf8.decode(value);
  }
  return String(value);
}

export function splitLines(value, maxLines = 200000) {
  const text = decodeText(value);
  const lines = text.split(/\r\n|\r|\n/);
  return lines.length > maxLines ? lines.slice(0, maxLines) : lines;
}

// Return the substring between the first `start` and the following `end`
// (mirrors _str_between in the Python module).
export function strBetween(text, start, end) {
  const i = text.indexOf(start);
  if (i < 0) return '';
  const rest = text.slice(i + start.length);
  const j = rest.indexOf(end);
  return j < 0 ? '' : rest.slice(0, j);
}

// --- Timestamp conversions, all -> ISO 8601 UTC string (or '' on failure) ---

const COCOA_EPOCH_OFFSET = 978307200; // seconds between 1970-01-01 and 2001-01-01

export function cocoaToUtc(value) {
  if (value === '' || value == null) return '';
  let n = typeof value === 'string' ? Number(value) : value;
  if (!isFinite(n)) return String(value);
  // Core Data timestamps can be seconds or (rarely) include sub-second; treat as seconds.
  const ms = (n + COCOA_EPOCH_OFFSET) * 1000;
  const d = new Date(ms);
  return isNaN(d.getTime()) ? String(value) : d.toISOString();
}

export function unixToUtc(value) {
  if (value === '' || value == null) return '';
  let n = typeof value === 'string' ? Number(value) : value;
  if (!isFinite(n)) return String(value);
  // Accept seconds, milliseconds, or nanoseconds by magnitude.
  if (n > 1e17) n = n / 1e9;          // ns
  else if (n > 1e14) n = n / 1e6;     // µs
  else if (n > 1e11) n = n / 1e3;     // ms
  const d = new Date(n * 1000);
  return isNaN(d.getTime()) ? String(value) : d.toISOString();
}

// JS Date or ISO-ish -> ISO UTC.
export function dateToUtc(value) {
  if (value === '' || value == null) return '';
  if (value instanceof Date) return isNaN(value.getTime()) ? '' : value.toISOString();
  const d = new Date(value);
  return isNaN(d.getTime()) ? String(value) : d.toISOString();
}
