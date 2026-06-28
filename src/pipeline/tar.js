// Streaming tar reader.
//
// Consumes an async iterable of Uint8Array chunks (e.g. the output of gunzip) and
// yields one entry at a time. A `shouldKeep(name)` predicate decides, per entry,
// whether its body is collected into memory or discarded on the fly. This is the
// heart of the "pré-tri": for a 243 MB sysdiagnose we keep only the ~300 KB of
// files we actually parse and throw the rest away as it streams past — peak memory
// stays at the size of the kept subset, not the archive.
//
// Handles the POSIX ustar header plus the two long-name conventions Apple's tar
// uses: PAX extended headers (typeflag 'x', `path=` record) and GNU long names
// (typeflag 'L').

const BLOCK = 512;

function parseOctal(bytes, offset, length) {
  // Trailing NUL/space terminated octal. Tolerate all-zero (== 0).
  let s = '';
  for (let i = offset; i < offset + length; i++) {
    const c = bytes[i];
    if (c === 0 || c === 0x20) { if (s) break; else continue; }
    s += String.fromCharCode(c);
  }
  return s ? parseInt(s, 8) : 0;
}

function cString(bytes, offset, length) {
  let end = offset;
  const max = offset + length;
  while (end < max && bytes[end] !== 0) end++;
  return new TextDecoder().decode(bytes.subarray(offset, end));
}

// A minimal pull reader over an async iterable of Uint8Array.
function makeReader(source) {
  const iterator = source[Symbol.asyncIterator]();
  let queue = [];      // pending chunks not yet consumed
  let queued = 0;      // bytes available across queue
  let done = false;

  async function pull() {
    if (done) return false;
    const { value, done: d } = await iterator.next();
    if (d) { done = true; return false; }
    if (value && value.length) { queue.push(value); queued += value.length; }
    return true;
  }

  async function ensure(n) {
    while (queued < n && !done) await pull();
    return queued >= n;
  }

  // Read exactly n bytes (assembling across chunks). Returns null at clean EOF.
  async function read(n) {
    if (n === 0) return new Uint8Array(0);
    const ok = await ensure(n);
    if (!ok && queued === 0) return null;
    const out = new Uint8Array(Math.min(n, queued));
    let filled = 0;
    while (filled < out.length) {
      const head = queue[0];
      const take = Math.min(head.length, out.length - filled);
      out.set(head.subarray(0, take), filled);
      filled += take;
      if (take === head.length) { queue.shift(); }
      else { queue[0] = head.subarray(take); }
      queued -= take;
    }
    return out;
  }

  // Discard n bytes without keeping them (for skipped bodies / padding).
  async function skip(n) {
    let remaining = n;
    while (remaining > 0) {
      if (queued === 0) { const got = await pull(); if (!got) break; }
      if (queued === 0) break;
      const head = queue[0];
      if (head.length <= remaining) {
        remaining -= head.length; queued -= head.length; queue.shift();
      } else {
        queue[0] = head.subarray(remaining); queued -= remaining; remaining = 0;
      }
    }
  }

  return { read, skip };
}

// Parse PAX extended-header records ("LEN key=value\n", LEN counts the whole record).
function parsePax(bytes) {
  const out = {};
  let i = 0;
  const text = new TextDecoder().decode(bytes);
  while (i < text.length) {
    let sp = text.indexOf(' ', i);
    if (sp < 0) break;
    const len = parseInt(text.slice(i, sp), 10);
    if (!len || i + len > text.length + 1) break;
    const record = text.slice(sp + 1, i + len - 1); // drop trailing \n
    const eq = record.indexOf('=');
    if (eq > 0) out[record.slice(0, eq)] = record.slice(eq + 1);
    i += len;
  }
  return out;
}

// Yields { name, size, type, bytes } for kept entries; bytes is null for skipped.
// `shouldKeep(name, type)` → boolean.
export async function* untar(source, shouldKeep) {
  const reader = makeReader(source);
  let longName = null;   // pending GNU 'L' name
  let paxPath = null;    // pending PAX path override
  let zeroBlocks = 0;

  for (;;) {
    const header = await reader.read(BLOCK);
    if (!header) break;
    if (header.length < BLOCK) break;

    // Detect end-of-archive (a block of all zeros; two in a row = end).
    let allZero = true;
    for (let i = 0; i < BLOCK; i++) { if (header[i] !== 0) { allZero = false; break; } }
    if (allZero) { if (++zeroBlocks >= 2) break; else continue; }
    zeroBlocks = 0;

    const size = parseOctal(header, 124, 12);
    const type = String.fromCharCode(header[156] || 0x30);
    let name = cString(header, 0, 100);
    const prefix = cString(header, 345, 155);
    if (prefix) name = prefix + '/' + name;

    const padded = Math.ceil(size / BLOCK) * BLOCK;

    if (type === 'L') { // GNU long name: body is the real name of the next entry
      const body = await reader.read(padded);
      longName = cString(body, 0, size);
      continue;
    }
    if (type === 'x') { // PAX extended header: may carry a long `path`
      const body = await reader.read(padded);
      const pax = parsePax(body.subarray(0, size));
      if (pax.path) paxPath = pax.path;
      continue;
    }
    if (type === 'g') { await reader.skip(padded); continue; } // global header: ignore

    if (paxPath) { name = paxPath; paxPath = null; }
    else if (longName) { name = longName; longName = null; }

    const isFile = type === '0' || type === '\0' || type === '7';
    if (!isFile) { await reader.skip(padded); continue; }

    if (shouldKeep(name, type)) {
      const body = await reader.read(padded);
      yield { name, size, type, bytes: body.subarray(0, size) };
    } else {
      await reader.skip(padded);
      yield { name, size, type, bytes: null };
    }
  }
}
