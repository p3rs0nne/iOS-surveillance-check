// Streaming SHA-256 and SHA-1 — pure JavaScript, no dependencies.
//
// Why pure JS instead of Web Crypto: crypto.subtle.digest() cannot stream; it
// needs the whole input as one buffer. The input archive can be ~243 MB, which we
// deliberately never hold in memory at once. These implementations accept the file
// in chunks (update / digest), so the raw bytes flow through without being buffered.
//
// Both algorithms are the standard FIPS 180-4 constructions. Kept small and
// readable so the "nothing leaves your device, here is exactly how we hash it"
// claim is auditable.

// ---------------------------------------------------------------------------
// SHA-256
// ---------------------------------------------------------------------------

const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr(x, n) {
  return (x >>> n) | (x << (32 - n));
}

export function createSha256() {
  const h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const w = new Uint32Array(64);
  const block = new Uint8Array(64);
  let blockLen = 0;
  let totalLen = 0; // bytes, for the length padding (we keep it as a JS number)

  function processBlock(data, offset) {
    for (let i = 0; i < 16; i++) {
      const j = offset + i * 4;
      w[i] = (data[j] << 24) | (data[j + 1] << 16) | (data[j + 2] << 8) | data[j + 3];
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + K256[i] + w[i]) | 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;
      hh = g; g = f; f = e; e = (d + t1) | 0;
      d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0;
    h[3] = (h[3] + d) | 0; h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0;
    h[6] = (h[6] + g) | 0; h[7] = (h[7] + hh) | 0;
  }

  function update(chunk) {
    let bytes = chunk;
    if (typeof bytes === 'string') bytes = new TextEncoder().encode(bytes);
    totalLen += bytes.length;
    let off = 0;
    // Top up a partial block first.
    if (blockLen > 0) {
      const need = 64 - blockLen;
      const take = Math.min(need, bytes.length);
      block.set(bytes.subarray(0, take), blockLen);
      blockLen += take;
      off = take;
      if (blockLen === 64) { processBlock(block, 0); blockLen = 0; }
    }
    // Process full blocks straight from the input (no copy).
    while (off + 64 <= bytes.length) { processBlock(bytes, off); off += 64; }
    // Stash the remainder.
    if (off < bytes.length) {
      block.set(bytes.subarray(off), 0);
      blockLen = bytes.length - off;
    }
  }

  function digest() {
    const bitLenHi = Math.floor(totalLen / 0x20000000); // totalLen * 8 high 32 bits
    const bitLenLo = (totalLen * 8) >>> 0;
    const pad = new Uint8Array((blockLen < 56 ? 64 : 128));
    pad.set(block.subarray(0, blockLen), 0);
    pad[blockLen] = 0x80;
    const lenOff = pad.length - 8;
    pad[lenOff] = (bitLenHi >>> 24) & 0xff;
    pad[lenOff + 1] = (bitLenHi >>> 16) & 0xff;
    pad[lenOff + 2] = (bitLenHi >>> 8) & 0xff;
    pad[lenOff + 3] = bitLenHi & 0xff;
    pad[lenOff + 4] = (bitLenLo >>> 24) & 0xff;
    pad[lenOff + 5] = (bitLenLo >>> 16) & 0xff;
    pad[lenOff + 6] = (bitLenLo >>> 8) & 0xff;
    pad[lenOff + 7] = bitLenLo & 0xff;
    for (let off = 0; off < pad.length; off += 64) processBlock(pad, off);
    let out = '';
    for (let i = 0; i < 8; i++) out += h[i].toString(16).padStart(8, '0');
    return out;
  }

  return { update, digest };
}

// ---------------------------------------------------------------------------
// SHA-1 (kept for cross-checking in the law-enforcement log; not for security)
// ---------------------------------------------------------------------------

export function createSha1() {
  const h = new Uint32Array([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]);
  const w = new Uint32Array(80);
  const block = new Uint8Array(64);
  let blockLen = 0;
  let totalLen = 0;

  function processBlock(data, offset) {
    for (let i = 0; i < 16; i++) {
      const j = offset + i * 4;
      w[i] = (data[j] << 24) | (data[j + 1] << 16) | (data[j + 2] << 8) | data[j + 3];
    }
    for (let i = 16; i < 80; i++) {
      const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
      w[i] = (x << 1) | (x >>> 31);
    }
    let [a, b, c, d, e] = h;
    for (let i = 0; i < 80; i++) {
      let f, k;
      if (i < 20) { f = (b & c) | (~b & d); k = 0x5a827999; }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
      else { f = b ^ c ^ d; k = 0xca62c1d6; }
      const t = (((a << 5) | (a >>> 27)) + f + e + k + w[i]) | 0;
      e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = t;
    }
    h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0;
    h[3] = (h[3] + d) | 0; h[4] = (h[4] + e) | 0;
  }

  function update(chunk) {
    let bytes = chunk;
    if (typeof bytes === 'string') bytes = new TextEncoder().encode(bytes);
    totalLen += bytes.length;
    let off = 0;
    if (blockLen > 0) {
      const need = 64 - blockLen;
      const take = Math.min(need, bytes.length);
      block.set(bytes.subarray(0, take), blockLen);
      blockLen += take;
      off = take;
      if (blockLen === 64) { processBlock(block, 0); blockLen = 0; }
    }
    while (off + 64 <= bytes.length) { processBlock(bytes, off); off += 64; }
    if (off < bytes.length) {
      block.set(bytes.subarray(off), 0);
      blockLen = bytes.length - off;
    }
  }

  function digest() {
    const bitLenHi = Math.floor(totalLen / 0x20000000);
    const bitLenLo = (totalLen * 8) >>> 0;
    const pad = new Uint8Array(blockLen < 56 ? 64 : 128);
    pad.set(block.subarray(0, blockLen), 0);
    pad[blockLen] = 0x80;
    const lenOff = pad.length - 8;
    pad[lenOff] = (bitLenHi >>> 24) & 0xff;
    pad[lenOff + 1] = (bitLenHi >>> 16) & 0xff;
    pad[lenOff + 2] = (bitLenHi >>> 8) & 0xff;
    pad[lenOff + 3] = bitLenHi & 0xff;
    pad[lenOff + 4] = (bitLenLo >>> 24) & 0xff;
    pad[lenOff + 5] = (bitLenLo >>> 16) & 0xff;
    pad[lenOff + 6] = (bitLenLo >>> 8) & 0xff;
    pad[lenOff + 7] = bitLenLo & 0xff;
    for (let off = 0; off < pad.length; off += 64) processBlock(pad, off);
    let out = '';
    for (let i = 0; i < 5; i++) out += h[i].toString(16).padStart(8, '0');
    return out;
  }

  return { update, digest };
}

// Convenience: hash a single Uint8Array in one call.
export function sha256(bytes) {
  const h = createSha256();
  h.update(bytes);
  return h.digest();
}
