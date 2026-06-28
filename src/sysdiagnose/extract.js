// Sysdiagnose extraction: the single-pass streaming pipeline for a .tar.gz.
//
//   rawStream (file.stream())  ──one reader──►  for each raw chunk:
//       1. update SHA-256 + SHA-1 of the *original* bytes  (provenance)
//       2. write it into DecompressionStream('gzip')  (with backpressure)
//                                   │
//                                   ▼
//                       untar ─► pre-filter
//                          ├─ 'collect'      : buffer the small file
//                          ├─ 'scan-tracev3' : hand to onTracev3, then drop
//                          └─ 'skip'         : discarded as it streams past
//
// We deliberately do NOT tee() the stream: tee buffers everything the faster branch
// has read but the slower branch hasn't, which for a 243 MB archive means holding
// the whole thing. A single feeder reads each raw chunk, hashes it, and
// `await writer.write(chunk)` — the decompressor's backpressure throttles the read
// to the parser's pace, so peak memory stays at the size of the kept subset.
//
// This module is sysdiagnose-specific. It reuses the generic streaming primitives
// in ../pipeline/ (tar, gunzip, hashing) and this folder's allow-list.

import { createSha256, createSha1, sha256 } from '../pipeline/hashing.js';
import { hasNativeGzip, streamToAsyncIterable } from '../pipeline/gunzip.js';
import { untar } from '../pipeline/tar.js';
import { classify, shouldProcess } from './prefilter.js';

// rawStream: WHATWG ReadableStream of the gzipped archive bytes.
// opts.onProgress({ phase, bytesRead, entriesSeen, filesKept }) — optional.
// opts.onTracev3({ name, bytes }) — optional; called per unified-log file so the
//   lazy scanner can extract signatures and let the bytes be freed afterwards.
export async function extractSysdiagnose(rawStream, opts = {}) {
  const { onProgress, onTracev3 } = opts;
  if (!hasNativeGzip()) {
    throw new Error('This browser lacks DecompressionStream; gzip fallback not yet bundled.');
  }

  const inputSha256 = createSha256();
  const inputSha1 = createSha1();
  let inputSize = 0;

  const decompressor = new DecompressionStream('gzip');
  const writer = decompressor.writable.getWriter();

  const feeding = (async () => {
    for await (const chunk of streamToAsyncIterable(rawStream)) {
      inputSha256.update(chunk);
      inputSha1.update(chunk);
      inputSize += chunk.length;
      if (onProgress) onProgress({ phase: 'reading', bytesRead: inputSize });
      await writer.write(chunk);
    }
    await writer.close();
  })();

  const files = new Map(); // name -> { name, bytes, sha256, size }
  let entriesSeen = 0;
  let tracev3Scanned = 0;
  let skipped = 0;

  const chunkSource = streamToAsyncIterable(decompressor.readable);
  for await (const entry of untar(chunkSource, shouldProcess)) {
    entriesSeen++;
    const category = classify(entry.name);
    if (category === 'collect' && entry.bytes) {
      files.set(entry.name, {
        name: entry.name,
        bytes: entry.bytes,
        size: entry.bytes.length,
        sha256: sha256(entry.bytes),
      });
    } else if (category === 'scan-tracev3' && entry.bytes) {
      tracev3Scanned++;
      if (onTracev3) await onTracev3({ name: entry.name, bytes: entry.bytes });
    } else {
      skipped++;
    }
    if (onProgress) {
      onProgress({ phase: 'extracting', entriesSeen, filesKept: files.size, tracev3Scanned });
    }
  }

  await feeding;

  return {
    kind: 'sysdiagnose',
    input: { size: inputSize, sha256: inputSha256.digest(), sha1: inputSha1.digest() },
    files,
    stats: { entriesSeen, filesKept: files.size, tracev3Scanned, skipped },
  };
}
