// Gzip decompression as an async byte iterable.
//
// Prefers the native DecompressionStream('gzip') (Safari 16.4+, Chrome, Firefox,
// Node 18+) so we ship no gzip code. A vendored fflate fallback can be wired in
// later for older engines; for now we fail loudly if the platform lacks it.

export function hasNativeGzip() {
  return typeof DecompressionStream !== 'undefined';
}

// Turn a WHATWG ReadableStream into an async iterable of Uint8Array, whether or not
// the platform made ReadableStream itself async-iterable.
export function streamToAsyncIterable(stream) {
  if (stream[Symbol.asyncIterator]) return stream;
  return {
    async *[Symbol.asyncIterator]() {
      const reader = stream.getReader();
      try {
        for (;;) {
          const { value, done } = await reader.read();
          if (done) return;
          if (value) yield value;
        }
      } finally {
        reader.releaseLock();
      }
    },
  };
}

// rawStream: a ReadableStream of the gzipped bytes. Returns an async iterable of
// the decompressed bytes.
export function gunzip(rawStream) {
  if (!hasNativeGzip()) {
    throw new Error('This browser lacks DecompressionStream; gzip fallback not yet bundled.');
  }
  const decompressed = rawStream.pipeThrough(new DecompressionStream('gzip'));
  return streamToAsyncIterable(decompressed);
}
