// Format-dispatching plist parser: detects binary (bplist00) vs XML and routes to
// the right backend. Returns the decoded object/array, or null if neither parses.

import { parseBPlist } from './bplist.js';
import { parseXmlPlist } from './xmlplist.js';

export function parsePlist(bytes) {
  if (!bytes || bytes.length < 8) return null;
  // Binary plists start with "bplist".
  if (bytes[0] === 0x62 && bytes[1] === 0x70 && bytes[2] === 0x6c && bytes[3] === 0x69) {
    return parseBPlist(bytes);
  }
  // Otherwise assume XML (possibly with leading whitespace/BOM).
  try {
    return parseXmlPlist(bytes);
  } catch {
    return null;
  }
}
