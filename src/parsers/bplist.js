// Binary property list (bplist00) parser — enough of the format for the plists this
// tool reads (MDM.plist, configuration-profile .stub files, Truth/EffectiveUserSettings,
// locationd clients.plist, idstatuscache, CircleCache). Pure JS, no dependencies.
//
// Apple bplist00 layout: 8-byte magic "bplist00", a body of objects, an offset table,
// and a 32-byte trailer giving the integer sizes and the root object index.
//
// XML plists (rare in these sources) are not handled here; callers fall back to the
// raw bytes if parsing returns null.

export function parseBPlist(bytes) {
  if (!bytes || bytes.length < 40) return null;
  // Magic "bplist00"
  for (let i = 0; i < 6; i++) if (bytes[i] !== 'bplist'.charCodeAt(i)) return null;

  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const trailer = bytes.length - 32;
  const offsetSize = bytes[trailer + 6];
  const objectRefSize = bytes[trailer + 7];
  const numObjects = readUInt(dv, trailer + 8, 8);
  const topObject = readUInt(dv, trailer + 16, 8);
  const offsetTableOffset = readUInt(dv, trailer + 24, 8);

  const offsetTable = new Array(numObjects);
  for (let i = 0; i < numObjects; i++) {
    offsetTable[i] = readUInt(dv, offsetTableOffset + i * offsetSize, offsetSize);
  }

  const cache = new Map();

  function readRef(pos) {
    return readUInt(dv, pos, objectRefSize);
  }

  function parseObject(index) {
    if (index >= numObjects) return null;
    if (cache.has(index)) return cache.get(index);

    let offset = offsetTable[index];
    const marker = bytes[offset];
    const type = marker & 0xf0;
    const nibble = marker & 0x0f;
    let result;

    switch (type) {
      case 0x00: // singletons
        if (marker === 0x00) result = null;
        else if (marker === 0x08) result = false;
        else if (marker === 0x09) result = true;
        else if (marker === 0x0f) result = null; // fill
        else result = null;
        break;
      case 0x10: { // int (2^nibble bytes)
        const len = 1 << nibble;
        result = readInt(dv, offset + 1, len);
        break;
      }
      case 0x20: { // real
        const len = 1 << nibble;
        result = len === 8 ? dv.getFloat64(offset + 1) : dv.getFloat32(offset + 1);
        break;
      }
      case 0x30: { // date: 8-byte float, seconds since 2001-01-01
        const secs = dv.getFloat64(offset + 1);
        result = new Date((secs + 978307200) * 1000);
        break;
      }
      case 0x40: { // data
        const [len, dataStart] = readLength(bytes, offset, nibble);
        result = bytes.subarray(dataStart, dataStart + len);
        break;
      }
      case 0x50: { // ASCII string
        const [len, strStart] = readLength(bytes, offset, nibble);
        result = asciiDecode(bytes, strStart, len);
        break;
      }
      case 0x60: { // UTF-16BE string
        const [len, strStart] = readLength(bytes, offset, nibble);
        result = utf16beDecode(bytes, strStart, len);
        break;
      }
      case 0x80: { // UID
        const len = nibble + 1;
        result = { UID: readUInt(dv, offset + 1, len) };
        break;
      }
      case 0xa0:
      case 0xc0: { // array / set
        const [count, arrStart] = readLength(bytes, offset, nibble);
        const arr = [];
        cache.set(index, arr);
        for (let i = 0; i < count; i++) {
          arr.push(parseObject(readRef(arrStart + i * objectRefSize)));
        }
        return arr;
      }
      case 0xd0: { // dict
        const [count, dictStart] = readLength(bytes, offset, nibble);
        const obj = {};
        cache.set(index, obj);
        const keyRefs = dictStart;
        const valRefs = dictStart + count * objectRefSize;
        for (let i = 0; i < count; i++) {
          const key = parseObject(readRef(keyRefs + i * objectRefSize));
          const val = parseObject(readRef(valRefs + i * objectRefSize));
          obj[String(key)] = val;
        }
        return obj;
      }
      default:
        result = null;
    }
    cache.set(index, result);
    return result;
  }

  try {
    return parseObject(topObject);
  } catch {
    return null;
  }
}

function readLength(bytes, offset, nibble) {
  if (nibble !== 0x0f) return [nibble, offset + 1];
  // Followed by an int object encoding the real length.
  const sizeMarker = bytes[offset + 1];
  const intLen = 1 << (sizeMarker & 0x0f);
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const len = readUInt(dv, offset + 2, intLen);
  return [len, offset + 2 + intLen];
}

function readUInt(dv, offset, size) {
  let v = 0;
  for (let i = 0; i < size; i++) v = v * 256 + dv.getUint8(offset + i);
  return v;
}

function readInt(dv, offset, size) {
  // bplist ints are stored big-endian; 8-byte ints are signed.
  if (size === 8) {
    const hi = dv.getInt32(offset);
    const lo = dv.getUint32(offset + 4);
    return hi * 4294967296 + lo;
  }
  return readUInt(dv, offset, size);
}

function asciiDecode(bytes, start, len) {
  return new TextDecoder('latin1').decode(bytes.subarray(start, start + len));
}

function utf16beDecode(bytes, start, len) {
  return new TextDecoder('utf-16be').decode(bytes.subarray(start, start + len * 2));
}
