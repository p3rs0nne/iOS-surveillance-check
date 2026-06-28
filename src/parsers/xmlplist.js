// Minimal XML property-list parser (the subset Apple emits): dict, array, key,
// string, integer, real, true/false, date, data. Hand-rolled (no DOM) so it runs
// identically in the browser and in Node. Backups ship Info.plist as XML.

const ENTITIES = { '&lt;': '<', '&gt;': '>', '&amp;': '&', '&apos;': "'", '&quot;': '"' };
function unescapeXml(s) {
  return s.replace(/&(?:lt|gt|amp|apos|quot|#\d+|#x[0-9a-fA-F]+);/g, (m) => {
    if (m[1] === '#') {
      const code = m[2] === 'x' ? parseInt(m.slice(3, -1), 16) : parseInt(m.slice(2, -1), 10);
      return String.fromCodePoint(code);
    }
    return ENTITIES[m] || m;
  });
}

function base64ToBytes(b64) {
  const clean = b64.replace(/\s+/g, '');
  if (typeof atob === 'function') {
    const bin = atob(clean);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  return Uint8Array.from(Buffer.from(clean, 'base64'));
}

export function parseXmlPlist(textOrBytes) {
  const text = typeof textOrBytes === 'string'
    ? textOrBytes
    : new TextDecoder().decode(textOrBytes);

  let i = 0;
  const n = text.length;

  function skipMisc() {
    // Skip whitespace, declarations, doctype, comments, processing instructions.
    for (;;) {
      while (i < n && /\s/.test(text[i])) i++;
      if (text.startsWith('<?', i)) { i = text.indexOf('?>', i); i = i < 0 ? n : i + 2; continue; }
      if (text.startsWith('<!--', i)) { i = text.indexOf('-->', i); i = i < 0 ? n : i + 3; continue; }
      if (text.startsWith('<!', i)) { i = text.indexOf('>', i); i = i < 0 ? n : i + 1; continue; }
      break;
    }
  }

  // Read the next start tag name (also detects self-closing). Returns { name, selfClose }
  // or { close: name } for an end tag, or null at EOF.
  function readTag() {
    skipMisc();
    if (i >= n || text[i] !== '<') return null;
    if (text[i + 1] === '/') {
      const end = text.indexOf('>', i);
      const name = text.slice(i + 2, end).trim();
      i = end + 1;
      return { close: name };
    }
    const end = text.indexOf('>', i);
    let inner = text.slice(i + 1, end);
    i = end + 1;
    const selfClose = inner.endsWith('/');
    if (selfClose) inner = inner.slice(0, -1);
    const name = inner.split(/\s/)[0];
    return { name, selfClose };
  }

  function readTextUntil(closeName) {
    const close = '</' + closeName + '>';
    const end = text.indexOf(close, i);
    const raw = text.slice(i, end < 0 ? n : end);
    i = end < 0 ? n : end + close.length;
    return unescapeXml(raw);
  }

  function parseValue(tag) {
    switch (tag.name) {
      case 'true': return true;
      case 'false': return false;
      case 'string': return tag.selfClose ? '' : readTextUntil('string');
      case 'integer': return tag.selfClose ? 0 : parseInt(readTextUntil('integer').trim(), 10);
      case 'real': return tag.selfClose ? 0 : parseFloat(readTextUntil('real').trim());
      case 'date': return tag.selfClose ? null : new Date(readTextUntil('date').trim());
      case 'data': return tag.selfClose ? new Uint8Array(0) : base64ToBytes(readTextUntil('data'));
      case 'dict': return parseDict(tag);
      case 'array': return parseArray(tag);
      default:
        if (!tag.selfClose) readTextUntil(tag.name); // skip unknown element
        return null;
    }
  }

  function parseDict(tag) {
    const obj = {};
    if (tag.selfClose) return obj;
    for (;;) {
      const t = readTag();
      if (!t || t.close === 'dict') return obj;
      if (t.name !== 'key') continue;
      const key = t.selfClose ? '' : readTextUntil('key');
      const vt = readTag();
      if (!vt || vt.close) return obj;
      obj[key] = parseValue(vt);
    }
  }

  function parseArray(tag) {
    const arr = [];
    if (tag.selfClose) return arr;
    for (;;) {
      const t = readTag();
      if (!t || t.close === 'array') return arr;
      arr.push(parseValue(t));
    }
  }

  // Find <plist> then parse its single child.
  for (;;) {
    const t = readTag();
    if (!t) return null;
    if (t.name === 'plist') {
      const child = readTag();
      return child ? parseValue(child) : null;
    }
  }
}
