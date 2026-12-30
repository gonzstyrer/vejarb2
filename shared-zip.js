// Ren JS ZIP-pakker (STORE + CRC-32), sikker filnavnsrensning og lager-isolering for vejarb2

const ALLOWED_MIME_EXT = new Map([
  ['application/pdf', '.pdf'],
  ['image/png', '.png'],
  ['image/jpeg', '.jpg'],
  ['image/webp', '.webp'],
]);

const WINDOWS_RESERVED_RE = /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i;

export function getCorrectionStorageNames(pathname = '', defaultScope = 'vejarb2') {
  const cleanPath = String(pathname || '');
  let scope;
  if (/^\/vejarb2(?:\/|$)/i.test(cleanPath)) {
    scope = 'vejarb2';
  } else if (/^\/vejarb(?:\/|$)/i.test(cleanPath)) {
    scope = 'vejarb';
  } else {
    scope = String(defaultScope || 'vejarb2').replace(/[^a-z0-9_-]/gi, '') || 'vejarb2';
  }
  return {
    scope,
    storageKey: `${scope}_saved_corrections`,
    dbName: `${scope}_correction_files`,
  };
}

export function getSafeExtensionForMime(safeMime) {
  return ALLOWED_MIME_EXT.get(String(safeMime || '').trim().toLowerCase()) || null;
}

export function sanitizeAttachmentZipName(rawName, safeMime, usedLowerNames = null) {
  const ext = getSafeExtensionForMime(safeMime);
  if (!ext) return null;

  // Strip any directory paths (Unix or Windows) and control characters
  const leaf = String(rawName || '')
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .split(/[\\/]+/)
    .pop() || '';

  // Remove existing extension so we always enforce the verified MIME extension
  const withoutExt = leaf.replace(/\.[a-z0-9]{1,8}$/i, '');

  // Transliterate Danish characters and strip accents/special characters to clean ASCII
  let stem = withoutExt
    .replace(/æ/g, 'ae')
    .replace(/ø/g, 'oe')
    .replace(/å/g, 'aa')
    .replace(/Æ/g, 'Ae')
    .replace(/Ø/g, 'Oe')
    .replace(/Å/g, 'Aa')
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^A-Za-z0-9_-]+/g, '_')
    .replace(/_+/g, '_')
    .replace(/^[_.-]+|[_.-]+$/g, '');

  if (!stem) stem = 'skilteplan';
  if (WINDOWS_RESERVED_RE.test(stem)) stem = `fil_${stem}`;
  if (stem.length > 64) stem = stem.slice(0, 64).replace(/[_-]+$/g, '') || 'skilteplan';

  let candidate = `${stem}${ext}`;
  if (usedLowerNames instanceof Set) {
    let suffix = 2;
    while (usedLowerNames.has(candidate.toLowerCase())) {
      const base = stem.slice(0, Math.max(1, 64 - String(suffix).length - 1));
      candidate = `${base}_${suffix}${ext}`;
      suffix++;
    }
    usedLowerNames.add(candidate.toLowerCase());
  }
  return candidate;
}

// IEEE 802.3 CRC-32 lookup table
const CRC32_TABLE = (() => {
  const tbl = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    tbl[i] = c >>> 0;
  }
  return tbl;
})();

export function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    c = CRC32_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function toDosDateTime(date = new Date()) {
  const d = date instanceof Date && !Number.isNaN(date.getTime()) ? date : new Date();
  const year = Math.max(1980, Math.min(2107, d.getFullYear()));
  const dosDate = ((year - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
  const dosTime = (d.getHours() << 11) | (d.getMinutes() << 5) | Math.floor(d.getSeconds() / 2);
  return { dosDate, dosTime };
}

function assertSafeZipEntryPath(entryPath) {
  const p = String(entryPath || '');
  if (!p || p.startsWith('/') || p.includes('\\') || /[\u0000-\u001f\u007f]/.test(p)) {
    throw new Error(`Ugyldig ZIP-sti: "${p}"`);
  }
  const parts = p.split('/');
  if (parts.some((seg) => !seg || seg === '.' || seg === '..')) {
    throw new Error(`Usikker ZIP-sti: "${p}"`);
  }
}

export function buildZipBytes(entries, now = new Date()) {
  const encoder = new TextEncoder();
  const { dosDate, dosTime } = toDosDateTime(now);
  const seen = new Set();
  const prepared = [];
  let localTotal = 0;
  let centralTotal = 0;

  for (const item of entries || []) {
    assertSafeZipEntryPath(item?.name);
    const lower = item.name.toLowerCase();
    if (seen.has(lower)) {
      throw new Error(`Duplikeret filnavn i ZIP: "${item.name}"`);
    }
    seen.add(lower);

    const nameBytes = encoder.encode(item.name);
    const dataBytes =
      item.data instanceof Uint8Array
        ? item.data
        : item.data instanceof ArrayBuffer
          ? new Uint8Array(item.data)
          : encoder.encode(String(item.data ?? ''));
    const crc = crc32(dataBytes);
    const offset = localTotal;
    localTotal += 30 + nameBytes.length + dataBytes.length;
    centralTotal += 46 + nameBytes.length;
    prepared.push({ nameBytes, dataBytes, crc, offset });
  }

  const out = new Uint8Array(localTotal + centralTotal + 22);
  const view = new DataView(out.buffer);
  let pos = 0;

  // 1. Local file headers + raw file data (STORE, method 0)
  for (const f of prepared) {
    view.setUint32(pos, 0x04034b50, true); // Local file header signature
    view.setUint16(pos + 4, 20, true); // Version needed (2.0)
    view.setUint16(pos + 6, 0x0800, true); // UTF-8 filename flag
    view.setUint16(pos + 8, 0, true); // Compression method: STORE
    view.setUint16(pos + 10, dosTime, true);
    view.setUint16(pos + 12, dosDate, true);
    view.setUint32(pos + 14, f.crc, true);
    view.setUint32(pos + 18, f.dataBytes.length, true);
    view.setUint32(pos + 22, f.dataBytes.length, true);
    view.setUint16(pos + 26, f.nameBytes.length, true);
    view.setUint16(pos + 28, 0, true); // Extra field length
    pos += 30;
    out.set(f.nameBytes, pos);
    pos += f.nameBytes.length;
    out.set(f.dataBytes, pos);
    pos += f.dataBytes.length;
  }

  // 2. Central directory headers
  const cdOffset = pos;
  for (const f of prepared) {
    view.setUint32(pos, 0x02014b50, true); // Central directory signature
    view.setUint16(pos + 4, 20, true); // Version made by
    view.setUint16(pos + 6, 20, true); // Version needed
    view.setUint16(pos + 8, 0x0800, true); // UTF-8 flag
    view.setUint16(pos + 10, 0, true); // Method: STORE
    view.setUint16(pos + 12, dosTime, true);
    view.setUint16(pos + 14, dosDate, true);
    view.setUint32(pos + 16, f.crc, true);
    view.setUint32(pos + 20, f.dataBytes.length, true);
    view.setUint32(pos + 24, f.dataBytes.length, true);
    view.setUint16(pos + 28, f.nameBytes.length, true);
    view.setUint16(pos + 30, 0, true); // Extra length
    view.setUint16(pos + 32, 0, true); // Comment length
    view.setUint16(pos + 34, 0, true); // Disk number start
    view.setUint16(pos + 36, 0, true); // Internal attrs
    view.setUint32(pos + 38, 0, true); // External attrs
    view.setUint32(pos + 42, f.offset, true); // Relative offset of local header
    pos += 46;
    out.set(f.nameBytes, pos);
    pos += f.nameBytes.length;
  }

  // 3. End of central directory record
  view.setUint32(pos, 0x06054b50, true);
  view.setUint16(pos + 4, 0, true);
  view.setUint16(pos + 6, 0, true);
  view.setUint16(pos + 8, prepared.length, true);
  view.setUint16(pos + 10, prepared.length, true);
  view.setUint32(pos + 12, centralTotal, true);
  view.setUint32(pos + 16, cdOffset, true);
  view.setUint16(pos + 20, 0, true);

  return out;
}
