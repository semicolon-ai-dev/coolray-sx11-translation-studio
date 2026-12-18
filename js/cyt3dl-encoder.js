/**
 * CYT3DL Font Coverage Validator & Dual-Mode French Encoder
 * Pure ES module (works in browser and Node.js).
 *
 * Verified against Infineon TRAVEO T2G CYT3DL Chinese Code Flash (SX11-A5):
 * - All 95 printable ASCII codepoints (0x20..0x7E)
 * - 15 combining diacritics (U+0300..U+0328 listed below)
 * - Zero precomposed French accented glyphs (e.g. é U+00E9, è U+00E8, ç U+00E7)
 * - Zero French ligatures (œ U+0153, Œ U+0152, æ U+00E6, Æ U+00C6)
 */

export const CYT3DL_COMBINING_MARKS = new Set([
  0x0300, // COMBINING GRAVE ACCENT
  0x0301, // COMBINING ACUTE ACCENT
  0x0302, // COMBINING CIRCUMFLEX ACCENT
  0x0303, // COMBINING TILDE
  0x0304, // COMBINING MACRON
  0x0306, // COMBINING BREVE
  0x0307, // COMBINING DOT ABOVE
  0x0308, // COMBINING DIAERESIS
  0x030A, // COMBINING RING ABOVE
  0x030B, // COMBINING DOUBLE ACUTE ACCENT
  0x030C, // COMBINING CARON
  0x0313, // COMBINING COMMA ABOVE
  0x0326, // COMBINING COMMA BELOW
  0x0327, // COMBINING CEDILLA
  0x0328, // COMBINING OGONEK
]);

const EXTRA_ALLOWED_BASE_CODEPOINTS = new Set([
  0x000A, // \n
  0x00B0, // °
  0x00AB, // «
  0x00BB, // »
  0x2018, // ‘
  0x2019, // ’
  0x2103, // ℃
  0x2109, // ℉
]);

export function isAllowedBaseChar(cp) {
  if (cp >= 0x20 && cp <= 0x7E) return true;
  return EXTRA_ALLOWED_BASE_CODEPOINTS.has(cp);
}

export function isAllowedCombiningMark(cp) {
  return CYT3DL_COMBINING_MARKS.has(cp);
}

function expandUnsupportedLigatures(text) {
  return String(text ?? '')
    .replaceAll('\u0153', 'oe') // œ
    .replaceAll('\u0152', 'OE') // Œ
    .replaceAll('\u00E6', 'ae') // æ
    .replaceAll('\u00C6', 'AE') // Æ
    .replaceAll('\u2026', '...'); // …
}

/**
 * Encode text for CYT3DL Chinese Code Flash fonts.
 * @param {string} text
 * @param {'ascii'|'nfd'|'raw'} mode
 * @returns {string}
 */
export function encodeForCyt3dl(text, mode = 'ascii') {
  const input = String(text ?? '');
  if (mode === 'raw') {
    return input;
  }

  const expanded = expandUnsupportedLigatures(input);
  const nfd = expanded.normalize('NFD');

  if (mode === 'ascii') {
    return nfd.replace(/[\u0300-\u036f]/g, '');
  }

  if (mode === 'nfd') {
    let out = '';
    for (const ch of nfd) {
      const cp = ch.codePointAt(0);
      if (cp >= 0x0300 && cp <= 0x036f) {
        if (CYT3DL_COMBINING_MARKS.has(cp)) {
          out += ch;
        }
        // Strip unsupported combining marks outside the verified 15
      } else {
        out += ch;
      }
    }
    return out;
  }

  throw new Error(`Unsupported encoding mode: ${mode}`);
}

export function formatCodePointHex(cp) {
  return 'U+' + cp.toString(16).toUpperCase().padStart(4, '0');
}

/**
 * Return per-character glyph classification for visual inspection.
 * @param {string} text
 * @param {'ascii'|'nfd'|'raw'} mode
 */
export function getCharBreakdown(text, mode = 'ascii') {
  const encoded = encodeForCyt3dl(text, mode);
  const tokens = [];
  for (const ch of encoded) {
    const cp = ch.codePointAt(0);
    const hex = formatCodePointHex(cp);
    if (isAllowedBaseChar(cp)) {
      tokens.push({ char: ch, codePoint: cp, hex, kind: 'ok' });
    } else if (isAllowedCombiningMark(cp)) {
      tokens.push({ char: ch, codePoint: cp, hex, kind: 'combining' });
    } else {
      tokens.push({ char: ch, codePoint: cp, hex, kind: 'missing' });
    }
  }
  return tokens;
}

/**
 * Count UTF-16LE bytes including NUL terminator (00 00).
 */
export function countUtf16LeBytes(str) {
  // str.length in JS counts UTF-16 code units
  return (String(str ?? '').length + 1) * 2;
}

/**
 * Audit a string against CYT3DL font coverage, UTF-16LE byte budget, and line parity.
 */
export function auditCyt3dlText(text, { mode = 'ascii', expectedLines = null, maxCharsPerLine = 34 } = {}) {
  const raw = String(text ?? '');
  const encoded = encodeForCyt3dl(raw, mode);
  const breakdown = getCharBreakdown(raw, mode);

  const missingMap = new Map();
  const combiningMarksUsed = [];

  for (const tok of breakdown) {
    if (tok.kind === 'missing') {
      if (!missingMap.has(tok.hex)) {
        missingMap.set(tok.hex, { char: tok.char, codePoint: tok.codePoint, hex: tok.hex, count: 0 });
      }
      missingMap.get(tok.hex).count += 1;
    } else if (tok.kind === 'combining') {
      combiningMarksUsed.push({ char: tok.char, codePoint: tok.codePoint, hex: tok.hex });
    }
  }

  const missingGlyphs = Array.from(missingMap.values());
  const lines = encoded.split('\n');
  const lineCount = lines.length;
  const lineMismatch = expectedLines !== null && expectedLines !== undefined && lineCount !== expectedLines;

  // Measure visible base chars per line (exclude combining marks)
  const overflowLines = [];
  lines.forEach((line, idx) => {
    let baseCount = 0;
    for (const ch of line) {
      const cp = ch.codePointAt(0);
      if (!(cp >= 0x0300 && cp <= 0x036f)) baseCount += 1;
    }
    if (baseCount > maxCharsPerLine) {
      overflowLines.push({ lineIndex: idx + 1, length: baseCount, limit: maxCharsPerLine, text: line });
    }
  });

  let status = 'ok';
  if (missingGlyphs.length > 0) {
    status = 'missing_glyphs';
  } else if (lineMismatch) {
    status = 'line_mismatch';
  } else if (combiningMarksUsed.length > 0) {
    status = 'nfd_verify';
  }

  return {
    raw,
    encoded,
    mode,
    missingGlyphs,
    combiningMarksUsed,
    utf16Bytes: countUtf16LeBytes(encoded),
    lineCount,
    expectedLines,
    lineMismatch,
    overflowLines,
    status,
  };
}
