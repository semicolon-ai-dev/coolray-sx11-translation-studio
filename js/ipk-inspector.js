/**
 * Strictly Read-Only SX11-A5 (CYT3DL) Code Flash Compatibility Inspector
 * Pure ES module (works in browser and Node.js).
 *
 * SECURITY / COMMERCIAL GATE:
 * - Read-only analysis ONLY. Zero binary modification, zero pointer rewriting,
 *   zero firmware export functionality.
 * - Runs 100% locally in the user's browser; dump bytes are never transmitted.
 */

function toHex(value, width = 8) {
  return '0x' + (value >>> 0).toString(16).toUpperCase().padStart(width, '0');
}

function encodeUtf16LeBytes(str, includeNull = true) {
  const len = str.length + (includeNull ? 1 : 0);
  const out = new Uint8Array(len * 2);
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    out[i * 2] = code & 0xFF;
    out[i * 2 + 1] = (code >>> 8) & 0xFF;
  }
  return out;
}

function writeAsciiBytes(target, offset, text) {
  for (let i = 0; i < text.length; i++) {
    target[offset + i] = text.charCodeAt(i) & 0xFF;
  }
}

function writeU32Le(view, offset, value) {
  view.setUint32(offset, value >>> 0, true);
}

function writeBytes(target, offset, src) {
  target.set(src, offset);
}

function hexToBytes(hex) {
  const clean = String(hex || '').replace(/\s+/g, '');
  const out = new Uint8Array(Math.floor(clean.length / 2));
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Compute SHA-256 hex digest using WebCrypto (browser + Node 24+).
 */
export async function computeSha256Hex(uint8Array) {
  const bytes = uint8Array instanceof Uint8Array ? uint8Array : new Uint8Array(uint8Array);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  const arr = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < arr.length; i++) {
    hex += arr[i].toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Read a NUL-terminated UTF-16LE string at a file offset.
 */
export function readUtf16LeAtOffset(bytes, offset, maxChars = 128) {
  if (!Number.isInteger(offset) || offset < 0 || offset + 1 >= bytes.byteLength) {
    return null;
  }
  const codes = [];
  for (let i = 0; i < maxChars; i++) {
    const pos = offset + i * 2;
    if (pos + 1 >= bytes.byteLength) break;
    const code = bytes[pos] | (bytes[pos + 1] << 8);
    if (code === 0) {
      return {
        text: String.fromCharCode(...codes),
        terminated: true,
        byteLength: (i + 1) * 2,
      };
    }
    codes.push(code);
  }
  return {
    text: String.fromCharCode(...codes),
    terminated: false,
    byteLength: codes.length * 2,
  };
}

/**
 * Scan binary for exact UTF-16LE string + NUL terminator matches.
 * Used as fallback revision detector for Flyme Auto 1.8.1 shifted builds.
 */
export function scanUtf16LeSignature(bytes, text, limit = 8) {
  const needle = encodeUtf16LeBytes(text, true);
  const hits = [];
  if (needle.length === 0 || bytes.byteLength < needle.length) return hits;

  const first = needle[0];
  const second = needle[1];
  const maxPos = bytes.byteLength - needle.length;

  for (let i = 0; i <= maxPos; i += 2) {
    if (bytes[i] !== first || bytes[i + 1] !== second) continue;
    let match = true;
    for (let j = 2; j < needle.length; j++) {
      if (bytes[i + j] !== needle[j]) {
        match = false;
        break;
      }
    }
    if (match) {
      hits.push(i);
      if (hits.length >= limit) break;
    }
  }
  return hits;
}

/**
 * Synthesize a strictly read-only virtual SX11-A5 Code Flash dump for demo testing.
 * @param {object} showcase SX11_SHOWCASE dataset
 * @param {{ variant?: 'reference'|'shifted' }} options
 * @returns {Uint8Array}
 */
export function buildVirtualDemoDump(showcase, { variant = 'reference' } = {}) {
  const { FLASH_BASE, FLASH_SIZE, LAST_USED_OFFSET } = showcase.constants;
  const shift = variant === 'shifted' ? 0x1000 : 0;

  const buf = new Uint8Array(FLASH_SIZE);
  buf.fill(0xFF);
  const view = new DataView(buf.buffer);

  // Simulated Cortex-M vector stubs & region markers
  writeU32Le(view, 0x000000, 0x20008000); // FBL MSP
  writeU32Le(view, 0x000004, 0x10000101); // FBL Reset
  writeAsciiBytes(buf, 0x000100, 'SX11_VIRTUAL_FBL_STUB');

  writeU32Le(view, 0x040000, 0x2000C000); // CM0+ MSP
  writeU32Le(view, 0x040004, 0x10040101); // CM0+ Reset
  writeAsciiBytes(buf, 0x040100, 'SX11_VIRTUAL_CM0P_STUB');

  writeU32Le(view, 0x080000, 0x20010000); // CM7 MSP
  writeU32Le(view, 0x080004, 0x10080101); // CM7 Reset
  writeAsciiBytes(buf, 0x080100, variant === 'shifted' ? 'SX11_VIRTUAL_FLYME181_SHIFTED' : 'SX11_VIRTUAL_CM7_APP_STUB');

  const { ZH1_0, ZH2_0, EN_0, ZH3_0, boundaries } = showcase.anchors;

  // Populate authentic anchor UTF-16LE strings + pointers (shifted by +shift if requested)
  const zh1StrOff = (ZH1_0.ptrValue - FLASH_BASE) + shift;
  const zh1SlotOff = ZH1_0.slotOffset + shift;
  writeBytes(buf, zh1StrOff, encodeUtf16LeBytes(ZH1_0.expectedText, true));
  writeU32Le(view, zh1SlotOff, FLASH_BASE + zh1StrOff);
  writeU32Le(view, zh1SlotOff + 4, 0);

  // ZH1[131] boundary demonstration: 4-byte pointer ONLY right before ZH2 strings
  const zh1LastSlot = boundaries.ZH1_131.slotOffset + shift;
  const zh1LastStrOff = (boundaries.ZH1_131.ptrValue - FLASH_BASE) + shift;
  writeBytes(buf, zh1LastStrOff, encodeUtf16LeBytes(boundaries.ZH1_131.expectedText, true));
  writeU32Le(view, zh1LastSlot, FLASH_BASE + zh1LastStrOff);

  // ZH2[0] immediately starts at 0x003A4D34 (+ shift) — proves 4-byte boundary intact
  const zh2StrOff = (ZH2_0.ptrValue - FLASH_BASE) + shift;
  const zh2SlotOff = ZH2_0.slotOffset + shift;
  writeBytes(buf, zh2StrOff, encodeUtf16LeBytes(ZH2_0.expectedText, true));
  writeU32Le(view, zh2SlotOff, FLASH_BASE + zh2StrOff);
  writeU32Le(view, zh2SlotOff + 4, 0);

  // ZH2[131] boundary right before EN[0]
  const zh2LastSlot = boundaries.ZH2_131.slotOffset + shift;
  const zh2LastStrOff = (boundaries.ZH2_131.ptrValue - FLASH_BASE) + shift;
  writeBytes(buf, zh2LastStrOff, encodeUtf16LeBytes(boundaries.ZH2_131.expectedText, true));
  writeU32Le(view, zh2LastSlot, FLASH_BASE + zh2LastStrOff);

  // EN[0] immediately starts at 0x003A5824 (+ shift)
  const enStrOff = (EN_0.ptrValue - FLASH_BASE) + shift;
  const enSlotOff = EN_0.slotOffset + shift;
  writeBytes(buf, enStrOff, encodeUtf16LeBytes(EN_0.expectedText, true));
  writeU32Le(view, enSlotOff, FLASH_BASE + enStrOff);
  writeU32Le(view, enSlotOff + 4, 0);

  // EN[131] boundary right before ZH3[0]
  const enLastSlot = boundaries.EN_131.slotOffset + shift;
  const enLastStrOff = (boundaries.EN_131.ptrValue - FLASH_BASE) + shift;
  writeBytes(buf, enLastStrOff, encodeUtf16LeBytes(boundaries.EN_131.expectedText, true));
  writeU32Le(view, enLastSlot, FLASH_BASE + enLastStrOff);

  // ZH3[0] warning record (20-byte stride: p0, p1, p2, 8-byte meta)
  const zh3StrOff = (ZH3_0.ptrValue - FLASH_BASE) + shift;
  const zh3SlotOff = ZH3_0.slotOffset + shift;
  writeBytes(buf, zh3StrOff, encodeUtf16LeBytes(ZH3_0.expectedText, true));
  writeU32Le(view, zh3SlotOff, FLASH_BASE + zh3StrOff);
  writeU32Le(view, zh3SlotOff + 4, FLASH_BASE + 0x003A8A0C + shift);
  writeU32Le(view, zh3SlotOff + 8, FLASH_BASE + 0x003A8A0E + shift);
  writeBytes(buf, zh3SlotOff + 12, hexToBytes(ZH3_0.metaHex));

  // Mark end of populated image (leaves 0x003A8DE7..0x0040FFFF as 0xFF for reference)
  const endMarker = Math.min(LAST_USED_OFFSET + shift, 0x003AA000 - 1);
  if (endMarker < FLASH_SIZE) {
    buf[endMarker] = 0x00;
  }

  return buf;
}

/**
 * Perform read-only inspection of a CYT3DL Code Flash dump.
 */
export async function inspectCodeFlash(inputBytes, showcase) {
  const bytes = inputBytes instanceof Uint8Array ? inputBytes : new Uint8Array(inputBytes);
  const {
    FLASH_BASE,
    FLASH_SIZE,
    REF_SHA256,
    TAIL_START_OFFSET,
    ESTIMATED_FULL_FR_EN_BYTES,
  } = showcase.constants;

  const sha256 = await computeSha256Hex(bytes);
  const sizeOk = bytes.byteLength === FLASH_SIZE;
  const exactHashMatch = sha256 === REF_SHA256;

  const anchorChecks = [];
  let matchedAnchors = 0;

  if (sizeOk) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const list = [
      showcase.anchors.ZH1_0,
      showcase.anchors.ZH2_0,
      showcase.anchors.EN_0,
      showcase.anchors.ZH3_0,
    ];

    for (const anchor of list) {
      const actualPtr = view.getUint32(anchor.slotOffset, true);
      const targetOffset = actualPtr - FLASH_BASE;
      const decoded = targetOffset >= 0 && targetOffset < bytes.byteLength
        ? readUtf16LeAtOffset(bytes, targetOffset, 64)
        : null;
      const ptrMatch = actualPtr === anchor.ptrValue;
      const textMatch = decoded?.terminated === true && decoded.text === anchor.expectedText;
      const ok = ptrMatch && textMatch;
      if (ok) matchedAnchors += 1;

      anchorChecks.push({
        label: anchor.label,
        slotHex: toHex(anchor.slotOffset),
        expectedPtrHex: toHex(anchor.ptrValue),
        actualPtrHex: toHex(actualPtr),
        expectedText: anchor.expectedText,
        actualText: decoded ? decoded.text : '(out of range)',
        ptrMatch,
        textMatch,
        ok,
      });
    }
  }

  // Fallback UTF-16LE signature scan when exact anchor table doesn't match (e.g., Flyme Auto 1.8.1 shifted build)
  const signatureScan = {
    coreStartHits: [],
    warningStartHits: [],
    estimatedShiftHex: null,
  };

  if (sizeOk && matchedAnchors < 4) {
    const coreHits = scanUtf16LeSignature(bytes, showcase.anchors.signatures.coreStart, 6);
    const warnHits = scanUtf16LeSignature(bytes, showcase.anchors.signatures.warningStart, 6);
    signatureScan.coreStartHits = coreHits.map((off) => ({
      offset: off,
      offsetHex: toHex(off),
      absHex: toHex(FLASH_BASE + off),
    }));
    signatureScan.warningStartHits = warnHits.map((off) => ({
      offset: off,
      offsetHex: toHex(off),
      absHex: toHex(FLASH_BASE + off),
    }));

    if (coreHits.length > 0) {
      const refOff = showcase.anchors.ZH1_0.ptrValue - FLASH_BASE;
      const delta = coreHits[0] - refOff;
      signatureScan.estimatedShiftHex = (delta >= 0 ? '+' : '-') + toHex(Math.abs(delta), 6);
    }
  }

  // Scan trailing contiguous 0xFF bytes from end of file backward
  let lastNonFfOffset = -1;
  for (let i = bytes.byteLength - 1; i >= 0; i--) {
    if (bytes[i] !== 0xFF) {
      lastNonFfOffset = i;
      break;
    }
  }
  const trailingFreeBytes = bytes.byteLength - 1 - lastNonFfOffset;

  // Check exact contiguous 0xFF region starting at aligned pool start (0x003A9000)
  let tailPoolFreeBytes = 0;
  let tailPoolClean = false;
  if (sizeOk && TAIL_START_OFFSET < bytes.byteLength) {
    tailPoolClean = true;
    for (let i = TAIL_START_OFFSET; i < bytes.byteLength; i++) {
      if (bytes[i] !== 0xFF) {
        tailPoolClean = false;
        break;
      }
      tailPoolFreeBytes += 1;
    }
  }

  // Determine overall compatibility classification
  let compatibility = 'invalid_size';
  let statusTitle = 'Invalid File Size';
  let statusSummary = `Expected exactly ${FLASH_SIZE.toLocaleString('en-US')} bytes (0x410000) for Infineon CYT3DL Code Flash.`;

  if (sizeOk) {
    if (exactHashMatch && matchedAnchors === 4) {
      compatibility = 'exact_match';
      statusTitle = 'Exact Reference Match (Ready for Localization)';
      statusSummary = 'All 4 CYT3DL pointer tables and SHA-256 match the verified SX11-A5 reference build.';
    } else if (matchedAnchors === 4) {
      compatibility = 'exact_match';
      statusTitle = 'Table Layout Match (Custom Hash / Build)';
      statusSummary = 'SHA-256 differs from reference, but all 4 string table anchors match exact offsets. Eligible for direct offset build.';
    } else if (signatureScan.coreStartHits.length > 0 && signatureScan.warningStartHits.length > 0) {
      compatibility = 'shifted_revision_compatible';
      statusTitle = 'Shifted Revision Detected (Offset Remap Needed)';
      statusSummary = `UTF-16LE string signatures found at shifted addresses (est. delta ${signatureScan.estimatedShiftHex}). Compatible via custom Flyme Auto 1.8.1 offset mapping.`;
    } else {
      compatibility = 'partial_or_custom';
      statusTitle = 'Unrecognized Layout (Manual Review Needed)';
      statusSummary = 'Valid 4.06 MB CYT3DL size, but expected UTF-16LE anchors were not found. Send this report for manual table discovery.';
    }
  }

  const effectiveFreeBytes = tailPoolClean ? tailPoolFreeBytes : trailingFreeBytes;
  const payloadFits = effectiveFreeBytes >= ESTIMATED_FULL_FR_EN_BYTES;
  const headroomMultiplier = effectiveFreeBytes > 0
    ? Number((effectiveFreeBytes / ESTIMATED_FULL_FR_EN_BYTES).toFixed(1))
    : 0;

  return {
    fileSize: bytes.byteLength,
    expectedSize: FLASH_SIZE,
    sizeOk,
    sha256,
    refSha256: REF_SHA256,
    exactHashMatch,
    compatibility,
    statusTitle,
    statusSummary,
    matchedAnchors,
    totalAnchors: 4,
    anchorChecks,
    signatureScan,
    lastNonFfOffset,
    lastNonFfAbsHex: lastNonFfOffset >= 0 ? toHex(FLASH_BASE + lastNonFfOffset) : 'N/A',
    trailingFreeBytes,
    tailStartOffset: TAIL_START_OFFSET,
    tailStartAbsHex: toHex(FLASH_BASE + TAIL_START_OFFSET),
    tailPoolClean,
    tailPoolFreeBytes,
    effectiveFreeBytes,
    estimatedPayloadBytes: ESTIMATED_FULL_FR_EN_BYTES,
    payloadFits,
    headroomMultiplier,
  };
}

/**
 * Generate a safe, shareable plain-text compatibility report for ordering custom firmware.
 */
export function formatDiagnosticReport(
  inspection,
  {
    targetLang = 'French (FR)',
    frenchMode = 'ASCII-Safe (Recommended)',
    vehicleModel = 'Geely Coolray 2025 (Coolray L) — Flyme Auto 1.8.1',
    sourceLabel = 'User Dump',
  } = {}
) {
  const lines = [
    '=== SX11-A5 (CYT3DL) Cockpit Translation Compatibility Report ===',
    `Vehicle / Head Unit : ${vehicleModel}`,
    `Dump Source         : ${sourceLabel}`,
    `Image Size          : ${inspection.fileSize.toLocaleString('en-US')} bytes (Expected: ${inspection.expectedSize.toLocaleString('en-US')}) [${inspection.sizeOk ? 'OK' : 'MISMATCH'}]`,
    `SHA-256             : ${inspection.sha256}`,
    `Reference Hash Match: ${inspection.exactHashMatch ? 'YES (exact IHU624G ref)' : 'NO (custom/newer revision)'}`,
    `Compatibility Status: ${inspection.compatibility.toUpperCase()} — ${inspection.statusTitle}`,
    `Anchor Verification : ${inspection.matchedAnchors}/${inspection.totalAnchors} exact matches`,
  ];

  if (inspection.anchorChecks.length > 0) {
    lines.push('--- Pointer Anchor Checks ---');
    for (const a of inspection.anchorChecks) {
      lines.push(`  ${a.label.padEnd(6)} slot ${a.slotHex} -> ${a.actualPtrHex} [${a.ok ? 'OK' : 'DIFF'}] "${a.actualText}"`);
    }
  }

  if (inspection.signatureScan.coreStartHits.length > 0 || inspection.signatureScan.warningStartHits.length > 0) {
    lines.push('--- Shifted Revision Signature Scan ---');
    lines.push(`  Estimated Shift     : ${inspection.signatureScan.estimatedShiftHex || 'unknown'}`);
    if (inspection.signatureScan.coreStartHits.length > 0) {
      lines.push(`  Core Anchor Hits    : ${inspection.signatureScan.coreStartHits.map((h) => h.absHex).join(', ')}`);
    }
    if (inspection.signatureScan.warningStartHits.length > 0) {
      lines.push(`  Warning Anchor Hits : ${inspection.signatureScan.warningStartHits.map((h) => h.absHex).join(', ')}`);
    }
  }

  lines.push('--- Flash Capacity (Tail Relocation Check) ---');
  lines.push(`  Last Non-0xFF Addr  : ${inspection.lastNonFfAbsHex}`);
  lines.push(`  0x103A9000 Tail OK  : ${inspection.tailPoolClean ? 'CLEAN (100% 0xFF)' : 'NOT CLEAN — check trailing tail'}`);
  lines.push(`  Free Tail Bytes     : ${inspection.effectiveFreeBytes.toLocaleString('en-US')} bytes (Est. full FR/EN pack: ~${inspection.estimatedPayloadBytes.toLocaleString('en-US')} bytes, ${inspection.headroomMultiplier}x headroom)`);
  lines.push(`  Requested Delivery  : ${targetLang} | Font Mode: ${frenchMode}`);
  lines.push('=== Generated 100% Offline (Read-Only Inspector) ===');

  return lines.join('\n');
}
