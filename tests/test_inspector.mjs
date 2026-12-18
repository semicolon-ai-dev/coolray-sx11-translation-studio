import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import { SX11_SHOWCASE } from '../data/sx11_showcase.js';
import {
  CYT3DL_COMBINING_MARKS,
  encodeForCyt3dl,
  auditCyt3dlText,
} from '../js/cyt3dl-encoder.js';
import {
  buildVirtualDemoDump,
  inspectCodeFlash,
  formatDiagnosticReport,
} from '../js/ipk-inspector.js';

const ROOT = 'c:\\Users\\cre8v\\Desktop\\fuelprojects\\p1';

test('Anti-scraping gate: exact 25 unlocked / 292 locked with zero leaked translations', () => {
  assert.equal(SX11_SHOWCASE.core.length, 132);
  assert.equal(SX11_SHOWCASE.warnings.length, 185);
  assert.equal(SX11_SHOWCASE.stats.totalEntries, 317);

  const unlockedCore = SX11_SHOWCASE.core.filter((x) => !x.locked);
  const unlockedWarnings = SX11_SHOWCASE.warnings.filter((x) => !x.locked);
  const lockedAll = [...SX11_SHOWCASE.core, ...SX11_SHOWCASE.warnings].filter((x) => x.locked);

  assert.equal(unlockedCore.length, 15);
  assert.equal(unlockedWarnings.length, 10);
  assert.equal(lockedAll.length, 292);

  for (const row of lockedAll) {
    assert.equal(row.locked, true);
    assert.equal(row.en, undefined, `Locked entry ${row.table}#${row.index} must not have en`);
    assert.equal(row.fr, undefined, `Locked entry ${row.table}#${row.index} must not have fr`);
    assert.equal(row.enOrig, undefined, `Locked entry ${row.table}#${row.index} must not have enOrig`);
  }

  for (const row of [...unlockedCore, ...unlockedWarnings]) {
    assert.ok(typeof row.en === 'string' && row.en.length > 0);
    assert.ok(typeof row.fr === 'string' && row.fr.length > 0);
  }
});

test('Anti-scraping gate: zero binary patching or firmware write code in public bundle', () => {
  const dirs = ['js', 'data'];
  for (const dir of dirs) {
    const fullDir = path.join(ROOT, dir);
    for (const file of fs.readdirSync(fullDir)) {
      const content = fs.readFileSync(path.join(fullDir, file), 'utf8');
      assert.equal(/function\s+patchCodeFlash/i.test(content), false, `Found patchCodeFlash in ${file}`);
      assert.equal(/downloadPatched|createObjectURL\s*\(.*patched/i.test(content), false, `Found binary export in ${file}`);
    }
  }
  assert.equal(fs.existsSync(path.join(ROOT, 'tools', 'patch_sx11_ipk.py')), false, 'No Python patcher should exist in public repo');
});

test('CYT3DL encoder: raw flags missing é and œ, ASCII-Safe strips cleanly, NFD uses exact 15 marks', () => {
  const sample = 'Température cœur';

  const rawAudit = auditCyt3dlText(sample, { mode: 'raw' });
  assert.equal(rawAudit.status, 'missing_glyphs');
  const missingHexes = rawAudit.missingGlyphs.map((m) => m.hex);
  assert.ok(missingHexes.includes('U+00E9'), 'Expected é (U+00E9) to be flagged missing');
  assert.ok(missingHexes.includes('U+0153'), 'Expected œ (U+0153) to be flagged missing');

  const ascii = encodeForCyt3dl(sample, 'ascii');
  assert.equal(ascii, 'Temperature coeur');
  const asciiAudit = auditCyt3dlText(sample, { mode: 'ascii' });
  assert.equal(asciiAudit.missingGlyphs.length, 0);
  assert.equal(asciiAudit.status, 'ok');

  const nfd = encodeForCyt3dl(sample, 'nfd');
  assert.equal(nfd, 'Tempe\u0301rature coeur');
  const nfdAudit = auditCyt3dlText(sample, { mode: 'nfd' });
  assert.equal(nfdAudit.missingGlyphs.length, 0);
  assert.equal(nfdAudit.status, 'nfd_verify');
  for (const m of nfdAudit.combiningMarksUsed) {
    assert.ok(CYT3DL_COMBINING_MARKS.has(m.codePoint));
  }
});

test('CYT3DL encoder: line-count mismatch detection works on multi-line warnings', () => {
  const audit = auditCyt3dlText('Température moteur élevée', { mode: 'ascii', expectedLines: 2 });
  assert.equal(audit.lineMismatch, true);
  assert.equal(audit.status, 'line_mismatch');

  const okAudit = auditCyt3dlText('Température moteur élevée\nVérifiez le refroidissement', { mode: 'ascii', expectedLines: 2 });
  assert.equal(okAudit.lineMismatch, false);
  assert.equal(okAudit.status, 'ok');
});

test('All 25 unlocked showcase strings pass ASCII-Safe CYT3DL audit and line parity', () => {
  const unlocked = [...SX11_SHOWCASE.core, ...SX11_SHOWCASE.warnings].filter((x) => !x.locked);
  assert.equal(unlocked.length, 25);
  for (const row of unlocked) {
    const auditFr = auditCyt3dlText(row.fr, { mode: 'ascii', expectedLines: row.expectedLines });
    assert.equal(auditFr.missingGlyphs.length, 0, `FR missing glyphs on ${row.table}#${row.index}`);
    assert.equal(auditFr.lineMismatch, false, `FR line mismatch on ${row.table}#${row.index}`);

    const auditEn = auditCyt3dlText(row.en, { mode: 'ascii', expectedLines: row.expectedLines });
    assert.equal(auditEn.missingGlyphs.length, 0, `EN missing glyphs on ${row.table}#${row.index}`);
    assert.equal(auditEn.lineMismatch, false, `EN line mismatch on ${row.table}#${row.index}`);
  }
});

test('Read-only inspector: virtual reference dump passes exact anchor verification and tail check', async () => {
  const dump = buildVirtualDemoDump(SX11_SHOWCASE, { variant: 'reference' });
  assert.equal(dump.byteLength, 4259840);

  const res = await inspectCodeFlash(dump, SX11_SHOWCASE);
  assert.equal(res.sizeOk, true);
  assert.equal(res.compatibility, 'exact_match');
  assert.equal(res.matchedAnchors, 4);
  assert.equal(res.tailPoolClean, true);
  assert.ok(res.effectiveFreeBytes >= 421888);
  assert.equal(res.payloadFits, true);

  const report = formatDiagnosticReport(res, {
    targetLang: 'French (FR)',
    frenchMode: 'ASCII-Safe (Recommended)',
    sourceLabel: 'Virtual Demo',
  });
  assert.ok(report.includes(res.sha256));
  assert.ok(report.includes('EXACT_MATCH'));
  assert.ok(report.includes('4/4 exact matches'));
});

test('Read-only inspector: shifted Flyme Auto 1.8.1 dump triggers UTF-16LE signature scan', async () => {
  const dump = buildVirtualDemoDump(SX11_SHOWCASE, { variant: 'shifted' });
  assert.equal(dump.byteLength, 4259840);

  const res = await inspectCodeFlash(dump, SX11_SHOWCASE);
  assert.equal(res.sizeOk, true);
  assert.equal(res.compatibility, 'shifted_revision_compatible');
  assert.equal(res.signatureScan.estimatedShiftHex, '+0x001000');
  assert.ok(res.signatureScan.coreStartHits.length >= 1);
  assert.ok(res.signatureScan.warningStartHits.length >= 1);
});

test('Read-only inspector: invalid file size fails cleanly', async () => {
  const tiny = new Uint8Array(1024);
  const res = await inspectCodeFlash(tiny, SX11_SHOWCASE);
  assert.equal(res.sizeOk, false);
  assert.equal(res.compatibility, 'invalid_size');
});

test('Static HTML uses strictly relative ./ local paths and all referenced assets exist', () => {
  const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
  const refs = [...html.matchAll(/(?:href|src)="([^"]+)"/g)].map((m) => m[1]);
  assert.ok(refs.length >= 2);
  const allowedHosts = new Set(['fonts.googleapis.com', 'fonts.gstatic.com']);
  for (const ref of refs) {
    if (ref.startsWith('https://')) {
      const host = new URL(ref).hostname;
      assert.ok(allowedHosts.has(host), `Unexpected external host: ${host}`);
    } else {
      assert.ok(ref.startsWith('./'), `Expected relative ./ path, got ${ref}`);
      assert.ok(fs.existsSync(path.join(ROOT, ref)), `Referenced asset missing: ${ref}`);
    }
  }
});

test('Material Design 3 unslop: pure white background, Google Sans, and ZERO CSS gradients', () => {
  const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
  const css = fs.readFileSync(path.join(ROOT, 'css', 'styles.css'), 'utf8');

  assert.equal(/gradient\s*\(/i.test(css), false, 'Found forbidden CSS gradient in styles.css');
  assert.ok(html.includes('Google+Sans'), 'Google Sans font link missing from index.html');
  assert.ok(css.includes('"Google Sans"'), 'Google Sans font family missing from styles.css');
  assert.ok(/background-color:\s*#ffffff/i.test(css), 'Pure white #ffffff background missing from styles.css');
});
