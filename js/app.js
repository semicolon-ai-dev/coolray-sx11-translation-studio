import { SX11_SHOWCASE } from '../data/sx11_showcase.js';
import {
  encodeForCyt3dl,
  auditCyt3dlText,
  getCharBreakdown,
} from './cyt3dl-encoder.js';
import {
  buildVirtualDemoDump,
  inspectCodeFlash,
  formatDiagnosticReport,
} from './ipk-inspector.js';

const coreByIndex = new Map(SX11_SHOWCASE.core.map((item) => [item.index, item]));
const unlockedWarnings = SX11_SHOWCASE.warnings.filter((w) => !w.locked);
const allEntries = [...SX11_SHOWCASE.core, ...SX11_SHOWCASE.warnings];

const state = {
  lang: 'fr-ascii', // 'zh' | 'en' | 'fr-ascii' | 'fr-nfd'
  screen: 'trip',   // 'trip' | 'settings' | 'warning'
  night: true,
  speed: 84,
  rpm: 2600,
  gear: 'D',
  selectedWarningIdx: unlockedWarnings[0]?.index ?? 0,
  filter: 'all',
  search: '',
  lastInspection: null,
  lastSourceLabel: 'User Dump',
};

function escHtml(str) {
  return String(str ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function getCoreLabel(idx) {
  const item = coreByIndex.get(idx);
  if (!item || item.locked) return '';
  if (state.lang === 'zh') return item.zh;
  if (state.lang === 'en') return item.en;
  if (state.lang === 'fr-nfd') return encodeForCyt3dl(item.fr, 'nfd');
  return encodeForCyt3dl(item.fr, 'ascii');
}

function getWarningLabel(warningObj) {
  if (!warningObj || warningObj.locked) return '';
  if (state.lang === 'zh') return warningObj.zh;
  if (state.lang === 'en') return warningObj.en;
  if (state.lang === 'fr-nfd') return encodeForCyt3dl(warningObj.fr, 'nfd');
  return encodeForCyt3dl(warningObj.fr, 'ascii');
}

function getActiveFrMode() {
  return state.lang === 'fr-nfd' ? 'nfd' : 'ascii';
}

/* ===================================
   Tab Switching
   =================================== */
function initTabs() {
  const tabBtns = document.querySelectorAll('.tab-btn');
  const panels = document.querySelectorAll('.tab-panel');
  tabBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.dataset.tab;
      tabBtns.forEach((b) => {
        const active = b === btn;
        b.classList.toggle('active', active);
        b.setAttribute('aria-selected', String(active));
      });
      panels.forEach((p) => {
        p.classList.toggle('active', p.id === `tab-${target}`);
      });
    });
  });
}

/* ===================================
   Cluster Simulator (1920x480)
   =================================== */
function renderRpmSegments() {
  const container = document.getElementById('rpmSegments');
  const total = 35;
  const activeCount = Math.round((state.rpm / 7000) * total);
  let html = '';
  for (let i = 1; i <= total; i++) {
    let cls = 'rpm-seg';
    if (i <= activeCount) {
      if (i > 29) cls += ' on-red';
      else if (i > 24) cls += ' on-amber';
      else cls += ' on';
    }
    html += `<div class="${cls}"></div>`;
  }
  container.innerHTML = html;
}

function renderCluster() {
  const screenEl = document.getElementById('clusterScreen');
  screenEl.classList.toggle('cluster-night', state.night);
  screenEl.classList.toggle('cluster-day', !state.night);
  document.getElementById('themeToggleBtn').textContent = state.night ? 'Theme: Night' : 'Theme: Day';

  document.getElementById('clusterSpeed').textContent = String(state.speed);
  document.getElementById('speedVal').textContent = String(state.speed);
  document.getElementById('rpmVal').textContent = String(state.rpm);
  renderRpmSegments();

  document.querySelectorAll('#clusterGears span').forEach((sp) => {
    sp.classList.toggle('active', sp.textContent === state.gear);
  });

  document.getElementById('lblOdo').textContent = getCoreLabel(4);
  document.getElementById('clusterFooterHint').textContent = `${getCoreLabel(79)}  •  ${getCoreLabel(13)}`;

  const rightPane = document.getElementById('clusterRightPane');
  const tellTale = document.getElementById('warnTellTale');
  tellTale.className = 'telltale';

  if (state.screen === 'trip') {
    rightPane.innerHTML = `
      <div class="trip-title">
        <span>${escHtml(getCoreLabel(7))}</span>
        <span class="mono">0x103A426C</span>
      </div>
      <div class="trip-grid">
        <div class="trip-row">
          <span class="trip-label">${escHtml(getCoreLabel(0))}</span>
          <span class="trip-val">248.6 km</span>
        </div>
        <div class="trip-row">
          <span class="trip-label">${escHtml(getCoreLabel(6))}</span>
          <span class="trip-val">512 km</span>
        </div>
        <div class="trip-row">
          <span class="trip-label">${escHtml(getCoreLabel(1))}</span>
          <span class="trip-val">6.2 L/100</span>
        </div>
        <div class="trip-row">
          <span class="trip-label">${escHtml(getCoreLabel(2))}</span>
          <span class="trip-val">6.8 L/100</span>
        </div>
        <div class="trip-row">
          <span class="trip-label">${escHtml(getCoreLabel(3))}</span>
          <span class="trip-val">54 km/h</span>
        </div>
        <div class="trip-row">
          <span class="trip-label">${escHtml(getCoreLabel(9))}</span>
          <span class="trip-val">2.4 bar</span>
        </div>
      </div>
    `;
  } else if (state.screen === 'settings') {
    const items = [
      { idx: 32, val: state.lang === 'zh' ? '中文' : state.lang === 'en' ? 'English' : 'Francais', selected: true },
      { idx: 31, val: state.night ? 'Night' : 'Day', selected: false },
      { idx: 33, val: '7 500 km', selected: false },
      { idx: 35, val: 'km / °C / bar', selected: false },
    ];
    rightPane.innerHTML = `
      <div class="trip-title">
        <span>${escHtml(getCoreLabel(30))}</span>
        <span class="mono">0x103A4414</span>
      </div>
      <div class="settings-list">
        ${items.map((it) => `
          <div class="settings-item ${it.selected ? 'selected' : ''}">
            <span>${escHtml(getCoreLabel(it.idx))}</span>
            <span class="mono" style="font-size:0.74rem;opacity:0.75">${escHtml(it.val)}</span>
          </div>
        `).join('')}
      </div>
    `;
  } else {
    const w = unlockedWarnings.find((x) => x.index === state.selectedWarningIdx) || unlockedWarnings[0];
    const sev = w.severity || 'amber';
    tellTale.classList.add(sev === 'red' ? 'active-red' : sev === 'amber' ? 'active-amber' : 'active-cyan');
    const text = getWarningLabel(w);
    const auditMode = state.lang === 'fr-nfd' ? 'nfd' : 'ascii';
    const audit = state.lang.startsWith('fr')
      ? auditCyt3dlText(w.fr, { mode: auditMode, expectedLines: w.expectedLines })
      : null;

    rightPane.innerHTML = `
      <div class="warning-box ${sev}">
        <div class="warning-meta">
          <span>ZH3 #${w.index} &bull; ${escHtml(w.ptrHex)}</span>
          <span>${w.expectedLines}L${audit ? ` &bull; ${audit.utf16Bytes}B` : ''}</span>
        </div>
        <div class="warning-text">${escHtml(text)}</div>
        ${state.lang !== 'zh' ? `<div class="warning-zh-sub">${escHtml(w.zh)}</div>` : ''}
      </div>
    `;
  }
}

function initClusterControls() {
  document.querySelectorAll('.lang-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.lang = btn.dataset.lang;
      document.querySelectorAll('.lang-btn').forEach((b) => b.classList.toggle('active', b === btn));
      renderCluster();
      renderCoverageTable();
    });
  });

  document.querySelectorAll('[data-screen]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.screen = btn.dataset.screen;
      document.querySelectorAll('[data-screen]').forEach((b) => b.classList.toggle('active', b === btn));
      renderCluster();
    });
  });

  document.getElementById('themeToggleBtn').addEventListener('click', () => {
    state.night = !state.night;
    renderCluster();
  });

  document.getElementById('speedSlider').addEventListener('input', (e) => {
    state.speed = Number(e.target.value);
    renderCluster();
  });

  document.getElementById('rpmSlider').addEventListener('input', (e) => {
    state.rpm = Number(e.target.value);
    renderCluster();
  });

  document.querySelectorAll('#gearControls .seg-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.gear = btn.dataset.gear;
      document.querySelectorAll('#gearControls .seg-btn').forEach((b) => b.classList.toggle('active', b === btn));
      renderCluster();
    });
  });

  const warnSelect = document.getElementById('warningSelect');
  warnSelect.innerHTML = unlockedWarnings
    .map((w) => `<option value="${w.index}">#${w.index} — ${escHtml(w.en.replaceAll('\n', ' / '))}</option>`)
    .join('');

  warnSelect.addEventListener('change', (e) => {
    state.selectedWarningIdx = Number(e.target.value);
    state.screen = 'warning';
    document.querySelectorAll('[data-screen]').forEach((b) => b.classList.toggle('active', b.dataset.screen === 'warning'));
    renderCluster();
  });

  document.getElementById('nextWarningBtn').addEventListener('click', () => {
    const pos = unlockedWarnings.findIndex((w) => w.index === state.selectedWarningIdx);
    const next = unlockedWarnings[(pos + 1) % unlockedWarnings.length];
    state.selectedWarningIdx = next.index;
    warnSelect.value = String(next.index);
    state.screen = 'warning';
    document.querySelectorAll('[data-screen]').forEach((b) => b.classList.toggle('active', b.dataset.screen === 'warning'));
    renderCluster();
  });
}

/* ===================================
   CYT3DL French Font Sandbox
   =================================== */
function renderHighlightedBreakdown(text, mode) {
  const tokens = getCharBreakdown(text, mode);
  return tokens
    .map((tok) => {
      if (tok.kind === 'missing') {
        return `<span class="glyph-bad" title="MISSING on CYT3DL: ${tok.hex}">${escHtml(tok.char)}</span>`;
      }
      if (tok.kind === 'combining') {
        return `<span class="glyph-comb" title="Combining mark ${tok.hex}">${escHtml(tok.char)}</span>`;
      }
      return escHtml(tok.char);
    })
    .join('');
}

function renderSandbox() {
  const rawText = document.getElementById('sandboxInput').value || '';
  const container = document.getElementById('sandboxResults');

  const rawAudit = auditCyt3dlText(rawText, { mode: 'raw' });
  const asciiAudit = auditCyt3dlText(rawText, { mode: 'ascii' });
  const nfdAudit = auditCyt3dlText(rawText, { mode: 'nfd' });

  const missingSummary = rawAudit.missingGlyphs.length > 0
    ? rawAudit.missingGlyphs.map((m) => `${m.char} (${m.hex})`).join(', ')
    : 'None';

  const combiningSummary = nfdAudit.combiningMarksUsed.length > 0
    ? [...new Set(nfdAudit.combiningMarksUsed.map((m) => m.hex))].join(', ')
    : 'None';

  container.innerHTML = `
    <div class="sandbox-col">
      <div class="sandbox-col-head">
        <span class="sandbox-col-title">1. Naive Precomposed (Raw)</span>
        <span class="badge ${rawAudit.missingGlyphs.length ? 'badge-red' : 'badge-green'}">
          ${rawAudit.missingGlyphs.length ? `${rawAudit.missingGlyphs.length} MISSING` : 'OK'}
        </span>
      </div>
      <div class="sandbox-output">${renderHighlightedBreakdown(rawText, 'raw')}</div>
      <div class="sandbox-meta">UTF-16LE: ${rawAudit.utf16Bytes}B &bull; Missing: ${escHtml(missingSummary)}</div>
    </div>

    <div class="sandbox-col">
      <div class="sandbox-col-head">
        <span class="sandbox-col-title">2. ASCII-Safe (Default)</span>
        <span class="badge badge-green">100% SAFE</span>
      </div>
      <div class="sandbox-output">${renderHighlightedBreakdown(rawText, 'ascii')}</div>
      <div class="sandbox-meta">UTF-16LE: ${asciiAudit.utf16Bytes}B &bull; Zero missing glyphs &bull; Ligatures expanded</div>
    </div>

    <div class="sandbox-col">
      <div class="sandbox-col-head">
        <span class="sandbox-col-title">3. Experimental NFD Combining</span>
        <span class="badge ${nfdAudit.combiningMarksUsed.length ? 'badge-amber' : 'badge-green'}">
          ${nfdAudit.combiningMarksUsed.length ? `${nfdAudit.combiningMarksUsed.length} MARKS` : 'OK'}
        </span>
      </div>
      <div class="sandbox-output">${renderHighlightedBreakdown(rawText, 'nfd')}</div>
      <div class="sandbox-meta">UTF-16LE: ${nfdAudit.utf16Bytes}B &bull; Marks: ${escHtml(combiningSummary)}</div>
    </div>
  `;
}

function initSandbox() {
  document.getElementById('sandboxInput').addEventListener('input', renderSandbox);
  document.querySelectorAll('[data-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.getElementById('sandboxInput').value = btn.dataset.preset;
      renderSandbox();
    });
  });
}

/* ===================================
   317-String Coverage Map
   =================================== */
function renderCoverageTable() {
  const frMode = getActiveFrMode();
  document.getElementById('coverageFrModeLabel').textContent = frMode === 'nfd' ? 'NFD Combining' : 'ASCII-Safe';

  const q = state.search.trim().toLowerCase();
  const filtered = allEntries.filter((entry) => {
    if (state.filter === 'unlocked' && entry.locked) return false;
    if (state.filter === 'core' && entry.table !== 'CORE') return false;
    if (state.filter === 'warnings' && entry.table !== 'ZH3') return false;
    if (state.filter === 'en_missing' && !(entry.table === 'CORE' && entry.enMissingInStock)) return false;

    if (!q) return true;
    const hay = [
      String(entry.index),
      entry.table,
      entry.slotHex,
      entry.ptrHex,
      entry.zh,
      entry.locked ? '' : entry.en,
      entry.locked ? '' : entry.fr,
    ].join(' ').toLowerCase();
    return hay.includes(q);
  });

  document.getElementById('coverageCountLabel').textContent = `Showing ${filtered.length} of ${allEntries.length} entries`;

  const tbody = document.getElementById('coverageTableBody');
  tbody.innerHTML = filtered
    .map((entry) => {
      const unlocked = !entry.locked;
      const stockGapTag = entry.table === 'CORE' && entry.enMissingInStock
        ? ' <span class="badge badge-amber" title="Chinese or empty in stock EN table">EN Gap</span>'
        : '';

      if (unlocked) {
        const audit = auditCyt3dlText(entry.fr, { mode: frMode, expectedLines: entry.expectedLines });
        const statusBadge = audit.status === 'ok'
          ? '<span class="badge badge-green">UNLOCKED</span>'
          : audit.status === 'nfd_verify'
            ? '<span class="badge badge-amber">NFD VERIFY</span>'
            : '<span class="badge badge-red">CHECK</span>';

        return `
          <tr class="row-unlocked">
            <td class="mono">${entry.index}</td>
            <td><span class="badge ${entry.table === 'CORE' ? 'badge-cyan' : 'badge-amber'}">${entry.table}</span></td>
            <td class="cell-hex">${escHtml(entry.slotHex)}<br/>${escHtml(entry.ptrHex)}</td>
            <td class="cell-zh">${escHtml(entry.zh)}</td>
            <td class="cell-text">${escHtml(entry.en)}${stockGapTag}</td>
            <td class="cell-text">${escHtml(audit.encoded)}</td>
            <td>${statusBadge}<div class="sandbox-meta" style="margin-top:3px">${entry.expectedLines}L &bull; ${audit.utf16Bytes}B</div></td>
          </tr>
        `;
      }

      return `
        <tr>
          <td class="mono">${entry.index}</td>
          <td><span class="badge badge-locked">${entry.table}</span></td>
          <td class="cell-hex">${escHtml(entry.slotHex)}<br/>${escHtml(entry.ptrHex)}</td>
          <td class="cell-zh">${escHtml(entry.zh)}${stockGapTag}</td>
          <td class="cell-locked">Full FR/EN Pack</td>
          <td class="cell-locked">Full FR/EN Pack</td>
          <td><span class="badge badge-locked">LOCKED</span><div class="sandbox-meta" style="margin-top:3px">${entry.expectedLines}L</div></td>
        </tr>
      `;
    })
    .join('');
}

function initCoverageControls() {
  document.querySelectorAll('#coverageFilters .pill-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.filter = btn.dataset.filter;
      document.querySelectorAll('#coverageFilters .pill-btn').forEach((b) => b.classList.toggle('active', b === btn));
      renderCoverageTable();
    });
  });

  document.getElementById('coverageSearch').addEventListener('input', (e) => {
    state.search = e.target.value;
    renderCoverageTable();
  });
}

/* ===================================
   Read-Only Dump Inspector
   =================================== */
function refreshReportText() {
  if (!state.lastInspection) return;
  const targetLang = document.getElementById('reportLocaleSelect').value;
  const frenchMode = document.getElementById('reportModeSelect').value;
  const report = formatDiagnosticReport(state.lastInspection, {
    targetLang,
    frenchMode,
    sourceLabel: state.lastSourceLabel,
  });
  document.getElementById('reportOutput').textContent = report;
}

function renderInspection(res, sourceLabel) {
  state.lastInspection = res;
  state.lastSourceLabel = sourceLabel;

  const container = document.getElementById('inspectionResults');
  container.classList.remove('hidden');

  const banner = document.getElementById('inspectionBanner');
  banner.className = 'card status-banner';
  const badge = document.getElementById('inspectionBadge');

  if (res.compatibility === 'exact_match') {
    badge.className = 'badge-lg badge-green';
    badge.textContent = 'EXACT MATCH';
  } else if (res.compatibility === 'shifted_revision_compatible') {
    banner.classList.add('shifted');
    badge.className = 'badge-lg badge-amber';
    badge.textContent = 'SHIFTED REV';
  } else {
    banner.classList.add('invalid');
    badge.className = 'badge-lg badge-red';
    badge.textContent = res.sizeOk ? 'MANUAL REVIEW' : 'INVALID SIZE';
  }

  document.getElementById('inspectionTitle').textContent = res.statusTitle;
  document.getElementById('inspectionSummary').textContent = res.statusSummary;
  document.getElementById('memoryHeadroomLabel').textContent =
    `${res.effectiveFreeBytes.toLocaleString('en-US')} bytes free (${res.headroomMultiplier}x est. full FR/EN pack)`;

  // Telemetry KV list
  document.getElementById('telemetryList').innerHTML = `
    <dt>Dump Source</dt><dd>${escHtml(sourceLabel)}</dd>
    <dt>File Size</dt><dd>${res.fileSize.toLocaleString('en-US')} bytes (${res.sizeOk ? 'OK — 0x410000' : 'Expected 4,259,840'})</dd>
    <dt>SHA-256</dt><dd>${escHtml(res.sha256)}</dd>
    <dt>Ref Hash Match</dt><dd>${res.exactHashMatch ? 'YES (exact IHU624G)' : 'NO (custom/newer build)'}</dd>
    <dt>Last Non-0xFF</dt><dd>${escHtml(res.lastNonFfAbsHex)}</dd>
    <dt>0x103A9000 Tail</dt><dd>${res.tailPoolClean ? 'CLEAN (100% 0xFF)' : 'NOT CLEAN — check trailing tail'}</dd>
    <dt>Payload Fit</dt><dd>${res.payloadFits ? `YES (~${res.estimatedPayloadBytes.toLocaleString('en-US')} B fits with ${res.headroomMultiplier}x headroom)` : 'TIGHT / CHECK'}</dd>
  `;

  // Anchor checks or shifted scan
  const anchorBox = document.getElementById('anchorCheckContent');
  if (res.anchorChecks.length > 0 && res.matchedAnchors > 0) {
    document.getElementById('anchorCardTitle').textContent = `Pointer Anchor Verification (${res.matchedAnchors}/4 OK)`;
    anchorBox.innerHTML = res.anchorChecks
      .map((a) => `
        <div class="anchor-row">
          <div>
            <strong>${escHtml(a.label)}</strong> slot ${escHtml(a.slotHex)} &rarr; ${escHtml(a.actualPtrHex)}
            <div class="sandbox-meta">${escHtml(a.actualText)}</div>
          </div>
          <span class="badge ${a.ok ? 'badge-green' : 'badge-amber'}">${a.ok ? 'OK' : 'DIFF'}</span>
        </div>
      `)
      .join('');
  } else if (res.signatureScan.coreStartHits.length > 0 || res.signatureScan.warningStartHits.length > 0) {
    document.getElementById('anchorCardTitle').textContent = 'Flyme Auto 1.8.1 Shifted Signature Scan';
    const coreList = res.signatureScan.coreStartHits.map((h) => h.absHex).join(', ') || 'None';
    const warnList = res.signatureScan.warningStartHits.map((h) => h.absHex).join(', ') || 'None';
    anchorBox.innerHTML = `
      <div class="anchor-row">
        <div><strong>Estimated Offset Shift</strong><div class="sandbox-meta">Relative to IHU624G reference layout</div></div>
        <span class="badge badge-amber">${escHtml(res.signatureScan.estimatedShiftHex || 'N/A')}</span>
      </div>
      <div class="anchor-row">
        <div><strong>Core String Hit (小计里程)</strong><div class="sandbox-meta">${escHtml(coreList)}</div></div>
        <span class="badge badge-cyan">FOUND</span>
      </div>
      <div class="anchor-row">
        <div><strong>Warning String Hit (请挂入P挡防止溜车)</strong><div class="sandbox-meta">${escHtml(warnList)}</div></div>
        <span class="badge badge-cyan">FOUND</span>
      </div>
    `;
  } else {
    document.getElementById('anchorCardTitle').textContent = 'Anchor & Signature Scan';
    anchorBox.innerHTML = `<p class="muted">No matching SX11-A5 UTF-16LE signatures detected. Double-check this is an uncompressed CYT3DL Code Flash dump.</p>`;
  }

  refreshReportText();
}

async function runInspect(bytes, sourceLabel) {
  const res = await inspectCodeFlash(bytes, SX11_SHOWCASE);
  renderInspection(res, sourceLabel);
}

function initInspector() {
  const fileInput = document.getElementById('dumpFileInput');
  const dropzone = document.getElementById('dropzone');

  document.getElementById('browseDumpBtn').addEventListener('click', () => fileInput.click());

  fileInput.addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const buf = new Uint8Array(await file.arrayBuffer());
    await runInspect(buf, `${file.name} (local file)`);
  });

  ['dragenter', 'dragover'].forEach((evt) => {
    dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropzone.classList.add('dragover');
    });
  });

  ['dragleave', 'drop'].forEach((evt) => {
    dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropzone.classList.remove('dragover');
    });
  });

  dropzone.addEventListener('drop', async (e) => {
    const file = e.dataTransfer?.files?.[0];
    if (!file) return;
    const buf = new Uint8Array(await file.arrayBuffer());
    await runInspect(buf, `${file.name} (dropped local file)`);
  });

  document.getElementById('loadVirtualRefBtn').addEventListener('click', async () => {
    const demo = buildVirtualDemoDump(SX11_SHOWCASE, { variant: 'reference' });
    await runInspect(demo, 'Virtual SX11-A5 Demo Dump (Exact IHU624G Layout)');
  });

  document.getElementById('loadVirtualShiftBtn').addEventListener('click', async () => {
    const demo = buildVirtualDemoDump(SX11_SHOWCASE, { variant: 'shifted' });
    await runInspect(demo, 'Virtual Flyme Auto 1.8.1 Demo Dump (+0x1000 Shifted Layout)');
  });

  document.getElementById('reportLocaleSelect').addEventListener('change', refreshReportText);
  document.getElementById('reportModeSelect').addEventListener('change', refreshReportText);

  document.getElementById('copyReportBtn').addEventListener('click', async () => {
    const text = document.getElementById('reportOutput').textContent || '';
    const btn = document.getElementById('copyReportBtn');
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = 'Copied!';
      setTimeout(() => { btn.textContent = 'Copy Report'; }, 1800);
    } catch {
      btn.textContent = 'Select & Copy';
      setTimeout(() => { btn.textContent = 'Copy Report'; }, 1800);
    }
  });
}

/* ===================================
   Boot
   =================================== */
initTabs();
initClusterControls();
initSandbox();
initCoverageControls();
initInspector();

renderCluster();
renderSandbox();
renderCoverageTable();
