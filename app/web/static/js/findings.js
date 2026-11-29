/**
 * ZEROVANT — Screen 04: Findings Explorer
 * Severity pill filters with counts, search, glass table, interactive detail drawer.
 */

import { api, escapeHTML } from './api.js';
import { getStoredScan } from './presentation.js';

let currentScan = null;
let allFindings = [];
let activeSeverity = 'all';
let fetchVersion = 0;

async function init(params) {
  const version = ++fetchVersion;
  const search = document.getElementById('findings-search-input');
  const drawer = document.getElementById('finding-detail-drawer');
  const label = document.getElementById('findings-scan-label');
  search.value = params?.get('search') || '';
  label.textContent = '';
  activeSeverity = 'all';
  allFindings = [];
  drawer.classList.add('hidden');
  document.querySelectorAll('#findings-severity-filters .filter-tab').forEach((tab) => {
    const active = tab.dataset.severity === 'all';
    tab.classList.toggle('active', active);
    tab.setAttribute('aria-pressed', String(active));
    tab.querySelector('span').textContent = '—';
  });
  showEmptyState('Loading findings…');
  search.oninput = () => renderTable(filterFindings());
  document.getElementById('btn-close-drawer').onclick = () => drawer.classList.add('hidden');
  drawer.onkeydown = (event) => {
    if (event.key === 'Escape') drawer.classList.add('hidden');
  };
  setupFilters();

  const result = await getStoredScan(api, params);
  if (version !== fetchVersion || window.router.currentRoute !== 'findings') return;
  if (!result.ok) {
    showEmptyState(result.message);
    return;
  }
  currentScan = result.data;
  const graphLink = document.createElement('a');
  graphLink.href = '#attack-graph?scan_id=' + encodeURIComponent(currentScan.id);
  graphLink.textContent = 'Attack Graph';
  label.append([currentScan.repo_name || currentScan.source_type, currentScan.scanned_at].filter(Boolean).join(' · ') + ' · ', graphLink);
  allFindings = currentScan.findings || [];
  updateFilterCounts();
  renderTable(filterFindings());
}

function updateFilterCounts() {
  const counts = { all: allFindings.length, critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  allFindings.forEach((f) => {
    const sev = (f.severity || '').toLowerCase();
    if (counts[sev] !== undefined) counts[sev]++;
  });

  const setCount = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  };

  setCount('findings-count-all', counts.all);
  setCount('findings-count-critical', counts.critical);
  setCount('findings-count-high', counts.high);
  setCount('findings-count-medium', counts.medium);
  setCount('findings-count-low', counts.low);
  setCount('findings-count-info', counts.info);
}

function setupFilters() {
  const tabs = document.querySelectorAll('#findings-severity-filters .filter-tab');
  tabs.forEach((tab) => {
    tab.onclick = () => {
      tabs.forEach((item) => {
        item.classList.toggle('active', item === tab);
        item.setAttribute('aria-pressed', String(item === tab));
      });
      activeSeverity = tab.getAttribute('data-severity') || 'all';
      renderTable(filterFindings());
    };
  });
}

function filterFindings() {
  let list = allFindings;

  if (activeSeverity !== 'all') {
    list = list.filter((f) => (f.severity || '').toLowerCase() === activeSeverity.toLowerCase());
  }

  const searchInput = document.getElementById('findings-search-input');
  const q = searchInput ? searchInput.value.toLowerCase().trim() : '';
  if (q) {
    list = list.filter((f) =>
      (f.title && f.title.toLowerCase().includes(q)) ||
      (f.rule_id && f.rule_id.toLowerCase().includes(q)) ||
      (f.file_path && f.file_path.toLowerCase().includes(q)) ||
      (f.description && f.description.toLowerCase().includes(q))
    );
  }

  return list;
}

function renderTable(findings) {
  const tbody = document.getElementById('findings-tbody');
  if (!tbody) return;

  if (!findings || findings.length === 0) {
    tbody.innerHTML = `
      <tr>
        <td colspan="6" class="findings-empty">
          No findings match the current filter criteria.
        </td>
      </tr>
    `;
    return;
  }

  tbody.innerHTML = findings.map((f, idx) => {
    const sev = (f.severity || 'unknown').toLowerCase();
    const badgeClass = `badge-${escapeHTML(sev)}`;
    const location = `${[f.file_path, f.line_number].filter(Boolean).join(':') || '—'}`;
    const score = f.base_score !== undefined ? f.base_score : '—';

    return `
      <tr class="finding-row" data-index="${idx}">
        <td><span class="mono font-semibold text-accent">${escapeHTML(f.rule_id)}</span></td>
        <td class="font-medium">${escapeHTML(f.title || f.rule_id)}</td>
        <td>
          <span class="badge ${escapeHTML(badgeClass)}">
            <span class="badge-dot"></span> ${escapeHTML((f.severity || 'Unknown'))}
          </span>
        </td>
        <td><span class="location-tag">${escapeHTML(location)}</span></td>
        <td><span class="mono">${escapeHTML(score)}</span></td>
        <td>
          <button class="btn btn-outline btn-sm btn-inspect-finding" data-index="${idx}">
            Inspect &rarr;
          </button>
        </td>
      </tr>
    `;
  }).join('');

  tbody.querySelectorAll('.btn-inspect-finding').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      const idx = parseInt(btn.getAttribute('data-index'), 10);
      openDrawer(findings[idx]);
    });
  });

  tbody.querySelectorAll('.finding-row').forEach((row) => {
    row.addEventListener('click', () => {
      const idx = parseInt(row.getAttribute('data-index'), 10);
      openDrawer(findings[idx]);
    });
  });
}

function openDrawer(finding) {
  const drawer = document.getElementById('finding-detail-drawer');
  const idEl = document.getElementById('drawer-finding-id');
  const contentEl = document.getElementById('drawer-finding-content');

  if (!drawer || !contentEl || !finding) return;

  if (idEl) idEl.textContent = [finding.rule_id, finding.line_number && 'Line ' + finding.line_number].filter(Boolean).join(' · ');

  const sev = (finding.severity || 'unknown').toLowerCase();
  const expl = finding.explanation || {};

  contentEl.innerHTML = `
    <div class="mb-4">
      <span class="badge badge-${escapeHTML(sev)} mb-2">
        <span class="badge-dot"></span> ${escapeHTML((finding.severity || 'Unknown'))}
      </span>
      <h3 class="text-xl font-bold mb-2">${escapeHTML(finding.title || finding.rule_id)}</h3>
      <p class="finding-description">${escapeHTML(finding.evidence || '')}</p>
    </div>

    <div class="glass-card mb-4 pad-125">
      <div class="font-semibold text-xs text-muted uppercase tracking-wider mb-2">Location</div>
      <div class="location-tag">${escapeHTML([finding.file_path, finding.line_number].filter(Boolean).join(':') || '—')}</div>
    </div>

    ${finding.raw_yaml ? `
      <div class="mb-4">
        <div class="font-semibold text-xs text-muted uppercase tracking-wider mb-1">Workflow Snippet</div>
        <pre class="diff-code-body code-preview-border">${escapeHTML(finding.raw_yaml)}</pre>
      </div>
    ` : ''}

    ${expl.what ? `
      <div class="glass-card mb-4 pad-125">
        <div class="font-semibold text-xs text-muted uppercase tracking-wider mb-2">What Was Detected</div>
        <p class="explanation-text">${escapeHTML(expl.what)}</p>
      </div>
    ` : ''}

    ${expl.why ? `
      <div class="glass-card mb-4 pad-125">
        <div class="font-semibold text-xs text-muted uppercase tracking-wider mb-2">Security Risk &amp; Exploitability</div>
        <p class="explanation-text">${escapeHTML(expl.why)}</p>
      </div>
    ` : ''}

    <div class="mt-6 flex gap-3">
      <button id="btn-remediate-in-center" class="btn btn-primary w-full">
        Open in Remediation Centre &rarr;
      </button>
    </div>
  `;

  const remediateBtn = document.getElementById('btn-remediate-in-center');
  if (remediateBtn) {
    remediateBtn.onclick = () => {
      drawer.classList.add('hidden');
      window.router.navigate(`remediation?scan_id=${encodeURIComponent(currentScan.id)}&finding_id=${encodeURIComponent(finding.id)}`);
    };
  }

  drawer.classList.remove('hidden');
  document.getElementById('btn-close-drawer').focus();
}

function showEmptyState(msg) {
  const tbody = document.getElementById('findings-tbody');
  if (tbody) {
    tbody.innerHTML = `
      <tr>
        <td colspan="6" class="findings-empty">
          ${escapeHTML(msg)}
        </td>
      </tr>
    `;
  }
}

export const FindingsModule = {
  init,
};
window.FindingsModule = FindingsModule;
