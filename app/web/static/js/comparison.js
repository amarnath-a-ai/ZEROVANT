/**
 * ZEROVANT — Screen 09: Scan Comparison
 * Differential audit analysis comparing baseline (A) and target (B) scans.
 */

import { escapeHTML } from './api.js';
import { displayScore, node } from './presentation.js';

let activeRepoId = null;
let historyRequest = 0;
let comparisonRequest = 0;

async function init(params) {
  const repoId = params ? (params.get('repo_id') || params.get('repoId')) : null;

  const repoSelect = document.getElementById('compare-repo-select');
  if (!repoSelect) return;

  const reposRes = await window.api.getRepos();
  if (window.router.currentRoute !== 'comparison' || window.router.currentParams !== params) return;
  const repos = reposRes.ok ? reposRes.data.repos || [] : [];

  if (repos.length === 0) {
    repoSelect.innerHTML = '<option value="">No repositories available</option>';
    return;
  }

  repoSelect.innerHTML = repos.map((r) => `
    <option value="${escapeHTML(r.id)}">${escapeHTML(r.name || 'Unnamed')} (${escapeHTML(r.scan_count ?? '—')} scans)</option>
  `).join('');

  activeRepoId = repos.find((repo) => repo.id === repoId)?.id || repos[0].id;
  repoSelect.value = activeRepoId;

  repoSelect.onchange = () => {
    activeRepoId = repoSelect.value;
    loadHistory(activeRepoId);
  };

  const btnRun = document.getElementById('btn-run-comparison');
  if (btnRun) {
    btnRun.onclick = runComparison;
  }

  await loadHistory(activeRepoId, params?.get('a'), params?.get('b'));
}

async function loadHistory(repoId, baselineId, targetId) {
  const selectA = document.getElementById('compare-scan-a-select');
  const selectB = document.getElementById('compare-scan-b-select');
  if (!selectA || !selectB) return;

  const request = ++historyRequest;
  comparisonRequest++;
  document.getElementById('comparison-results-container').replaceChildren();
  selectA.disabled = selectB.disabled = true;
  document.getElementById('btn-run-comparison').disabled = true;
  const res = await window.api.getRepoHistory(repoId);
  if (request !== historyRequest || window.router.currentRoute !== 'comparison') return;
  const repoScans = res.ok ? res.data.history || [] : [];
  const missing = [baselineId, targetId].filter((id) => id && !repoScans.some((scan) => scan.scan_id === id));
  const extra = await Promise.all([...new Set(missing)].map((id) => window.api.getScan(id)));
  if (request !== historyRequest || window.router.currentRoute !== 'comparison') return;
  for (const { ok, data } of extra) {
    if (ok && data.repo_id === repoId) repoScans.push({ ...data, scan_id: data.id });
  }
  renderHistory(repoScans, res.ok ? 'No scans for this source.' : res.message);

  if (repoScans.length < 2) {
    selectA.innerHTML = '<option value="">Need at least 2 scans to compare</option>';
    selectB.innerHTML = '<option value="">Need at least 2 scans to compare</option>';
    return;
  }

  const optionsHTML = repoScans.map((s, idx) => {
    const date = s.scanned_at || '—';
    return `<option value="${escapeHTML(s.scan_id)}">Scan #${idx + 1} (${escapeHTML(date)}) — Risk: ${displayScore(s.repo_score)} / 100</option>`;
  }).join('');

  selectA.innerHTML = optionsHTML;
  selectB.innerHTML = optionsHTML;
  selectA.disabled = selectB.disabled = false;
  document.getElementById('btn-run-comparison').disabled = false;

  // Baseline = oldest (0), Target = newest (last)
  const baselineIndex = repoScans.findIndex((scan) => scan.scan_id === baselineId);
  const targetIndex = repoScans.findIndex((scan) => scan.scan_id === targetId);
  selectA.selectedIndex = baselineIndex === -1 ? 0 : baselineIndex;
  selectB.selectedIndex = targetIndex === -1 ? repoScans.length - 1 : targetIndex;

  runComparison();
}

function renderHistory(scans, emptyMessage) {
  const tbody = document.getElementById('history-tbody');
  if (!scans.length) {
    const row = node('tr');
    const cell = node('td', emptyMessage);
    cell.colSpan = 5;
    row.append(cell);
    tbody.replaceChildren(row);
    return;
  }
  tbody.replaceChildren(...scans.map((scan) => {
    const row = node('tr');
    const link = node('a', 'View findings', 'btn btn-outline btn-sm');
    const action = node('td');
    link.href = '#findings?scan_id=' + encodeURIComponent(scan.scan_id);
    action.append(link);
    const when = node('td', scan.scanned_at || '—');
    when.append(node('div', scan.commit_sha || 'Commit unavailable', 'mono field-help'));
    row.append(when, node('td', displayScore(scan.repo_score)),
      node('td', scan.finding_count), node('td', scan.chain_count), action);
    return row;
  }));
}

async function runComparison() {
  const selectA = document.getElementById('compare-scan-a-select');
  const selectB = document.getElementById('compare-scan-b-select');
  const container = document.getElementById('comparison-results-container');

  if (!selectA || !selectB || !container || !activeRepoId) return;

  const scanA = selectA.value;
  const scanB = selectB.value;

  if (!scanA || !scanB) {
    container.innerHTML = `
      <div class="glass-card comparison-placeholder">
        Please select two valid scans to compare.
      </div>
    `;
    return;
  }

  container.innerHTML = `
    <div class="glass-card comparison-placeholder">
      Computing differential security posture...
    </div>
  `;

  const request = ++comparisonRequest;
  if (scanA === scanB) {
    container.textContent = 'Choose two different scans to compare.';
    return;
  }
  const res = await window.api.compareScans(activeRepoId, scanA, scanB);
  if (request !== comparisonRequest || window.router.currentRoute !== 'comparison') return;
  if (!res.ok) {
    container.innerHTML = `
      <div class="glass-card comparison-error">
        Comparison failed: ${escapeHTML(res.message)}
      </div>
    `;
    return;
  }

  const diff = res.data;
  const newFindings = diff.new_findings || [];
  const fixedFindings = diff.fixed_findings || [];
  const persisting = diff.persisting_findings || [];

  container.innerHTML = `
    <div class="overview-metrics-strip mb-6">
      <div class="glass-card metric-strip-card border-accent">
        <div class="metric-strip-header">Issues Remediated</div>
        <div class="metric-strip-value text-accent">&minus;${fixedFindings.length}</div>
        <div class="metric-strip-footer">Resolved in target scan</div>
      </div>
      <div class="glass-card metric-strip-card border-critical">
        <div class="metric-strip-header">New Misconfigurations</div>
        <div class="metric-strip-value text-critical">&plus;${newFindings.length}</div>
        <div class="metric-strip-footer">Introduced vulnerabilities</div>
      </div>
      <div class="glass-card metric-strip-card">
        <div class="metric-strip-header">Persisting Exposure</div>
        <div class="metric-strip-value text-high">${persisting.length}</div>
        <div class="metric-strip-footer">Unresolved finding debt</div>
      </div>
    </div>

    ${fixedFindings.length > 0 ? `
      <div class="glass-card mb-4 pad-150">
        <h4 class="font-bold text-base mb-3 text-accent">&#10003; Successfully Remediated (${fixedFindings.length})</h4>
        <div class="table-responsive">
          <table class="glass-table">
            <thead>
              <tr><th>Rule ID</th><th>Title</th><th>Severity</th><th>File</th></tr>
            </thead>
            <tbody>
              ${fixedFindings.map((f) => `
                <tr>
                  <td><span class="mono text-accent">${escapeHTML(f.rule_id)}</span></td>
                  <td>${escapeHTML(f.title || f.rule_id)}</td>
                  <td><span class="badge badge-${escapeHTML(f.severity?.toLowerCase())}">${escapeHTML(f.severity || 'Unknown')}</span></td>
                  <td><span class="location-tag">${escapeHTML(f.file_path || '')}</span></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </div>
    ` : ''}

    ${newFindings.length > 0 ? `
      <div class="glass-card mb-4 pad-150">
        <h4 class="font-bold text-base mb-3 text-critical">&times; Newly Introduced Vulnerabilities (${newFindings.length})</h4>
        <div class="table-responsive">
          <table class="glass-table">
            <thead>
              <tr><th>Rule ID</th><th>Title</th><th>Severity</th><th>File</th></tr>
            </thead>
            <tbody>
              ${newFindings.map((f) => `
                <tr>
                  <td><span class="mono text-critical">${escapeHTML(f.rule_id)}</span></td>
                  <td>${escapeHTML(f.title || f.rule_id)}</td>
                  <td><span class="badge badge-${escapeHTML(f.severity?.toLowerCase())}">${escapeHTML(f.severity || 'Unknown')}</span></td>
                  <td><span class="location-tag">${escapeHTML(f.file_path || '')}</span></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </div>
    ` : ''}
  `;
  const historySummary = node('section', '', 'solid pad-150 mb-4');
  historySummary.append(node('h3', 'Risk and workflow changes'));
  historySummary.append(node('p', 'Risk ' + displayScore(diff.previous_score) + ' → ' +
    displayScore(diff.current_score) + ' / 100 · lower is safer'));
  const recurring = diff.recurring_findings || [];
  historySummary.append(node('p', recurring.length + ' recurring findings within retained comparison history.'));
  const compareFindings = node('a', 'Explore findings by status', 'btn btn-outline btn-sm');
  compareFindings.href = '#findings?' + new URLSearchParams({ scan_id: scanB, baseline: scanA });
  historySummary.append(compareFindings);
  const changes = diff.workflow_changes;
  if (changes) {
    const items = node('ul');
    for (const [title, paths] of [
      ['Added', changes.added], ['Edited', changes.edited], ['Removed', changes.removed],
      ['Renamed (unchanged contents)', changes.renamed.map((item) => item.from + ' → ' + item.to)],
      ['Edit status unavailable', changes.unverified],
    ]) {
      for (const path of paths) items.append(node('li', title + ' · ' + path));
    }
    if (items.children.length) historySummary.append(items);
    else historySummary.append(node('p', 'No workflow changes recorded between these scans.'));
  }
  container.prepend(historySummary);
}

export const ComparisonModule = {
  init,
};
window.ComparisonModule = ComparisonModule;
