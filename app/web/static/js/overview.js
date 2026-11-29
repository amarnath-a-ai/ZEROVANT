import { api } from './api.js';
import { badge, displayScore, metric, node, setStatus, severities } from './presentation.js';
import { clearCharts, createChart, palette, recentHistory, severityCounts } from './charts.js';

let stats;
let fetchVersion = 0;

function renderCharts() {
  clearCharts();
  const colors = palette();
  const { scans, labels, times } = recentHistory(stats);
  createChart('overview-trend', 'line', labels, scans.map((scan) => scan.repo_score), colors, { max: 100, times, unit: ' / 100' });
  createChart('overview-donut', 'doughnut', severities, severityCounts(stats), colors);
}

function renderAudits(scans) {
  const tbody = document.getElementById('overview-audits');
  tbody.replaceChildren();
  if (!scans.length) {
    const cell = node('td', 'No scans yet. Run a scan to start your audit history.');
    cell.colSpan = 6;
    const row = node('tr');
    row.append(cell);
    tbody.append(row);
    return;
  }
  scans.forEach((scan) => {
    const row = node('tr');
    row.append(
      node('td', scan.repo_name || scan.source_type || '—', 'font-semibold'),
      node('td', displayScore(scan.repo_score) + ' / 100', 'mono'),
      node('td', scan.finding_count, 'mono'),
      node('td', scan.chain_count, 'mono'),
      node('td', scan.scanned_at || '—'),
    );
    const action = node('a', 'View Audit →', 'btn btn-outline btn-sm');
    action.href = '#findings?scan_id=' + encodeURIComponent(scan.id);
    const cell = node('td');
    cell.append(action);
    row.append(cell);
    tbody.append(row);
  });
}

async function init() {
  const version = ++fetchVersion;
  const status = document.getElementById('overview-status');
  setStatus(status, 'Loading scan history…');
  const result = await api.getStats();
  if (version !== fetchVersion || window.router.currentRoute !== 'overview') return;
  if (!result.ok) {
    setStatus(status, 'Could not load overview: ' + result.message);
    return;
  }
  stats = result.data;
  setStatus(status);
  const score = Number.isFinite(stats.average_repo_score) && stats.total_scans > 0 ? stats.average_repo_score : null;
  document.getElementById('overview-score').textContent = displayScore(score);
  const arc = document.querySelector('.gauge-value');
  arc.classList.toggle('hidden', !score);
  arc.setAttribute('stroke-dasharray', (score ?? 0) + ' 100');

  const values = severityCounts(stats);
  document.getElementById('overview-metrics').replaceChildren(
    metric('Total findings', stats.total_findings, 'Across stored scans'),
    ...severities.map((label, index) => metric(label, values[index], 'Findings', label)),
  );

  const legend = document.getElementById('overview-severities');
  legend.replaceChildren(...severities.map((label, index) => {
    const item = node('li');
    item.append(badge(label), node('strong', values[index]));
    return item;
  }));
  renderAudits(stats.recent_scans || []);
  renderCharts();
}

window.addEventListener('themeChanged', () => {
  if (stats && window.router?.currentRoute === 'overview') renderCharts();
});
window.OverviewModule = { init };
