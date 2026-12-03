import { api } from './api.js';
import { badge, displayScore, metric, node, setStatus, severities } from './presentation.js';
import { clearCharts, createChart, palette, recentHistory, severityCounts } from './charts.js';

let stats;
let fetchVersion = 0;

function progress(value, max, label) {
  const bar = node('progress', '', 'metric-bar');
  bar.max = Math.max(max, 1);
  bar.value = value;
  bar.setAttribute('aria-label', label);
  return bar;
}

function renderCategories(counts) {
  const categories = Object.entries(counts || {}).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 6);
  const maximum = categories[0]?.[1] || 0;
  const output = document.getElementById('overview-categories');
  output.replaceChildren(...categories.map(([name, count]) => {
    const row = node('div', '', 'category-row');
    row.append(node('span', name), progress(count, maximum, name), node('strong', count));
    return row;
  }));
  if (!categories.length) output.append(node('p', 'No category data yet.', 'field-help'));
}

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
    cell.colSpan = 5;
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
      node('td', scan.scanned_at || '—'),
    );
    const action = node('a', 'View audit', 'btn btn-outline btn-sm');
    action.href = '#findings?scan_id=' + encodeURIComponent(scan.id);
    const cell = node('td');
    cell.append(action);
    row.append(cell);
    tbody.append(row);
  });
}

async function renderWorkspace(version) {
  const status = document.getElementById('workspace-activity-status');
  if (!status) return;
  const output = document.getElementById('workspace-activity');
  output.replaceChildren();
  setStatus(status, 'Loading workspace activity…');
  const result = await api.request('/workspace-summary');
  if (version !== fetchVersion || window.router.currentRoute !== 'overview') return;
  if (!result.ok) {
    setStatus(status, result.message);
    return;
  }
  setStatus(status);
  const { connected, pending } = result.data;
  const monitoring = result.data.monitoring || [];
  const latest = monitoring.filter((item) => item.last_checked)
    .sort((a, b) => b.last_checked - a.last_checked);
  const failures = monitoring.filter((item) => Number(item.failure_count) > 0 || item.last_status === 'revoked');
  const rows = node('ul');
  const monitoringLabel = node('a', 'Monitoring');
  monitoringLabel.href = '#monitoring';
  output.append(
    node('p', (connected == null ? 'GitHub App unavailable' : connected + ' connected repositories') +
      ' · ' + (result.data.monitoring ? monitoring.filter((item) => item.enabled).length +
        ' enabled schedules' : 'Monitoring unavailable') + ' · ' +
      (pending == null ? 'Validated plans unavailable' : pending.length + ' plans awaiting owner approval')),
  );
  if (result.data.monitoring) {
    output.append(
      node('p', failures.length ? failures.length + ' monitors need attention.' : 'No monitor failures recorded.'),
      monitoringLabel,
    );
  }
  for (const item of latest.slice(0, 5)) {
    const row = node('li', item.repository + ' · ' + new Date(item.last_checked * 1000).toLocaleString());
    if (item.changes) {
      const { introduced, resolved, persistent, recurring } = item.changes;
      row.append(node('span', ` · ${introduced} introduced · ${resolved} resolved · ${persistent} persistent · ${recurring} recurring`));
    }
    rows.append(row);
  }
  for (const item of (pending || []).slice(0, 5)) {
    const link = node('a', 'Review validated plan');
    link.href = '#remediation?' + new URLSearchParams({ scan_id: item.scan_id, finding_id: item.finding_id });
    const row = node('li');
    row.append(link);
    rows.append(row);
  }
  if (rows.children.length) output.append(rows);
}

async function init() {
  const version = ++fetchVersion;
  const status = document.getElementById('overview-status');
  setStatus(status, 'Loading scan history…');
  const workspace = renderWorkspace(version);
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
  const total = stats.total_findings;
  document.getElementById('overview-metrics').replaceChildren(...severities.slice(0, 4).map((label, index) => {
    const count = values[index];
    const description = total ? Math.round(100 * count / total) + '% of findings' : 'No findings';
    const tile = metric(label, count, description, label);
    tile.classList.add('neo');
    tile.insertBefore(progress(count, total, label + ' share of findings'), tile.lastChild);
    return tile;
  }));
  document.getElementById('overview-findings-total').textContent = total;
  document.getElementById('overview-summary').textContent = total + ' findings · ' + stats.total_scans + ' scans';
  renderCategories(stats.category_counts);

  const legend = document.getElementById('overview-severities');
  legend.replaceChildren(...severities.map((label, index) => {
    const item = node('li');
    item.append(badge(label), node('strong', values[index]));
    return item;
  }));
  renderAudits(stats.recent_scans || []);
  renderCharts();
  await workspace;
}

window.addEventListener('themeChanged', () => {
  if (stats && window.router?.currentRoute === 'overview') renderCharts();
});
window.OverviewModule = { init };
