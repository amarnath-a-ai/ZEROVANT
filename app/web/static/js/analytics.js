import { api } from './api.js';
import { displayScore, metric, setStatus, severities } from './presentation.js';
import { clearCharts, createChart, palette, recentHistory, severityCounts } from './charts.js';

let stats;
let fetchVersion = 0;

function renderCharts() {
  clearCharts();
  const colors = palette();
  const { scans, labels, times } = recentHistory(stats);
  createChart('analytics-trend', 'line', labels, scans.map((scan) => scan.repo_score), colors, { max: 100, times, unit: ' / 100' });
  createChart('analytics-severity', 'bar', severities, severityCounts(stats), colors);
  createChart('analytics-findings', 'bar', labels, scans.map((scan) => scan.finding_count), colors, { times });
}

async function init() {
  const version = ++fetchVersion;
  const status = document.getElementById('analytics-status');
  setStatus(status, 'Loading scan history…');
  const result = await api.getStats();
  if (version !== fetchVersion || window.router.currentRoute !== 'analytics') return;
  if (!result.ok) {
    setStatus(status, 'Could not load analytics: ' + result.message);
    return;
  }
  stats = result.data;
  setStatus(status);
  const average = stats.total_scans > 0 ? displayScore(stats.average_repo_score) + ' / 100' : '—';
  document.getElementById('analytics-metrics').replaceChildren(
    metric('Average risk score', average, 'Lower is safer'),
    metric('Total scans', stats.total_scans, 'Stored audits'),
    metric('Sources scanned', stats.total_repos, 'Repositories and other scan sources'),
    metric('Total findings', stats.total_findings, 'Across stored audits'),
  );
  renderCharts();
}

window.addEventListener('themeChanged', () => {
  if (stats && window.router?.currentRoute === 'analytics') renderCharts();
});
window.AnalyticsModule = { init };
