import { severities } from './presentation.js';

let liveCharts = [];

export function palette() {
  const tokens = getComputedStyle(document.documentElement);
  const read = (name) => tokens.getPropertyValue(name).trim();
  return {
    text: read('--text-secondary'),
    primary: read('--text-primary'),
    grid: read('--chart-grid'),
    solid: read('--surface-solid'),
    line: read('--chart-line'),
    fill: read('--chart-fill'),
    severity: severities.map((label) => read('--severity-' + label.toLowerCase())),
    font: read('--font-sans'),
  };
}

export function clearCharts() {
  liveCharts.forEach((chart) => chart.destroy());
  liveCharts = [];
}

export function createChart(id, type, labels, values, colors, { max, times = [], unit = '' } = {}) {
  const canvas = document.getElementById(id);
  const frame = canvas.parentElement;
  const empty = document.getElementById(id + '-empty');
  const visible = values.length > 0 && (type !== 'doughnut' || values.some((value) => value > 0));
  frame.classList.toggle('hidden', !visible);
  if (empty) empty.classList.toggle('hidden', visible);
  if (!visible) return;

  const dataset = {
    data: values,
    borderColor: type === 'doughnut' ? colors.solid : colors.line,
    backgroundColor: type === 'line' ? colors.fill : (type === 'doughnut' || !times.length ? colors.severity : colors.line),
    borderWidth: type === 'doughnut' ? 3 : 2,
    borderRadius: type === 'bar' ? 7 : 0,
    pointBackgroundColor: colors.line,
    pointRadius: values.length > 12 ? 2 : 4,
    fill: type === 'line',
    tension: 0.24,
  };
  const options = {
    responsive: true,
    maintainAspectRatio: false,
    animation: false,
    plugins: {
      legend: { display: false },
      tooltip: {
        titleFont: { family: colors.font },
        bodyFont: { family: colors.font },
        backgroundColor: colors.solid,
        borderColor: colors.line,
        borderWidth: 1,
        titleColor: colors.primary,
        bodyColor: colors.primary,
        callbacks: {
          label: (context) => context.formattedValue + unit,
          afterTitle: (items) => times[items[0]?.dataIndex] || '',
        },
      },
    },
  };
  if (type === 'doughnut') {
    options.cutout = '76%';
  } else {
    const ticks = { color: colors.text, font: { family: colors.font }, maxRotation: 0 };
    options.scales = {
      x: { ticks, grid: { display: false } },
      y: { min: 0, max, ticks: { ...ticks, precision: 0 }, grid: { color: colors.grid } },
    };
  }
  liveCharts.push(new window.Chart(canvas, { type, data: { labels, datasets: [dataset] }, options }));
}

export function recentHistory(stats) {
  const scans = [...(stats.recent_scans || [])].reverse();
  return {
    scans,
    labels: scans.map((scan) => scan.scanned_at?.slice(5, 10) || scan.id),
    times: scans.map((scan) => [scan.repo_name, scan.scanned_at].filter(Boolean).join(' · ')),
  };
}

export function severityCounts(stats) {
  return severities.map((level) => stats.severity_counts[level.toUpperCase()] ?? 0);
}
