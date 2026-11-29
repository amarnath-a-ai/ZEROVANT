import { api } from './api.js';
import { node, setStatus } from './presentation.js';

const form = document.getElementById('monitor-form');
const list = document.getElementById('monitor-list');
const status = document.getElementById('monitor-status');
const refresh = document.getElementById('monitor-refresh');
const states = {
  pending: 'Waiting for its first check',
  scanned: 'Scan saved',
  unchanged: 'Commit unchanged',
  unavailable: 'GitHub repository or workflows unavailable',
  incomplete: 'Workflow input could not be parsed completely',
  storage_error: 'Scan could not be stored',
  rate_limited: 'GitHub rate limit reached',
};
const timestamp = (seconds) => new Date(seconds * 1000).toLocaleString();

function actionLink(text, target, params) {
  const link = node('a', text, 'btn btn-outline btn-sm');
  link.href = '#' + target + '?' + new URLSearchParams(params);
  return link;
}

function actionButton(text, method, monitor, body) {
  const button = node('button', text, 'btn btn-outline btn-sm');
  button.type = 'button';
  button.addEventListener('click', async () => {
    button.disabled = true;
    const result = await api.request('/monitors/' + encodeURIComponent(monitor.id), { method, body });
    button.disabled = false;
    setStatus(status, result.ok ? 'Monitor updated.' : result.message);
    if (result.ok) await loadMonitors();
  });
  return button;
}

function renderMonitor(monitor) {
  const row = node('li');
  const state = states[monitor.last_status] || 'Check pending';
  const summary = [monitor.enabled ? state : 'Paused', 'Every ' + monitor.interval_hours + ' hours'];
  if (monitor.last_checked) summary.push('Last check ' + timestamp(monitor.last_checked));
  if (monitor.enabled) summary.push('Next eligible ' + timestamp(monitor.next_check));
  const actions = node('div', '', 'monitor-actions');
  actions.append(actionButton(monitor.enabled ? 'Pause' : 'Resume', 'PATCH', monitor,
    JSON.stringify({ enabled: !monitor.enabled })));
  if (!monitor.enabled) actions.append(actionButton('Remove monitor', 'DELETE', monitor));
  if (monitor.scan_id) actions.append(actionLink('View latest scan', 'findings', { scan_id: monitor.scan_id }));
  if (monitor.prior_scan_id) {
    actions.append(actionLink('Compare last two scans', 'comparison', {
      repo_id: monitor.repo_id, a: monitor.prior_scan_id, b: monitor.scan_id,
    }));
  }
  row.append(node('strong', monitor.repository), node('p', summary.join(' · ')), actions);
  return row;
}

let generation = 0;
async function loadMonitors() {
  const current = ++generation;
  const result = await api.request('/monitors');
  if (current !== generation) return;
  if (!result.ok) {
    setStatus(status, result.message);
    return;
  }
  const monitors = result.data.monitors;
  list.replaceChildren(...(monitors.length ? monitors.map(renderMonitor) : [node('li', 'No repositories are monitored.')]));
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  const submit = form.querySelector('[type="submit"]');
  submit.disabled = true;
  const result = await api.request('/monitors', {
    method: 'POST',
    body: JSON.stringify({
      repo_url: form.elements.repo_url.value.trim(),
      interval_hours: form.elements.interval_hours.valueAsNumber,
    }),
  });
  submit.disabled = false;
  setStatus(status, result.ok ? 'Monitor added.' : result.message);
  if (result.ok) {
    form.reset();
    await loadMonitors();
  }
});

refresh.addEventListener('click', loadMonitors);
window.MonitoringModule = { init: loadMonitors };
