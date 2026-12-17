import { api } from './api.js';
import { node, setStatus } from './presentation.js';

const form = document.getElementById('monitor-form');
const appForm = document.getElementById('app-monitor-form');
const list = document.getElementById('monitor-list');
const status = document.getElementById('monitor-status');
const refresh = document.getElementById('monitor-refresh');
const states = {
  pending: 'Waiting for its first check',
  scanned: 'Scan saved',
  unchanged: 'No workflow change',
  unavailable: 'GitHub repository or workflows unavailable',
  incomplete: 'Workflow input could not be parsed completely',
  storage_error: 'Scan could not be stored',
  rate_limited: 'GitHub rate limit reached',
  quota_exhausted: 'Workspace scan quota reached',
  revoked: 'Repository access revoked',
  unconfigured: 'GitHub App configuration required',
  retry_exhausted: 'Retry limit reached',
};
const timestamp = (seconds) => new Date(seconds * 1000).toLocaleString();

function actionLink(text, target, params) {
  const link = node('a', text, 'btn btn-outline btn-sm');
  link.href = '#' + target + '?' + new URLSearchParams(params);
  return link;
}

function actionButton(text, method, monitor, body, suffix = '') {
  const button = node('button', text, 'btn btn-outline btn-sm');
  button.type = 'button';
  button.addEventListener('click', async () => {
    button.disabled = true;
    const result = await api.request('/monitors/' + encodeURIComponent(monitor.id) + suffix, { method, body });
    button.disabled = false;
    setStatus(status, result.ok ? (suffix === '/check' ? (states[result.data?.status] || 'Check queued. Run a scheduler tick to process it.') :
      'Monitor updated.') : result.message);
    if (result.ok) await loadMonitors();
  });
  return button;
}

function renderMonitor(monitor) {
  const row = node('li');
  const state = states[monitor.last_status] || 'Check pending';
  const summary = [
    monitor.enabled || monitor.last_status === 'revoked' ? state : 'Paused',
    'Every ' + monitor.interval_hours + ' hours',
  ];
  if (monitor.last_checked) summary.push('Last check ' + timestamp(monitor.last_checked));
  if (monitor.last_success) summary.push('Last scan ' + timestamp(monitor.last_success));
  if (monitor.enabled) summary.push('Next eligible ' + timestamp(monitor.next_check));
  if (monitor.commit_sha) summary.push('Commit ' + monitor.commit_sha.slice(0, 12));
  if (monitor.risk_score != null) summary.push('Risk ' + monitor.risk_score + '/100 · lower is safer');
  const actions = node('div', '', 'monitor-actions');
  if (monitor.last_status !== 'revoked') {
    actions.append(actionButton(monitor.enabled ? 'Pause' : 'Resume', 'PATCH', monitor,
      JSON.stringify({ enabled: !monitor.enabled })));
  }
  if (monitor.enabled && list.dataset.checkNow === 'yes') {
    actions.append(actionButton('Check now', 'POST', monitor, undefined, '/check'));
  }
  if (!monitor.enabled) actions.append(actionButton('Remove monitor', 'DELETE', monitor));
  if (monitor.scan_id) actions.append(actionLink('View latest scan', 'findings', { scan_id: monitor.scan_id }));
  if (monitor.repo_id) actions.append(actionLink('Scan history', 'comparison', { repo_id: monitor.repo_id }));
  if (monitor.prior_scan_id) {
    actions.append(actionLink('Compare last two scans', 'comparison', {
      repo_id: monitor.repo_id, a: monitor.prior_scan_id, b: monitor.scan_id,
    }));
  }
  row.append(node('strong', monitor.repository), node('p', summary.join(' · ')));
  if (monitor.changes) {
    const { introduced, resolved, persistent, recurring } = monitor.changes;
    row.append(node('p', `${introduced} introduced · ${resolved} resolved · ${persistent} persistent · ${recurring} recurring`));
    if (monitor.prior_risk_score != null) {
      row.append(node('p', `Risk ${monitor.prior_risk_score} → ${monitor.risk_score}`));
    }
  }
  if (monitor.activity?.length) {
    const timeline = node('details');
    timeline.append(node('summary', 'Recent push activity'));
    const events = node('ul');
    for (const event of monitor.activity) {
      const detail = [event.commit_sha.slice(0, 12), timestamp(event.received_at), event.status];
      if (event.reason && states[event.reason]) detail.push(states[event.reason]);
      if (event.attempts) detail.push('Attempts ' + event.attempts);
      if (event.status === 'queued') detail.push('Eligible ' + timestamp(event.next_attempt));
      events.append(node('li', detail.join(' · ')));
    }
    timeline.append(events);
    row.append(timeline);
  }
  row.append(actions);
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

async function registerMonitor(event) {
  event.preventDefault();
  const currentForm = event.currentTarget;
  const submit = currentForm.querySelector('[type="submit"]');
  const source = currentForm === appForm
    ? { github_repo_id: currentForm.elements.github_repo_id.value }
    : { repo_url: currentForm.elements.repo_url.value.trim() };
  submit.disabled = true;
  const result = await api.request('/monitors', {
    method: 'POST',
    body: JSON.stringify({
      ...source,
      interval_hours: currentForm.elements.interval_hours.valueAsNumber,
    }),
  });
  submit.disabled = false;
  setStatus(status, result.ok ? 'Monitor added.' : result.message);
  if (result.ok) {
    currentForm.reset();
    await loadMonitors();
  }
}

form.addEventListener('submit', registerMonitor);
appForm?.addEventListener('submit', registerMonitor);

refresh.addEventListener('click', loadMonitors);
window.MonitoringModule = { init: loadMonitors };
