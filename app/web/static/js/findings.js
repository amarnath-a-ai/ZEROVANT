import { api } from './api.js';
import { badge, copyText, displayScore, getStoredScan, node, severities } from './presentation.js';

const table = document.getElementById('findings-tbody');
const search = document.getElementById('findings-search-input');
const sort = document.getElementById('findings-sort');
const category = document.getElementById('findings-category');
const tier = document.getElementById('findings-tier');
const source = document.getElementById('findings-repository');
const workflow = document.getElementById('findings-workflow');
const rule = document.getElementById('findings-rule');
const posture = document.getElementById('findings-posture');
const downloads = document.getElementById('findings-report-links');
const previous = document.getElementById('findings-previous');
const next = document.getElementById('findings-next');
const countStatus = document.getElementById('findings-count-status');
const summary = document.getElementById('findings-summary');
let rulesById = new Map();
const label = document.getElementById('findings-scan-label');
const tabs = [...document.querySelectorAll('#findings-severity-filters [data-severity]')];
const levels = severities.map((severity) => severity.toUpperCase());
const sorts = {
  score: (a, b) => (b.base_score ?? -1) - (a.base_score ?? -1),
  severity: (a, b) => levels.indexOf(a.severity) - levels.indexOf(b.severity),
  location: (a, b) => (a.file_path || '').localeCompare(b.file_path || '') || a.line_number - b.line_number,
};

let scan;
let filter = 'all';
let version = 0;
let page = 0;
let comparisonItems = null;
const perPage = 50;

function showMessage(message) {
  const row = node('tr');
  const cell = node('td', message, 'findings-empty');
  cell.colSpan = 6;
  row.append(cell);
  table.replaceChildren(row);
}

function detailFor(item) {
  const explanation = item.explanation || {};
  const body = node('div', '', 'finding-detail');
  const notes = node('div', '', 'finding-notes');
  for (const [heading, value] of [
    ['What', explanation.what || item.evidence],
    ['Why', explanation.why],
    ['How', explanation.how],
  ]) {
    if (value) notes.append(node('h4', heading), node('p', value));
  }
  const link = node('a', 'Open in Remediation Centre', 'btn btn-outline btn-sm');
  link.href = '#remediation?scan_id=' + encodeURIComponent(item.scanId || scan.id) + '&finding_id=' + encodeURIComponent(item.id);
  notes.append(link);
  body.append(notes);
  if (explanation.fix_diff) {
    const patch = node('div', '', 'finding-patch');
    const header = node('div', '', 'panel-heading');
    const copy = node('button', 'Copy diff', 'btn btn-outline btn-sm');
    copy.type = 'button';
    copy.addEventListener('click', () => copyText(explanation.fix_diff, 'Diff copied.'));
    header.append(node('h4', 'Suggested diff'), copy);
    patch.append(header, node('pre', explanation.fix_diff, 'diff-code-body'));
    body.append(patch);
  }
  return body;
}

function render() {
  if (!scan) return;
  const q = search.value.trim().toLowerCase();
  const items = comparisonItems || scan.findings;
  const matches = items.filter((item) =>
    (filter === 'all' || item.severity?.toLowerCase() === filter) &&
    (!category.value || rulesById.get(item.rule_id)?.category === category.value) &&
    (!tier.value || rulesById.get(item.rule_id)?.tier === tier.value) &&
    (!workflow.value || item.file_path === workflow.value) &&
    (!rule.value || item.rule_id === rule.value) &&
    (!posture.value || item.status === posture.value) &&
    [item.rule_id, item.title, item.file_path].some((value) => value?.toLowerCase().includes(q))
  ).sort(sorts[sort.value]);
  if (page * perPage >= matches.length) page = 0;
  const start = page * perPage;
  const rows = matches.slice(start, start + perPage);
  previous.hidden = start === 0;
  next.hidden = start + perPage >= matches.length;
  countStatus.textContent = matches.length ? `${start + 1}–${start + rows.length} of ${matches.length} findings` : '';
  if (!rows.length) {
    showMessage('No findings match the current filters.');
    return;
  }
  const fragment = document.createDocumentFragment();
  rows.forEach((item, index) => {
    const button = node('button', 'Inspect', 'btn btn-outline btn-sm btn-inspect-finding');
    button.type = 'button';
    const detail = node('tr', '', 'finding-detail-row hidden');
    detail.id = 'finding-detail-' + index;
    button.setAttribute('aria-expanded', 'false');
    button.setAttribute('aria-controls', detail.id);
    const row = node('tr', '', 'finding-row');
    row.dataset.findingId = item.id;
    const severity = node('td');
    const action = node('td');
    const cell = node('td');
    cell.colSpan = 6;
    detail.append(cell);
    severity.append(badge(item.severity));
    action.append(button);
    row.append(
      node('td', item.rule_id, 'mono text-accent'),
      node('td', [item.title || item.rule_id, item.status].filter(Boolean).join(' · '), 'font-medium'),
      severity,
      node('td', [item.file_path, item.line_number].filter(Boolean).join(':') || '—', 'mono'),
      node('td', displayScore(item.base_score), 'mono'),
      action,
    );
    function toggleDetails() {
      const open = detail.classList.contains('hidden');
      if (open && !cell.firstChild) cell.append(detailFor(item));
      detail.classList.toggle('hidden', !open);
      row.classList.toggle('open', open);
      button.setAttribute('aria-expanded', String(open));
      button.textContent = open ? 'Collapse' : 'Inspect';
    }
    row.addEventListener('click', toggleDetails);
    fragment.append(row, detail);
  });
  table.replaceChildren(fragment);
}

function resetPage() {
  page = 0;
  render();
}

function selectFilter(next) {
  filter = next;
  for (const tab of tabs) {
    const selected = tab.dataset.severity === filter;
    tab.classList.toggle('active', selected);
    tab.setAttribute('aria-pressed', String(selected));
  }
}

search.addEventListener('input', resetPage);
for (const select of [sort, category, tier, workflow, rule, posture]) select.addEventListener('change', resetPage);
previous.addEventListener('click', () => { page--; render(); if (previous.hidden) next.focus(); });
next.addEventListener('click', () => { page++; render(); if (next.hidden) previous.focus(); });
source.addEventListener('change', () => {
  if (source.value) window.router.navigate('findings?scan_id=' + encodeURIComponent(source.value));
});
for (const tab of tabs) {
  tab.addEventListener('click', () => {
    selectFilter(tab.dataset.severity);
    resetPage();
  });
}

function renderSummary() {
  const withFix = scan.findings.filter((item) => item.explanation?.fix_diff?.trim()).length;
  function mostCommon(key) {
    const counts = new Map();
    for (const item of scan.findings) {
      if (item[key]) counts.set(item[key], (counts.get(item[key]) || 0) + 1);
    }
    return [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0];
  }
  const file = mostCommon('file_path');
  const rule = mostCommon('rule_id');
  const summaries = [
    ['Findings with a fix', withFix + ' / ' + scan.findings.length, ''],
    ['Most affected workflow', file?.[0].split(/[\\/]/).pop() || '—', file ? file[1] + ' findings' : ''],
    ['Most frequent rule', rule?.[0] || '—', rule ? rule[1] + ' findings' : ''],
  ];
  summary.replaceChildren(...summaries.map(([title, value, detail]) => {
    const tile = node('div', '', 'glass findings-summary-tile');
    tile.append(node('p', title, 'field-help'), node('strong', value), node('span', detail, 'field-help'));
    return tile;
  }));
  summary.classList.remove('hidden');
}

function catalogueOptions(select, title, key, items) {
  const distinct = [...new Set(items.map((entry) => entry[key]))].filter(Boolean).sort();
  select.replaceChildren(...['', ...distinct].map((value) => {
    const option = node('option', value || title + ': All');
    option.value = value;
    return option;
  }));
  select.disabled = distinct.length === 0;
}

async function init(params) {
  const request = ++version;
  scan = null;
  comparisonItems = null;
  page = 0;
  countStatus.textContent = '';
  previous.hidden = next.hidden = true;
  downloads.replaceChildren();
  for (const item of [workflow, rule, posture]) item.replaceChildren(node('option', 'All'));
  for (const item of [workflow, rule, posture, source]) item.disabled = true;
  label.replaceChildren();
  search.value = params?.get('search') || '';
  sort.value = 'score';
  category.value = tier.value = '';
  category.disabled = tier.disabled = true;
  summary.classList.add('hidden');
  selectFilter('all');
  tabs.forEach((tab) => { tab.querySelector('span').textContent = '—'; });
  showMessage('Loading findings…');

  const [result, registry, repositories] = await Promise.all([getStoredScan(api, params), api.getRules(), api.getRepos(100)]);
  if (request !== version || window.router.currentRoute !== 'findings') return;
  if (!result.ok) return showMessage(result.message);

  scan = result.data;
  source.replaceChildren(...[node('option', 'Repository: Current scan'), ...(repositories.data?.repos || [])
    .filter((repo) => repo.latest_scan_id)
    .map((repo) => {
      const choice = node('option', repo.name);
      choice.value = repo.latest_scan_id;
      return choice;
    })]);
  source.options[0].value = '';
  source.value = [...source.options].some((item) => item.value === scan.id) ? scan.id : '';
  source.disabled = source.options.length === 1;
  if (params?.get('baseline')) {
    const compare = await api.compareScans(scan.repo_id, params.get('baseline'), scan.id);
    if (request !== version || window.router.currentRoute !== 'findings') return;
    if (compare.ok) {
      const data = compare.data;
      const recurring = new Set(data.recurring_findings.map((item) => item.id));
      comparisonItems = [
        ...data.new_findings.map((item) => ({ ...item, status: recurring.has(item.id) ? 'Recurring' : 'Introduced' })),
        ...data.persisting_findings.map((item) => ({ ...item, status: 'Persistent' })),
        ...data.fixed_findings.map((item) => ({ ...item, status: 'Resolved', scanId: params.get('baseline') })),
      ];
    } else {
      label.textContent = 'Comparison unavailable: ' + compare.message + ' ';
    }
  }
  const filtered = comparisonItems || scan.findings;
  catalogueOptions(workflow, 'Workflow', 'file_path', filtered);
  catalogueOptions(rule, 'Rule', 'rule_id', filtered);
  catalogueOptions(posture, 'Status', 'status', filtered);
  if (!comparisonItems) posture.options[0].textContent = 'Status: Compare scans first';
  for (const [name, suffix] of [['JSON', 'json'], ['Markdown summary', 'markdown'], ['SARIF', 'sarif']]) {
    const link = node('a', 'Download ' + name, 'btn btn-outline btn-sm');
    link.href = '/api/scans/' + encodeURIComponent(scan.id) + '/export/' + suffix;
    downloads.append(link);
  }
  const rules = registry.ok ? registry.data.rules : [];
  rulesById = new Map(rules.map((rule) => [rule.id, rule]));
  catalogueOptions(category, 'Category', 'category', rules);
  catalogueOptions(tier, 'Tier', 'tier', rules);
  renderSummary();
  const graph = node('a', 'Attack Graph');
  graph.href = '#attack-graph?scan_id=' + encodeURIComponent(scan.id);
  label.append([scan.repo_name || scan.source_type, scan.scanned_at].filter(Boolean).join(' · ') + ' · ', graph);
  const counts = {};
  filtered.forEach((item) => { counts[item.severity] = (counts[item.severity] || 0) + 1; });
  tabs.forEach((tab) => {
    const value = tab.dataset.severity;
    tab.querySelector('span').textContent = value === 'all' ? filtered.length : counts[value.toUpperCase()] ?? 0;
  });
  const findingId = params?.get('finding_id');
  const targetIndex = filtered.slice().sort(sorts.score).findIndex((item) => item.id === findingId);
  if (targetIndex >= 0 && !search.value) page = Math.floor(targetIndex / perPage);
  render();
  if (findingId) {
    const target = [...table.querySelectorAll('.finding-row')].find((row) => row.dataset.findingId === findingId);
    const button = target?.querySelector('button');
    if (button) {
      button.click();
      button.focus();
    }
  }
}

window.FindingsModule = { init };
