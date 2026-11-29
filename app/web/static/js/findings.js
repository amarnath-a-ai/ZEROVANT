import { api } from './api.js';
import { badge, copyText, displayScore, getStoredScan, node, severities } from './presentation.js';

const table = document.getElementById('findings-tbody');
const search = document.getElementById('findings-search-input');
const sort = document.getElementById('findings-sort');
const category = document.getElementById('findings-category');
const tier = document.getElementById('findings-tier');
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
  link.href = '#remediation?scan_id=' + encodeURIComponent(scan.id) + '&finding_id=' + encodeURIComponent(item.id);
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
  const rows = scan.findings.filter((item) =>
    (filter === 'all' || item.severity?.toLowerCase() === filter) &&
    (!category.value || rulesById.get(item.rule_id)?.category === category.value) &&
    (!tier.value || rulesById.get(item.rule_id)?.tier === tier.value) &&
    [item.rule_id, item.title, item.file_path].some((value) => value?.toLowerCase().includes(q))
  ).sort(sorts[sort.value]);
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
      node('td', item.title || item.rule_id, 'font-medium'),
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

function selectFilter(next) {
  filter = next;
  for (const tab of tabs) {
    const selected = tab.dataset.severity === filter;
    tab.classList.toggle('active', selected);
    tab.setAttribute('aria-pressed', String(selected));
  }
}

search.addEventListener('input', render);
for (const select of [sort, category, tier]) select.addEventListener('change', render);
for (const tab of tabs) {
  tab.addEventListener('click', () => {
    selectFilter(tab.dataset.severity);
    render();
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
  label.replaceChildren();
  search.value = params?.get('search') || '';
  sort.value = 'score';
  category.value = tier.value = '';
  category.disabled = tier.disabled = true;
  summary.classList.add('hidden');
  selectFilter('all');
  tabs.forEach((tab) => { tab.querySelector('span').textContent = '—'; });
  showMessage('Loading findings…');

  const [result, registry] = await Promise.all([getStoredScan(api, params), api.getRules()]);
  if (request !== version || window.router.currentRoute !== 'findings') return;
  if (!result.ok) return showMessage(result.message);

  scan = result.data;
  const rules = registry.ok ? registry.data.rules : [];
  rulesById = new Map(rules.map((rule) => [rule.id, rule]));
  catalogueOptions(category, 'Category', 'category', rules);
  catalogueOptions(tier, 'Tier', 'tier', rules);
  renderSummary();
  const graph = node('a', 'Attack Graph');
  graph.href = '#attack-graph?scan_id=' + encodeURIComponent(scan.id);
  label.append([scan.repo_name || scan.source_type, scan.scanned_at].filter(Boolean).join(' · ') + ' · ', graph);
  const counts = {};
  scan.findings.forEach((item) => { counts[item.severity] = (counts[item.severity] || 0) + 1; });
  tabs.forEach((tab) => {
    const value = tab.dataset.severity;
    tab.querySelector('span').textContent = value === 'all' ? scan.findings.length : counts[value.toUpperCase()] ?? 0;
  });
  render();
  const findingId = params?.get('finding_id');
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
