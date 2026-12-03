import { api } from './api.js';
import { badge, copyText, getStoredScan, node, setStatus } from './presentation.js';

const select = document.getElementById('remediation-select');
const content = document.getElementById('remediation-content');
const copy = document.getElementById('btn-copy-fix');
const copyDiff = document.getElementById('btn-copy-diff');
let suggestedFix = '';
const queue = document.getElementById('remediation-queue');
const fixView = document.getElementById('remediation-fix-view');
const fixTab = document.getElementById('remediation-fix-tab');
const whyTab = document.getElementById('remediation-why-tab');
let findings = [];
let currentDiff = '';
let fetchVersion = 0;
let scanId = null;
let connectedScan = false;
let selectedVersion = 0;
let proposal = null;
const validate = document.getElementById('btn-validate-fix');
const approve = document.getElementById('btn-approve-fix');
const report = document.getElementById('remediation-report');
const validationStatus = document.getElementById('remediation-validation-status');
const validatedPatch = document.getElementById('remediation-validated-patch');
const supported = new Set(['missing-timeout', 'persist-credentials']);

function splitPatch(patch) {
  const before = [];
  const after = [];
  const fix = [];
  let inHunk = false;
  for (const line of patch.split(/\r?\n/)) {
    if (line.startsWith('@@')) {
      inHunk = true;
      continue;
    }
    if (!inHunk) continue;
    if (line.startsWith('-') || line.startsWith(' ')) before.push(line.slice(1));
    if (line.startsWith('+') || line.startsWith(' ')) {
      after.push(line.slice(1));
      fix.push(line.slice(1));
    }
  }
  return { before: before.join('\n'), after: after.join('\n'), fix: fix.join('\n'), unified: !inHunk };
}

function render() {
  const item = findings[select.selectedIndex];
  if (!item) return;
  ++selectedVersion;
  proposal = null;
  if (validate) {
    validate.disabled = false;
    approve.disabled = false;
    validate.classList.toggle('hidden', !connectedScan || !supported.has(item.rule_id));
    approve.classList.add('hidden');
    report.classList.add('hidden');
    report.removeAttribute('href');
    validatedPatch.classList.add('hidden');
    validatedPatch.textContent = '';
    setStatus(validationStatus, !connectedScan || supported.has(item.rule_id) ? '' : 'Human review required for this rule.');
  }
  const explanation = item.explanation || {};
  for (const [index, choice] of [...queue.children].entries()) {
    choice.setAttribute('aria-pressed', String(index === select.selectedIndex));
  }
  const source = document.getElementById('remediation-source');
  source.textContent = explanation.source ? 'source: ' + explanation.source : '';
  source.classList.toggle('hidden', !source.textContent);
  currentDiff = explanation.fix_diff || '';
  const raw = document.getElementById('remediation-raw');
  raw.open = false;
  raw.classList.toggle('hidden', !currentDiff.trim());
  document.getElementById('remediation-raw-patch').textContent = currentDiff;
  document.getElementById('remediation-severity').replaceChildren(badge(item.severity));
  document.getElementById('remediation-title').textContent = item.title;
  document.getElementById('remediation-location').textContent = [item.rule_id, item.file_path, item.line_number].filter(Boolean).join(' · ');
  copyDiff.classList.toggle('hidden', !currentDiff);
  document.getElementById('remediation-diff').classList.toggle('hidden', !currentDiff);
  document.getElementById('remediation-no-diff').classList.toggle('hidden', Boolean(currentDiff));
  const diff = splitPatch(currentDiff);
  suggestedFix = diff.unified ? currentDiff : diff.fix;
  copy.classList.toggle('hidden', !suggestedFix.trim());
  document.getElementById('remediation-before').textContent = diff.before;
  document.getElementById('remediation-before').parentElement.classList.toggle('hidden', diff.unified);
  document.getElementById('remediation-after').textContent = diff.unified ? currentDiff : diff.after;
  const notes = [
    ['What was detected', explanation.what || item.evidence],
    ['Why it matters', explanation.why],
    ['How to fix it', explanation.how],
  ].filter(([, text]) => text);
  document.getElementById('remediation-explanation').replaceChildren(...notes.map(([title, text]) => {
    const block = node('section', '', 'explanation-block');
    block.dataset.context = title === 'Why it matters' ? 'why' : 'other';
    block.append(node('h4', title), node('p', text));
    return block;
  }));
  content.classList.remove('hidden');
}

function showTab(fix) {
  fixTab.setAttribute('aria-pressed', String(fix));
  whyTab.setAttribute('aria-pressed', String(!fix));
  fixTab.classList.toggle('active', fix);
  whyTab.classList.toggle('active', !fix);
  fixView.classList.toggle('hidden', !fix);
  document.getElementById('remediation-explanation').classList.toggle('preview', fix && Boolean(currentDiff));
}
fixTab.addEventListener('click', () => showTab(true));
whyTab.addEventListener('click', () => showTab(false));
select.addEventListener('change', () => { render(); showTab(true); });
copy.addEventListener('click', () => copyText(suggestedFix, 'Suggested fix copied.'));
copyDiff.addEventListener('click', async () => {
  if (!(await copyText(currentDiff, 'Diff copied.'))) {
    document.getElementById('remediation-raw').open = true;
  }
});

validate?.addEventListener('click', async () => {
  const expected = ++selectedVersion;
  const item = findings[select.selectedIndex];
  if (!item || !scanId) return;
  proposal = null;
  validate.disabled = true;
  approve.classList.add('hidden');
  report.classList.add('hidden');
  validatedPatch.classList.add('hidden');
  setStatus(validationStatus, 'Checking the exact workflow snapshot…');
  const res = await api.request('/remediation/preview', {
    method: 'POST', body: JSON.stringify({scan_id: scanId, finding_id: item.id}),
  });
  if (expected !== selectedVersion || window.router.currentRoute !== 'remediation') return;
  validate.disabled = false;
  if (!res.ok) {
    setStatus(validationStatus, res.data?.message || res.message);
    return;
  }
  const data = res.data;
  proposal = data.id;
  report.href = '/api/remediation/' + encodeURIComponent(proposal) + '/report';
  report.classList.remove('hidden');
  setStatus(validationStatus, `Static validation passed. Repository risk ${data.before_risk} → ${data.after_risk}. ${data.resolved_count} resolved, ${data.new_count} new. ${data.warning}`);
  validatedPatch.textContent = data.patch;
  validatedPatch.classList.remove('hidden');
  approve.classList.toggle('hidden', !data.can_approve);
});

approve?.addEventListener('click', async () => {
  if (!proposal) return;
  const expected = ++selectedVersion;
  approve.disabled = true;
  const res = await api.request('/remediation/' + encodeURIComponent(proposal) + '/approve', {
    method: 'POST', body: JSON.stringify({confirmed: true}),
  });
  if (expected !== selectedVersion || window.router.currentRoute !== 'remediation') return;
  approve.disabled = false;
  if (res.ok) approve.classList.add('hidden');
  setStatus(validationStatus, res.ok ? 'Plan approved locally. GitHub has not been changed.' : res.message);
});

async function init(params) {
  const version = ++fetchVersion;
  ++selectedVersion;
  scanId = null;
  const status = document.getElementById('remediation-status');
  const link = document.getElementById('remediation-findings-link');
  link.href = '#findings';
  select.replaceChildren();
  queue.replaceChildren();
  document.getElementById('remediation-queue-count').textContent = '';
  select.disabled = true;
  content.classList.add('hidden');
  setStatus(status, 'Loading findings…');
  const result = await getStoredScan(api, params, 'finding_count');
  if (version !== fetchVersion || window.router.currentRoute !== 'remediation') return;
  if (!result.ok) {
    setStatus(status, result.message);
    return;
  }
  const all = result.data.findings || [];
  scanId = result.data.id;
  connectedScan = /^github-app:[0-9]+$/.test(result.data.repo_name || '');
  const findingId = params?.get('finding_id');
  const ruleId = params?.get('rule_id');
  const patches = all.filter((item) => item.explanation?.fix_diff?.trim());
  findings = all.filter((item) => item.explanation?.fix_diff?.trim() || item.id === findingId || item.rule_id === ruleId);
  document.getElementById('remediation-queue-count').textContent = patches.length + ' of ' + all.length;
  link.href = '#findings?scan_id=' + encodeURIComponent(result.data.id);
  if (!findings.length) {
    setStatus(status, all.length ? 'Inspect a finding for remediation guidance from the Findings page.' : 'This scan has no findings that need remediation.');
    return;
  }
  select.replaceChildren(...findings.map((item) => {
    const option = node('option', item.rule_id + ' · ' + item.title);
    option.value = item.id;
    return option;
  }));
  queue.replaceChildren(...findings.map((item, position) => {
    const choice = node('button', '', 'remediation-choice');
    choice.type = 'button';
    const description = node('span');
    const availability = validate && connectedScan
      ? (supported.has(item.rule_id) ? 'Validation available' : 'Human review')
      : (item.explanation?.fix_diff?.trim() ? 'Fix available' : 'Guidance');
    description.append(node('strong', item.rule_id), node('small', availability));
    choice.append(description, badge(item.severity));
    choice.addEventListener('click', () => {
      select.selectedIndex = position;
      render();
      showTab(true);
    });
    return choice;
  }));
  const index = findings.findIndex((item) =>
    findingId ? item.id === findingId : item.rule_id === params?.get('rule_id'));
  select.selectedIndex = Math.max(0, index);
  select.disabled = false;
  setStatus(status);
  render();
  showTab(true);
}

window.RemediationModule = { init };
