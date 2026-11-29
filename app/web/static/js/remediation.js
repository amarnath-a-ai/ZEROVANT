import { api } from './api.js';
import { badge, getStoredScan, node, setStatus } from './presentation.js';

const select = document.getElementById('remediation-select');
const content = document.getElementById('remediation-content');
const copy = document.getElementById('btn-copy-fix');
let findings = [];
let currentDiff = '';
let fetchVersion = 0;

function splitPatch(patch) {
  const before = [];
  const after = [];
  let inHunk = false;
  for (const line of patch.split(/\r?\n/)) {
    if (line.startsWith('@@')) {
      inHunk = true;
      before.push(line);
      after.push(line);
      continue;
    }
    if (!inHunk) continue;
    if (line.startsWith('-') || line.startsWith(' ')) before.push(line.slice(1));
    if (line.startsWith('+') || line.startsWith(' ')) after.push(line.slice(1));
  }
  return { before: before.join('\n'), after: after.join('\n'), unified: !inHunk };
}

function render() {
  const item = findings[select.selectedIndex];
  if (!item) return;
  const explanation = item.explanation || {};
  currentDiff = explanation.fix_diff || '';
  const raw = document.getElementById('remediation-raw');
  raw.open = false;
  raw.classList.toggle('hidden', !currentDiff.trim());
  document.getElementById('remediation-raw-patch').textContent = currentDiff;
  document.getElementById('remediation-severity').replaceChildren(badge(item.severity));
  document.getElementById('remediation-title').textContent = item.title;
  document.getElementById('remediation-location').textContent = [item.rule_id, item.file_path, item.line_number].filter(Boolean).join(' · ');
  copy.classList.toggle('hidden', !currentDiff);
  document.getElementById('remediation-diff').classList.toggle('hidden', !currentDiff);
  document.getElementById('remediation-no-diff').classList.toggle('hidden', Boolean(currentDiff));
  const diff = splitPatch(currentDiff);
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
    block.append(node('h4', title), node('p', text));
    return block;
  }));
  content.classList.remove('hidden');
}

select.addEventListener('change', render);
copy.addEventListener('click', async () => {
  if (!currentDiff) return;
  try {
    await navigator.clipboard.writeText(currentDiff);
    window.showToast('Suggested fix copied.', 'success');
  } catch {
    document.getElementById('remediation-raw').open = true;
    window.showToast('Clipboard unavailable. Select the unified patch to copy it manually.', 'error');
  }
});

async function init(params) {
  const version = ++fetchVersion;
  const status = document.getElementById('remediation-status');
  const link = document.getElementById('remediation-findings-link');
  link.href = '#findings';
  select.replaceChildren();
  select.disabled = true;
  content.classList.add('hidden');
  setStatus(status, 'Loading findings…');
  const result = await getStoredScan(api, params, 'finding_count');
  if (version !== fetchVersion || window.router.currentRoute !== 'remediation') return;
  if (!result.ok) {
    setStatus(status, result.message);
    return;
  }
  findings = result.data.findings || [];
  link.href = '#findings?scan_id=' + encodeURIComponent(result.data.id);
  if (!findings.length) {
    setStatus(status, 'This scan has no findings that need remediation.');
    return;
  }
  select.replaceChildren(...findings.map((item) => {
    const option = node('option', item.rule_id + ' · ' + item.title);
    option.value = item.id;
    return option;
  }));
  const index = findings.findIndex((item) =>
    item.id === params?.get('finding_id') || item.rule_id === params?.get('rule_id'));
  select.selectedIndex = Math.max(0, index);
  select.disabled = false;
  setStatus(status);
  render();
}

window.RemediationModule = { init };
