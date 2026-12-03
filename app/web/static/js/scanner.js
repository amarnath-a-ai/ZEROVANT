import { api } from './api.js';
import { setStatus } from './presentation.js';

const form = document.getElementById('workflow-scan-form');
const status = document.getElementById('workflow-scan-status');
const controls = document.getElementById('scan-source-controls');
const submit = form.querySelector('[type="submit"]');
let source = controls.querySelector('[aria-pressed=true]').dataset.source;
let scanning = false;

function selectSource(next) {
  source = next;
  controls.querySelectorAll('[data-source]').forEach((button) => {
    const selected = button.dataset.source === source;
    button.setAttribute('aria-pressed', String(selected));
    button.classList.toggle('active', selected);
  });
  form.querySelectorAll('[data-scan-field]').forEach((field) => {
    const active = field.dataset.scanField === source;
    field.classList.toggle('hidden', !active);
    field.querySelector('input, textarea').disabled = !active;
  });
  setStatus(status);
}

controls.addEventListener('click', (event) => {
  const button = event.target.closest('[data-source]');
  if (button && !scanning) selectSource(button.dataset.source);
});

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (scanning) return;
  const entered = form.elements.namedItem(source).value;
  if (!entered.trim()) {
    setStatus(status, 'Enter a workflow source to start the scan.');
    return;
  }

  scanning = true;
  submit.disabled = true;
  form.setAttribute('aria-busy', 'true');
  setStatus(status, 'Scanning workflows…');
  const result = await api.triggerScan({ [source]: source === 'yaml' ? entered : entered.trim() });
  scanning = false;
  submit.disabled = false;
  form.removeAttribute('aria-busy');

  if (!result.ok) {
    setStatus(status, 'Scan failed: ' + result.message);
    return;
  }
  setStatus(status, 'Scan complete.');
  window.dispatchEvent(new Event('scanSaved'));
  if (window.router.currentRoute === 'scanner') {
    window.router.navigate('findings?scan_id=' + encodeURIComponent(result.data.scan_id));
  }
});

window.ScannerModule = {
  init(params) {
    const repoUrl = params?.get('url');
    const repositoryField = form.elements.namedItem('repo_url');
    if (repoUrl && repositoryField && !scanning) {
      selectSource('repo_url');
      repositoryField.value = repoUrl;
    }
  },
};
