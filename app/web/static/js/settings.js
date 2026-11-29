import { api } from './api.js';

const button = document.getElementById('btn-save-github-token');
const status = document.getElementById('github-connection-status');

button?.addEventListener('click', async () => {
  button.disabled = true;
  status.textContent = 'Verifying the server connection…';
  const result = await api.request('/integrations/github/connect', { method: 'POST' });
  button.disabled = false;
  status.textContent = result.ok
    ? 'Connected as @' + result.data.user.login + ' (' + result.data.user.type + ').'
    : 'Verification failed: ' + result.message;
});

window.SettingsModule = {
  async init() {
    if (!button) return;
    button.disabled = true;
    const result = await api.request('/integrations/github/status');
    button.disabled = !result.ok || !result.data.configured;
    status.textContent = result.ok
      ? (result.data.configured ? 'GitHub token configured on the server.' : 'Public GitHub API limits apply.')
      : 'Could not load GitHub connection status.';
  },
};
