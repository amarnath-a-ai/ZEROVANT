/**
 * ZEROVANT — Screen 03: Monitored Repositories
 * Repository inventory, posture scores, and one-click re-audit triggers.
 */

import { escapeHTML } from './api.js';
import { displayScore } from './presentation.js';

let allRepos = [];

async function loadRepositories() {
  const tbody = document.getElementById('repositories-tbody');
  if (!tbody) return;

  const res = await window.api.getRepos(100, 0);
  if (!res.ok) {
    tbody.innerHTML = `
      <tr>
        <td colspan="6" class="inventory-empty">
          Failed to load monitored repositories.
        </td>
      </tr>
    `;
    return;
  }

  allRepos = res.data.repos || [];
  renderReposTable(allRepos);
}

function githubRepositoryURL(value) {
  try {
    const url = new URL(value);
    if (url.origin === 'https://github.com' && !url.username && !url.password
        && !url.search && !url.hash && /^\/[\w.-]+\/[\w.-]+\/?$/.test(url.pathname)) {
      return url.href;
    }
  } catch {
    // A local or missing repository URL is displayed as plain text.
  }
  return '';
}

function renderReposTable(repos) {
  const tbody = document.getElementById('repositories-tbody');
  if (!tbody) return;

  if (repos.length === 0) {
    tbody.innerHTML = `
      <tr>
        <td colspan="6" class="inventory-empty">
          No sources have been scanned yet.
        </td>
      </tr>
    `;
    return;
  }

  tbody.innerHTML = repos.map((r) => {
    const scoreVal = displayScore(r.latest_score);
    const scansCount = r.scan_count ?? '—';
    const repositoryURL = githubRepositoryURL(r.url);
    const createdAt = r.created_at ? r.created_at.split(/[T ]/)[0] : '—';

    const risk = r.latest_risk_level;
    const validLevels = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
    const badgeClass = validLevels.includes(risk) ? 'badge-' + risk.toLowerCase() : '';

    return `
      <tr>
        <td class="font-semibold text-primary">
          <span class="mono text-accent">${escapeHTML(r.name || 'Unnamed')}</span>
        </td>
        <td>
          ${repositoryURL ? `<a href="${escapeHTML(repositoryURL)}" target="_blank" rel="noopener">${escapeHTML(r.url)}</a>` : escapeHTML(r.url || 'Local or pasted source')}
        </td>
        <td><span class="mono font-semibold">${escapeHTML(scansCount)}</span></td>
        <td>
          <span class="badge ${escapeHTML(badgeClass)}">
            <span class="badge-dot"></span> ${scoreVal === '—' ? scoreVal : scoreVal + ' / 100 · ' + escapeHTML(risk || '')}
          </span>
        </td>
        <td class="repo-timestamp">${escapeHTML(createdAt)}</td>
        <td>
          <a class="btn btn-outline btn-sm" href="#comparison?repo_id=${encodeURIComponent(r.id)}">History</a>
          ${repositoryURL ? `<button class="btn btn-outline btn-sm btn-audit-repo" data-url="${escapeHTML(repositoryURL)}">Audit Now &rarr;</button>` : ''}
        </td>
      </tr>
    `;
  }).join('');

  tbody.querySelectorAll('.btn-audit-repo').forEach((btn) => {
    btn.addEventListener('click', () => {
      const url = btn.getAttribute('data-url');
      if (url) {
        window.router.navigate(`scanner?url=${encodeURIComponent(url)}`);
      }
    });
  });
}

export const RepositoriesModule = {
  init: loadRepositories,
};
window.RepositoriesModule = RepositoriesModule;
