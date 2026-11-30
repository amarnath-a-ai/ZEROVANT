import { api } from './api.js';
import { hydrateIcons } from './icons.js';
import { router } from './router.js';
import './theme.js';

const screens = {
  overview: [() => import('./overview.js'), 'OverviewModule'],
  scanner: [() => import('./scanner.js'), 'ScannerModule'],
  repositories: [() => import('./repositories.js'), 'RepositoriesModule'],
  findings: [() => import('./findings.js'), 'FindingsModule'],
  'attack-graph': [() => import('./graph.js'), 'AttackGraphModule'],
  analytics: [() => import('./analytics.js'), 'AnalyticsModule'],
  remediation: [() => import('./remediation.js'), 'RemediationModule'],
  policies: [() => import('./policies.js'), 'PoliciesModule'],
  comparison: [() => import('./comparison.js'), 'ComparisonModule'],
  settings: [() => import('./settings.js'), 'SettingsModule'],
};
if (document.getElementById('screen-monitoring')) {
  screens.monitoring = [() => import('./monitoring.js'), 'MonitoringModule'];
  window.addEventListener('pageshow', (event) => {
    if (event.persisted) window.location.reload();
  });
}

let chromeLoaded = false;

async function refreshChrome() {
  chromeLoaded = true;
  const result = await api.getStats();
  if (!result.ok) {
    chromeLoaded = false;
    return;
  }
  const { recent_scans: scans, total_findings: total } = result.data;
  const stamp = scans?.[0]?.scanned_at;
  const status = document.getElementById('last-scan-time');
  status.textContent = stamp ? 'Last scan · ' + stamp.slice(11, 16) + ' UTC' : 'No stored scans';
  if (stamp) status.title = stamp + ' UTC';
  const count = document.getElementById('sidebar-findings-count');
  count.textContent = total;
  count.classList.toggle('hidden', !total);
}

window.addEventListener('scanSaved', refreshChrome);

// Let each screen initialize independently so a broken control cannot disable navigation.
for (const [route, [load, moduleName]] of Object.entries(screens)) {
  router.register(route, async (params) => {
    try {
      await load();
      if (router.currentRoute === route && router.currentParams === params) {
        const render = window[moduleName].init(params);
        if (!chromeLoaded) refreshChrome();
        await render;
      }
    } catch (error) {
      console.error('Unable to load screen ' + route, error);
      if (router.currentRoute === route && router.currentParams === params) {
        window.showToast('This page could not load. Reload and try again.', 'error');
      }
    }
  });
}

window.showToast = function (message, type = 'info') {
  const container = document.getElementById('toast-container');
  if (!container) return;

  const toast = document.createElement('div');
  toast.className = 'toast toast-' + type;
  toast.textContent = message;
  container.appendChild(toast);

  setTimeout(() => {
    toast.classList.add('toast-dismissed');
    setTimeout(() => toast.remove(), 300);
  }, 3500);
};

document.addEventListener('DOMContentLoaded', () => {
  hydrateIcons();

  document.addEventListener('click', (event) => {
    const button = event.target.closest('button[data-route]');
    if (button) router.navigate(button.dataset.route);
    if (event.target.closest('.workspace-skip')) {
      event.preventDefault();
      document.getElementById('workspace-main').focus();
    }
  });

  const mobileToggle = document.getElementById('btn-mobile-menu');
  const sidebar = document.querySelector('.app-sidebar');
  if (mobileToggle && sidebar) {
    const setMenu = (open) => {
      sidebar.classList.toggle('open', open);
      mobileToggle.setAttribute('aria-expanded', String(open));
    };
    mobileToggle.addEventListener('click', () => setMenu(!sidebar.classList.contains('open')));
    sidebar.addEventListener('click', (event) => {
      if (event.target.closest('.sidebar-link')) setMenu(false);
    });
    window.addEventListener('hashchange', () => setMenu(false));
    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && sidebar.classList.contains('open')) {
        setMenu(false);
        mobileToggle.focus();
      }
    });
  }

  const topbarSearch = document.getElementById('global-search-input');
  topbarSearch?.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && topbarSearch.value.trim()) {
      router.navigate('findings?search=' + encodeURIComponent(topbarSearch.value.trim()));
    }
  });

  router.init();
});
