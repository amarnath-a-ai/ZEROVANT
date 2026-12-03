/**
 * ZEROVANT — Client-Side Hash Router
 */

import { hydrateIcons } from './icons.js';

const landingSections = ['top', 'platform', 'capabilities', 'rules', 'risk'];

class Router {
  constructor() {
    this.routes = {};
    this.currentRoute = null;
    this.currentParams = null;
    this.defaultRoute = document.body.dataset.workspace ? 'overview' : 'landing';

    window.addEventListener('hashchange', () => this.handleHashChange());
  }

  register(route, enterCallback) {
    this.routes[route] = enterCallback;
  }

  navigate(route) {
    window.location.hash = route;
  }

  handleHashChange() {
    let hash = window.location.hash.replace(/^#\/?/, '').trim();
    if (!hash) hash = this.defaultRoute;

    // Parse query params if any (e.g. #findings?scan_id=...)
    const [requested, queryString] = hash.split('?');
    const path = Object.hasOwn(this.routes, requested) ? requested : this.defaultRoute;
    const params = new URLSearchParams(queryString || '');

    if (path === 'landing' && landingSections.includes(requested)) {
      params.set('section', requested);
    }
    this.currentRoute = path;
    this.currentParams = params;
    this.renderRoute(path, params);
  }

  renderRoute(path, params) {
    const isLanding = path === 'landing';
    const landingEl = document.getElementById('view-landing');
    const workspaceEl = document.getElementById('view-workspace');

    if (isLanding) {
      if (landingEl) landingEl.classList.remove('hidden');
      if (workspaceEl) workspaceEl.classList.add('hidden');
      const section = params.get('section');
      if (landingSections.includes(section)) {
        const destination = document.getElementById(section);
        if (landingEl?.contains(destination)) {
          destination.focus({ preventScroll: true });
          destination.scrollIntoView();
        }
      } else {
        window.scrollTo(0, 0);
      }
      hydrateIcons();
      return;
    }

    // Inside Workspace
    if (landingEl) landingEl.classList.add('hidden');
    if (workspaceEl) workspaceEl.classList.remove('hidden');

    // Hide all screen sections
    document.querySelectorAll('.app-screen').forEach((el) => {
      el.classList.add('hidden');
    });

    // Show target screen section
    const targetScreen = document.getElementById(`screen-${path}`);
    if (targetScreen) {
      targetScreen.classList.remove('hidden');
    }

    // Update active sidebar nav link
    document.querySelectorAll('.sidebar-link').forEach((link) => {
      const target = link.getAttribute('data-route');
      if (target === path) {
        link.classList.add('active');
        link.setAttribute('aria-current', 'page');
      } else {
        link.classList.remove('active');
        link.removeAttribute('aria-current');
      }
    });

    // Execute route callback if registered
    if (this.routes[path]) {
      this.routes[path](params);
    }

    hydrateIcons();
    window.scrollTo(0, 0);
  }

  init() {
    this.handleHashChange();
  }
}

export const router = new Router();
window.router = router;
