import { toggleTheme } from './theme.js';

const control = document.getElementById('theme-toggle');
if (control) {
  function syncThemeButton() {
    const light = document.documentElement.dataset.theme === 'light';
    control.setAttribute('aria-pressed', String(light));
    control.setAttribute('aria-label', light ? 'Switch to dark theme' : 'Switch to light theme');
  }

  control.addEventListener('click', toggleTheme);
  window.addEventListener('themeChanged', syncThemeButton);
  syncThemeButton();
}
