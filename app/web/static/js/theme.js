import { renderIcon } from './icons.js';

const themeKey = 'zerovant_theme';
const accentKey = 'zerovant_accent';
const systemTheme = matchMedia('(prefers-color-scheme: light)');
const themes = ['system', 'light', 'dark'];
const accents = ['emerald', 'lime', 'amber'];

function readSetting(key, options) {
  try {
    const saved = localStorage.getItem(key);
    if (options.includes(saved)) return saved;
  } catch {
    // The theme still works with storage blocked.
  }
  return options[0];
}

function saveSetting(key, value) {
  try {
    localStorage.setItem(key, value);
  } catch {
    // Keep this page's selection in memory.
  }
}

let themeChoice = readSetting(themeKey, themes);
let accentChoice = readSetting(accentKey, accents);

function renderTheme() {
  const theme = themeChoice === 'system' ? (systemTheme.matches ? 'light' : 'dark') : themeChoice;
  document.documentElement.dataset.theme = theme;
  document.documentElement.dataset.accent = accentChoice;

  document.querySelectorAll('.theme-toggle-btn').forEach((button) => {
    const next = theme === 'light' ? 'dark' : 'light';
    button.setAttribute('aria-label', 'Switch to ' + next + ' theme');
    button.title = button.getAttribute('aria-label');
    button.querySelector('.theme-icon-container').innerHTML = renderIcon(theme === 'light' ? 'moon' : 'sun', { size: 18 });
  });
  document.querySelectorAll('[data-theme-choice], [data-accent-choice]').forEach((button) => {
    const selected = (button.dataset.themeChoice === themeChoice || button.dataset.accentChoice === accentChoice);
    button.classList.toggle('active', selected);
    button.setAttribute('aria-pressed', String(selected));
  });

  window.dispatchEvent(new Event('themeChanged'));
}

function setTheme(choice) {
  themeChoice = choice;
  saveSetting(themeKey, choice);
  renderTheme();
}

window.getCurrentTheme = () => document.documentElement.dataset.theme;
renderTheme();
systemTheme.addEventListener('change', () => {
  if (themeChoice === 'system') renderTheme();
});

export function toggleTheme() {
  setTheme(window.getCurrentTheme() === 'light' ? 'dark' : 'light');
}

document.querySelectorAll('.theme-toggle-btn').forEach((button) => {
  button.addEventListener('click', toggleTheme);
});
document.querySelectorAll('[data-theme-choice]').forEach((button) => {
  button.addEventListener('click', () => setTheme(button.dataset.themeChoice));
});
document.querySelectorAll('[data-accent-choice]').forEach((button) => {
  button.addEventListener('click', () => {
    accentChoice = button.dataset.accentChoice;
    saveSetting(accentKey, accentChoice);
    renderTheme();
  });
});
