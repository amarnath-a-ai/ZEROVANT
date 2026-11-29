import { api } from './api.js';
import { badge, node } from './presentation.js';

const search = document.getElementById('rules-search');
const catalog = document.getElementById('policies-catalog-list');
const count = document.getElementById('rules-count');
let rules;

function render() {
  if (!rules) return;
  const query = search.value.trim().toLowerCase();
  const matches = rules.filter((rule) =>
    [rule.id, rule.category, rule.description].some((value) => value.toLowerCase().includes(query)));
  count.textContent = matches.length + ' of ' + rules.length + ' rules';
  catalog.replaceChildren(...matches.map((rule) => {
    const row = node('tr');
    const severity = node('td');
    severity.append(badge(rule.severity));
    row.append(node('td', rule.id, 'mono text-accent'), node('td', rule.category),
      node('td', rule.tier, 'rule-tier'), severity, node('td', rule.description));
    return row;
  }));
}

search.addEventListener('input', render);
window.PoliciesModule = {
  async init() {
    const result = await api.getRules();
    if (!result.ok) {
      count.textContent = 'Could not load the rules catalogue: ' + result.message;
      return;
    }
    rules = result.data.rules;
    render();
  },
};
