import { api } from './api.js';
import { badge, displayScore, getStoredScan, node, setStatus } from './presentation.js';

const select = document.getElementById('chain-select');
const canvas = document.getElementById('cy');
const graphButton = document.getElementById('btn-graph-view');
const listButton = document.getElementById('btn-chain-list');
const fitButton = document.getElementById('btn-reset-graph');
const detail = document.getElementById('graph-node-detail');
const list = document.getElementById('graph-chain-list');
let chains = [];
let cy;
let graphMode = true;
let fetchVersion = 0;

function graphElements(chain) {
  const { nodes = [], edges = [] } = chain?.graph || chain || {};
  return { nodes, edges };
}

function renderStats({ nodes, edges }) {
  document.getElementById('graph-node-count').textContent = select.disabled ? '—' : nodes.length;
  document.getElementById('graph-edge-count').textContent = select.disabled ? '—' : edges.length;
  const degrees = new Map(nodes.map((item) => [item.id, { label: item.rule_id || item.label, in: 0, out: 0 }]));
  edges.forEach((edge) => {
    if (degrees.has(edge.source)) degrees.get(edge.source).out++;
    if (degrees.has(edge.target)) degrees.get(edge.target).in++;
  });
  const ranked = [...degrees.values()].filter((item) => item.in && item.out)
    .sort((a, b) => (b.in + b.out) - (a.in + a.out) || a.label.localeCompare(b.label));
  document.getElementById('graph-chokepoints').replaceChildren(
    ...(ranked.length ? ranked.slice(0, 3).map((item) => node('li', item.label + ' · ' + (item.in + item.out) + ' edges'))
      : [node('li', 'No intermediate nodes for this path.')]),
  );
}

function renderCanvas({ nodes, edges }, chain) {
  const tokens = getComputedStyle(document.documentElement);
  const read = (name) => tokens.getPropertyValue(name).trim();
  const accent = read('--chart-line');
  const elements = [
    ...nodes.map((item) => ({ group: 'nodes', data: { ...item, display: item.rule_id ? item.rule_id.replaceAll('-', ' ') + '\n' + (item.severity || '') : item.label } })),
    ...edges.map((item) => ({ group: 'edges', data: item })),
  ];
  cy = window.cytoscape({
    container: canvas,
    elements,
    layout: {
      name: 'breadthfirst', directed: true, spacingFactor: 0.9, padding: 34, animate: false,
      boundingBox: { x1: 0, y1: 0, w: 520, h: Math.max(170, nodes.length * 95) },
    },
    style: [
      {
        selector: 'node',
        style: {
          label: 'data(display)', shape: 'round-rectangle', width: 198, height: 56,
          'background-color': read('--surface-elevated'), 'border-color': accent, 'border-width': 2,
          color: read('--text-primary'), 'font-family': 'Inter, sans-serif', 'font-size': 14,
          'text-wrap': 'wrap', 'text-max-width': 179, 'text-halign': 'center', 'text-valign': 'center',
        },
      },
      {
        selector: 'node[category = "misconfiguration"]',
        style: { 'border-color': accent },
      },
      {
        selector: 'node[category = "privilege"]',
        style: { 'border-style': 'dashed' },
      },
      {
        selector: 'node[category = "impact"]',
        style: { 'border-color': read('--severity-info') },
      },
      ...['critical', 'high', 'medium', 'low', 'info'].map((severity) => ({
        selector: 'node[severity = "' + severity.toUpperCase() + '"]',
        style: { 'border-color': read('--severity-' + severity) },
      })),
      { selector: 'node:selected', style: { 'border-width': 4 } },
      {
        selector: 'edge',
        style: {
          width: 2.5, 'line-color': accent, 'target-arrow-color': accent,
          'target-arrow-shape': 'triangle', 'curve-style': 'bezier',
          'underlay-color': accent, 'underlay-opacity': 0.17, 'underlay-padding': 4,
        },
      },
    ],
    minZoom: 0.1,
    maxZoom: 2.5,
    boxSelectionEnabled: false,
  });
  canvas.setAttribute('aria-label', chain.chain_type + ' attack path topology. Use List for the text view.');
  cy.on('tap', 'node', (event) => {
    const info = event.target.data();
    detail.replaceChildren(node('strong', info.label), node('p', info.job || ''));
    if (info.severity) detail.append(badge(info.severity));
    detail.classList.remove('hidden');
  });
}

function renderList(chain) {
  const { nodes, edges } = graphElements(chain);
  const heading = node('h3', chain.chain_type);
  const score = node('p', 'Chain score ' + displayScore(chain.chain_score) + ' / 10', 'field-help');
  const ordered = node('ol', '', 'path-node-list');
  const byId = new Map(nodes.map((item) => [item.id, item.label]));
  nodes.forEach((item) => {
    const row = node('li');
    row.append(node('strong', item.label));
    if (item.severity) row.append(badge(item.severity));
    const next = edges.filter((edge) => edge.source === item.id);
    next.forEach((edge) => row.append(node('p', (edge.label || 'leads to').replaceAll('_', ' ') + ' → ' + byId.get(edge.target))));
    ordered.append(row);
  });
  list.replaceChildren(heading, score, node('p', chain.narrative), ordered);
}

function render() {
  cy?.destroy();
  cy = undefined;
  const chain = select.disabled ? undefined : chains[select.selectedIndex];
  const data = graphElements(chain);
  renderStats(data);
  canvas.classList.toggle('hidden', !graphMode || !chain);
  list.classList.toggle('hidden', graphMode || !chain);
  detail.classList.add('hidden');
  fitButton.disabled = !graphMode || !chain;
  if (!chain) return;
  if (graphMode) renderCanvas(data, chain);
  else renderList(chain);
}

function setMode(next) {
  graphMode = next;
  graphButton.classList.toggle('active', graphMode);
  listButton.classList.toggle('active', !graphMode);
  graphButton.setAttribute('aria-pressed', String(graphMode));
  listButton.setAttribute('aria-pressed', String(!graphMode));
  render();
}

select.addEventListener('change', render);
graphButton.addEventListener('click', () => setMode(true));
listButton.addEventListener('click', () => setMode(false));
fitButton.addEventListener('click', () => cy?.fit(undefined, 34));
window.addEventListener('themeChanged', () => {
  if (cy && window.router?.currentRoute === 'attack-graph') render();
});

async function init(params) {
  const version = ++fetchVersion;
  const status = document.getElementById('graph-status');
  chains = [];
  select.replaceChildren();
  select.disabled = true;
  const critical = document.getElementById('graph-critical-count');
  critical.textContent = '—';
  const label = document.getElementById('graph-scan-label');
  label.textContent = 'Correlated paths from a stored workflow scan.';
  setMode(true);
  setStatus(status, 'Loading attack paths…');
  const result = await getStoredScan(api, params, 'chain_count');
  if (version !== fetchVersion || window.router.currentRoute !== 'attack-graph') return;
  if (!result.ok) {
    setStatus(status, result.message);
    return;
  }
  const scan = result.data;
  chains = scan.chains || [];
  const criticalIds = new Set((scan.findings || []).filter((item) => item.severity === 'CRITICAL').map((item) => item.id));
  critical.textContent = chains.filter((chain) => chain.finding_ids?.some((id) => criticalIds.has(id))).length;
  label.textContent = [scan.repo_name || scan.source_type, scan.scanned_at].filter(Boolean).join(' · ');
  if (!chains.length) {
    setStatus(status, 'This scan found no correlated attack paths.');
    return;
  }
  select.replaceChildren(...chains.map((chain) => node('option', chain.chain_type + ' · ' + (chain.job_id || chain.id))));
  select.disabled = false;
  setStatus(status);
  render();
}

window.AttackGraphModule = { init };
