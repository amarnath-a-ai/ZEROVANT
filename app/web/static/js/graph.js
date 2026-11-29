import { api } from './api.js';
import { badge, displayScore, getStoredScan, node, setStatus } from './presentation.js';

const select = document.getElementById('chain-select');
const canvas = document.getElementById('cy');
const graphButton = document.getElementById('btn-graph-view');
const listButton = document.getElementById('btn-chain-list');
const fitButton = document.getElementById('btn-reset-graph');
const detail = document.getElementById('graph-node-detail');
const prompt = document.getElementById('graph-node-prompt');
const choices = document.getElementById('graph-path-choices');
const narrative = document.getElementById('graph-narrative');
const legend = document.getElementById('graph-legend');
let findings = new Map();
let scanId;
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
    ...edges.map((item) => ({ group: 'edges', data: { ...item, display: (item.label || '').replaceAll('_', ' ') } })),
  ];
  cy = window.cytoscape({
    container: canvas,
    elements,
    layout: {
      name: 'breadthfirst', directed: true, spacingFactor: 0.9, padding: 34, animate: false,
      boundingBox: { x1: 0, y1: 0, w: 520, h: Math.max(170, nodes.length * 84) },
    },
    style: [
      {
        selector: 'node',
        style: {
          label: 'data(display)', shape: 'round-rectangle', width: 236, height: 64,
          'background-color': read('--node'), 'border-color': accent, 'border-width': 2,
          color: read('--text-primary'), 'font-family': 'Inter, sans-serif', 'font-size': 14,
          'text-wrap': 'wrap', 'text-max-width': 210, 'text-halign': 'center', 'text-valign': 'center',
        },
      },
      ...[
        ['trigger', 'ellipse', '--c-trigger'],
        ['misconfiguration', 'round-rectangle', '--c-misc'],
        ['privilege', 'hexagon', '--c-priv'],
        ['impact', 'cut-rectangle', '--c-impact'],
      ].map(([category, shape, tone]) => ({
        selector: 'node[category = "' + category + '"]',
        style: { shape, 'border-color': read(tone) },
      })),
      { selector: 'node:selected', style: { 'border-width': 4 } },
      {
        selector: 'edge',
        style: {
          width: 2, 'line-color': read('--edge'), 'target-arrow-color': read('--edge'),
          label: 'data(display)', 'font-size': 12, color: read('--text-secondary'),
          'text-background-color': read('--panel'), 'text-background-opacity': 1,
          'text-background-padding': 3, 'text-rotation': 'none',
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
    const item = findings.get(info.finding_id);
    const rows = [['Node', info.label], ['Job', info.job], ['Rule', info.rule_id],
      ['Location', item ? [item.file_path, item.line_number].filter(Boolean).join(':') : '']];
    detail.replaceChildren(...rows.filter(([,value]) => value).map(([label, value]) => {
      const row = node('div', '', 'graph-node-property');
      row.append(node('span', label), node('strong', value));
      return row;
    }));
    if (info.severity) detail.append(badge(info.severity));
    if (item) {
      const link = node('a', 'Go to finding', 'btn btn-outline btn-sm');
      link.href = '#findings?scan_id=' + encodeURIComponent(scanId) + '&finding_id=' + encodeURIComponent(item.id);
      detail.append(link);
    }
    prompt.classList.add('hidden');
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
  const title = document.getElementById('graph-path-title');
  const score = document.getElementById('graph-path-score');
  title.textContent = chain?.chain_type || 'Attack path';
  score.textContent = chain ? 'Chain score ' + displayScore(chain.chain_score) + ' / 10' : '';
  narrative.textContent = chain?.narrative || '';
  narrative.classList.toggle('hidden', !chain || !graphMode);
  legend.classList.toggle('hidden', !chain || !graphMode);
  [...choices.children].forEach((choice, index) => {
    choice.setAttribute('aria-pressed', String(index === select.selectedIndex));
  });
  prompt.classList.remove('hidden');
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
  choices.replaceChildren();
  document.getElementById('graph-chain-count').textContent = '';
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
  scanId = scan.id;
  findings = new Map((scan.findings || []).map((item) => [item.id, item]));
  document.getElementById('graph-chain-count').textContent = chains.length + ' found';
  const criticalIds = new Set((scan.findings || []).filter((item) => item.severity === 'CRITICAL').map((item) => item.id));
  critical.textContent = chains.filter((chain) => chain.finding_ids?.some((id) => criticalIds.has(id))).length;
  label.textContent = [scan.repo_name || scan.source_type, scan.scanned_at].filter(Boolean).join(' · ');
  if (!chains.length) {
    setStatus(status, 'This scan found no correlated attack paths.');
    return;
  }
  select.replaceChildren(...chains.map((chain) => node('option', chain.chain_type + ' · ' + (chain.job_id || chain.id))));
  select.disabled = false;
  choices.replaceChildren(...chains.map((chain, index) => {
    const button = node('button', '', 'graph-chain-choice');
    button.type = 'button';
    const label = node('span');
    label.append(node('strong', chain.chain_type), node('small', chain.job_id || ''));
    button.append(label, node('strong', displayScore(chain.chain_score), 'graph-choice-score'));
    button.addEventListener('click', () => {
      select.selectedIndex = index;
      render();
    });
    return button;
  }));
  setStatus(status);
  render();
}

window.AttackGraphModule = { init };
