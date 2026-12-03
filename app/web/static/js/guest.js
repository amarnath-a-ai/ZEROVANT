const status = document.querySelector('#guest-status');
const results = document.querySelector('#guest-results');
const buttons = Array.from(document.querySelectorAll('form button'));

function element(tag, text) {
  const node = document.createElement(tag);
  node.textContent = text;
  return node;
}

function render(scan) {
  const content = document.createDocumentFragment();
  content.append(element('h2', `Risk score ${scan.repo_score}/100 · ${scan.risk_level}`));
  content.append(element('p', `Lower is safer. ${scan.finding_count} findings.`));
  for (const finding of scan.findings) {
    const item = document.createElement('details');
    item.append(element('summary', `${finding.severity} · ${finding.title}`));
    item.append(element('p', `${finding.file_path} · line ${finding.line_number}`));
    const explanation = finding.explanation;
    if (explanation?.how) item.append(element('p', explanation.how));
    if (explanation?.fix_diff) item.append(element('pre', explanation.fix_diff));
    content.append(item);
  }
  if (scan.chains.length) {
    content.append(element('h2', 'Hypothetical attack paths'));
    for (const chain of scan.chains) {
      const details = document.createElement('details');
      details.append(element('summary', chain.chain_type), element('p', chain.narrative));
      const nodes = new Map(chain.nodes.map(node => [node.id, node.label]));
      const path = document.createElement('ol');
      path.className = 'guest-chain';
      for (const edge of chain.edges) {
        const step = document.createElement('li');
        step.append(
          element('strong', nodes.get(edge.source)),
          element('span', ` → ${edge.label.replaceAll('_', ' ')} → `),
          element('strong', nodes.get(edge.target)),
        );
        path.append(step);
      }
      details.append(path);
      content.append(details);
    }
  }
  results.replaceChildren(content);
}

for (const form of document.querySelectorAll('form')) {
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    for (const button of buttons) button.disabled = true;
    results.replaceChildren();
    status.textContent = 'Scanning…';
    try {
      const response = await fetch(form.action, {
        method: 'POST', credentials: 'omit', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(Object.fromEntries(new FormData(form))),
      });
      const body = await response.json();
      if (response.ok) {
        render(body.scan);
        status.textContent = 'Scan completed.';
      } else {
        status.textContent = body.error?.message ?? 'The scan could not be completed.';
      }
    } catch {
      status.textContent = 'The scan could not be completed.';
    } finally {
      for (const button of buttons) button.disabled = false;
    }
  });
}
