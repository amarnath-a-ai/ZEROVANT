const status = document.querySelector('#guest-status');
const results = document.querySelector('#guest-results');
const buttons = Array.from(document.querySelectorAll('form button'));

function element(tag, text) {
  const node = document.createElement(tag);
  node.textContent = text;
  return node;
}

function commitBase(scan) {
  if (scan.source_type !== 'github_repo' || !/^[a-f0-9]{40}$/.test(scan.commit_sha)) return null;
  const repo = /^https:\/\/github\.com\/([A-Za-z0-9-]+)\/([A-Za-z0-9_.-]+)$/.exec(scan.repo_url);
  if (!repo || repo[2] === '.' || repo[2] === '..') return null;
  return { repository: repo[0], sha: scan.commit_sha };
}

function findingLink(base, finding) {
  const file = /^\.github\/workflows\/([^/\\\x00-\x1f\x7f]+\.ya?ml)$/.exec(finding.file_path);
  if (!base || !file || !Number.isSafeInteger(finding.line_number) || finding.line_number < 1) return null;
  const link = element('a', 'View workflow line on GitHub');
  link.href = base.repository + '/blob/' + base.sha + '/.github/workflows/'
    + encodeURIComponent(file[1]) + '#L' + finding.line_number;
  return link;
}

function reportButton(scan) {
  const button = element('button', 'Download JSON report');
  button.type = 'button';
  button.className = 'btn';
  button.addEventListener('click', () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify(scan, null, 2)], { type: 'application/json' }));
    const link = element('a', '');
    link.href = url;
    link.download = 'zerovant-scan.json';
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  return button;
}

function render(scan) {
  const content = document.createDocumentFragment();
  content.append(element('h2', `Risk score ${Math.round(scan.repo_score)}/100 · ${scan.risk_level}`));
  content.append(element('p', `Lower is safer. ${scan.finding_count} findings.`));
  const base = commitBase(scan);
  if (base) {
    const commit = element('a', `Scanned commit ${base.sha.slice(0, 12)}`);
    commit.href = base.repository + '/commit/' + base.sha;
    const provenance = element('p', '');
    provenance.append(commit);
    content.append(provenance);
  }
  content.append(reportButton(scan));
  for (const finding of scan.findings) {
    const item = document.createElement('details');
    item.append(element('summary', `${finding.severity} · ${finding.title}`));
    item.append(element('p', `${finding.file_path} · line ${finding.line_number}`));
    const link = findingLink(base, finding);
    if (link) item.append(link);
    const explanation = finding.explanation;
    for (const [key, label] of [['what', 'What'], ['why', 'Why'], ['how', 'How']]) {
      if (explanation?.[key]) item.append(element('p', `${label} · ${explanation[key]}`));
    }
    if (explanation?.fix_diff) {
      const copy = element('button', 'Copy suggested diff');
      copy.type = 'button';
      copy.className = 'btn';
      copy.addEventListener('click', async () => {
        try {
          await navigator.clipboard.writeText(explanation.fix_diff);
          status.textContent = 'Suggested diff copied. Review it before applying.';
        } catch {
          status.textContent = 'Clipboard unavailable. Select the diff to copy it manually.';
        }
      });
      item.append(element('p', 'Review this suggestion before applying it.'), element('pre', explanation.fix_diff), copy);
    }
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
    results.setAttribute('aria-busy', 'true');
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
      results.setAttribute('aria-busy', 'false');
      for (const button of buttons) button.disabled = false;
    }
  });
}

// Keep native form submission disabled until all JSON handlers are installed.
for (const button of buttons) button.disabled = false;

// The URL fragment only prefills the form. The guest page still requires submission.
const repositoryInput = document.querySelector('#repo-url');
const handoff = new URLSearchParams(location.hash.slice(1)).get('repo');
if (handoff
    && /^https:\/\/github\.com\/[A-Za-z0-9-]{1,39}\/[A-Za-z0-9_.-]{1,100}(?:\/tree\/[A-Za-z0-9._/-]{1,255})?$/.test(handoff)
    && !handoff.includes('..')) {
  history.replaceState(history.state, '', location.pathname + location.search);
  if (repositoryInput) {
    repositoryInput.value = handoff;
    repositoryInput.focus();
    status.textContent = 'Review the public repository URL and select Scan repository.';
  } else {
    status.textContent = 'This preview only accepts pasted YAML. For repository scans, use the local scanner or CLI.';
  }
}
