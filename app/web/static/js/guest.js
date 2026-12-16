const status = document.querySelector('#guest-status');
const results = document.querySelector('#guest-results');
const buttons = Array.from(document.querySelectorAll('form button'));
const severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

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
  const overview = document.createElement('section');
  overview.className = 'guest-overview';
  overview.append(element('h2', `Risk score ${Math.round(scan.repo_score)}/100 · ${scan.risk_level}`));
  const gauge = document.createElement('meter');
  gauge.max = 100;
  gauge.value = scan.repo_score;
  gauge.setAttribute('aria-label', 'Workflow risk score, lower is safer');
  overview.append(gauge, element('p', `Lower is safer. ${scan.workflow_count} workflow files scanned, ${scan.finding_count} findings, ${scan.chain_count} hypothetical attack paths.`));
  if (scan.workflow_scope) overview.append(element('p', `Analysis limited to ${scan.workflow_scope}.`));
  const severityList = document.createElement('ul');
  severityList.className = 'guest-severities';
  severityList.setAttribute('aria-label', 'Severity distribution');
  for (const severity of severities) {
    const count = scan.severity_distribution[severity] ?? 0;
    const row = element('li', `${severity} ${count}`);
    const share = document.createElement('meter');
    share.max = Math.max(1, scan.finding_count);
    share.value = count;
    share.setAttribute('aria-hidden', 'true');
    row.append(share);
    severityList.append(row);
  }
  const methodology = element('a', 'Risk scoring methodology');
  methodology.href = 'https://github.com/amarnath-a-ai/ZEROVANT/blob/1accf01a4de819240917908c9258fea383cc4601/docs/scoring.md';
  overview.append(severityList, methodology);
  content.append(overview);
  const base = commitBase(scan);
  if (base) {
    const commit = element('a', `Scanned commit ${base.sha.slice(0, 12)}`);
    commit.href = base.repository + '/commit/' + base.sha;
    const provenance = element('p', '');
    provenance.append(commit);
    content.append(provenance);
  }
  content.append(reportButton(scan));
  if (!scan.findings.length) {
    content.append(element('p', 'The scanner reported no findings for its supported checks.'));
  }
  const findingCards = scan.findings.map(finding => {
    const item = document.createElement('details');
    item.append(element('summary', `${finding.severity} · ${finding.title}`));
    item.append(element('p', `Rule ${finding.rule_id}`));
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
    return item;
  });
  if (findingCards.length) {
    const filters = document.createElement('div');
    filters.className = 'guest-filters';
    const severityFilter = scanFilter(filters, 'Severity', severities);
    const workflowFilter = scanFilter(filters, 'Workflow', [...new Set(scan.findings.map(finding => finding.file_path))]);
    const matches = element('p', '');
    matches.setAttribute('role', 'status');
    function filterFindings() {
      let visible = 0;
      for (const [index, finding] of scan.findings.entries()) {
        const applies = (!severityFilter.value || finding.severity === severityFilter.value)
          && (!workflowFilter.value || finding.file_path === workflowFilter.value);
        findingCards[index].hidden = !applies;
        if (applies) visible += 1;
      }
      matches.textContent = visible ? `Showing ${visible} of ${findingCards.length} findings.` : 'No findings match these filters.';
    }
    filters.addEventListener('change', filterFindings);
    filterFindings();
    content.append(element('h2', 'Findings'), filters, matches, ...findingCards);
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

function scanFilter(parent, label, values) {
  const group = document.createElement('div');
  const field = element('label', label);
  const select = document.createElement('select');
  select.id = 'guest-filter-' + label.toLowerCase();
  field.htmlFor = select.id;
  select.className = 'input-field';
  const all = element('option', 'All');
  all.value = '';
  select.append(all);
  for (const value of values) select.append(element('option', value));
  group.append(field, select);
  parent.append(group);
  return select;
}

for (const form of document.querySelectorAll('form')) {
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    for (const button of buttons) button.disabled = true;
    results.replaceChildren();
    results.setAttribute('aria-busy', 'true');
    status.textContent = 'Scanning…';
    try {
      const payload = Object.fromEntries(new FormData(form));
      if (payload.workflow === '') delete payload.workflow;
      const response = await fetch(form.action, {
        method: 'POST', credentials: 'omit', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const body = await response.json();
      if (response.ok) {
        render(body.scan);
        status.textContent = 'Scan completed.';
      } else {
        const retryAfter = response.headers.get('Retry-After');
        const message = body.error?.message ?? 'The scan could not be completed.';
        status.textContent = [429, 503].includes(response.status) && /^\d+$/.test(retryAfter ?? '')
          ? `${message} Retry in ${retryAfter} seconds.`
          : message;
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
const handoffParams = new URLSearchParams(location.hash.slice(1));
const handoff = handoffParams.get('repo');
if (handoff
    && /^https:\/\/github\.com\/[A-Za-z0-9-]{1,39}\/[A-Za-z0-9_.-]{1,100}(?:\/tree\/[A-Za-z0-9._/-]{1,255})?$/.test(handoff)
    && !handoff.includes('..')) {
  history.replaceState(history.state, '', location.pathname + location.search);
  if (repositoryInput) {
    repositoryInput.value = handoff;
    const workflow = handoffParams.get('workflow');
    if (/^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,119}\.ya?ml$/.test(workflow ?? '') && !workflow.includes('..')) {
      document.querySelector('#workflow-file').value = workflow;
    }
    repositoryInput.focus();
    status.textContent = 'Review the public repository URL and select Scan repository.';
  } else {
    status.textContent = 'This preview only accepts pasted YAML. For repository scans, use the local scanner or CLI.';
  }
}
