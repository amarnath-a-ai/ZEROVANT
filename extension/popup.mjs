import { findingSource, githubTarget, scanError, scannerHandoff } from './github.mjs';

const origin = 'https://zerovant-restricted-pilot.onrender.com';
const $ = id => document.getElementById(id);
const status = $('status');
const controls = [$('scan-workflow'), $('scan-repository')];

function element(tag, text) {
  const el = document.createElement(tag);
  el.textContent = text;
  return el;
}

function display(target, scan) {
  const pinned = { ...target, scanURL: 'https://github.com/' + target.repository + '/tree/' + scan.commit_sha,
    workflow: scan.workflow_scope };
  $('public-scan').href = scannerHandoff(pinned);
  const heading = element('h2', 'Risk ' + Math.round(scan.repo_score) + '/100 · ' + scan.risk_level);
  const meter = document.createElement('meter');
  meter.max = 100;
  meter.value = scan.repo_score;
  meter.setAttribute('aria-label', 'Risk score, lower is safer');
  const distribution = document.createElement('ul');
  distribution.setAttribute('aria-label', 'Severity distribution');
  for (const severity of ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']) {
    distribution.append(element('li', severity + ' ' + (scan.severity_distribution[severity] ?? 0)));
  }
  const commit = element('a', 'Scanned commit ' + scan.commit_sha.slice(0, 12));
  commit.href = 'https://github.com/' + target.repository + '/commit/' + scan.commit_sha;
  commit.target = '_blank';
  commit.rel = 'noopener noreferrer';
  const results = $('results');
  results.replaceChildren(heading, meter, distribution, commit,
    element('p', scan.workflow_count + ' workflow files · ' + scan.finding_count + ' findings'));
  if (scan.finding_count > scan.findings.length) {
    results.append(element('p', 'Showing the first ' + scan.findings.length + ' findings. Use the web scanner for the full report.'));
  }
  for (const finding of scan.findings) {
    const card = document.createElement('details');
    card.append(element('summary', finding.severity + ' · ' + finding.title));
    card.append(element('p', finding.file_path + ' · line ' + finding.line_number));
    const href = findingSource(target.repository, scan.commit_sha, finding);
    if (href) {
      const source = element('a', 'View workflow line on GitHub');
      source.href = href;
      source.target = '_blank';
      source.rel = 'noopener noreferrer';
      card.append(source);
    }
    if (finding.remediation) card.append(element('p', finding.remediation));
    results.append(card);
  }
  results.hidden = false;
}

async function scan(target, workflow) {
  controls.forEach(button => { button.disabled = true; });
  $('loading').hidden = false;
  $('results').hidden = true;
  status.textContent = 'Scanning public GitHub workflows…';
  try {
    if (!await chrome.permissions.request({ origins: [origin + '/*'] })) {
      status.textContent = 'Scanner access was declined. You can use the web scanner or local CLI.';
      return;
    }
    const payload = { repo_url: target.scanURL };
    if (workflow) payload.workflow = workflow;
    const response = await fetch(origin + '/api/guest/extension/scan', {
      method: 'POST', credentials: 'omit', redirect: 'error', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload), signal: AbortSignal.timeout(55000),
    });
    if (!response.ok) {
      status.textContent = scanError(response.status, response.headers.get('Retry-After'));
      return;
    }
    const { scan: result } = await response.json();
    if (!result || !/^[a-f0-9]{40}$/.test(result.commit_sha)
        || result.repo_url?.toLowerCase() !== ('https://github.com/' + target.repository).toLowerCase()
        || (target.commitPinned && result.commit_sha !== target.revision)
        || (result.workflow_scope ?? null) !== (workflow ?? null)) {
      throw new Error('Invalid scan result');
    }
    display(target, result);
    status.textContent = 'Public scan complete.';
  } catch {
    status.textContent = 'The scan could not be completed. Check your connection or use the local CLI.';
  } finally {
    $('loading').hidden = true;
    controls.forEach(button => { button.disabled = false; });
  }
}

async function prepare() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const target = githubTarget(tab?.url);
    if (!target) {
      status.textContent = 'Open a GitHub repository, its Actions tab, or a workflow YAML file.';
      return;
    }
    $('repository').textContent = target.repository;
    $('revision').textContent = target.revision
      ? (target.commitPinned ? 'Commit ' : 'GitHub ref ') + target.revision
      : 'Default branch at scan time';
    if (target.workflow) {
      $('workflow').textContent = 'Selected workflow: ' + target.workflow;
      $('workflow').hidden = false;
      $('scan-workflow').hidden = false;
      $('scan-workflow').addEventListener('click', () => scan(target, target.workflow));
    }
    $('scan-repository').addEventListener('click', () => scan(target, null));
    $('source').href = target.source;
    $('cli-command').textContent = 'zerovant scan --repo ' + target.scanURL + ' --format markdown --explain';
    $('public-scan').href = scannerHandoff(target);
    $('target').hidden = false;
    $('report-links').hidden = false;
    status.textContent = 'Choose a public scan to submit this GitHub target to ZEROVANT.';
    $('scan').addEventListener('click', async () => {
      try {
        await chrome.tabs.create({ url: scannerHandoff(target, { local: true }) });
      } catch {
        status.textContent = 'Could not open the local scanner. Start it locally or use the CLI below.';
      }
    });
  } catch {
    status.textContent = 'Could not read the current tab. Reopen ZEROVANT on GitHub.';
  }
}

void prepare();
