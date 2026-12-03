import { githubTarget, scannerHandoff } from './github.mjs';

const status = document.querySelector('#status');
const scan = document.querySelector('#scan');

async function prepare() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const target = githubTarget(tab?.url);
    if (!target) {
      status.textContent = 'Open a GitHub repository, its Actions tab, or a workflow YAML file.';
      return;
    }
    document.querySelector('#repository').textContent = target.repository;
    document.querySelector('#revision').textContent = target.revision
      ? (target.commitPinned ? 'Commit ' : 'GitHub ref ') + target.revision
      : 'Default branch at scan time';
    if (target.workflow) {
      const workflow = document.querySelector('#workflow');
      workflow.textContent = 'Selected workflow: ' + target.workflow;
      workflow.hidden = false;
    }
    document.querySelector('#source').href = target.source;
    document.querySelector('#cli-command').textContent =
      'zerovant scan --repo ' + target.scanURL + ' --format markdown --explain';
    document.querySelector('#public-scan').href = scannerHandoff(target);
    document.querySelector('#target').hidden = false;
    status.textContent = 'Choose a scanner, then confirm the repository on its scan page.';
    scan.addEventListener('click', async () => {
      scan.disabled = true;
      status.textContent = 'Opening the local scanner…';
      try {
        await chrome.tabs.create({ url: scannerHandoff(target, { local: true }) });
      } catch {
        status.textContent = 'Could not open the scanner. Start it locally or use the CLI below.';
        scan.disabled = false;
      }
    });
  } catch {
    status.textContent = 'Could not read the current tab. Reopen ZEROVANT on GitHub.';
  }
}

void prepare();
