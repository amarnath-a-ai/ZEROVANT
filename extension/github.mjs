export function githubTarget(rawURL) {
  let url;
  try {
    url = new URL(rawURL);
  } catch {
    return null;
  }
  if (url.origin !== 'https://github.com' || url.username || url.password || url.pathname.includes('%')) return null;
  const match = /^\/([A-Za-z0-9][A-Za-z0-9-]{0,38})\/([A-Za-z0-9_.-]{1,100})(?:\/(.*))?$/.exec(url.pathname);
  if (!match) return null;
  const [, owner, name, route = ''] = match;
  if (name.startsWith('.') || name.includes('..') || name.endsWith('.git')) return null;

  let workflow = null;
  let revision = null;
  const file = /^blob\/(.+)\/\.github\/workflows\/([A-Za-z0-9_-][A-Za-z0-9_.-]{0,119}\.ya?ml)$/.exec(route);
  const tree = /^tree\/([A-Za-z0-9_.-]+)$/.exec(route);
  if (file) {
    [, revision, workflow] = file;
  } else if (tree) {
    [, revision] = tree;
  } else if (!['', 'actions', 'actions/'].includes(route)) {
    return null;
  }
  if (workflow?.includes('..')) return null;
  if (revision && (!/^[A-Za-z0-9._/-]{1,255}$/.test(revision) || revision.includes('..')
      || revision.split('/').some(segment => !segment || segment.startsWith('.')))) return null;
  const repository = owner + '/' + name;
  const home = 'https://github.com/' + repository;
  return {
    repository, revision, workflow,
    commitPinned: revision !== null && /^[a-f0-9]{40}$/.test(revision),
    source: home + (route ? '/' + route : ''),
    scanURL: home + (revision ? '/tree/' + revision : ''),
  };
}

export function scannerHandoff(target, { local = false } = {}) {
  const destination = new URL(local
    ? 'https://localhost:5086/guest'
    : 'https://zerovant-restricted-pilot.onrender.com/guest');
  const params = new URLSearchParams({ repo: target.scanURL });
  if (target.workflow) params.set('workflow', target.workflow);
  destination.hash = params.toString();
  return destination.href;
}

export function findingSource(repository, sha, finding) {
  if (!/^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/[A-Za-z0-9_.-]{1,100}$/.test(repository)
      || repository.includes('..') || !/^[a-f0-9]{40}$/.test(sha)) return null;
  const match = /^\.github\/workflows\/([A-Za-z0-9_-][A-Za-z0-9_.-]{0,119}\.ya?ml)$/.exec(finding.file_path);
  if (!match || match[1].includes('..') || !Number.isSafeInteger(finding.line_number)
      || finding.line_number < 1) return null;
  return 'https://github.com/' + repository + '/blob/' + sha + '/.github/workflows/'
    + encodeURIComponent(match[1]) + '#L' + finding.line_number;
}

export function scanError(status, retryAfter) {
  const retry = /^\d{1,8}$/.test(retryAfter ?? '') ? ' Retry in ' + retryAfter + ' seconds.' : '';
  if (status === 429) return 'The shared scan quota is full.' + retry;
  if (status === 503 && retry) return 'GitHub or the scanner is at capacity.' + retry;
  if (status === 404 || status === 503) return 'Hosted repository scanning is unavailable. Use the local scanner or CLI.';
  if (status === 502) return 'GitHub could not provide this public repository or workflow.';
  return 'The scanner could not accept this target.';
}
