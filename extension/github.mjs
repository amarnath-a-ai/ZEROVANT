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
