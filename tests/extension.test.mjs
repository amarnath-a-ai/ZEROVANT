import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import { findingSource, githubTarget, scanError, scannerHandoff } from '../extension/github.mjs';

test('the manifest limits access to the current tab on invocation', () => {
  const manifest = JSON.parse(readFileSync(new URL('../extension/manifest.json', import.meta.url)));
  assert.equal(manifest.manifest_version, 3);
  assert.deepEqual(manifest.permissions, ['activeTab']);
  assert.deepEqual(manifest.optional_host_permissions, ['https://zerovant-restricted-pilot.onrender.com/*']);
  assert.match(manifest.content_security_policy.extension_pages,
    /connect-src https:\/\/zerovant-restricted-pilot\.onrender\.com$/);
  for (const size of [16, 32, 48, 128]) {
    const icon = readFileSync(new URL('../extension/' + manifest.icons[size], import.meta.url));
    assert.equal(icon.readUInt32BE(16), size);
    assert.equal(icon.readUInt32BE(20), size);
  }
  for (const key of ['content_scripts', 'background', 'host_permissions', 'externally_connectable']) {
    assert.equal(manifest[key], undefined);
  }
});

test('repository and Actions URLs target the default branch and discard URL metadata', () => {
  for (const path of ['owner/repo', 'owner/repo/actions']) {
    const target = githubTarget('https://github.com/' + path + '?view=example#example');
    assert.equal(target.repository, 'owner/repo');
    assert.equal(target.revision, null);
    assert.equal(target.scanURL, 'https://github.com/owner/repo');
    const url = new URL(scannerHandoff(target, { local: true }));
    assert.equal(url.origin, 'https://localhost:5086');
    assert.equal(url.pathname, '/guest');
    assert.equal(url.search, '');
    assert.equal(new URLSearchParams(url.hash.slice(1)).get('repo'), target.scanURL);
    const publicURL = new URL(scannerHandoff(target));
    assert.equal(publicURL.origin, 'https://zerovant-restricted-pilot.onrender.com');
    assert.equal(publicURL.search, '');
    assert.equal(new URLSearchParams(publicURL.hash.slice(1)).get('repo'), target.scanURL);
  }
});

test('workflow paths preserve commit SHA or branch without forwarding a fragment', () => {
  const sha = 'a'.repeat(40);
  for (const ref of [sha, 'feature/topic']) {
    const target = githubTarget(`https://github.com/owner/repo/blob/${ref}/.github/workflows/build.yml#L24`);
    assert.equal(target.workflow, 'build.yml');
    assert.equal(target.revision, ref);
    assert.equal(target.commitPinned, ref === sha);
    assert.equal(target.scanURL, 'https://github.com/owner/repo/tree/' + ref);
    const handoff = new URL(scannerHandoff(target, { local: true }));
    assert.equal(new URLSearchParams(handoff.hash.slice(1)).get('workflow'), 'build.yml');
    assert.ok(!target.source.includes('#'));
  }
});

test('reject unsupported hosts, pages and paths', () => {
  for (const url of [
    undefined, 'http://github.com/owner/repo', 'https://github.com.example/owner/repo',
    'https://name@github.com/owner/repo', 'https://github.com:8443/owner/repo',
    'https://github.com/owner/repo/commit/123', 'https://github.com/owner/repo/blob/main/README.md',
    'https://github.com/owner/repo/blob/main/.github/workflows/a%20b.yml',
    'https://github.com/owner/repo/tree/branch..name',
    'https://github.com/owner/repo/issues/1', 'file:///test.html',
  ]) {
    assert.equal(githubTarget(url), null, String(url));
  }
});


test('links only to a safe workflow line on the verified commit', () => {
  const sha = 'a'.repeat(40);
  const finding = { file_path: '.github/workflows/audit.yml', line_number: 12 };
  assert.equal(findingSource('owner/repo', sha, finding),
    'https://github.com/owner/repo/blob/' + sha + '/.github/workflows/audit.yml#L12');
  for (const name of ['.github/workflows/../x.yml', 'https://example.org/x.yml', '.github/workflows/a%20b.yml']) {
    assert.equal(findingSource('owner/repo', sha, { ...finding, file_path: name }), null);
  }
  assert.equal(findingSource('owner/repo', 'main', finding), null);
});

test('uses local quota messages and only numeric Retry-After values', () => {
  assert.match(scanError(429, '23'), /Retry in 23 seconds/);
  assert.match(scanError(503, '60'), /at capacity/);
  assert.match(scanError(404), /local scanner or CLI/);
  assert.doesNotMatch(scanError(429, '<script>invalid</script>'), /script|invalid/);
});
