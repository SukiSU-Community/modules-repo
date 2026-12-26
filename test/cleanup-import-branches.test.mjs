// cleanup-import-branches.mjs 测试：ls-remote 解析、24h 纯函数筛选、main 串联（mock git/fetch）。

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  MAX_AGE_MS,
  IMPORT_BRANCH_RE,
  parseLsRemoteLine,
  selectStaleBranches,
  listRemoteImportBranches,
  deleteRemoteBranch,
  main,
} from '../scripts/cleanup-import-branches.mjs';

const NOW = Date.parse('2026-12-26T12:00:00.000Z');
const OLD_ISO = new Date(NOW - 25 * 3600_000).toISOString();
const FRESH_ISO = new Date(NOW - 1 * 3600_000).toISOString();

test('parseLsRemoteLine：解析合法行，拒绝非 import 分支与畸形行', () => {
  const line = '0123456789abcdef0123456789abcdef01234567\trefs/heads/import-0123456789abcdef0123456789abcdef';
  assert.deepEqual(parseLsRemoteLine(line), {
    sha: '0123456789abcdef0123456789abcdef01234567',
    name: 'import-0123456789abcdef0123456789abcdef',
  });
  assert.equal(parseLsRemoteLine('deadbeef\trefs/heads/main'), null);
  assert.equal(parseLsRemoteLine('garbage'), null);
  assert.equal(parseLsRemoteLine(''), null);
  // 路径穿越/非法字符不允许进入删除列表。
  assert.equal(parseLsRemoteLine('0123456789abcdef0123456789abcdef01234567\trefs/heads/import-../main'), null);
});

test('IMPORT_BRANCH_RE：只收 import- 前缀的安全分支名', () => {
  assert.ok(IMPORT_BRANCH_RE.test('import-0123456789abcdef0123456789abcdef'));
  assert.ok(IMPORT_BRANCH_RE.test('import-manual-1'));
  assert.ok(!IMPORT_BRANCH_RE.test('main'));
  assert.ok(!IMPORT_BRANCH_RE.test('import-'));
  assert.ok(!IMPORT_BRANCH_RE.test('import-a/b'));
  assert.ok(!IMPORT_BRANCH_RE.test('import-a b'));
});

test('selectStaleBranches：超过 24h 才选；新鲜/无时间/非法名跳过；按年龄降序', () => {
  const branches = [
    { name: 'import-old-1', sha: 's1', lastCommitAt: OLD_ISO },
    { name: 'import-fresh', sha: 's2', lastCommitAt: FRESH_ISO },
    { name: 'import-bad-date', sha: 's3', lastCommitAt: 'not-a-date' },
    { name: 'main', sha: 's4', lastCommitAt: OLD_ISO },
    { name: 'import-old-2', sha: 's5', lastCommitAt: new Date(NOW - 48 * 3600_000).toISOString() },
  ];
  const stale = selectStaleBranches(branches, NOW);
  assert.deepEqual(stale.map((b) => b.name), ['import-old-2', 'import-old-1']);
  assert.ok(stale[0].ageMs > stale[1].ageMs);
});

test('selectStaleBranches：恰好 24h 不删（严格大于）', () => {
  const exactly = { name: 'import-edge', lastCommitAt: new Date(NOW - MAX_AGE_MS).toISOString() };
  assert.deepEqual(selectStaleBranches([exactly], NOW), []);
  const over = { name: 'import-edge2', lastCommitAt: new Date(NOW - MAX_AGE_MS - 1).toISOString() };
  assert.equal(selectStaleBranches([over], NOW).length, 1);
});

test('listRemoteImportBranches：解析 git ls-remote 输出', () => {
  const shaA = 'a'.repeat(40);
  const shaB = 'b'.repeat(40);
  const shaC = 'c'.repeat(40);
  const runGit = () => [
    `${shaA}\trefs/heads/import-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`,
    `${shaB}\trefs/heads/main`,
    `${shaC}\trefs/heads/import-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb`,
  ].join('\n');
  const list = listRemoteImportBranches(runGit, 'C:\\repo');
  assert.deepEqual(list.map((b) => b.name), [
    'import-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    'import-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
  ]);
});

function makeFetch({ dates, deleteStatus = 204, throwOnDelete = false }) {
  const requests = [];
  const fetchImpl = async (url, init = {}) => {
    requests.push({ url, method: init.method || 'GET' });
    if (url.includes('/commits/')) {
      const sha = url.split('/commits/')[1];
      const date = dates[sha];
      if (!date) return new Response('{}', { status: 404 });
      return new Response(JSON.stringify({ commit: { committer: { date } } }), { status: 200 });
    }
    if (init.method === 'DELETE') {
      if (throwOnDelete) throw new TypeError('network down');
      return new Response(null, { status: deleteStatus });
    }
    return new Response('unhandled', { status: 500 });
  };
  return { fetchImpl, requests };
}

function makeRunGit(lsRemoteOutput) {
  return (args) => {
    if (args[0] === 'ls-remote') return lsRemoteOutput;
    if (args[0] === 'remote') return 'https://github.com/SukiSU-Community/modules-repo.git';
    throw new Error(`unexpected git ${args.join(' ')}`);
  };
}

test('main：旧分支删除、新分支保留，DELETE 走 git refs API', async () => {
  const oldSha = 'a'.repeat(40);
  const freshSha = 'b'.repeat(40);
  const lsOut = [
    `${oldSha}\trefs/heads/import-oldticket000000000000000000000001`,
    `${freshSha}\trefs/heads/import-freshticket00000000000000000000002`,
  ].join('\n');
  const harness = makeFetch({ dates: { [oldSha]: OLD_ISO, [freshSha]: FRESH_ISO } });
  const code = await main({
    env: { GITHUB_REPOSITORY: 'SukiSU-Community/modules-repo', GITHUB_TOKEN: 't' },
    argv: [],
    runGit: makeRunGit(lsOut),
    fetchImpl: harness.fetchImpl,
    now: NOW,
  });
  assert.equal(code, 0);
  const deletes = harness.requests.filter((r) => r.method === 'DELETE');
  assert.equal(deletes.length, 1);
  assert.match(deletes[0].url, /\/git\/refs\/heads\/import-oldticket000000000000000000000001$/);
});

test('main：--dry-run 不发 DELETE', async () => {
  const oldSha = 'a'.repeat(40);
  const lsOut = `${oldSha}\trefs/heads/import-dryrunticket000000000000000000000003`;
  const harness = makeFetch({ dates: { [oldSha]: OLD_ISO } });
  await main({
    env: { GITHUB_REPOSITORY: 'o/r', GITHUB_TOKEN: 't' },
    argv: ['--dry-run'],
    runGit: makeRunGit(lsOut),
    fetchImpl: harness.fetchImpl,
    now: NOW,
  });
  assert.equal(harness.requests.filter((r) => r.method === 'DELETE').length, 0);
});

test('main：没有 import-* 分支时直接结束，不请求 API', async () => {
  const harness = makeFetch({ dates: {} });
  const code = await main({
    env: { GITHUB_REPOSITORY: 'o/r', GITHUB_TOKEN: 't' },
    argv: [],
    runGit: makeRunGit(''),
    fetchImpl: harness.fetchImpl,
    now: NOW,
  });
  assert.equal(code, 0);
  assert.equal(harness.requests.length, 0);
});

test('deleteRemoteBranch：422/404 按幂等成功；非法分支名拒绝', async () => {
  const { fetchImpl } = makeFetch({ dates: {}, deleteStatus: 422 });
  const r = await deleteRemoteBranch(fetchImpl, 't', 'o', 'r', 'import-abc');
  assert.equal(r.ok, true);
  await assert.rejects(() => deleteRemoteBranch(fetchImpl, 't', 'o', 'r', 'import-a/b'), /非法/);
});
