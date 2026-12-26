/**
 * scripts/lib/open-pr.mjs 的测试：
 *   - 分支名 / 提交信息 / slug 解析等纯函数；
 *   - 通道选择（AUTO_PR_TOKEN 优先，Worker /auto/pr、/rebuild-index 显式兜底，缺配置报错）；
 *   - openPullRequest 走 Git Data API 的完整序列（含删除项 sha:null、PR upsert、幂等复用）；
 *   - openAutoUpdatePr / openIndexPr 两个高层入口。
 *
 * 运行：node --test（无参全量；本机 Node 不支持 `node --test test/` 目录参数）。
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  autoPrBranch,
  prCommitMessage,
  parseRepoSlug,
  resolveAutoPrTransport,
  resolveIndexPrTransport,
  openPullRequest,
  openAutoUpdatePr,
  openIndexPr,
} from '../scripts/lib/open-pr.mjs';
import { createGitHubMock, happyPathHandler } from './github-mock.mjs';

const STATE_FILE = 'json/repo-state.json';

/* ----------------------------------------------------------- 纯函数 */

test('autoPrBranch：auto/<UTC yyyymmddHHMM>-<8hex>，且每次随机不同', () => {
  const b = autoPrBranch(Date.UTC(2026, 11, 26, 3, 30, 0));
  assert.match(b, /^auto\/202612260330-[0-9a-f]{8}$/);
  const set = new Set(Array.from({ length: 100 }, () => autoPrBranch()));
  assert.equal(set.size, 100, '随机后缀不应碰撞');
});

test('prCommitMessage：剥除提交信息里的 skip-ci 标记，剥空给默认值', () => {
  assert.equal(prCommitMessage('chore(index): rebuild [skip ci]'), 'chore(index): rebuild');
  // 只认带方括号的标记；裸文本里的 ci skip 不能误删。
  assert.equal(prCommitMessage('ci skip 也要剥'), 'ci skip 也要剥');
  assert.equal(prCommitMessage('x [ci skip] y'), 'x y');
  assert.equal(prCommitMessage('chore(index): rebuild [ci skip][no ci]'), 'chore(index): rebuild');
  assert.equal(prCommitMessage('[skip ci]'), 'chore(index): rebuild after merge');
  assert.equal(prCommitMessage('   '), 'chore(index): rebuild after merge');
});

test('parseRepoSlug：接受 GITHUB_REPOSITORY / ASSETS_REPO，拒绝非法值', () => {
  assert.deepEqual(parseRepoSlug({ GITHUB_REPOSITORY: 'SukiSU-Community/modules-repo' }), {
    owner: 'SukiSU-Community',
    repo: 'modules-repo',
  });
  assert.deepEqual(parseRepoSlug({ ASSETS_REPO: 'o/r' }), { owner: 'o', repo: 'r' });
  assert.equal(parseRepoSlug({}), null);
  assert.equal(parseRepoSlug({ GITHUB_REPOSITORY: 'only-one' }), null);
  assert.equal(parseRepoSlug({ GITHUB_REPOSITORY: '../evil' }), null);
});

/* ----------------------------------------------------------- 通道选择 */

test('resolveAutoPrTransport：PAT 优先，即使 Worker 配置齐全也不静默回退', () => {
  const t = resolveAutoPrTransport(
    { AUTO_PR_TOKEN: 'p', WORKER_BASE: 'https://w', AUTO_PR_KEY: 'k' },
    {},
  );
  assert.equal(t.kind, 'pat');
  assert.equal(t.token, 'p');
});

test('resolveAutoPrTransport：无 PAT 且 Worker 双配置齐全 → worker；半配置 → misconfigured；都没有 → none', () => {
  assert.equal(
    resolveAutoPrTransport({ WORKER_BASE: 'https://w', AUTO_PR_KEY: 'k' }).kind,
    'worker',
  );
  assert.equal(resolveAutoPrTransport({ WORKER_BASE: 'https://w' }).kind, 'misconfigured');
  assert.equal(resolveAutoPrTransport({ AUTO_PR_KEY: 'k' }).kind, 'misconfigured');
  assert.equal(resolveAutoPrTransport({}).kind, 'none');
});

test('resolveIndexPrTransport：识别 WORKER_URL/SUBMIT_WORKER_URL + REBUILD_TOKEN 兜底', () => {
  assert.equal(
    resolveIndexPrTransport({ AUTO_PR_TOKEN: 'p', REBUILD_TOKEN: 't' }).kind,
    'pat',
  );
  assert.equal(
    resolveIndexPrTransport({ SUBMIT_WORKER_URL: 'https://w', REBUILD_TOKEN: 't' }).kind,
    'worker',
  );
  assert.equal(
    resolveIndexPrTransport({ WORKER_URL: 'https://w' }).kind,
    'misconfigured',
  );
  assert.equal(resolveIndexPrTransport({}).kind, 'none');
});

/* ----------------------------------------------------------- openPullRequest 核心 */

test('openPullRequest：分支不存在 → 建分支、Git Data API 原子提交、建 PR，请求序列与鉴权正确', async () => {
  const gh = createGitHubMock(happyPathHandler());
  const r = await openPullRequest({
    fetchImpl: gh.fetchImpl,
    token: 'pat-123',
    owner: 'o',
    repo: 'r',
    branch: 'auto/202612260330-ab12cd34',
    title: 'chore(auto): 自动更新 1 个模块（2026-12-26T03:30:00Z）',
    body: '正文',
    files: [{ path: STATE_FILE, content: '{"modules":{}}' }],
    labels: ['auto-update'],
    log: () => {},
  });

  assert.equal(r.ok, true);
  assert.equal(r.status, 'created');
  assert.equal(r.prUrl, 'https://github.com/o/r/pull/7');
  assert.equal(r.branch, 'auto/202612260330-ab12cd34');

  // 每个请求都带 PAT 鉴权与 GitHub API 版本头。
  for (const c of gh.calls) {
    assert.equal(c.headers.authorization, 'Bearer pat-123');
    assert.equal(c.headers['x-github-api-version'], '2022-11-28');
  }
  const methods = gh.calls.map((c) => `${c.method} ${c.path.replace('/repos/o/r', '')}`);
  assert.deepEqual(methods, [
    'GET /git/ref/heads/auto%2F202612260330-ab12cd34',
    'GET /git/ref/heads/main',
    'POST /git/refs',
    'GET /git/commits/main-tip',
    'POST /git/blobs',
    'POST /git/trees',
    'POST /git/commits',
    'PATCH /git/refs/heads/auto%2F202612260330-ab12cd34',
    'GET /pulls',
    'POST /pulls',
    'POST /issues/7/labels',
  ]);

  const refCreate = gh.calls.find((c) => c.method === 'POST' && c.path.endsWith('/git/refs'));
  assert.equal(refCreate.body.ref, 'refs/heads/auto/202612260330-ab12cd34');
  assert.equal(refCreate.body.sha, 'main-tip', '未传 baseSha 时应取 base 分支 main 的 tip');

  // PR 正文模板字段（title/body/head/base）必须原样进 POST /pulls，不能在搬运中丢字段。
  const prCreate = gh.calls.find((c) => c.method === 'POST' && c.path.endsWith('/pulls'));
  assert.equal(prCreate.body.title, 'chore(auto): 自动更新 1 个模块（2026-12-26T03:30:00Z）');
  assert.equal(prCreate.body.body, '正文');
  assert.equal(prCreate.body.head, 'auto/202612260330-ab12cd34');
  assert.equal(prCreate.body.base, 'main');
});

test('openPullRequest：传 baseSha 时直接用它建分支，不再查 base ref；删除项带 sha:null', async () => {
  const gh = createGitHubMock(happyPathHandler());
  await openPullRequest({
    fetchImpl: gh.fetchImpl,
    token: 'p',
    owner: 'o',
    repo: 'r',
    branch: 'index/rebuild-9',
    baseSha: 'a'.repeat(40),
    title: 'chore(index): rebuild after merge [skip ci]',
    body: 'b',
    files: [
      { path: 'json/modules.json', content: '{}' },
      { path: 'pending/mod_a/1.json', content: null },
    ],
    log: () => {},
  });

  const refCreate = gh.calls.find((c) => c.method === 'POST' && c.path.endsWith('/git/refs'));
  assert.equal(refCreate.body.sha, 'a'.repeat(40));
  const commit = gh.calls.find((c) => c.method === 'POST' && c.path.endsWith('/git/commits'));
  assert.equal(commit.body.parents[0], 'a'.repeat(40));
  assert.equal(commit.body.message, 'chore(index): rebuild after merge', '提交信息必须剥掉 [skip ci]');
  const blob = gh.calls.find((c) => c.method === 'POST' && c.path.endsWith('/git/blobs'));
  assert.equal(blob.body.encoding, 'base64');
  assert.equal(Buffer.from(blob.body.content, 'base64').toString('utf8'), '{}');
  const tree = gh.calls.find((c) => c.method === 'POST' && c.path.endsWith('/git/trees'));
  const del = tree.body.tree.find((e) => e.path === 'pending/mod_a/1.json');
  assert.deepEqual(del, { path: 'pending/mod_a/1.json', mode: '100644', type: 'blob', sha: null });
  const mod = tree.body.tree.find((e) => e.path === 'json/modules.json');
  assert.equal(mod.sha, 'blob-4'); // mock 用 base64 载荷长度生成 sha，'{}' 的 base64 是 4 字符
  assert.equal(mod.mode, '100644');
  // PR 标题保留 [skip ci]（与旧 Worker 行为一致：标记只允许留在标题）。
  const prCreate = gh.calls.find((c) => c.method === 'POST' && c.path.endsWith('/pulls'));
  assert.match(prCreate.body.title, /\[skip ci\]/);
});

test('openPullRequest：同一分支已有 open PR → PATCH 更新标题/正文，不再 POST 新 PR', async () => {
  const gh = createGitHubMock(happyPathHandler({
    branchExists: true,
    prs: [{ number: 8, html_url: 'https://github.com/o/r/pull/8' }],
  }));
  const r = await openPullRequest({
    fetchImpl: gh.fetchImpl,
    token: 'p',
    owner: 'o',
    repo: 'r',
    branch: 'auto/x-1',
    title: '新标题',
    body: '新正文',
    files: [{ path: STATE_FILE, content: '{}' }],
    log: () => {},
  });
  assert.equal(r.status, 'updated');
  assert.equal(r.prUrl, 'https://github.com/o/r/pull/8');
  assert.ok(!gh.calls.some((c) => c.method === 'POST' && c.path.endsWith('/pulls')), '不应新建 PR');
  const patch = gh.calls.find((c) => c.method === 'PATCH' && /\/pulls\/8$/.test(c.path));
  assert.equal(patch.body.title, '新标题');
  assert.equal(patch.body.body, '新正文');
});

test('openPullRequest：幂等模式下分支已存在且有 open PR → 直接复用，零写入', async () => {
  const gh = createGitHubMock(happyPathHandler({
    branchExists: true,
    prs: [{ number: 8, html_url: 'https://github.com/o/r/pull/8' }],
  }));
  const r = await openPullRequest({
    fetchImpl: gh.fetchImpl,
    token: 'p',
    owner: 'o',
    repo: 'r',
    branch: 'index/rebuild-9',
    baseSha: 'a'.repeat(40),
    title: 't',
    body: 'b',
    files: [{ path: 'json/modules.json', content: '{}' }],
    idempotentExistingBranch: true,
    log: () => {},
  });
  assert.equal(r.status, 'exists');
  assert.equal(r.prUrl, 'https://github.com/o/r/pull/8');
  assert.equal(gh.calls.length, 2, '只允许 GET 分支 + GET PR 两个只读请求');
});

test('openPullRequest：幂等模式下分支已存在但没有 open PR → 冲突报错，不二次写入', async () => {
  const gh = createGitHubMock(happyPathHandler({ branchExists: true, prs: [] }));
  await assert.rejects(
    () => openPullRequest({
      fetchImpl: gh.fetchImpl,
      token: 'p',
      owner: 'o',
      repo: 'r',
      branch: 'index/rebuild-9',
      baseSha: 'a'.repeat(40),
      title: 't',
      body: 'b',
      files: [{ path: 'json/modules.json', content: '{}' }],
      idempotentExistingBranch: true,
      log: () => {},
    }),
    /已存在.*open PR/,
  );
  assert.ok(!gh.calls.some((c) => c.method === 'POST' && c.path.endsWith('/git/commits')));
});

test('openPullRequest：缺 token / 缺 owner-repo / 非法路径 / 空 files 都明确报错', async () => {
  const gh = createGitHubMock(happyPathHandler());
  await assert.rejects(
    () => openPullRequest({ fetchImpl: gh.fetchImpl, owner: 'o', repo: 'r', branch: 'b', title: 't', files: [{ path: 'a', content: 'x' }] }),
    /AUTO_PR_TOKEN/,
  );
  await assert.rejects(
    () => openPullRequest({ fetchImpl: gh.fetchImpl, token: 'p', branch: 'b', title: 't', files: [{ path: 'a', content: 'x' }] }),
    /owner\/repo/,
  );
  await assert.rejects(
    () => openPullRequest({ fetchImpl: gh.fetchImpl, token: 'p', owner: 'o', repo: 'r', branch: 'b', title: 't', files: [{ path: '../evil', content: 'x' }] }),
    /非法文件路径/,
  );
  await assert.rejects(
    () => openPullRequest({ fetchImpl: gh.fetchImpl, token: 'p', owner: 'o', repo: 'r', branch: 'b', title: 't', files: [] }),
    /非空数组/,
  );
  assert.equal(gh.calls.length, 0, '参数校验失败时一个请求都不该发');
});

test('openPullRequest：本 run 新建分支后首次 PATCH 遇 non-ff → 必须基于重读的新 tip 重建后重试成功', async () => {
  // 复现审查遗留 P3：分支初始 404，POST /git/refs 创建成功后客户端 branchExists 仍为 false；
  // 若首次 PATCH 被并发推进打成 422 non-ff，旧代码重读了 currentTip 却在重试时仍用 parentSha，
  // 第二次提交建在陈旧基线上、PATCH 再次 non-ff 后抛错。
  const gh = createGitHubMock(happyPathHandler({
    nonFfOnce: true,
    advancedTip: 'tip-advanced',
  }));
  const logs = [];
  const r = await openPullRequest({
    fetchImpl: gh.fetchImpl,
    token: 'p',
    owner: 'o',
    repo: 'r',
    branch: 'auto/202612260330-ab12cd34',
    title: 't',
    body: 'b',
    files: [{ path: STATE_FILE, content: '{}' }],
    log: (m) => logs.push(m),
  });

  assert.equal(r.ok, true);
  assert.equal(r.status, 'created');

  const patches = gh.calls.filter((c) => c.method === 'PATCH' && /\/git\/refs\/heads\//.test(c.path));
  assert.equal(patches.length, 2, '首次 non-ff 后应重试一次，共两次 PATCH');
  assert.equal(patches[0].body.force, false);

  // 两次提交的 parent：第一次建在基线 main-tip（建分支时的 parentSha）；
  // 重试必须建在并发推进后重读的 tip-advanced 上，而不是再用 main-tip。
  const commits = gh.calls.filter((c) => c.method === 'POST' && c.path.endsWith('/git/commits'));
  assert.equal(commits.length, 2);
  assert.equal(commits[0].body.parents[0], 'main-tip');
  assert.equal(commits[1].body.parents[0], 'tip-advanced',
    'non-ff 重试必须基于新 tip 重建（旧代码此处仍是 main-tip）');

  // 每次提交前都要读对应 tip 的 commit/tree：第二次读的是新 tip。
  const commitGets = gh.calls
    .filter((c) => c.method === 'GET' && /\/git\/commits\//.test(c.path))
    .map((c) => c.path.split('/').pop());
  assert.deepEqual(commitGets, ['main-tip', 'tip-advanced']);

  assert.ok(logs.some((m) => /基于新 tip 重建/.test(m)), '应打印重建重试日志');
});

test('openPullRequest：分支本就存在时 non-ff 重试同样基于重读的新 tip（既有路径不回归）', async () => {
  const gh = createGitHubMock(happyPathHandler({
    branchExists: true,
    existingTip: 'tip-old',
    nonFfOnce: true,
    advancedTip: 'tip-advanced',
  }));
  const r = await openPullRequest({
    fetchImpl: gh.fetchImpl,
    token: 'p',
    owner: 'o',
    repo: 'r',
    branch: 'auto/x-1',
    title: 't',
    body: 'b',
    files: [{ path: STATE_FILE, content: '{}' }],
    log: () => {},
  });
  assert.equal(r.status, 'created');
  const commits = gh.calls.filter((c) => c.method === 'POST' && c.path.endsWith('/git/commits'));
  assert.deepEqual(commits.map((c) => c.body.parents[0]), ['tip-old', 'tip-advanced']);
});

test('openPullRequest：标签失败只告警，不影响 PR 成功', async () => {
  const gh = createGitHubMock(happyPathHandler({ labelStatus: 422 }));
  const logs = [];
  const r = await openPullRequest({
    fetchImpl: gh.fetchImpl,
    token: 'p',
    owner: 'o',
    repo: 'r',
    branch: 'auto/x',
    title: 't',
    body: 'b',
    files: [{ path: STATE_FILE, content: '{}' }],
    labels: ['x'],
    log: (m) => logs.push(m),
  });
  assert.equal(r.status, 'created');
  assert.ok(logs.some((m) => /标签失败/.test(m)));
});

/* ----------------------------------------------------------- 高层入口 */

test('openAutoUpdatePr：文件契约不合法时在发请求前失败（即使配了 PAT）', async () => {
  const gh = createGitHubMock(happyPathHandler());
  await assert.rejects(
    () => openAutoUpdatePr({
      fetchImpl: gh.fetchImpl,
      env: { AUTO_PR_TOKEN: 'p' },
      owner: 'o',
      repo: 'r',
      title: 't',
      body: 'b',
      files: [{ path: 'evil/../../x.json', content: '{}' }],
    }),
    /不合契约/,
  );
  assert.equal(gh.calls.length, 0);
});

test('openAutoUpdatePr：PAT 通道自动生成 auto/ 分支并返回 transport=pat', async () => {
  const gh = createGitHubMock(happyPathHandler());
  const r = await openAutoUpdatePr({
    fetchImpl: gh.fetchImpl,
    env: { AUTO_PR_TOKEN: 'p' },
    owner: 'o',
    repo: 'r',
    title: 'chore(auto): 自动更新 1 个模块（t）',
    body: 'b',
    files: [{ path: STATE_FILE, content: '{}' }],
    now: () => Date.UTC(2026, 11, 26, 3, 30, 0),
    log: () => {},
  });
  assert.equal(r.transport, 'pat');
  assert.equal(r.prUrl, 'https://github.com/o/r/pull/7');
  assert.match(r.branch, /^auto\/202612260330-[0-9a-f]{8}$/);
  // 客户端 summaryMarkdown() 生成的标题/正文必须原样送到 GitHub。
  const prCreate = gh.calls.find((c) => c.method === 'POST' && c.path.endsWith('/pulls'));
  assert.equal(prCreate.body.title, 'chore(auto): 自动更新 1 个模块（t）');
  assert.equal(prCreate.body.body, 'b');
  assert.equal(prCreate.body.head, r.branch);
  assert.equal(prCreate.body.base, 'main');
});

test('openAutoUpdatePr：无 PAT 但 Worker 配置齐全 → 显式回退 POST /auto/pr（x-auto-key）', async () => {
  let seen = null;
  const http = {
    postJson: async (url, payload, opts) => {
      seen = { url, payload, opts };
      return { status: 200, json: { ok: true, prUrl: 'https://w.example/pr/1', branch: 'auto/x' } };
    },
  };
  const r = await openAutoUpdatePr({
    http,
    env: { WORKER_BASE: 'https://w.example/', AUTO_PR_KEY: 'k' },
    owner: 'o',
    repo: 'r',
    title: 't',
    body: 'b',
    files: [{ path: STATE_FILE, content: '{}' }],
    log: () => {},
  });
  assert.equal(r.transport, 'worker');
  assert.equal(r.prUrl, 'https://w.example/pr/1');
  assert.equal(seen.url, 'https://w.example/auto/pr');
  assert.equal(seen.opts.headers['x-auto-key'], 'k');
  assert.equal(seen.payload.title, 't');
});

test('openAutoUpdatePr：两条通道都没有 → 报错同时提到 AUTO_PR_TOKEN 与 Worker 兜底', async () => {
  await assert.rejects(
    () => openAutoUpdatePr({
      env: {},
      owner: 'o',
      repo: 'r',
      title: 't',
      body: 'b',
      files: [{ path: STATE_FILE, content: '{}' }],
    }),
    /AUTO_PR_TOKEN[\s\S]*AUTO_PR_KEY/,
  );
});

test('openIndexPr：PAT 通道走 openPullRequest（幂等语义），返回 transport=pat', async () => {
  const gh = createGitHubMock(happyPathHandler({ branchExists: true, prs: [{ number: 8, html_url: 'https://github.com/o/r/pull/8' }] }));
  const r = await openIndexPr({
    fetchImpl: gh.fetchImpl,
    env: { AUTO_PR_TOKEN: 'p' },
    owner: 'o',
    repo: 'r',
    branch: 'index/rebuild-9',
    baseSha: 'a'.repeat(40),
    title: 't',
    body: 'b',
    files: [{ path: 'json/modules.json', content: '{}' }],
    log: () => {},
  });
  assert.equal(r.transport, 'pat');
  assert.equal(r.status, 'exists');
});

test('openIndexPr：无 PAT → 回退 POST Worker /rebuild-index（x-rebuild-token，body 形状不变）', async () => {
  const seen = [];
  const fetchImpl = async (url, init) => {
    seen.push({ url: String(url), init });
    return new Response(JSON.stringify({ ok: true, status: 'created', pr: 'https://github.com/o/r/pull/99' }), { status: 200 });
  };
  const r = await openIndexPr({
    fetchImpl,
    env: { REBUILD_TOKEN: 't', WORKER_URL: 'https://w.example/' },
    branch: 'index/rebuild-9',
    baseSha: 'a'.repeat(40),
    title: 't',
    body: 'b',
    files: [{ path: 'json/modules.json', content: '{}' }],
    log: () => {},
  });
  assert.equal(r.transport, 'worker');
  assert.equal(r.prUrl, 'https://github.com/o/r/pull/99');
  assert.equal(seen[0].url, 'https://w.example/rebuild-index');
  assert.equal(seen[0].init.headers['x-rebuild-token'], 't');
  const body = JSON.parse(seen[0].init.body);
  assert.deepEqual(Object.keys(body).sort(), ['base_sha', 'body', 'branch', 'files', 'title']);
  assert.equal(body.base_sha, 'a'.repeat(40));
});

test('openIndexPr：两条通道都没有 / 只配一半 → 明确报错（不得静默成功）', async () => {
  await assert.rejects(
    () => openIndexPr({ env: {}, branch: 'b', baseSha: 'a'.repeat(40), title: 't', body: 'b', files: [] }),
    /AUTO_PR_TOKEN[\s\S]*REBUILD_TOKEN/,
  );
  await assert.rejects(
    () => openIndexPr({ env: { REBUILD_TOKEN: 't' }, branch: 'b', baseSha: 'a'.repeat(40), title: 't', body: 'b', files: [] }),
    /配置不完整/,
  );
});
