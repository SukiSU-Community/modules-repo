// repo-import.mjs（仓库导入 Actions 侧）单元 + 主流程 + workflow 静态校验。
//
// 覆盖实施计划 §5.4 的全部用例：
//   pickCandidates 选择规则 / inspectZip 校验 / downloadAsset 超限中止 /
//   statusObject 形状与转义 / writeStatus git plumbing 调用序列 / notifyWorker 重试与判定 /
//   uploadAsset 422 幂等 / 主流程 resolve·archive·fail-fallback 各状态落盘 /
//   两个新 workflow 的静态契约 / 新脚本的依赖边界（只允许 node: 与 scripts/lib/*）。
//
// 全部离线可跑：网络用注入的 fetchImpl，git 用注入的 runGit；下载超限用例起本地 http server。

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { makeZip } from './zip-builder.mjs';
import {
  MAX_TOTAL_BYTES,
  INSTALLER_ENTRY_NAMES,
  FIELD_LIMITS,
  TICKET_RE,
  pickCandidates,
  inspectZip,
  statusObject,
  writeStatus,
  sha256Hex,
  downloadAsset,
  uploadAsset,
  notifyWorker,
  parsePayload,
  parseOwnerRepo,
  runRepoImport,
} from '../scripts/repo-import.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

const TICKET = '0123456789abcdef0123456789abcdef';
const FIXED_NOW = Date.parse('2026-12-26T12:00:00.000Z');
assert.match(TICKET, TICKET_RE);

// ── 造包辅助 ────────────────────────────────────────────────────────────────

function modulePropText(over = {}) {
  const base = {
    id: 'my.module',
    name: 'My Module',
    version: '1.2.3',
    versionCode: '12',
    author: 'tester',
    description: 'a test module',
    updateJson: 'https://example.com/update.json',
    ...over,
  };
  return `${Object.entries(base).map(([k, v]) => `${k}=${v}`).join('\n')}\n`;
}

function zipWith(entries) {
  return makeZip(entries);
}

function validZip(propOver = {}, extraEntries = []) {
  return zipWith([
    { name: 'module.prop', data: modulePropText(propOver) },
    { name: 'customize.sh', data: '#!/system/bin/sh\necho hi\n' },
    ...extraEntries,
  ]);
}

function release(over = {}) {
  return {
    id: 1,
    tag_name: 'v1.0.0',
    name: 'v1.0.0',
    draft: false,
    prerelease: false,
    published_at: '2026-12-20T00:00:00Z',
    created_at: '2026-12-20T00:00:00Z',
    assets: [],
    ...over,
  };
}

function asset(over = {}) {
  return {
    id: 1001,
    name: 'my-module-1.0.0.zip',
    size: 1234,
    digest: 'sha256:0000000000000000000000000000000000000000000000000000000000000000',
    browser_download_url: 'https://example.com/my-module-1.0.0.zip',
    ...over,
  };
}

function jsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

// ── pickCandidates ─────────────────────────────────────────────────────────

test('pickCandidates：空输入 / 非数组 → 空结果', () => {
  assert.deepEqual(pickCandidates([]), { auto: null, candidates: [] });
  assert.deepEqual(pickCandidates(null), { auto: null, candidates: [] });
  assert.deepEqual(pickCandidates(undefined), { auto: null, candidates: [] });
});

test('pickCandidates：draft release 被跳过', () => {
  const drafts = [
    release({ id: 1, draft: true, tag_name: 'v9.9.9-draft', assets: [asset({ id: 1, name: 'a.zip' })] }),
  ];
  assert.deepEqual(pickCandidates(drafts), { auto: null, candidates: [] });
});

test('pickCandidates：正式版优先于更新的预发布（预发布的 zip 不抢 auto）', () => {
  const releases = [
    release({
      id: 2, tag_name: 'v2.0.0-rc1', prerelease: true, published_at: '2026-12-25T00:00:00Z',
      assets: [asset({ id: 2001, name: 'rc.zip', size: 10 })],
    }),
    release({
      id: 1, tag_name: 'v1.0.0', prerelease: false, published_at: '2026-12-20T00:00:00Z',
      assets: [asset({ id: 1001, name: 'stable.zip', size: 10 })],
    }),
  ];
  const picked = pickCandidates(releases);
  assert.equal(picked.auto.assetId, 1001);
  assert.equal(picked.auto.tag, 'v1.0.0');
  assert.deepEqual(picked.candidates, []);
});

test('pickCandidates：最新正式版恰好 1 个 zip → auto，候选为空', () => {
  const releases = [
    release({ id: 1, assets: [asset()] }),
    release({ id: 2, tag_name: 'v0.9.0', published_at: '2026-12-01T00:00:00Z', assets: [asset({ id: 999, name: 'old.zip' })] }),
  ];
  const picked = pickCandidates(releases);
  assert.equal(picked.auto.assetId, 1001);
  assert.equal(picked.auto.releaseId, 1);
  assert.deepEqual(picked.candidates, []);
});

test('pickCandidates：最新正式版多个 zip → candidates 按 asset 名升序，不 auto', () => {
  const releases = [
    release({
      id: 1,
      assets: [
        asset({ id: 1003, name: 'zebra.zip' }),
        asset({ id: 1001, name: 'alpha.zip' }),
        asset({ id: 1002, name: 'beta.zip' }),
      ],
    }),
    release({ id: 2, tag_name: 'v0.9.0', published_at: '2026-12-01T00:00:00Z', assets: [asset({ id: 999, name: 'old.zip' })] }),
  ];
  const picked = pickCandidates(releases);
  assert.equal(picked.auto, null);
  assert.deepEqual(picked.candidates.map((c) => c.assetName), ['alpha.zip', 'beta.zip', 'zebra.zip']);
  // 锚点多包时只列该 Release（旧 Release 不混入）。
  assert.ok(picked.candidates.every((c) => c.releaseId === 1));
});

test('pickCandidates：最新正式版 0 zip → 回扫更早 Release，按 Release 新→旧、asset 名升序', () => {
  const releases = [
    release({ id: 3, tag_name: 'v2.0.0', published_at: '2026-12-22T00:00:00Z', assets: [] }),
    release({
      id: 2, tag_name: 'v1.1.0', published_at: '2026-12-10T00:00:00Z',
      assets: [asset({ id: 2002, name: 'b.zip' }), asset({ id: 2001, name: 'a.zip' })],
    }),
    release({
      id: 1, tag_name: 'v1.0.0', published_at: '2026-12-01T00:00:00Z',
      assets: [asset({ id: 1001, name: 'c.zip' })],
    }),
  ];
  const picked = pickCandidates(releases);
  assert.equal(picked.auto, null);
  assert.deepEqual(
    picked.candidates.map((c) => [c.releaseId, c.assetName]),
    [[2, 'a.zip'], [2, 'b.zip'], [1, 'c.zip']],
  );
});

test('pickCandidates：最新正式版无 zip 时，更早的预发布参与回扫；比锚点新的预发布不参与', () => {
  const releases = [
    // 比最新正式版更新的预发布：不得抢锚点，也不进入「更早」回扫。
    release({
      id: 4, tag_name: 'v4.0.0-rc1', prerelease: true, published_at: '2026-12-24T00:00:00Z',
      assets: [asset({ id: 4001, name: 'newer-rc.zip' })],
    }),
    // 最新正式版：锚点，0 个合格 zip。
    release({ id: 3, tag_name: 'v3.0.0', prerelease: false, published_at: '2026-12-20T00:00:00Z', assets: [] }),
    // 比锚点更早的预发布：回扫应包含。
    release({
      id: 2, tag_name: 'v2.9.0-rc1', prerelease: true, published_at: '2026-12-10T00:00:00Z',
      assets: [asset({ id: 2001, name: 'older-rc.zip' })],
    }),
    release({
      id: 1, tag_name: 'v1.0.0', prerelease: false, published_at: '2026-12-01T00:00:00Z',
      assets: [asset({ id: 1001, name: 'stable.zip' })],
    }),
  ];
  const picked = pickCandidates(releases);
  assert.equal(picked.auto, null);
  assert.deepEqual(picked.candidates.map((c) => c.assetId), [2001, 1001]);
  assert.equal(picked.candidates[0].prerelease, true);
  assert.equal(picked.candidates[1].prerelease, false);
});

test('pickCandidates：回扫后全网恰好 1 个 zip → 仍给 auto', () => {
  const releases = [
    release({ id: 2, tag_name: 'v2.0.0', published_at: '2026-12-22T00:00:00Z', assets: [] }),
    release({ id: 1, tag_name: 'v1.0.0', published_at: '2026-12-01T00:00:00Z', assets: [asset({ id: 1001, name: 'only.zip' })] }),
  ];
  const picked = pickCandidates(releases);
  assert.equal(picked.auto.assetId, 1001);
  assert.deepEqual(picked.candidates, []);
});

test('pickCandidates：只有源码压缩包 / 超大 zip → 空结果', () => {
  const releases = [
    release({
      id: 1,
      assets: [
        asset({ id: 1, name: 'source.tar.gz', size: 100 }),
        asset({ id: 2, name: 'source.zip', size: 100 }), // 名字像源码包但它是合法 .zip 附件，不能凭名字误杀
      ],
    }),
  ];
  // 注意：source.zip 作为 Release 附件是合格 zip（GitHub 自动生成的源码包不在 assets[] 里）。
  // 这里把它换成超限包，专门验证大小过滤。
  releases[0].assets = [
    asset({ id: 1, name: 'source.tar.gz', size: 100 }),
    asset({ id: 2, name: 'huge.zip', size: MAX_TOTAL_BYTES + 1 }),
  ];
  assert.deepEqual(pickCandidates(releases), { auto: null, candidates: [] });
});

test('pickCandidates：16MiB 边界（含等于）保留，超出 1 字节过滤；扩展名大小写不敏感', () => {
  const atLimit = release({ id: 1, assets: [asset({ id: 1, name: 'OK.ZIP', size: MAX_TOTAL_BYTES })] });
  const picked = pickCandidates([atLimit]);
  assert.equal(picked.auto.assetId, 1);

  const overLimit = release({ id: 2, assets: [asset({ id: 2, name: 'big.zip', size: MAX_TOTAL_BYTES + 1 })] });
  assert.deepEqual(pickCandidates([overLimit]), { auto: null, candidates: [] });
});

test('pickCandidates：没有任何正式版时，最新预发布作为锚点', () => {
  const releases = [
    release({
      id: 2, tag_name: 'v0.2.0-rc2', prerelease: true, published_at: '2026-12-25T00:00:00Z',
      assets: [asset({ id: 2002, name: 'rc2.zip' })],
    }),
    release({
      id: 1, tag_name: 'v0.1.0-rc1', prerelease: true, published_at: '2026-12-20T00:00:00Z',
      assets: [asset({ id: 1001, name: 'rc1.zip' })],
    }),
  ];
  const picked = pickCandidates(releases);
  assert.equal(picked.auto.assetId, 2002);
  assert.equal(picked.auto.prerelease, true);
});

test('pickCandidates：候选最多 20 条（回扫 21 个 Release 截断，且取最新的）', () => {
  const releases = [release({ id: 100, tag_name: 'v100', published_at: '2026-12-26T00:00:00Z', assets: [] })];
  for (let i = 1; i <= 21; i += 1) {
    releases.push(release({
      id: i,
      tag_name: `v${i}`,
      // i 越大发布越新：i=21 是最早回扫到的最新 Release。
      published_at: new Date(Date.parse('2026-12-01T00:00:00Z') + i * 86400000).toISOString(),
      assets: [asset({ id: i, name: `m-${i}.zip` })],
    }));
  }
  const picked = pickCandidates(releases);
  assert.equal(picked.auto, null);
  assert.equal(picked.candidates.length, 20);
  assert.equal(picked.candidates[0].releaseId, 21); // 最新的旧 Release
  assert.equal(picked.candidates[19].releaseId, 2); // 第 20 条
});

test('pickCandidates：候选对象字段形状与 §4.6 一致，缺 digest 归一为空串', () => {
  const picked = pickCandidates([
    release({
      id: 7, tag_name: 'v7', prerelease: false, published_at: '2026-12-20T00:00:00Z',
      assets: [asset({ id: 77, digest: null })],
    }),
  ]);
  assert.deepEqual(Object.keys(picked.auto).sort(), [
    'assetId', 'assetName', 'digest', 'prerelease', 'publishedAt', 'releaseId', 'size', 'tag',
  ].sort());
  assert.equal(picked.auto.digest, '');
  assert.equal(picked.auto.releaseId, 7);
  assert.equal(picked.auto.tag, 'v7');
  assert.equal(picked.auto.publishedAt, '2026-12-20T00:00:00Z');
});

// ── inspectZip ─────────────────────────────────────────────────────────────

test('inspectZip：合法包（customize.sh）→ ok，字段解析、versionCode 转数字', () => {
  const buf = validZip({ name: 'My Mod', version: '2.0', versionCode: '20', author: 'a,b' });
  const r = inspectZip(buf);
  assert.equal(r.ok, true);
  assert.equal(r.installer, 'customize.sh');
  assert.deepEqual(r.module, {
    id: 'my.module',
    name: 'My Mod',
    version: '2.0',
    versionCode: 20,
    author: 'a,b',
    description: 'a test module',
    updateJson: 'https://example.com/update.json',
  });
});

test('inspectZip：三种安装器条目都被接受（与 Worker 同表，精确匹配）', () => {
  for (const installer of INSTALLER_ENTRY_NAMES) {
    const buf = zipWith([
      { name: 'module.prop', data: modulePropText() },
      { name: installer, data: 'echo hi' },
    ]);
    const r = inspectZip(buf);
    assert.equal(r.ok, true, `${installer} 应被接受：${r.message || ''}`);
    assert.equal(r.installer, installer);
  }
});

test('inspectZip：缺 module.prop → missing_module_prop', () => {
  const buf = zipWith([{ name: 'customize.sh', data: 'x' }]);
  const r = inspectZip(buf);
  assert.equal(r.ok, false);
  assert.equal(r.code, 'missing_module_prop');
});

test('inspectZip：缺安装器 → install_script_missing（与 Worker 同 code）', () => {
  const buf = zipWith([{ name: 'module.prop', data: modulePropText() }]);
  const r = inspectZip(buf);
  assert.equal(r.ok, false);
  assert.equal(r.code, 'install_script_missing');
  assert.match(r.message, /customize\.sh/);
});

test('inspectZip：非法/缺失 versionCode → missing_version_code', () => {
  // parseModuleProp 会 trim 字段值，所以带前后空白的合法数字不算非法。
  for (const bad of ['', '01', '-1', '1.2', '1e3', 'abc']) {
    const buf = validZip({ versionCode: bad });
    const r = inspectZip(buf);
    assert.equal(r.ok, false, `versionCode=${JSON.stringify(bad)} 应被拒`);
    assert.equal(r.code, 'missing_version_code', `versionCode=${JSON.stringify(bad)}`);
  }
});

test('inspectZip：合法 versionCode 边界 0 与 12 位数字通过', () => {
  for (const vc of ['0', '999999999999']) {
    const r = inspectZip(validZip({ versionCode: vc }));
    assert.equal(r.ok, true, vc);
    assert.equal(r.module.versionCode, Number(vc));
  }
});

test('inspectZip：缺 id → missing_module_id', () => {
  const buf = validZip({ id: '   ' });
  const r = inspectZip(buf);
  assert.equal(r.ok, false);
  assert.equal(r.code, 'missing_module_id');
});

test('inspectZip：module.prop 超过 64KiB → module_prop_too_large', () => {
  const big = validZip({ description: 'x'.repeat(70_000) });
  const r = inspectZip(big);
  assert.equal(r.ok, false);
  assert.equal(r.code, 'module_prop_too_large');
});

test('inspectZip：坏 zip → bad_zip（不抛异常）', () => {
  const r = inspectZip(Buffer.from('this is not a zip at all'));
  assert.equal(r.ok, false);
  assert.equal(r.code, 'bad_zip');
});

test('inspectZip：字段按 §4.6 上限按码点截断且不报错', () => {
  const buf = validZip({
    id: 'i'.repeat(100),
    name: 'n'.repeat(300),
    version: 'v'.repeat(300),
    author: 'a'.repeat(300),
    description: 'd'.repeat(5000),
    updateJson: 'u'.repeat(600),
  });
  const r = inspectZip(buf);
  assert.equal(r.ok, true);
  assert.equal(Array.from(r.module.id).length, FIELD_LIMITS.id);
  assert.equal(Array.from(r.module.name).length, FIELD_LIMITS.name);
  assert.equal(Array.from(r.module.version).length, FIELD_LIMITS.version);
  assert.equal(Array.from(r.module.author).length, FIELD_LIMITS.author);
  assert.equal(Array.from(r.module.description).length, FIELD_LIMITS.description);
  assert.equal(Array.from(r.module.updateJson).length, FIELD_LIMITS.updateJson);

  // 多字节字符按码点切，不产生半个代理对。
  const emoji = inspectZip(validZip({ id: '😀'.repeat(100) }));
  assert.equal(Array.from(emoji.module.id).length, FIELD_LIMITS.id);
  assert.equal(emoji.module.id, '😀'.repeat(FIELD_LIMITS.id));
});

// ── statusObject ────────────────────────────────────────────────────────────

test('statusObject：默认字段与 §4.6 完全一致', () => {
  const obj = statusObject(TICKET, 'queued', {}, FIXED_NOW);
  assert.deepEqual(obj, {
    v: 1,
    ticket: TICKET,
    state: 'queued',
    repo: '',
    at: FIXED_NOW,
    candidates: [],
    chosen: null,
    module: null,
    sha256: '',
    size: 0,
    message: '',
    code: '',
    result: null,
  });
});

test('statusObject：extra 合并；身份字段不允许被覆盖', () => {
  const obj = statusObject(TICKET, 'ready', {
    repo: 'https://github.com/o/r',
    sha256: 'a'.repeat(64),
    size: 123,
    module: { id: 'x' },
    // 试图篡改身份字段：
    ticket: 'deadbeef',
    state: 'done',
    v: 99,
    at: 1,
  }, FIXED_NOW);
  assert.equal(obj.ticket, TICKET);
  assert.equal(obj.state, 'ready');
  assert.equal(obj.v, 1);
  assert.equal(obj.at, FIXED_NOW);
  assert.equal(obj.repo, 'https://github.com/o/r');
  assert.equal(obj.sha256, 'a'.repeat(64));
  assert.deepEqual(obj.module, { id: 'x' });
});

test('statusObject：非法 ticket / 未知状态抛错（编程错误，不写脏文件）', () => {
  assert.throws(() => statusObject('not-hex', 'queued'), /ticket/);
  assert.throws(() => statusObject(TICKET, 'nonsense'), /状态/);
});

test('statusObject：JSON 严格转义（引号/换行/尖括号/Unicode 往返一致）', () => {
  const nasty = '他说 "hi"\n第二行\t<>&😀';
  const obj = statusObject(TICKET, 'error', { message: nasty, code: 'x' }, FIXED_NOW);
  const text = JSON.stringify(obj);
  const parsed = JSON.parse(text);
  assert.equal(parsed.message, nasty);
  assert.ok(text.includes('"hi"') === false || text.includes('\\"hi\\"'));
  assert.ok(text.includes('\\n'));
  assert.ok(!text.includes('\n第二行')); // 字符串内的换行被转义，不是裸换行
});

// ── sha256Hex ─────────────────────────────────────────────────────────────

test('sha256Hex：标准向量', () => {
  assert.equal(sha256Hex(Buffer.alloc(0)), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(sha256Hex(Buffer.from('abc')), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

// ── writeStatus（mock git） ─────────────────────────────────────────────────

function makeFakeGit() {
  const calls = [];
  const statusInputs = [];
  const runGit = (args, options = {}) => {
    calls.push({ args: [...args], options });
    // commit-tree 前带 `-c user.name=...` 两个全局参数，按子命令识别。
    const sub = args.find((a) => ['hash-object', 'read-tree', 'update-index', 'write-tree', 'commit-tree', 'push', 'remote'].includes(a));
    if (sub === 'remote' && args[1] === 'get-url') return 'https://github.com/SukiSU-Community/modules-repo.git';
    if (sub === 'hash-object') {
      statusInputs.push(options.input ? Buffer.from(options.input).toString('utf8') : '');
      return 'blobsha0001';
    }
    if (sub === 'read-tree') return '';
    if (sub === 'update-index') return '';
    if (sub === 'write-tree') return 'treesha0002';
    if (sub === 'commit-tree') return 'commitsha0003';
    if (sub === 'push') return '';
    throw new Error(`未预期的 git 调用：${args.join(' ')}`);
  };
  return {
    runGit,
    calls,
    statusInputs,
    lastStatus: () => JSON.parse(statusInputs[statusInputs.length - 1]),
  };
}

test('writeStatus：plumbing 调用序列、临时 index 环境、commit 消息与 force push refspec', async () => {
  const git = makeFakeGit();
  const obj = statusObject(TICKET, 'resolving', { repo: 'https://github.com/o/r' }, FIXED_NOW);
  const result = await writeStatus(TICKET, obj, { runGit: git.runGit, cwd: 'C:\\repo' });

  assert.equal(result.branch, `import-${TICKET}`);
  assert.equal(result.commit, 'commitsha0003');
  assert.equal(result.blob, 'blobsha0001');

  const args = git.calls.map((c) => c.args);
  assert.deepEqual(args[0], ['hash-object', '-w', '--stdin']);
  // hash-object 收到的是完整 status.json。
  assert.deepEqual(JSON.parse(git.statusInputs[0]), obj);

  const readTree = git.calls.find((c) => c.args[0] === 'read-tree');
  assert.deepEqual(readTree.args, ['read-tree', '--empty']);
  assert.ok(readTree.options.env.GIT_INDEX_FILE);

  const updateIndex = git.calls.find((c) => c.args[0] === 'update-index');
  assert.deepEqual(updateIndex.args, ['update-index', '--add', '--cacheinfo', '100644,blobsha0001,status.json']);
  assert.equal(updateIndex.options.env.GIT_INDEX_FILE, readTree.options.env.GIT_INDEX_FILE);

  assert.deepEqual(git.calls.find((c) => c.args[0] === 'write-tree').args, ['write-tree']);

  const commitTree = git.calls.find((c) => c.args.includes('commit-tree'));
  assert.ok(commitTree.args.includes('treesha0002'));
  assert.ok(commitTree.args.includes('-m'));
  assert.ok(commitTree.args.includes(`import: ${TICKET} resolving`));
  assert.ok(commitTree.args.includes('user.name=TsukiSU Repo Import'));

  const push = git.calls.find((c) => c.args[0] === 'push');
  assert.deepEqual(push.args, ['push', '--force', 'origin', `commitsha0003:refs/heads/import-${TICKET}`]);
});

test('writeStatus：非法 ticket 或 obj.ticket 不一致时不调用 git', async () => {
  const git = makeFakeGit();
  await assert.rejects(() => writeStatus('bad', statusObject(TICKET, 'queued', {}, FIXED_NOW), { runGit: git.runGit }), /ticket/);
  const obj = statusObject(TICKET, 'queued', {}, FIXED_NOW);
  await assert.rejects(() => writeStatus(TICKET, { ...obj, ticket: '0'.repeat(32) }, { runGit: git.runGit }), /一致/);
  assert.equal(git.calls.length, 0);
});

// ── downloadAsset（本地 http server，真实 fetch + 流式计数） ────────────────

function startHttpServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port }));
  });
}

test('downloadAsset：跟随 302、带 octet-stream 与 Authorization、返回字节', async () => {
  const payload = Buffer.from('hello-module-zip');
  const seen = { headers: null, path: null };
  const { server, port } = await startHttpServer((req, res) => {
    seen.path = req.url;
    seen.headers = req.headers;
    if (req.url === '/repos/o/r/releases/assets/42') {
      res.writeHead(302, { location: `http://127.0.0.1:${port}/signed-file` });
      res.end();
      return;
    }
    res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': String(payload.length) });
    res.end(payload);
  });
  try {
    const buf = await downloadAsset('o/r', { id: 42 }, 'tok-123', {
      apiBase: `http://127.0.0.1:${port}`,
      maxBytes: 1024 * 1024,
    });
    assert.ok(buf.equals(payload));
    assert.equal(seen.path, '/signed-file');
    assert.match(seen.headers.accept, /application\/octet-stream/);
    assert.equal(seen.headers.authorization, 'Bearer tok-123');
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test('downloadAsset：content-length 超限时立即中止（不下载完）', async () => {
  const { server, port } = await startHttpServer((req, res) => {
    res.writeHead(200, { 'content-length': String(200_000) });
    res.end(Buffer.alloc(200_000, 7));
  });
  try {
    await assert.rejects(
      () => downloadAsset('o/r', { id: 1 }, '', { apiBase: `http://127.0.0.1:${port}`, maxBytes: 10_000 }),
      /上限/,
    );
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test('downloadAsset：无 content-length 时流式计数超限也中止', async () => {
  const { server, port } = await startHttpServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/octet-stream' }); // chunked，无长度
    let n = 0;
    const timer = setInterval(() => {
      n += 1;
      if (!res.write(Buffer.alloc(20_000, n % 256))) {
        res.once('drain', () => {});
      }
      if (n >= 20) {
        clearInterval(timer);
        res.end();
      }
    }, 5);
    req.on('close', () => clearInterval(timer));
  });
  try {
    await assert.rejects(
      () => downloadAsset('o/r', { id: 1 }, '', { apiBase: `http://127.0.0.1:${port}`, maxBytes: 10_000 }),
      /上限/,
    );
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test('downloadAsset：非 2xx 抛错；缺 asset id 抛错', async () => {
  const { server, port } = await startHttpServer((req, res) => {
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ message: 'Not Found' }));
  });
  try {
    await assert.rejects(
      () => downloadAsset('o/r', { id: 9 }, '', { apiBase: `http://127.0.0.1:${port}` }),
      /HTTP 404/,
    );
  } finally {
    await new Promise((r) => server.close(r));
  }
  await assert.rejects(() => downloadAsset('o/r', {}), /asset id/);
});

// ── notifyWorker ────────────────────────────────────────────────────────────

function workerFetch(handler) {
  const requests = [];
  const fetchImpl = async (url, init) => {
    requests.push({ url, init, body: init && init.body ? JSON.parse(init.body) : null });
    return handler(url, init, requests);
  };
  return { fetchImpl, requests };
}

test('notifyWorker：成功返回 Worker 的 ok/pr，带密钥头与正确 body', async () => {
  const h = workerFetch(() => jsonResponse({ ok: true, pr: 'https://github.com/o/r/pull/3' }));
  const r = await notifyWorker(TICKET, true, 8888, '', {
    fetchImpl: h.fetchImpl, workerBase: 'https://w.example/', hookKey: 'k', sleep: async () => {},
  });
  assert.equal(r.ok, true);
  assert.equal(r.json.pr, 'https://github.com/o/r/pull/3');
  assert.equal(h.requests.length, 1);
  assert.equal(h.requests[0].url, 'https://w.example/repo-import/complete');
  assert.equal(h.requests[0].init.headers['x-repo-import-key'], 'k');
  // 新字段 uploadedAssetId 为主；过渡期镜像旧 assetId，兼容未升级的 Worker。
  assert.deepEqual(h.requests[0].body, {
    ticket: TICKET, ok: true, uploadedAssetId: 8888, assetId: 8888,
  });
});

test('notifyWorker：ok:false 也带 uploadedAssetId（失败清理 id 以新字段为主）', async () => {
  const h = workerFetch(() => jsonResponse({ ok: false, error: 'PR 失败' }));
  await notifyWorker(TICKET, false, 4242, 'PR 失败', {
    fetchImpl: h.fetchImpl, workerBase: 'https://w.example', hookKey: 'k', sleep: async () => {},
  });
  assert.deepEqual(h.requests[0].body, {
    ticket: TICKET, ok: false, uploadedAssetId: 4242, assetId: 4242, error: 'PR 失败',
  });
});

test('notifyWorker：HTTP 200 + ok:false 是业务失败，不重试', async () => {
  const h = workerFetch(() => jsonResponse({ ok: false, error: 'PR 冲突' }));
  const r = await notifyWorker(TICKET, true, 1, '', {
    fetchImpl: h.fetchImpl, workerBase: 'https://w.example', hookKey: 'k', sleep: async () => {},
  });
  assert.equal(r.ok, false);
  assert.equal(r.json.error, 'PR 冲突');
  assert.equal(h.requests.length, 1);
});

test('notifyWorker：500 重试 2 次（共 3 次）后失败', async () => {
  let calls = 0;
  const h = workerFetch(() => {
    calls += 1;
    return calls < 3 ? jsonResponse({ error: 'boom' }, 500) : jsonResponse({ ok: true, pr: 'p' });
  });
  const r = await notifyWorker(TICKET, false, 0, 'e', {
    fetchImpl: h.fetchImpl, workerBase: 'https://w.example', hookKey: 'k', sleep: async () => {},
  });
  assert.equal(r.ok, true);
  assert.equal(calls, 3);
  assert.equal(h.requests[0].body.error, 'e');
});

test('notifyWorker：410（plan 过期）确定性失败，只请求 1 次', async () => {
  let calls = 0;
  const h = workerFetch(() => {
    calls += 1;
    return jsonResponse({ ok: false, error: 'plan_expired' }, 410);
  });
  const r = await notifyWorker(TICKET, false, 0, 'x', {
    fetchImpl: h.fetchImpl, workerBase: 'https://w.example', hookKey: 'k', sleep: async () => {},
  });
  assert.equal(r.ok, false);
  assert.equal(r.status, 410);
  assert.equal(calls, 1);
});

test('notifyWorker：未配置密钥直接失败且不发请求；网络异常重试后返回错误', async () => {
  const h = workerFetch(() => { throw new Error('should not call'); });
  const noKey = await notifyWorker(TICKET, false, 0, '', { fetchImpl: h.fetchImpl, workerBase: 'x' });
  assert.equal(noKey.ok, false);
  assert.match(noKey.error, /REPO_IMPORT_HOOK_KEY/);
  assert.equal(h.requests.length, 0);

  let calls = 0;
  const net = workerFetch(() => { calls += 1; throw new TypeError('fetch failed'); });
  const r = await notifyWorker(TICKET, false, 0, 'x', {
    fetchImpl: net.fetchImpl, workerBase: 'https://w.example', hookKey: 'k', sleep: async () => {},
  });
  assert.equal(r.ok, false);
  assert.match(r.error, /fetch failed/);
  assert.equal(calls, 3);
});

// ── uploadAsset ─────────────────────────────────────────────────────────────

test('uploadAsset：HEAD 预检后 POST，201 返回 asset id，Content-Type 正确', async () => {
  const requests = [];
  const fetchImpl = async (url, init) => {
    requests.push({ url, method: init.method, headers: init.headers, body: init.body });
    if (init.method === 'HEAD') return new Response(null, { status: 204 });
    return jsonResponse({ id: 5555 }, 201);
  };
  const r = await uploadAsset({
    owner: 'o', repo: 'r', releaseId: 77, assetName: 'abc.zip', buffer: Buffer.from('zip'),
    token: 't', fetchImpl,
  });
  assert.equal(r.assetId, 5555);
  assert.equal(r.reused, false);
  assert.equal(requests[0].method, 'HEAD');
  assert.match(requests[0].url, /\/releases\/77$/);
  assert.equal(requests[1].method, 'POST');
  assert.match(requests[1].url, /uploads\.github\.com\/repos\/o\/r\/releases\/77\/assets\?name=abc\.zip/);
  assert.equal(requests[1].headers['content-type'], 'application/zip');
  assert.equal(requests[1].headers['content-length'], '3');
});

test('uploadAsset：422 already_exists 视为幂等成功并回查 asset id', async () => {
  const requests = [];
  const fetchImpl = async (url, init) => {
    requests.push({ url, method: init.method });
    if (init.method === 'HEAD') return new Response(null, { status: 204 });
    if (init.method === 'POST') {
      return jsonResponse({ message: 'Validation Failed', errors: [{ message: 'already_exists' }] }, 422);
    }
    return jsonResponse({ assets: [{ id: 777, name: 'abc.zip' }] });
  };
  const r = await uploadAsset({
    owner: 'o', repo: 'r', releaseId: 77, assetName: 'abc.zip', buffer: Buffer.from('z'),
    token: 't', fetchImpl,
  });
  assert.equal(r.reused, true);
  assert.equal(r.assetId, 777);
  assert.equal(requests.filter((x) => x.method === 'GET').length, 1);
});

test('uploadAsset：HEAD 404 直接抛错，不 POST', async () => {
  let posted = false;
  const fetchImpl = async (url, init) => {
    if (init.method === 'HEAD') return new Response(null, { status: 404 });
    posted = true;
    return jsonResponse({}, 201);
  };
  await assert.rejects(
    () => uploadAsset({ owner: 'o', repo: 'r', releaseId: 1, assetName: 'a.zip', buffer: Buffer.from('z'), fetchImpl }),
    /不存在/,
  );
  assert.equal(posted, false);
});

test('uploadAsset：兼容计划 §5.2 的位置参数签名 (releaseId, assetName, buffer, opts)', async () => {
  const requests = [];
  const fetchImpl = async (url, init) => {
    requests.push({ url, method: init.method });
    if (init.method === 'HEAD') return new Response(null, { status: 204 });
    return jsonResponse({ id: 9001 }, 201);
  };
  const r = await uploadAsset(77, 'abc.zip', Buffer.from('zip'), {
    owner: 'o', repo: 'r', token: 't', fetchImpl,
  });
  assert.equal(r.assetId, 9001);
  assert.ok(requests.some((x) => x.method === 'POST' && x.url.includes('/releases/77/assets?name=abc.zip')));
});

// ── parsePayload / parseOwnerRepo ──────────────────────────────────────────

test('parsePayload：合法/非法形状', () => {
  const ok = parsePayload(JSON.stringify({ ticket: TICKET, mode: 'resolve', repo: 'o/r' }));
  assert.equal(ok.ok, true);
  assert.equal(ok.payload.mode, 'resolve');
  assert.equal(parsePayload('{bad').ok, false);
  assert.equal(parsePayload(JSON.stringify({ ticket: 'x', mode: 'resolve' })).ok, false);
  assert.equal(parsePayload(JSON.stringify({ ticket: TICKET, mode: 'nope' })).ok, false);
});

test('parseOwnerRepo：完整 URL 与 owner/repo 简写等价，非法地址拒绝', () => {
  assert.deepEqual(
    (({ owner, repo, url }) => ({ owner, repo, url }))(parseOwnerRepo('https://github.com/o/r.git')),
    { owner: 'o', repo: 'r', url: 'https://github.com/o/r' },
  );
  assert.equal(parseOwnerRepo('o/r').ok, true);
  assert.equal(parseOwnerRepo('not-a-repo').ok, false);
  assert.equal(parseOwnerRepo('https://gitlab.com/o/r').ok, false);
});

// ── 主流程 runRepoImport（mock fetch + mock git） ──────────────────────────

function createHarness({ releases = [], releaseById = {}, assetBytes = new Map(), upload = { status: 201, json: { id: 8888 } }, worker = {} } = {}) {
  const requests = [];
  const fetchImpl = async (url, init = {}) => {
    const u = String(url);
    const headers = new Headers(init.headers || {});
    requests.push({ url: u, method: init.method || 'GET', headers, body: init.body });

    if (u.includes('/repo-import/complete')) {
      if (worker.handler) return worker.handler(u, init);
      return jsonResponse(worker.json ?? { ok: true, pr: 'https://github.com/SukiSU-Community/modules-repo/pull/1' }, worker.status ?? 200);
    }
    if (u.includes('uploads.github.com')) {
      return jsonResponse(upload.json, upload.status);
    }
    const assetMatch = /\/releases\/assets\/(\d+)/.exec(u);
    if (assetMatch) {
      const buf = assetBytes.get(Number(assetMatch[1]));
      if (!buf) return new Response('not found', { status: 404 });
      return new Response(buf, {
        status: 200,
        headers: { 'content-type': 'application/octet-stream', 'content-length': String(buf.length) },
      });
    }
    const relMatch = /\/releases\/(\d+)$/.exec(u);
    if (relMatch) {
      const id = Number(relMatch[1]);
      const rel = releaseById[id] || { id, tag_name: 'assets-v1', assets: [] };
      return jsonResponse(rel);
    }
    if (u.includes('/releases?')) return jsonResponse(releases);
    return new Response(`unhandled route: ${u}`, { status: 500 });
  };
  return { fetchImpl, requests };
}

function makeEnv(patch = {}) {
  return {
    GITHUB_REPOSITORY: 'SukiSU-Community/modules-repo',
    GITHUB_TOKEN: 'ghs_test',
    REPO_IMPORT_HOOK_KEY: 'hook-secret',
    WORKER_BASE: 'https://worker.example',
    PAYLOAD_JSON: JSON.stringify({ v: 1, ticket: TICKET, mode: 'resolve', repo: 'owner/repo' }),
    ...patch,
  };
}

async function runMain(env, harness, extra = {}) {
  const git = makeFakeGit();
  const code = await runRepoImport({
    env,
    argv: extra.argv || [],
    fetchImpl: harness.fetchImpl,
    runGit: git.runGit,
    sleep: async () => {},
    now: () => FIXED_NOW,
    ...extra.options,
  });
  return { code, git, requests: harness.requests, last: git.lastStatus() };
}

test('主流程 resolve 自动选中：下载→校验→ready，不回调 Worker', async () => {
  const zip = validZip();
  const sha = sha256Hex(zip);
  const rel = release({ id: 10, tag_name: 'v1.0.0', assets: [asset({ id: 1001, size: zip.length, digest: `sha256:${sha}` })] });
  const harness = createHarness({ releases: [rel], assetBytes: new Map([[1001, zip]]) });
  const { code, last, requests } = await runMain(makeEnv(), harness);

  assert.equal(code, 0);
  assert.equal(last.state, 'ready');
  assert.equal(last.repo, 'https://github.com/owner/repo');
  assert.equal(last.module.id, 'my.module');
  assert.equal(last.module.versionCode, 12);
  assert.equal(last.sha256, sha);
  assert.equal(last.size, zip.length);
  assert.deepEqual(last.chosen, { releaseId: 10, assetId: 1001, tag: 'v1.0.0', assetName: 'my-module-1.0.0.zip' });
  assert.equal(requests.some((r) => r.url.includes('/repo-import/complete')), false);
  // 先写过 resolving，再写 ready（git 两次 hash-object）。
  assert.equal(last.state, 'ready');
});

test('主流程 resolve 多候选：写 choose，不下载资产', async () => {
  const rel = release({
    id: 10,
    assets: [asset({ id: 1002, name: 'b.zip' }), asset({ id: 1001, name: 'a.zip' })],
  });
  const harness = createHarness({ releases: [rel] });
  const { last, requests } = await runMain(makeEnv(), harness);
  assert.equal(last.state, 'choose');
  assert.deepEqual(last.candidates.map((c) => c.assetName), ['a.zip', 'b.zip']);
  assert.equal(requests.some((r) => r.url.includes('/releases/assets/')), false);
});

test('主流程 resolve 无 zip：error/no_zip_asset，exit 0', async () => {
  const rel = release({ id: 10, assets: [asset({ id: 1, name: 'src.tar.gz' })] });
  const harness = createHarness({ releases: [rel] });
  const { code, last } = await runMain(makeEnv(), harness);
  assert.equal(code, 0);
  assert.equal(last.state, 'error');
  assert.equal(last.code, 'no_zip_asset');
  assert.match(last.message, /Release/);
});

test('主流程 resolve chosen 复核失败（asset 不属于该 release）→ error', async () => {
  const rel = release({ id: 10, assets: [asset({ id: 1001 })] });
  const harness = createHarness({ releaseById: { 10: rel } });
  const env = makeEnv({
    PAYLOAD_JSON: JSON.stringify({
      v: 1, ticket: TICKET, mode: 'resolve', repo: 'owner/repo',
      chosen: { releaseId: 10, assetId: 9999, tag: 'v1.0.0', assetName: 'x.zip' },
    }),
  });
  const { last, requests } = await runMain(env, harness);
  assert.equal(last.state, 'error');
  assert.equal(last.code, 'chosen_verify_failed');
  assert.equal(requests.some((r) => r.url.includes('/releases/assets/')), false);
});

test('主流程 resolve 下载到缺安装器的包 → error/install_script_missing', async () => {
  const zip = zipWith([{ name: 'module.prop', data: modulePropText() }]);
  const rel = release({ id: 10, assets: [asset({ id: 1001, size: zip.length })] });
  const harness = createHarness({ releases: [rel], assetBytes: new Map([[1001, zip]]) });
  const { last } = await runMain(makeEnv(), harness);
  assert.equal(last.state, 'error');
  assert.equal(last.code, 'install_script_missing');
  assert.equal(last.sha256, sha256Hex(zip));
});

test('主流程 archive 成功：校验→上传→Worker ok→done+PR', async () => {
  const zip = validZip();
  const sha = sha256Hex(zip);
  const harness = createHarness({
    assetBytes: new Map([[1001, zip]]),
    upload: { status: 201, json: { id: 8888 } },
    worker: { json: { ok: true, pr: 'https://github.com/SukiSU-Community/modules-repo/pull/9' } },
  });
  const env = makeEnv({
    PAYLOAD_JSON: JSON.stringify({
      v: 1, ticket: TICKET, mode: 'archive', repo: 'owner/repo',
      releaseId: 77, releaseTag: 'assets-v1', assetName: `${sha}.zip`,
      sha256: sha, size: zip.length, upstreamAssetId: 1001,
    }),
  });
  const { last, requests } = await runMain(env, harness);

  assert.equal(last.state, 'done');
  assert.deepEqual(last.result, { pr: 'https://github.com/SukiSU-Community/modules-repo/pull/9' });

  const uploadReq = requests.find((r) => r.url.includes('uploads.github.com'));
  assert.ok(uploadReq);
  assert.equal(uploadReq.method, 'POST');
  assert.equal(uploadReq.headers.get('content-type'), 'application/zip');
  assert.ok(uploadReq.body.equals(zip));

  const notifyReq = requests.find((r) => r.url.includes('/repo-import/complete'));
  assert.equal(notifyReq.method, 'POST');
  assert.deepEqual(JSON.parse(notifyReq.body), {
    ticket: TICKET, ok: true, uploadedAssetId: 8888, assetId: 8888,
  });
});

test('主流程 archive 兼容旧 Worker dispatch：upstreamAssetId 缺省时回退读 assetId', async () => {
  const zip = validZip();
  const sha = sha256Hex(zip);
  const harness = createHarness({
    assetBytes: new Map([[1001, zip]]),
    upload: { status: 201, json: { id: 8888 } },
    worker: { json: { ok: true, pr: 'https://github.com/SukiSU-Community/modules-repo/pull/9' } },
  });
  // 旧版 Worker 派发的 client_payload 只有双义字段 assetId（指上游资产 id）。
  const env = makeEnv({
    PAYLOAD_JSON: JSON.stringify({
      v: 1, ticket: TICKET, mode: 'archive', repo: 'owner/repo',
      releaseId: 77, releaseTag: 'assets-v1', assetName: `${sha}.zip`,
      sha256: sha, size: zip.length, assetId: 1001,
    }),
  });
  const { last, requests } = await runMain(env, harness);
  assert.equal(last.state, 'done');
  // 必须仍能按旧 assetId 定位并下载上游资产（/releases/assets/1001）。
  assert.ok(
    requests.some((r) => /\/releases\/assets\/1001$/.test(r.url)),
    '旧 assetId 回退读取后应下载上游资产 1001',
  );
});

test('主流程 archive 成功但 done 状态 push 持续失败：不反发 false 回调，兜底补写 done', async () => {
  const zip = validZip();
  const sha = sha256Hex(zip);
  const harness = createHarness({
    assetBytes: new Map([[1001, zip]]),
    upload: { status: 201, json: { id: 8888 } },
    worker: { json: { ok: true, pr: 'https://github.com/SukiSU-Community/modules-repo/pull/9' } },
  });
  const env = makeEnv({
    PAYLOAD_JSON: JSON.stringify({
      v: 1, ticket: TICKET, mode: 'archive', repo: 'owner/repo',
      releaseId: 77, releaseTag: 'assets-v1', assetName: `${sha}.zip`,
      sha256: sha, size: zip.length, upstreamAssetId: 1001,
    }),
  });
  const baseGit = makeFakeGit();
  let pushes = 0;
  const failLaterPushes = (args, opts) => {
    if (args[0] === 'push') {
      pushes += 1;
      if (pushes >= 2) throw new Error('transient push failure');
    }
    return baseGit.runGit(args, opts);
  };
  const code1 = await runRepoImport({
    env, argv: [], fetchImpl: harness.fetchImpl, runGit: failLaterPushes,
    sleep: async () => {}, now: () => FIXED_NOW,
  });
  assert.notEqual(code1, 0, 'done 写失败应非零退出以触发失败兜底');
  const completeCalls1 = harness.requests.filter((r) => r.url.includes('/repo-import/complete'));
  assert.equal(completeCalls1.length, 1, 'Worker 已 ok:true 后不能再发 ok:false');
  assert.equal(JSON.parse(completeCalls1[0].body).ok, true);

  const fallbackGit = makeFakeGit();
  const code2 = await runRepoImport({
    env, argv: ['--fail-fallback'], fetchImpl: harness.fetchImpl, runGit: fallbackGit.runGit,
    sleep: async () => {}, now: () => FIXED_NOW,
  });
  assert.equal(code2, 0);
  const last = fallbackGit.lastStatus();
  assert.equal(last.state, 'done');
  assert.deepEqual(last.result, { pr: 'https://github.com/SukiSU-Community/modules-repo/pull/9' });
  assert.equal(harness.requests.filter((r) => r.url.includes('/repo-import/complete')).length, 1);
});

test('主流程 archive 字节变化（size 不符）：不上传，notify false 且 failed/asset_changed', async () => {
  const zip = validZip();
  const sha = sha256Hex(zip);
  const harness = createHarness({ assetBytes: new Map([[1001, zip]]) });
  const env = makeEnv({
    PAYLOAD_JSON: JSON.stringify({
      v: 1, ticket: TICKET, mode: 'archive', repo: 'owner/repo',
      releaseId: 77, releaseTag: 'assets-v1', assetName: `${sha}.zip`,
      sha256: sha, size: zip.length + 1, upstreamAssetId: 1001,
    }),
  });
  const { last, requests } = await runMain(env, harness);
  assert.equal(last.state, 'failed');
  assert.equal(last.code, 'asset_changed');
  assert.equal(last.message, '仓库里的包在提交期间发生了变化');
  assert.equal(requests.some((r) => r.url.includes('uploads.github.com')), false);
  const notifyReq = requests.find((r) => r.url.includes('/repo-import/complete'));
  assert.deepEqual(JSON.parse(notifyReq.body), {
    ticket: TICKET, ok: false, uploadedAssetId: 0, assetId: 0,
    error: '仓库里的包在提交期间发生了变化',
  });
});

test('主流程 archive Worker 业务拒绝（ok:false）→ failed/worker_rejected', async () => {
  const zip = validZip();
  const sha = sha256Hex(zip);
  const harness = createHarness({
    assetBytes: new Map([[1001, zip]]),
    worker: { json: { ok: false, error: 'PR 合并冲突，请 rebase' } },
  });
  const env = makeEnv({
    PAYLOAD_JSON: JSON.stringify({
      v: 1, ticket: TICKET, mode: 'archive', repo: 'owner/repo',
      releaseId: 77, releaseTag: 'assets-v1', assetName: `${sha}.zip`,
      sha256: sha, size: zip.length, upstreamAssetId: 1001,
    }),
  });
  const { last, requests } = await runMain(env, harness);
  assert.equal(last.state, 'failed');
  assert.equal(last.code, 'worker_rejected');
  assert.match(last.message, /合并冲突/);
  // 开 PR 被拒时，Worker 靠同一回调里的 uploadedAssetId 清理已上传资产（旧字段镜像一并带上）。
  const notifyReq = requests.find((r) => r.url.includes('/repo-import/complete'));
  const body = JSON.parse(notifyReq.body);
  assert.equal(body.ok, true, '传输层表示归档上传成功；Worker 业务结果在响应里');
  assert.equal(body.uploadedAssetId, 8888);
  assert.equal(body.assetId, 8888);
});

test('主流程 archive 回调网络失败（重试耗尽）→ failed/notify_failed', async () => {
  const zip = validZip();
  const sha = sha256Hex(zip);
  const harness = createHarness({
    assetBytes: new Map([[1001, zip]]),
    worker: { handler: () => { throw new TypeError('network down'); } },
  });
  const env = makeEnv({
    PAYLOAD_JSON: JSON.stringify({
      v: 1, ticket: TICKET, mode: 'archive', repo: 'owner/repo',
      releaseId: 77, releaseTag: 'assets-v1', assetName: `${sha}.zip`,
      sha256: sha, size: zip.length, upstreamAssetId: 1001,
    }),
  });
  const { last } = await runMain(env, harness);
  assert.equal(last.state, 'failed');
  assert.equal(last.code, 'notify_failed');
});

test('主流程 --fail-fallback：notify false + 写 failed/action_failed', async () => {
  const harness = createHarness({ worker: { json: { ok: true } } });
  const env = makeEnv({
    PAYLOAD_JSON: JSON.stringify({ v: 1, ticket: TICKET, mode: 'archive', repo: 'owner/repo' }),
  });
  const { git, requests, last } = await runMain(env, harness, { argv: ['--fail-fallback'] });
  assert.equal(last.state, 'failed');
  assert.equal(last.code, 'action_failed');
  assert.equal(last.message, '处理脚本异常，请稍后重试');
  const body = JSON.parse(requests.find((r) => r.url.includes('/complete')).body);
  assert.equal(body.ok, false);
  assert.equal(body.uploadedAssetId, 0);
  assert.equal(body.assetId, 0, '过渡期保留旧字段镜像');
  assert.equal(body.error, '处理脚本异常，请稍后重试');
  assert.ok(git.calls.some((c) => c.args[0] === 'push'));
});

test('主流程 PAYLOAD_JSON 非法：exit 0 且不碰 git', async () => {
  const harness = createHarness();
  const git = makeFakeGit();
  const code = await runRepoImport({
    env: makeEnv({ PAYLOAD_JSON: '<<not json>>' }),
    argv: [],
    fetchImpl: harness.fetchImpl,
    runGit: git.runGit,
    sleep: async () => {},
  });
  assert.equal(code, 0);
  assert.equal(git.calls.length, 0);
});

// ── workflow 静态契约（§5.1 / §5.3） ───────────────────────────────────────

const WF_IMPORT = path.join(REPO_ROOT, '.github', 'workflows', 'repo-import.yml');
const WF_CLEANUP = path.join(REPO_ROOT, '.github', 'workflows', 'cleanup-repo-import-branches.yml');

function readWorkflow(file) {
  const src = fs.readFileSync(file, 'utf8');
  assert.ok(!src.includes('\t'), `${path.basename(file)} 不能用 Tab 缩进`);
  return src;
}

/** 抽取所有 step 级 `run:`（缩进 ≥8；注意 jobs 下的 job id 也叫 `run:`，只有 2 空格缩进，必须排除）。 */
function extractRunBodies(src) {
  const lines = src.replace(/\r\n/g, '\n').split('\n');
  const bodies = [];
  for (let i = 0; i < lines.length; i += 1) {
    const m = /^( +)run:\s*(.*)$/.exec(lines[i]);
    if (!m || m[1].length < 8) continue;
    const indent = m[1].length;
    const inline = m[2].trim();
    if (inline) {
      bodies.push(inline);
    } else {
      const body = [];
      let j = i + 1;
      while (j < lines.length) {
        const line = lines[j];
        if (line.trim() === '') { body.push(''); j += 1; continue; }
        const lead = line.match(/^(\s*)/)[1].length;
        if (lead <= indent) break;
        body.push(line.slice(indent + 2));
        j += 1;
      }
      bodies.push(body.join('\n'));
      i = j - 1;
    }
  }
  return bodies;
}

test('repo-import.yml：触发器/权限/并发/Node 版本符合 §5.1', () => {
  const src = readWorkflow(WF_IMPORT);
  assert.match(src, /repository_dispatch:/);
  assert.match(src, /types:\s*\[repo-import\]/);
  assert.match(src, /permissions:\s*\n\s*contents:\s*write/);
  assert.match(src, /group:\s*repo-import-\$\{\{\s*github\.event\.client_payload\.ticket\s*\}\}/);
  assert.match(src, /cancel-in-progress:\s*false/);
  assert.match(src, /node-version:\s*'22\.6'/);
  assert.match(src, /timeout-minutes:\s*10/);
});

test('repo-import.yml：PAYLOAD_JSON 只经 env 传入，run 命令不拼 payload；失败兜底调 --fail-fallback', () => {
  const src = readWorkflow(WF_IMPORT);
  assert.equal((src.match(/PAYLOAD_JSON:/g) || []).length, 2, '主步骤与兜底步骤都要注入 PAYLOAD_JSON');
  assert.equal((src.match(/REPO_IMPORT_HOOK_KEY:/g) || []).length, 2, '两处 env 都要有 hook key');
  assert.match(src, /PAYLOAD_JSON:\s*\$\{\{\s*toJSON\(github\.event\.client_payload\)\s*\}\}/);
  assert.match(src, /WORKER_BASE:\s*\$\{\{\s*vars\.MODULE_DATA_WORKER_BASE \|\| 'https:\/\/sukisu-module-api\.pages\.dev'\s*\}\}/);
  assert.match(src, /READ_TOKEN:\s*\$\{\{\s*secrets\.REPO_IMPORT_READ_TOKEN\s*\}\}/);

  const runs = extractRunBodies(src);
  assert.ok(runs.some((b) => b.trim() === 'node scripts/repo-import.mjs'), '主 run 必须是裸命令');
  assert.ok(runs.some((b) => b.includes('node scripts/repo-import.mjs --fail-fallback')), '兜底 run 必须带 --fail-fallback');
  for (const body of runs) {
    assert.ok(!body.includes('${{'), `run 脚本里不允许出现模板插值（防 shell 注入）：${body}`);
  }
  // 兜底 step 必须挂 failure()。
  assert.match(src, /if:\s*failure\(\)/);
});

test('cleanup-repo-import-branches.yml：每日 schedule + 手动触发 + contents:write + 调清理脚本', () => {
  const src = readWorkflow(WF_CLEANUP);
  assert.match(src, /schedule:/);
  const cronMatch = /cron:\s*'([^']+)'/.exec(src);
  assert.ok(cronMatch, '缺少 schedule cron');
  const cron = cronMatch[1].trim().split(/\s+/);
  assert.equal(cron.length, 5);
  assert.equal(cron[2], '*'); // 每月每天都跑（每日）
  assert.equal(cron[3], '*');
  assert.equal(cron[4], '*');
  assert.match(src, /workflow_dispatch:/);
  assert.match(src, /permissions:\s*\n\s*contents:\s*write/);
  assert.match(src, /node scripts\/cleanup-import-branches\.mjs/);
  assert.match(src, /node-version:\s*'22\.6'/);
});

// ── 依赖边界：只允许 node: 内置与 scripts/lib/* ────────────────────────────

test('新脚本只 import node: 内置模块与 ./lib/*（无新 npm 依赖）', () => {
  for (const file of ['scripts/repo-import.mjs', 'scripts/cleanup-import-branches.mjs']) {
    const src = fs.readFileSync(path.join(REPO_ROOT, file), 'utf8');
    const specifiers = [];
    const re = /^\s*import\s+(?:[\s\S]*?\bfrom\s+)?['"]([^'"]+)['"];?/gm;
    let m;
    while ((m = re.exec(src))) specifiers.push(m[1]);
    assert.ok(specifiers.length > 0, `${file} 至少应有 import`);
    for (const spec of specifiers) {
      const allowed = spec.startsWith('node:') || spec.startsWith('./lib/');
      assert.ok(allowed, `${file} 出现越界依赖：${spec}`);
    }
  }
});
