/**
 * sync-audit-bundle.yml 的「无变化跳过推送」契约测试。
 *
 * 这个 workflow 属于 modules-backend（本地常见布局：H:\sukisu\contrib），不在 modules-repo
 * 仓库树里；它内嵌的清单生成 Node 脚本与 modules-repo 的 scripts/lib/audit-manifest.mjs
 * 保持同一格式。这里沿用 verify-pending-proof.test.mjs 的跨仓探测惯例：
 *   - monorepo 布局：modules-repo 是 contrib/repo，workflow 在 ../../.github/workflows/；
 *   - 独立 clone 的兄弟目录布局：modules-repo 与 contrib 平级，workflow 在 ../../contrib/.github/。
 * 两个候选都不存在（modules-repo 自己的 CI）时整体 skip，不制造假红。
 *
 * 测试不是只做正则匹配：会把 workflow 里 `node <<'NODE'` 的 heredoc 抽出来真正执行，
 * 再用真实 git 仓库复刻提交步的 `git add -f -- audit audit-bundle.manifest` +
 * `git diff --cached --quiet`，证明「内容没变 → 暂存区为空 → 跳过」真的成立，
 * 而不是只在注释里声称成立。
 *
 * 运行：node --test test/sync-audit-bundle-workflow.test.mjs
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { spawnSync, execFileSync } from 'node:child_process';

import { parseAuditManifest } from '../scripts/lib/audit-manifest.mjs';

const WF_CANDIDATES = [
  path.resolve(import.meta.dirname, '../../.github/workflows/sync-audit-bundle.yml'),
  path.resolve(import.meta.dirname, '../../contrib/.github/workflows/sync-audit-bundle.yml'),
];
const WF = WF_CANDIDATES.find((p) => fs.existsSync(p)) || '';

/** 抽出 `node <<'NODE' ... NODE` heredoc，并去掉 YAML block scalar 的公共缩进。 */
function extractGenerator(yml) {
  const m = yml.match(/node\s+<<'NODE'\r?\n([\s\S]*?)\r?\n[ \t]*NODE[ \t]*(?:\r?\n|$)/);
  assert.ok(m, '没抽到 sync-audit-bundle.yml 里的 node <<\'NODE\' 清单生成脚本（改写 workflow 时同步本测试）');
  const lines = m[1].replace(/\r\n/g, '\n').split('\n');
  const nonEmpty = lines.filter((l) => l.trim());
  const indent = Math.min(...nonEmpty.map((l) => l.match(/^(\s*)/)[1].length));
  return lines.map((l) => (l.trim() ? l.slice(indent) : l)).join('\n');
}

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeFile(root, rel, content) {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content);
  return abs;
}

/** 把生成脚本落盘后用 node 执行（等价于 workflow 里的 node heredoc，CJS 语义）。 */
function runGenerator(code, scriptPath, root, envOver = {}) {
  fs.writeFileSync(scriptPath, code, 'utf8');
  return spawnSync(process.execPath, [scriptPath], {
    encoding: 'utf8',
    env: {
      ...process.env,
      TARGET_ROOT: root,
      MANIFEST_NAME: 'audit-bundle.manifest',
      SOURCE_REPO: 'SukiSU-Community/modules-backend',
      SOURCE_REF: 'main',
      SOURCE_COMMIT: 'a'.repeat(40),
      ...envOver,
    },
  });
}

function git(root, ...args) {
  return execFileSync('git', args, { cwd: root, encoding: 'utf8' });
}

/** 复刻提交步的 `git diff --cached --quiet`：exit 0 表示无暂存差异（=跳过推送）。 */
function cachedQuiet(root) {
  const r = spawnSync('git', ['diff', '--cached', '--quiet'], { cwd: root, encoding: 'utf8' });
  return r.status === 0;
}

function initGit(root) {
  git(root, 'init', '-q', '-b', 'audit-bundle');
  git(root, 'config', 'user.name', 'audit-bundle-sync[bot]');
  git(root, 'config', 'user.email', 'audit-bundle-sync@users.noreply.github.com');
}

test('静态接线：heredoc 可解析，提交步仍以 git diff --cached --quiet 决定跳过', (t) => {
  if (!WF) return t.skip('本机没有 modules-backend 的 sync-audit-bundle.yml（modules-repo standalone CI 的正常形态）');
  const yml = fs.readFileSync(WF, 'utf8');
  assert.match(yml, /git add -A -f -- audit audit-bundle\.manifest/,
    '强制暂存 audit/ 与清单的 pathspec 被改掉了：删除/新增文件可能同步不出去');
  assert.match(yml, /git diff --cached --quiet/, '跳过推送的判据必须仍是暂存区是否为空');
  assert.match(yml, /generatedAt/, '清单仍要写 generatedAt（校验格式需要）');

  const code = extractGenerator(yml);
  new vm.Script(code, { filename: 'sync-audit-bundle-generator.cjs' });
  assert.match(code, /unchanged/, '生成脚本应包含「内容未变」分支');
  assert.match(code, /withoutGeneratedAt/, '比较时应显式忽略 generatedAt');
});

test('内容与来源提交不变：保留旧清单字节（含旧 generatedAt），git 暂存区为空 → 真正跳过推送', (t) => {
  if (!WF) return t.skip('本机没有 modules-backend 的 sync-audit-bundle.yml');
  const code = extractGenerator(fs.readFileSync(WF, 'utf8'));
  const outer = tmpDir('sync-bundle-skip-');
  const root = path.join(outer, 'mr');
  fs.mkdirSync(root, { recursive: true });
  const scriptPath = path.join(outer, 'gen.cjs');
  try {
    writeFile(root, 'audit/scan.mjs', 'console.log(1)\n');

    // 第一次运行：生成清单，且必须能通过 modules-repo 的校验方解析。
    let r = runGenerator(code, scriptPath, root);
    assert.equal(r.status, 0, r.stderr);
    const manifestPath = path.join(root, 'audit-bundle.manifest');
    const m1 = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    assert.equal(parseAuditManifest(JSON.stringify(m1)).ok, true);
    assert.match(m1.generatedAt, /^\d{4}-\d{2}-\d{2}T/);
    assert.equal(m1.files.length, 1);

    // 模拟上一轮已推送的旧清单：把 generatedAt 钉成固定旧值（其余字段不动）。
    m1.generatedAt = '2020-01-02T03:04:05.000Z';
    fs.writeFileSync(manifestPath, `${JSON.stringify(m1, null, 2)}\n`);
    const bytesBefore = fs.readFileSync(manifestPath);

    // 模拟 workflow 克隆并检出 audit-bundle 分支后的 git 状态。
    initGit(root);
    git(root, 'add', '-A', '-f', '--', 'audit', 'audit-bundle.manifest');
    git(root, 'commit', '-qm', 'old bundle');

    // 同一 SHA 再跑一次（=手动 dispatch 重复触发，或 audit/ 树净无变化）。
    r = runGenerator(code, scriptPath, root);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /保留旧 .*audit-bundle\.manifest/, '应打印保留旧清单的日志');
    assert.ok(
      fs.readFileSync(manifestPath).equals(bytesBefore),
      '未变化时必须一个字节都不重写（旧 generatedAt 也要保留），否则 git 仍会判 modified',
    );

    // 完整复刻提交步：add 后 --cached --quiet 为 0 才会走「跳过推送」。
    git(root, 'add', '-A', '-f', '--', 'audit', 'audit-bundle.manifest');
    assert.equal(cachedQuiet(root), true,
      '无变化时 git diff --cached --quiet 必须为 0（工作流据此 exit 0 跳过推送）');
  } finally {
    fs.rmSync(outer, { recursive: true, force: true });
  }
});

test('audit/ 内容变化：重写清单（新 sha256/generatedAt），暂存区非空 → 照常推送', (t) => {
  if (!WF) return t.skip('本机没有 modules-backend 的 sync-audit-bundle.yml');
  const code = extractGenerator(fs.readFileSync(WF, 'utf8'));
  const outer = tmpDir('sync-bundle-change-');
  const root = path.join(outer, 'mr');
  fs.mkdirSync(root, { recursive: true });
  const scriptPath = path.join(outer, 'gen.cjs');
  try {
    writeFile(root, 'audit/scan.mjs', 'v1\n');
    let r = runGenerator(code, scriptPath, root);
    assert.equal(r.status, 0, r.stderr);
    const manifestPath = path.join(root, 'audit-bundle.manifest');
    const before = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));

    initGit(root);
    git(root, 'add', '-A', '-f', '--', 'audit', 'audit-bundle.manifest');
    git(root, 'commit', '-qm', 'v1 bundle');

    // 改一个文件并新增一个文件。
    writeFile(root, 'audit/scan.mjs', 'v2 changed\n');
    writeFile(root, 'audit/lib/rules.mjs', 'export const x = 1;\n');
    r = runGenerator(code, scriptPath, root);
    assert.equal(r.status, 0, r.stderr);

    const afterRaw = fs.readFileSync(manifestPath, 'utf8');
    const after = JSON.parse(afterRaw);
    assert.equal(parseAuditManifest(afterRaw).ok, true, '重写后的清单仍须通过校验');
    assert.notEqual(after.generatedAt, before.generatedAt);
    assert.equal(after.files.length, 2);
    const scan = after.files.find((f) => f.path === 'audit/scan.mjs');
    assert.match(scan.sha256, /^[0-9a-f]{64}$/);
    assert.notEqual(scan.sha256, before.files[0].sha256);

    git(root, 'add', '-A', '-f', '--', 'audit', 'audit-bundle.manifest');
    assert.equal(cachedQuiet(root), false, 'audit/ 有变化时暂存区必须非空，工作流才会 commit + push');
  } finally {
    fs.rmSync(outer, { recursive: true, force: true });
  }
});

test('旧清单损坏或缺失：不跳过，按新内容重写一份合法清单', (t) => {
  if (!WF) return t.skip('本机没有 modules-backend 的 sync-audit-bundle.yml');
  const code = extractGenerator(fs.readFileSync(WF, 'utf8'));
  const outer = tmpDir('sync-bundle-corrupt-');
  const root = path.join(outer, 'mr');
  fs.mkdirSync(root, { recursive: true });
  const scriptPath = path.join(outer, 'gen.cjs');
  try {
    writeFile(root, 'audit/scan.mjs', 'x\n');
    writeFile(root, 'audit-bundle.manifest', '{ this is not json');
    const r = runGenerator(code, scriptPath, root);
    assert.equal(r.status, 0, r.stderr);
    const raw = fs.readFileSync(path.join(root, 'audit-bundle.manifest'), 'utf8');
    assert.equal(parseAuditManifest(raw).ok, true, '损坏旧清单时应回退为重新生成，而不是卡死跳过');
  } finally {
    fs.rmSync(outer, { recursive: true, force: true });
  }
});

test('仅 sourceCommit 变化（audit/ 字节相同）：仍刷新来源字段与 generatedAt（只忽略时间戳，不忽略来源）', (t) => {
  if (!WF) return t.skip('本机没有 modules-backend 的 sync-audit-bundle.yml');
  const code = extractGenerator(fs.readFileSync(WF, 'utf8'));
  const outer = tmpDir('sync-bundle-commit-');
  const root = path.join(outer, 'mr');
  fs.mkdirSync(root, { recursive: true });
  const scriptPath = path.join(outer, 'gen.cjs');
  try {
    writeFile(root, 'audit/scan.mjs', 'same bytes\n');
    let r = runGenerator(code, scriptPath, root, { SOURCE_COMMIT: 'a'.repeat(40) });
    assert.equal(r.status, 0, r.stderr);
    const mp = path.join(root, 'audit-bundle.manifest');
    const before = fs.readFileSync(mp, 'utf8');

    r = runGenerator(code, scriptPath, root, { SOURCE_COMMIT: 'b'.repeat(40) });
    assert.equal(r.status, 0, r.stderr);
    const afterRaw = fs.readFileSync(mp, 'utf8');
    assert.notEqual(afterRaw, before, '来源提交变化时应重写清单（provenance 刷新）');
    const after = JSON.parse(afterRaw);
    assert.equal(after.sourceCommit, 'b'.repeat(40));
    assert.equal(parseAuditManifest(afterRaw).ok, true);
  } finally {
    fs.rmSync(outer, { recursive: true, force: true });
  }
});
