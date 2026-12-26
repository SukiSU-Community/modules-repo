// audit-manifest.mjs 的单测：audit-bundle 快照清单的生成、解析与解包后校验。
// 重点：路径安全、文件集合一致性（缺文件/多文件）、逐文件 sha256、模式、符号链接。
// 运行：node --test test/audit-manifest.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  MANIFEST_NAME,
  auditPathProblem,
  buildAuditManifest,
  parseAuditManifest,
  verifyAuditBundle,
  verifyAuditBundleFile,
  walkAuditDir,
  gitModeFromStat,
} from '../scripts/lib/audit-manifest.mjs';

const CLI = path.resolve(import.meta.dirname, '../scripts/verify-audit-manifest.mjs');
const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

function tmpdir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'audit-manifest-'));
}

function writeFile(root, rel, content) {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content);
  return abs;
}

/** 造一棵 audit/ 树 + 与之自洽的清单文件，返回 { root, manifest }。 */
function fixture(files, { writeManifest = true, manifestOverrides = {} } = {}) {
  const root = tmpdir();
  const entries = files.map((f) => {
    const content = typeof f.content === 'string' ? f.content : '';
    writeFile(root, f.path, content);
    return {
      path: f.path,
      sha256: sha256(Buffer.from(content, 'utf8')),
      mode: f.mode || '100644',
    };
  });
  const manifest = buildAuditManifest({
    files: entries,
    source: 'SukiSU-Community/modules-backend',
    sourceRef: 'main',
    sourceCommit: 'a'.repeat(40),
    generatedAt: '2026-12-26T00:00:00.000Z',
    ...manifestOverrides,
  });
  if (writeManifest) {
    fs.writeFileSync(path.join(root, MANIFEST_NAME), JSON.stringify(manifest, null, 2));
  }
  return { root, manifest };
}

/* ----------------------------------------------------------- 路径安全 */

test('auditPathProblem：只放行 audit/ 下的普通相对路径', () => {
  assert.equal(auditPathProblem('audit/scan.mjs'), '');
  assert.equal(auditPathProblem('audit/lib/rules.mjs'), '');
  for (const bad of [
    '',
    'scan.mjs',
    'scripts/scan.mjs',
    'audit/',
    'audit/../evil.mjs',
    'audit/./x.mjs',
    'audit/a//b.mjs',
    '/audit/scan.mjs',
    'audit\\scan.mjs',
    'C:/audit/scan.mjs',
    'audit/..',
  ]) {
    assert.ok(auditPathProblem(bad), `应当拒绝：${JSON.stringify(bad)}`);
  }
});

test('gitModeFromStat：只看可执行位归一到 git 模式', () => {
  assert.equal(gitModeFromStat(0o100644), '100644');
  assert.equal(gitModeFromStat(0o100755), '100755');
  assert.equal(gitModeFromStat(0o100755 | 0o004), '100755');
  assert.equal(gitModeFromStat(0o100666), '100644');
});

/* ----------------------------------------------------------- 生成与解析 */

test('buildAuditManifest：按路径排序、补全字段、拒绝坏输入', () => {
  const m = buildAuditManifest({
    files: [
      { path: 'audit/z.mjs', sha256: 'b'.repeat(64) },
      { path: 'audit/a.mjs', sha256: 'a'.repeat(64), mode: '100755' },
    ],
    sourceCommit: 'A'.repeat(40),
  });
  assert.equal(m.version, 1);
  assert.deepEqual(m.files.map((f) => f.path), ['audit/a.mjs', 'audit/z.mjs']);
  assert.equal(m.files[0].mode, '100755');
  assert.equal(m.files[1].mode, '100644');
  assert.equal(m.sourceCommit, 'a'.repeat(40));
  assert.match(m.generatedAt, /^\d{4}-\d{2}-\d{2}T/);

  assert.throws(() => buildAuditManifest({ files: [{ path: 'audit/x.mjs', sha256: 'x' }] }), /sha256/);
  assert.throws(() => buildAuditManifest({ files: [{ path: 'audit/x.mjs', sha256: 'a'.repeat(64) }, { path: 'audit/x.mjs', sha256: 'b'.repeat(64) }] }), /重复/);
  assert.throws(() => buildAuditManifest({ files: [{ path: 'scripts/x.mjs', sha256: 'a'.repeat(64) }] }), /audit\//);
});

test('parseAuditManifest：合法清单通过；版本/文件/sha/路径问题逐条报', () => {
  const ok = fixture([{ path: 'audit/scan.mjs', content: 'x' }]).manifest;
  assert.equal(parseAuditManifest(JSON.stringify(ok)).ok, true);

  assert.equal(parseAuditManifest('not-json').ok, false);
  assert.match(parseAuditManifest('[]').errors.join(' '), /对象/);
  const badVersion = { ...ok, version: 99 };
  assert.match(parseAuditManifest(JSON.stringify(badVersion)).errors.join(' '), /version/);
  const emptyFiles = { ...ok, files: [] };
  assert.match(parseAuditManifest(JSON.stringify(emptyFiles)).errors.join(' '), /非空/);
  const badSha = { ...ok, files: [{ path: 'audit/scan.mjs', sha256: 'zzz' }] };
  assert.match(parseAuditManifest(JSON.stringify(badSha)).errors.join(' '), /sha256/);
  const badPath = { ...ok, files: [{ path: 'audit/../x', sha256: 'a'.repeat(64) }] };
  assert.match(parseAuditManifest(JSON.stringify(badPath)).errors.join(' '), /path/);
  const badCommit = { ...ok, sourceCommit: 'nope' };
  assert.match(parseAuditManifest(JSON.stringify(badCommit)).errors.join(' '), /sourceCommit/);
});

/* ----------------------------------------------------------- 校验目录树 */

test('verifyAuditBundle：完全一致时通过并返回文件数与来源提交', () => {
  const { root, manifest } = fixture([
    { path: 'audit/scan.mjs', content: 'scan' },
    { path: 'audit/lib/rules.mjs', content: 'rules' },
  ]);
  const r = verifyAuditBundle({ manifest, rootDir: root });
  assert.equal(r.ok, true, JSON.stringify(r.errors));
  assert.equal(r.checked, 2);
  assert.equal(r.sourceCommit, 'a'.repeat(40));
});

test('verifyAuditBundleFile：从磁盘读清单的便捷封装通过', () => {
  const { root } = fixture([{ path: 'audit/scan.mjs', content: 'scan' }]);
  const r = verifyAuditBundleFile(path.join(root, MANIFEST_NAME), root);
  assert.equal(r.ok, true, JSON.stringify(r.errors));
});

test('缺文件：清单列出但解包目录没有 → 失败并点名路径', () => {
  const { root, manifest } = fixture([
    { path: 'audit/scan.mjs', content: 'scan' },
    { path: 'audit/lib/rules.mjs', content: 'rules' },
  ]);
  fs.rmSync(path.join(root, 'audit', 'lib', 'rules.mjs'));
  const r = verifyAuditBundle({ manifest, rootDir: root });
  assert.equal(r.ok, false);
  assert.match(r.errors.join('\n'), /缺失.*audit\/lib\/rules\.mjs/);
});

test('多文件：清单之外的新文件同样拒绝（防止夹带审核代码）', () => {
  const { root, manifest } = fixture([{ path: 'audit/scan.mjs', content: 'scan' }]);
  writeFile(root, 'audit/evil.mjs', 'console.log(1)');
  const r = verifyAuditBundle({ manifest, rootDir: root });
  assert.equal(r.ok, false);
  assert.match(r.errors.join('\n'), /未列出.*audit\/evil\.mjs/);
});

test('sha256 不一致：内容被改过 → 失败并给出两个摘要', () => {
  const { root, manifest } = fixture([{ path: 'audit/scan.mjs', content: 'original' }]);
  fs.writeFileSync(path.join(root, 'audit', 'scan.mjs'), 'tampered');
  const r = verifyAuditBundle({ manifest, rootDir: root });
  assert.equal(r.ok, false);
  const text = r.errors.join('\n');
  assert.match(text, /sha256 不一致/);
  assert.match(text, /audit\/scan\.mjs/);
});

test('mode 不一致：清单声明 100755 而实际不是可执行文件 → 失败', () => {
  const { root, manifest } = fixture([{ path: 'audit/scan.mjs', content: 'scan' }]);
  manifest.files[0].mode = '100755';
  const r = verifyAuditBundle({ manifest, rootDir: root });
  assert.equal(r.ok, false);
  assert.match(r.errors.join('\n'), /文件模式不一致/);
});

test('audit/ 目录缺失 → 失败而不是抛异常', () => {
  const { root, manifest } = fixture([{ path: 'audit/scan.mjs', content: 'scan' }]);
  fs.rmSync(path.join(root, 'audit'), { recursive: true, force: true });
  const r = verifyAuditBundle({ manifest, rootDir: root });
  assert.equal(r.ok, false);
  assert.match(r.errors.join('\n'), /找不到 audit\/ 目录/);
});

test('清单文件读不到 → 失败', () => {
  const root = tmpdir();
  const r = verifyAuditBundleFile(path.join(root, 'missing.manifest'), root);
  assert.equal(r.ok, false);
  assert.match(r.errors.join('\n'), /读不到清单/);
});

test('符号链接：audit 内软链直接拒绝（无权限的平台跳过建链部分）', (t) => {
  const { root, manifest } = fixture([{ path: 'audit/scan.mjs', content: 'scan' }]);
  const target = path.join(root, 'outside.mjs');
  fs.writeFileSync(target, 'x');
  try {
    fs.symlinkSync(target, path.join(root, 'audit', 'link.mjs'));
  } catch (e) {
    return t.skip(`当前平台不允许创建符号链接：${e.code || e.message}`);
  }
  const walked = walkAuditDir(root);
  assert.ok(walked.error, 'walk 应当报符号链接');
  const r = verifyAuditBundle({ manifest, rootDir: root });
  assert.equal(r.ok, false);
  assert.match(r.errors.join('\n'), /符号链接/);
});

/* ----------------------------------------------------------- CLI 子进程 */

test('CLI：校验通过 exit 0；被篡改 exit 1 且打 ::error::', () => {
  const good = fixture([{ path: 'audit/scan.mjs', content: 'scan' }]);
  const okRun = spawnSync(process.execPath, [CLI, MANIFEST_NAME, '.'], {
    cwd: good.root, encoding: 'utf8',
  });
  assert.equal(okRun.status, 0, okRun.stderr);
  assert.match(okRun.stdout, /校验通过/);

  fs.writeFileSync(path.join(good.root, 'audit', 'scan.mjs'), 'changed');
  const badRun = spawnSync(process.execPath, [CLI, MANIFEST_NAME, '.'], {
    cwd: good.root, encoding: 'utf8',
  });
  assert.equal(badRun.status, 1);
  assert.match(badRun.stderr, /::error::/);
  assert.match(badRun.stderr, /sha256 不一致/);
});
