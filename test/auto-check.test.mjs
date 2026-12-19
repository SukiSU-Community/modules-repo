import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  AUTO_CHECK_SCHEMA,
  AUTO_CHECK_BACKFILL_SCHEMA,
  summarizeAuditReport,
  normalizeAutoCheck,
  normalizeAutoCheckBackfill,
  autoCheckBackfillDocument,
  summarizeAuditDir,
  loadAutoCheckIndex,
  pickAutoCheckForEntry,
} from '../scripts/auto-check.mjs';
import { stampEntry } from '../scripts/publish-from-main.mjs';
import { normalizeEntry, buildIndex } from '../scripts/build-index.mjs';
import { validateIndex } from '../scripts/validate-index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

function sampleReport(overrides = {}) {
  return {
    generatedAt: '2026-12-19T03:00:00.000Z',
    counts: { high: 16, medium: 0, low: 0, info: 0 },
    findings: [
      { ruleId: 'STRUCT_BINARY' },
      { ruleId: 'AUDIT_COVERAGE_TRUNCATED' },
      { ruleId: 'SUSPICIOUS_DOMAIN' },
      { ruleId: 'RM_RF_MUTABLE' },
      { ruleId: 'NETWORK_FETCH' },
      { ruleId: 'PRIVACY_EMAIL' },
    ],
    binaries: ['lib/arm64-v8a/libdaemon.so'],
    revokedBundledRefs: ['verify.sh', 'util_functions.sh', 'daemon', 'lspctl'],
    inventory: { canonicalScripts: ['customize.sh'], otherScripts: [], handlers: [] },
    annotation: {
      capabilities: ['EXEC_BUNDLED_FILE'],
      contextQuestions: [],
      coverageGaps: ['AUDIT_COVERAGE_TRUNCATED'],
    },
    ...overrides,
  };
}

test('autoCheck：从审核报告压出能力标签与参考风险（不把高危提示误当恶意）', () => {
  const s = summarizeAuditReport(sampleReport());
  assert.equal(s.risk, 'medium');
  for (const key of ['network', 'exec', 'binary', 'delete', 'privacy', 'partial']) {
    assert.ok(s.features.includes(key), `应包含标签 ${key}`);
  }
  assert.deepEqual(s.counts, { high: 16, medium: 0, low: 0, info: 0 });
  assert.equal(s.checkedAt, Date.parse('2026-12-19T03:00:00.000Z'));
});

test('autoCheck：会改系统设置（SELinux / 启动属性）给 high；干净模块给 low', () => {
  const high = summarizeAuditReport(sampleReport({
    findings: [{ ruleId: 'SELINUX_POLICY_RELAX' }],
    binaries: [],
    revokedBundledRefs: [],
    inventory: { canonicalScripts: [], otherScripts: [], handlers: [] },
    annotation: { capabilities: [], contextQuestions: ['SELINUX_POLICY_RELAX'], coverageGaps: [] },
  }));
  assert.equal(high.risk, 'high');
  assert.ok(high.features.includes('system'));

  const low = summarizeAuditReport({
    generatedAt: '2026-12-19T03:00:00.000Z',
    counts: { high: 0, medium: 0, low: 0, info: 0 },
    findings: [],
    binaries: [],
    revokedBundledRefs: [],
    inventory: { canonicalScripts: [], otherScripts: [], handlers: [] },
    annotation: { capabilities: [], contextQuestions: [], coverageGaps: [] },
  });
  assert.equal(low.risk, 'low');
  assert.deepEqual(low.features, []);
});

test('autoCheck：normalizeAutoCheck 严格校验形状', () => {
  const good = normalizeAutoCheck({
    schema: AUTO_CHECK_SCHEMA,
    risk: 'medium',
    features: ['exec', 'network', 'exec'],
    counts: { high: 1, medium: 2, low: 3, info: 0 },
    checkedAt: 1000,
  });
  assert.deepEqual(good.features, ['network', 'exec']);
  assert.equal(normalizeAutoCheck(null), null);
  assert.equal(normalizeAutoCheck({ ...good, schema: 'wrong' }), null);
  assert.equal(normalizeAutoCheck({ ...good, risk: 'critical' }), null);
  assert.equal(normalizeAutoCheck({ ...good, features: ['shell'] }), null);
  assert.equal(normalizeAutoCheck({ ...good, counts: { high: -1, medium: 0, low: 0, info: 0 } }), null);
  assert.equal(normalizeAutoCheck({ ...good, checkedAt: 0 }), null);
});

test('autoCheck：从 audit-out 目录读 manifest + 报告，并按投稿版本挑摘要', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'auto-check-'));
  try {
    const auditOut = path.join(root, 'audit-out');
    fs.mkdirSync(path.join(auditOut, 'zips'), { recursive: true });
    const zipName = 'zygisk_lsposed-7982.zip';
    fs.writeFileSync(path.join(auditOut, 'zips', 'manifest.json'), JSON.stringify([
      { id: 'zygisk_lsposed', versionCode: 7982, zip: path.join(auditOut, 'zips', zipName) },
    ]));
    fs.writeFileSync(path.join(auditOut, `${zipName}.audit.json`), JSON.stringify(sampleReport()));

    const summary = summarizeAuditDir(auditOut);
    assert.equal(summary.packages.length, 1);
    assert.equal(summary.packages[0].id, 'zygisk_lsposed');
    assert.equal(summary.packages[0].versionCode, 7982);
    assert.equal(summary.packages[0].autoCheck.risk, 'medium');

    const index = loadAutoCheckIndex(root);
    const picked = pickAutoCheckForEntry(index, {
      id: 'zygisk_lsposed', versions: [{ versionCode: 7982 }],
    });
    assert.equal(picked.risk, 'medium');
    assert.equal(pickAutoCheckForEntry(index, {
      id: 'zygisk_lsposed', versions: [{ versionCode: 1 }],
    }), null);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('盖章：写入从审核报告算出的 autoCheck，并清掉投稿正文里伪造的 autoCheck', () => {
  const evidence = { pr: 1, headSha: 'a'.repeat(40), checkName: 'approve', conclusion: 'success' };
  const entry = {
    id: 'demo', versions: [{ versionCode: 1 }],
    autoCheck: { schema: AUTO_CHECK_SCHEMA, risk: 'low', features: [], counts: { high: 0, medium: 0, low: 0, info: 0 }, checkedAt: 1 },
  };
  const withSummary = stampEntry(entry, {
    owner: 'o', repo: 'r', evidence,
    autoCheck: { schema: AUTO_CHECK_SCHEMA, ...summarizeAuditReport(sampleReport()) },
  });
  assert.equal(withSummary.stamped, true);
  assert.equal(withSummary.entry.autoCheck.risk, 'medium');
  assert.ok(withSummary.entry.autoCheck.features.includes('network'));

  const withoutSummary = stampEntry(entry, { owner: 'o', repo: 'r', evidence });
  assert.equal(withoutSummary.entry.autoCheck, undefined);
});

test('autoCheck 回填：严格校验回填文件形状，重复/畸形条目直接拒', () => {
  const ac = { schema: AUTO_CHECK_SCHEMA, ...summarizeAuditReport(sampleReport()) };
  const doc = {
    schema: AUTO_CHECK_BACKFILL_SCHEMA,
    entries: [
      { id: 'mod_a', versionCode: 2, autoCheck: ac },
      { id: 'mod_b', versionCode: 1, autoCheck: { ...ac, risk: 'low', features: [], counts: { high: 0, medium: 0, low: 0, info: 0 } } },
    ],
  };
  const map = normalizeAutoCheckBackfill(doc);
  assert.equal(map.size, 2);
  assert.equal(map.get('mod_a@2').risk, 'medium');
  assert.deepEqual(normalizeAutoCheckBackfill(null).size, 0);
  assert.throws(() => normalizeAutoCheckBackfill({ ...doc, schema: 'nope' }), /schema/);
  assert.throws(() => normalizeAutoCheckBackfill({
    schema: AUTO_CHECK_BACKFILL_SCHEMA,
    entries: [{ id: 'mod_a', versionCode: 1, autoCheck: { ...ac, risk: '???' } }],
  }), /autoCheck/);
  assert.throws(() => normalizeAutoCheckBackfill({
    schema: AUTO_CHECK_BACKFILL_SCHEMA,
    entries: [
      { id: 'mod_a', versionCode: 1, autoCheck: ac },
      { id: 'mod_a', versionCode: 1, autoCheck: ac },
    ],
  }), /重复/);
  // 序列化后再读回来保持同一条目；key 里的 @ 不会弄错 id
  const back = normalizeAutoCheckBackfill(autoCheckBackfillDocument(new Map([['mod_x@7', ac]])));
  assert.equal(back.get('mod_x@7').risk, 'medium');
});

test('build-index：旧模块按版本回填 autoCheck，不覆盖新投稿已有标签，不匹配版本不回填', () => {
  const ac = { schema: AUTO_CHECK_SCHEMA, ...summarizeAuditReport(sampleReport()) };
  const low = { ...ac, risk: 'low', features: [], counts: { high: 0, medium: 0, low: 0, info: 0 } };
  const existing = (id, versions) => ({
    id, name: id, author: 'a', description: 'd',
    source: 'https://www.coolapk.com/feed/1',
    versions: versions.map((vc) => ({
      version: `v${vc}`, versionCode: vc, zipUrl: 'https://example.com/a.zip', size: 10, time: 1,
      sha256: 'a'.repeat(64),
    })),
  });
  const index = {
    name: 'SukiSU-Ultra Modules', lastUpdate: 1,
    modules: [
      existing('old_a', [1, 3]),
      existing('old_b', [5]),
      existing('old_c', [9]),
    ],
  };
  const backfill = normalizeAutoCheckBackfill({
    schema: AUTO_CHECK_BACKFILL_SCHEMA,
    entries: [
      { id: 'old_a', versionCode: 1, autoCheck: low },
      { id: 'old_a', versionCode: 3, autoCheck: ac },
      { id: 'old_b', versionCode: 5, autoCheck: ac },
      { id: 'old_c', versionCode: 999, autoCheck: ac },
    ],
  });
  // 新投稿给 old_b 带了自带的低风险标签：回填不能覆盖它
  const incoming = {
    id: 'old_b', name: 'old_b', author: 'a', description: 'd',
    source: 'https://www.coolapk.com/feed/1',
    versions: [{
      version: 'v6', versionCode: 6, zipUrl: 'https://example.com/b.zip', size: 10, time: 1,
      sha256: 'b'.repeat(64),
    }],
    autoCheck: low,
    audit: { status: 'auto-approved', by: 'ci:approve#o/rPR1@' + 'a'.repeat(40), at: '2026-12-19T00:00:00Z' },
  };
  const out = buildIndex({ index, entries: [incoming], autoCheckBackfill: backfill });
  const get = (id) => out.index.modules.find((m) => m.id === id);
  assert.equal(get('old_a').autoCheck.risk, 'medium');
  assert.equal(get('old_a').autoCheck.checkedAt, ac.checkedAt);
  assert.equal(get('old_b').autoCheck.risk, 'low', '已有 autoCheck 不应被回填覆盖');
  assert.equal(get('old_c').autoCheck, undefined, '版本不匹配时不能凭 id 回填');
  assert.equal(out.stats.autoCheckBackfilled, 1);
});

test('build-index 与 validate-index：接受归一化 autoCheck，拒收畸形字段', () => {
  const autoCheck = { schema: AUTO_CHECK_SCHEMA, ...summarizeAuditReport(sampleReport()) };
  const pending = {
    id: 'demo', name: 'Demo', author: 'a', description: 'd',
    source: 'https://www.coolapk.com/feed/1',
    versions: [{
      version: '1.0', versionCode: 1, zipUrl: 'https://example.com/a.zip', size: 10, time: 1,
      sha256: 'a'.repeat(64),
    }],
    autoCheck,
  };
  const normalized = normalizeEntry(pending);
  assert.equal(normalized.ok, true);
  assert.deepEqual(normalized.entry.autoCheck, autoCheck);

  const bad = normalizeEntry({ ...pending, autoCheck: { ...autoCheck, risk: '???' } });
  assert.equal(bad.ok, false);

  const index = { name: 'x', lastUpdate: 1, modules: [normalized.entry] };
  assert.equal(validateIndex(index).ok, true);
  const broken = structuredClone(index);
  broken.modules[0].autoCheck.features = ['exec', 'network']; // 顺序不对 = 不是归一化形状
  assert.equal(validateIndex(broken).ok, false);
  const broken2 = structuredClone(index);
  broken2.modules[0].autoCheck = { ...autoCheck, extra: 'nope' };
  assert.equal(validateIndex(broken2).ok, false);
});

test('工作流连接点：index.yml 会下载审核 artifact 并传给盖章脚本', () => {
  const indexYml = fs.readFileSync(path.join(REPO_ROOT, '.github', 'workflows', 'index.yml'), 'utf8');
  assert.match(indexYml, /actions:\s*read/);
  assert.match(indexYml, /audit_run_id:/);
  assert.match(indexYml, /gh run download/);
  assert.match(indexYml, /module-audit-report/);
  assert.match(indexYml, /--audit-dir audit-artifact/);
  const auditYml = fs.readFileSync(path.join(REPO_ROOT, '.github', 'workflows', 'audit.yml'), 'utf8');
  assert.match(auditYml, /audit_run_id=\$\{AUDIT_RUN_ID\}/);
  // 回填表不能由任意外部 PR 改标签：工作流要有一道账号准入
  assert.match(auditYml, /只允许白名单账号改自动检查回填/);
  assert.match(auditYml, /json\/auto-check-backfill\.json/);
});