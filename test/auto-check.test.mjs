import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  AUTO_CHECK_SCHEMA,
  summarizeAuditReport,
  normalizeAutoCheck,
  summarizeAuditDir,
  loadAutoCheckIndex,
  pickAutoCheckForEntry,
} from '../scripts/auto-check.mjs';
import { stampEntry } from '../scripts/publish-from-main.mjs';
import { normalizeEntry } from '../scripts/build-index.mjs';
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
});