// 历史校验/证据脚本的独立测试（node:test，无外部依赖）。
// 覆盖：validate-index / validate-columns / validate-answers 的正反例与内置自测，
//       verify-report-evidence 的探针档判据、举报逐字节复核与索引版本定位。

import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';

import { validateIndex } from '../scripts/validate-index.mjs';
import { validateColumns, runSelfTest as runColumnsSelfTest } from '../scripts/validate-columns.mjs';
import { validateAnswers, runSelfTest as runAnswersSelfTest } from '../scripts/validate-answers.mjs';
import {
  REPORT_EVIDENCE_SCHEMA,
  judgeProbePackage,
  verifyReportEvidenceDoc,
  checkOneHit,
  publishedVersion,
} from '../scripts/verify-report-evidence.mjs';

const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');
const silentLog = { log() {}, error() {} };

function validIndexDoc() {
  return {
    name: '测试索引',
    lastUpdate: 1700000000000,
    modules: [
      {
        id: 'demo_mod',
        name: 'Demo',
        author: 'tester',
        description: '测试模块',
        verified: true,
        versions: [
          {
            version: 'v1.0.0',
            versionCode: 1,
            zipUrl: 'https://example.com/demo.zip',
            size: 1024,
            time: 1700000000000,
            sha256: 'a'.repeat(64),
          },
        ],
      },
    ],
  };
}

test('validate-index：合法索引通过，坏 zipUrl / 重复 id 被挡下', () => {
  const ok = validateIndex(validIndexDoc());
  assert.equal(ok.ok, true, JSON.stringify(ok.errors));
  assert.equal(ok.moduleCount, 1);
  assert.equal(ok.versionCount, 1);

  const badUrl = validIndexDoc();
  badUrl.modules[0].versions[0].zipUrl = 'ftp://example.com/demo.zip';
  const r1 = validateIndex(badUrl);
  assert.equal(r1.ok, false);
  assert.ok(r1.errors.some((e) => /zipUrl 不是 http\(s\)/.test(e)), JSON.stringify(r1.errors));

  const dup = validIndexDoc();
  dup.modules.push({ ...dup.modules[0] });
  const r2 = validateIndex(dup);
  assert.equal(r2.ok, false);
  assert.ok(r2.errors.some((e) => /id 重复/.test(e)), JSON.stringify(r2.errors));
});

test('validate-columns：内置自测全通过，且明显坏数据被拒', () => {
  const failures = runColumnsSelfTest(silentLog);
  assert.equal(failures, 0, `validate-columns 内置自测失败 ${failures} 项`);
  const bad = validateColumns({ schemaVersion: 1, name: 'x', updatedAt: '2026-02-30', columns: [] });
  assert.equal(bad.ok, false);
  assert.ok(bad.errors.length > 0);
});

test('validate-answers：内置自测全通过，且明显坏数据被拒', () => {
  const failures = runAnswersSelfTest(silentLog);
  assert.equal(failures, 0, `validate-answers 内置自测失败 ${failures} 项`);
  const bad = validateAnswers({ schemaVersion: 1, sourceUpdatedAt: '2026-02-30', updatedAt: '2026-11-05', entries: [] });
  assert.equal(bad.ok, false);
  assert.ok(bad.errors.length > 0);
});

test('verify-report-evidence：探针档接受只做空操作的根级包，挡住钩子键/覆盖层/真命令', () => {
  const base = () => ({
    d: { id: 'probe', versionCode: 10000 },
    size: 512,
    files: [
      { name: 'module.prop', content: 'id=probe\nname=P\nversion=v1\nversionCode=10000' },
      { name: 'post-fs-data.sh', content: '#!/system/bin/sh\n# noop\nexit 0\n' },
    ],
  });
  const ok = judgeProbePackage(base());
  assert.equal(ok.ok, true, JSON.stringify(ok.problems));

  const hook = base();
  hook.files[0].content += '\npost-fs-data=service.sh';
  const rHook = judgeProbePackage(hook);
  assert.equal(rHook.ok, false);
  assert.ok(rHook.problems.some((p) => /不认的键/.test(p)), JSON.stringify(rHook.problems));

  const overlay = base();
  overlay.files.push({ name: 'system/bin/sh', content: 'exit 0' });
  const rOverlay = judgeProbePackage(overlay);
  assert.equal(rOverlay.ok, false);
  assert.ok(rOverlay.problems.some((p) => /路径分隔符/.test(p)), JSON.stringify(rOverlay.problems));

  const realAction = base();
  realAction.files[1].content = '#!/system/bin/sh\nrm -rf /data/adb\n';
  const rAction = judgeProbePackage(realAction);
  assert.equal(rAction.ok, false);
  assert.ok(rAction.problems.some((p) => /不是空操作/.test(p)), JSON.stringify(rAction.problems));
});

test('verify-report-evidence：举报证据逐字节复核按 sha256 判定，篡改摘要即失败', () => {
  const entryBytes = Buffer.from('rm -rf /system\n', 'utf8');
  const zipBytes = Buffer.concat([Buffer.from('zip-header'), entryBytes, Buffer.from('zip-tail')]);
  const quote = entryBytes.subarray(0, 7);
  const hit = {
    entry: 'service.sh',
    entryOffset: 0,
    quoteBytes: quote.length,
    quoteSha256: sha256(quote),
  };
  const ev = {
    schema: REPORT_EVIDENCE_SCHEMA,
    package: { sha256: sha256(zipBytes) },
    verdict: {
      established: true,
      thresholds: { locatedAll: true },
      misses: [],
      unreadableEntries: [],
      hits: [hit],
    },
  };
  const ok = verifyReportEvidenceDoc(ev, {
    openPackage: () => zipBytes,
    readEntry: (name) => (name === 'service.sh' ? entryBytes : Buffer.alloc(0)),
  });
  assert.equal(ok.ok, true, JSON.stringify(ok.problems));
  assert.equal(ok.checked, 1);

  const tampered = { ...ev, verdict: { ...ev.verdict, hits: [{ ...hit, quoteSha256: '0'.repeat(64) }] } };
  const bad = verifyReportEvidenceDoc(tampered, {
    openPackage: () => zipBytes,
    readEntry: () => entryBytes,
  });
  assert.equal(bad.ok, false);
  assert.ok(bad.problems.some((p) => /不是同一段/.test(p)), JSON.stringify(bad.problems));

  assert.match(checkOneHit({ ...hit, entryOffset: 999 }, entryBytes), /切不出/, '越界偏移必须报错');
});

test('verify-report-evidence：publishedVersion 只在 id+sha256+versionCode 命中时给出下架目标', () => {
  const sha = 'b'.repeat(64);
  const modules = [{
    id: 'demo',
    versions: [
      { versionCode: 7, sha256: sha, zipUrl: 'https://example.com/v7.zip' },
      { versionCode: 8, sha256: 'c'.repeat(64), zipUrl: 'https://example.com/v8.zip' },
    ],
  }];
  const ok = publishedVersion(modules, { id: 'demo', versionCode: 7, sha256: sha });
  assert.equal(ok.ok, true);
  assert.equal(ok.version.versionCode, 7);

  const miss = publishedVersion(modules, { id: 'demo', versionCode: 9, sha256: sha });
  assert.equal(miss.ok, false);
  assert.match(miss.why, /没有/);
});