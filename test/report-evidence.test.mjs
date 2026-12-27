/**
 * report-evidence.mjs 的单测 + revoke.mjs 分流接合测试。
 * 运行：node --test test/report-evidence.test.mjs
 *
 * 背景：2026-12-27 之前 revoke.mjs 对非 test-probe 处置也调 harvest()，写出的却是
 * sukisu-evidence-v1（探针 schema），而 verify-report-evidence.mjs 对所有普通处置只认
 * sukisu-report-evidence-v1，导致 reason=other 的处置 PR 第一次 approve 必挂。
 *
 * 这里锁四件事：
 *   1. reason=other / malware 等普通处置默认产出能过 verifyReportEvidenceDoc 的报告证据，
 *      坐标全部来自真实 zip 字节（下载摘要、条目偏移、引用长度/摘要），没有占位；
 *   2. 缺定位输入 / 找不到引用 / 锚点缺失 / 摘要不符 / 报告坐标被篡改 ⇒ 清晰失败且不写台账；
 *   3. test-probe 回归仍走 sukisu-evidence-v1，且不触发报告证据的下载/定位；
 *   4. 真 git 仓库里 revoke 写出的台账+证据，能被 reviewLedgerPr 整步复核成 ok（首次 approve 链路）。
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

import { makeZip } from './zip-builder.mjs';
import { readZipEntry } from '../scripts/lib/zip.mjs';
import { buildIndex } from '../scripts/build-index.mjs';
import {
  REPORT_EVIDENCE_SCHEMA,
  REPORT_TODO_SCHEMA,
  normalizeLocationRequests,
  normalizeQuoteItems,
  resolveHitsInZip,
  collectReportEvidence,
  loadLocationInputs,
  publishedVersion,
  checkOneHit,
} from '../scripts/report-evidence.mjs';
import {
  verifyReportEvidenceDoc,
  reviewLedgerPr,
  REPORT_EVIDENCE_SCHEMA as VERIFIER_SCHEMA,
  publishedVersion as verifierPublishedVersion,
  checkOneHit as verifierCheckOneHit,
} from '../scripts/verify-report-evidence.mjs';
import {
  canonicalBytes,
  evidencePathFor,
  ledgerFieldsFrom,
  sha256Hex,
} from '../scripts/harvest-evidence.mjs';
import { REASONS } from '../scripts/dispositions.mjs';
import { main as revokeMain, parseArgs as parseRevokeArgs } from '../scripts/revoke.mjs';

const SHA = (c) => c.repeat(64);
const SEAL_SHA = 'ab'.repeat(20); // 40 位十六进制夹具 sha
const BY = `ci:audit@${SEAL_SHA}`;
const ID = 'revoke_demo';
const VC = 101;

const PROP = [
  'id=revoke_demo',
  'name=Revoke Demo',
  'version=1.0',
  'versionCode=101',
  'author=tester',
  'description=测试包',
  '',
].join('\n');
const SERVICE = '#!/system/bin/sh\necho "hello"\nrm -rf /data/adb/evil\n';
const SERVICE_QUOTE = 'rm -rf /data/adb/evil';

function makePackageZip() {
  return makeZip([
    { name: 'module.prop', data: PROP },
    { name: 'service.sh', data: SERVICE },
  ]);
}
const ZIP_BYTES = makePackageZip();
const ZIP_SHA = sha256Hex(ZIP_BYTES);
const ZIP_URL = `https://github.com/SukiSU-Community/modules-repo/releases/download/assets-v1/${ZIP_SHA}.zip`;

const quietIo = () => {
  const out = [];
  return { out, log: (...a) => out.push(a.join(' ')), error: (...a) => out.push('! ' + a.join(' ')) };
};

const noHarvest = async () => ({
  ok: false, files: [], notes: [], scanned: 0, matched: 0, whyEmpty: '测试：不跑真实 git 固化',
});

/** 用真 buildIndex 造一份合法索引，版本锚定到测试 zip 的真实摘要。 */
function seedIndex(dir, { id = ID, sha = ZIP_SHA, vc = VC, zipUrl = ZIP_URL } = {}) {
  const seeded = buildIndex({
    index: { name: 'SukiSU-Ultra Modules', lastUpdate: 0, modules: [] },
    entries: [{
      id, name: id, author: 'a', description: 'd',
      source: 'https://www.coolapk.com/feed/1',
      audit: { status: 'auto-approved', by: 'ci:x', at: '2026-10-01T00:00:00Z', risk: 'low' },
      versions: [{ version: '1.0', versionCode: vc, zipUrl, size: ZIP_BYTES.length, time: 1, sha256: sha }],
    }],
  }).index;
  const indexPath = path.join(dir, 'json', 'modules.json');
  fs.mkdirSync(path.dirname(indexPath), { recursive: true });
  fs.writeFileSync(indexPath, JSON.stringify(seeded, null, 2) + '\n', 'utf8');
  return indexPath;
}

function sandbox({ index = true } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'report-evidence-'));
  fs.mkdirSync(path.join(dir, 'json'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'pending'), { recursive: true });
  const indexPath = path.join(dir, 'json', 'modules.json');
  if (index) seedIndex(dir);
  const ledgerPath = path.join(dir, 'json', 'dispositions.json');
  const evidenceDir = path.join(dir, 'evidence-out');
  return {
    dir, indexPath, ledgerPath, evidenceDir,
    pendingPath: path.join(dir, 'pending'),
  };
}

const selectors = (over = {}) => ({ id: ID, versionCode: VC, sha256: ZIP_SHA, ...over });

async function collect(over = {}) {
  const s = over.sandbox || sandbox();
  const locations = over.locations || normalizeLocationRequests({ quoteTexts: [SERVICE_QUOTE] });
  return collectReportEvidence({
    cwd: s.dir,
    selectors: over.selectors || selectors(),
    indexFile: over.indexFile || s.indexPath,
    note: over.note ?? '维护者处置',
    reason: over.reason || 'other',
    locations,
    deps: {
      harvest: over.harvest || noHarvest,
      download: over.download || (async () => ZIP_BYTES),
      readFile: over.readFile,
      entryLimit: over.entryLimit,
    },
  });
}

/** 用仓库自带的真 zip 读取器复核一份证据文档（与 verify-report-evidence 同一套字节口径）。 */
function verifyWithRealZip(doc) {
  return verifyReportEvidenceDoc(doc, {
    openPackage: () => ZIP_BYTES,
    readEntry: (name) => readZipEntry(ZIP_BYTES, name),
  });
}

/* ------------------------------------------------------------------ 常量/共用符号 */

test('schema 常量与复核器 re-export 是同一个值，且没有漂移成探针 schema', () => {
  assert.equal(REPORT_EVIDENCE_SCHEMA, 'sukisu-report-evidence-v1');
  assert.equal(VERIFIER_SCHEMA, REPORT_EVIDENCE_SCHEMA);
  assert.equal(REPORT_TODO_SCHEMA, 'sukisu-report-todo-v1');
  assert.equal(verifierPublishedVersion, publishedVersion, '复核器必须复用生产者的同一份锚点判据');
  assert.equal(verifierCheckOneHit, checkOneHit, '复核器必须复用生产者的同一份 hit 复核');
});

/* ------------------------------------------------------------------ 输入归一化 */

test('normalizeLocationRequests：quote / quote-entry / 组合 归一成内部请求', () => {
  const r = normalizeLocationRequests({
    quoteTexts: ['abc', '中文引用'],
    quoteEntries: ['module.prop'],
    entryRestriction: 'service.sh',
  });
  assert.equal(r.requests.length, 3);
  assert.equal(r.requests[0].kind, 'quote');
  assert.deepEqual(r.requests[0].bytes, Buffer.from('abc', 'utf8'));
  assert.equal(r.requests[0].entry, 'service.sh', '--entry 限制对 quote 生效');
  assert.equal(r.requests[1].bytes.toString('utf8'), '中文引用');
  assert.equal(r.requests[2].kind, 'whole-entry');
  assert.equal(r.requests[2].entry, 'module.prop');
  assert.equal(r.reportMeta, null);
});

test('normalizeQuoteItems：字符串数组 / 对象数组 / {quotes} 包装 三种形态', () => {
  const a = normalizeQuoteItems(['x', 'y']);
  assert.equal(a.length, 2);
  assert.equal(a[0].kind, 'quote');

  const b = normalizeQuoteItems([
    { entry: 'module.prop' },
    { file: 'service.sh', quote: 'rm -rf /data' },
    { path: 'a.sh', text: 'echo hi', claimedFile: 'a.sh' },
  ]);
  assert.equal(b[0].kind, 'whole-entry');
  assert.equal(b[0].entry, 'module.prop');
  assert.equal(b[1].kind, 'quote');
  assert.equal(b[1].entry, 'service.sh');
  assert.equal(b[2].claimedFile, 'a.sh');

  const c = normalizeQuoteItems({ quotes: [{ quote: 'q' }] });
  assert.equal(c.length, 1);
  assert.throws(() => normalizeQuoteItems({ nope: [] }), /必须是数组/);
  assert.throws(() => normalizeQuoteItems([{ entry: 'x', quote: 123 }]), /quote 必须是字符串/);
  assert.throws(() => normalizeQuoteItems([{ noQuote: true }]), /既没有 quote/);
});

test('normalizeLocationRequests：未成立/无 hits/未知 schema 的举报直接拒绝，不静默放行', () => {
  assert.throws(
    () => normalizeLocationRequests({ report: { schema: REPORT_TODO_SCHEMA, reportId: 'r1', verdict: { established: false } } }),
    /established 不是 true/,
  );
  assert.throws(
    () => normalizeLocationRequests({ report: { schema: REPORT_TODO_SCHEMA, reportId: 'r2', verdict: { established: true, hits: [] } } }),
    /没有已定位的 verdict.hits/,
  );
  assert.throws(
    () => normalizeLocationRequests({ report: { schema: 'sukisu-unknown-v9' } }),
    /本命令只认/,
  );
  assert.throws(
    () => normalizeLocationRequests({
      report: { schema: REPORT_EVIDENCE_SCHEMA, verdict: { established: true, thresholds: { locatedAll: true }, hits: [] } },
      quoteFile: { schema: REPORT_EVIDENCE_SCHEMA, verdict: { hits: [] } },
    }),
    /二选一/,
  );
});

/* ------------------------------------------------------------------ 成功主链路 */

test('reason=other 默认路径：--quote 定位真实字节，产出能过 verifyReportEvidenceDoc 的证据', async () => {
  const r = await collect({ reason: 'other' });
  assert.equal(r.ok, true, r.why);
  assert.equal(r.files.length, 1);
  const doc = r.files[0].evidence;
  assert.equal(doc.schema, REPORT_EVIDENCE_SCHEMA);
  assert.equal(doc.reportId, `maintainer-takedown-${ID}-${VC}`);
  assert.equal(doc.package.id, ID);
  assert.equal(doc.package.sha256, ZIP_SHA);
  assert.equal(doc.package.assetUrl, ZIP_URL);
  assert.equal(doc.package.assetName, `${ZIP_SHA}.zip`);
  assert.equal(doc.package.releaseTag, 'assets-v1');
  assert.equal(doc.verdict.established, true);
  assert.equal(doc.verdict.code, 'located');
  assert.equal(doc.verdict.thresholds.identified, true);
  assert.equal(doc.verdict.thresholds.locatedAll, true);
  assert.deepEqual(doc.verdict.misses, []);
  assert.deepEqual(doc.verdict.unreadableEntries, []);
  assert.equal(doc.verdict.hits.length, 1);
  const hit = doc.verdict.hits[0];
  assert.equal(hit.entry, 'service.sh');
  assert.ok(hit.entryOffset > 0, '命中偏移应是条目内字节偏移，不是 0 硬编码');
  const entryBytes = readZipEntry(ZIP_BYTES, 'service.sh');
  const needle = Buffer.from(SERVICE_QUOTE, 'utf8');
  assert.equal(hit.entryOffset, entryBytes.indexOf(needle));
  assert.equal(hit.quoteBytes, needle.length);
  assert.equal(hit.quoteSha256, sha256Hex(needle));
  assert.equal(hit.claimedFile, 'service.sh');
  // 文件名必须是证据字节自身的 sha256（内容寻址）。
  assert.equal(r.files[0].path, evidencePathFor(r.files[0].bytes));
  // 复核器独立取包 + 读条目 + 切字节，必须通过。
  const v = verifyWithRealZip(doc);
  assert.equal(v.ok, true, JSON.stringify(v.problems));
  assert.equal(v.checked, 1);
});

test('reason=malware（第二个常用 reason）同样默认产出合法报告证据', async () => {
  const r = await collect({
    reason: 'malware',
    note: '', // 不传 --note 时证据 reason 才回落到分类中文标签
    locations: normalizeLocationRequests({ quoteEntries: ['module.prop'] }),
  });
  assert.equal(r.ok, true, r.why);
  const doc = r.files[0].evidence;
  assert.equal(doc.schema, REPORT_EVIDENCE_SCHEMA);
  assert.match(doc.reason, /恶意行为/);
  const hit = doc.verdict.hits[0];
  assert.equal(hit.entry, 'module.prop');
  assert.equal(hit.entryOffset, 0, '整条条目取证从偏移 0 开始');
  assert.equal(hit.quoteBytes, Buffer.from(PROP, 'utf8').length);
  assert.equal(hit.quoteSha256, sha256Hex(Buffer.from(PROP, 'utf8')));
  const v = verifyWithRealZip(doc);
  assert.equal(v.ok, true, JSON.stringify(v.problems));
});

test('多条定位（quote + 整条条目）合并为多个 hits 且去重', async () => {
  const r = await collect({
    locations: normalizeLocationRequests({
      quoteTexts: [SERVICE_QUOTE],
      quoteEntries: ['module.prop'],
    }),
  });
  assert.equal(r.ok, true, r.why);
  assert.equal(r.files[0].evidence.verdict.hits.length, 2);
  const v = verifyWithRealZip(r.files[0].evidence);
  assert.equal(v.ok, true, JSON.stringify(v.problems));
});

test('--report（sukisu-report-todo-v1）坐标被重新逐字节复核，reporter 是举报人而非被处置作者', async () => {
  // 先用真实包算出一条合法 hit，再拼成 Worker 形状的举报待办。
  const first = await collect({});
  assert.equal(first.ok, true, first.why);
  const hit = first.files[0].evidence.verdict.hits[0];
  const todo = {
    schema: REPORT_TODO_SCHEMA,
    reportId: 'rpt_test_20261227_1',
    at: '2026-12-27T01:02:03.000Z',
    reported: { id: ID, versionCode: VC, sha256: ZIP_SHA, assetName: `${ZIP_SHA}.zip`, size: ZIP_BYTES.length },
    reporter: { coolapkUid: '20086002', uploader: '热心举报人' },
    reason: '举报：脚本含删除命令',
    verdict: {
      established: true, code: 'located',
      thresholds: { identified: true, locatedAll: true },
      hits: [hit], misses: [], unreadableEntries: [],
    },
  };
  const r = await collect({ locations: normalizeLocationRequests({ report: todo }) });
  assert.equal(r.ok, true, r.why);
  const doc = r.files[0].evidence;
  assert.equal(doc.reportId, 'rpt_test_20261227_1');
  assert.equal(doc.reason, '举报：脚本含删除命令');
  assert.deepEqual(doc.reporter, { coolapkUid: '20086002', uploader: '热心举报人' });
  assert.equal(r.files[0].subject, undefined, '举报人绝不能被挂成台账 subject（被处置作者）');
  const fields = ledgerFieldsFrom(r);
  assert.equal(fields.subject, undefined, 'ledgerFieldsFrom 不得从证据 reporter 推导被处置作者');
  const v = verifyWithRealZip(doc);
  assert.equal(v.ok, true, JSON.stringify(v.problems));
});

test('--report 复用的坐标被篡改（quoteSha256 对不上）时拒写', async () => {
  const first = await collect({});
  const bad = JSON.parse(JSON.stringify(first.files[0].evidence));
  bad.verdict.hits[0].quoteSha256 = '0'.repeat(64);
  const r = await collect({ locations: normalizeLocationRequests({ report: bad }) });
  assert.equal(r.ok, false);
  assert.match(r.why, /复核失败/);
});

test('来源增强：pending/PR/审核评论来自 harvest 时进 sources，subject 取投稿作者且与举报人分离', async () => {
  const first = await collect({});
  const hit = first.files[0].evidence.verdict.hits[0];
  const todo = {
    schema: REPORT_TODO_SCHEMA,
    reportId: 'rpt_9',
    reported: { id: ID, versionCode: VC, sha256: ZIP_SHA },
    reporter: { coolapkUid: '20086002' },
    reason: '举报',
    verdict: { established: true, thresholds: { locatedAll: true }, hits: [hit] },
  };
  const hEvidence = {
    schema: 'sukisu-evidence-v1',
    subject: { coolapkUid: '10086001', username: '被处置作者' },
    package: { sha256: ZIP_SHA },
    pr: { number: 197, url: 'https://github.com/o/r/pull/197' },
    pending: {
      path: `pending/${ID}/${VC}.json`,
      commitSha: 'a'.repeat(40),
      commitSubject: `pending: ${ID} ${VC} (#197)`,
    },
    report: { commentId: 555, commentUrl: 'https://github.com/o/r/issues/197#issuecomment-555' },
  };
  const hBytes = canonicalBytes(hEvidence);
  // 与真实 harvest() 输出同形：包装层只有 path/bytes/evidence，pr/subject 都在 evidence 文档里。
  const harvest = async () => ({
    ok: true,
    files: [{ path: evidencePathFor(hBytes), bytes: hBytes, evidence: hEvidence }],
    notes: [], matched: 1, scanned: 1,
  });
  const r = await collect({ harvest, locations: normalizeLocationRequests({ report: todo }) });
  assert.equal(r.ok, true, r.why);
  const doc = r.files[0].evidence;
  // 举报人是 20086002，被处置作者是 10086001，两层各归各位。
  assert.equal(doc.reporter.coolapkUid, '20086002');
  assert.equal(r.files[0].subject.coolapkUid, '10086001');
  assert.equal(r.files[0].pr, 197);
  assert.deepEqual(doc.sources.pending, {
    path: `pending/${ID}/${VC}.json`,
    commitSha: 'a'.repeat(40),
    commitSubject: `pending: ${ID} ${VC} (#197)`,
  });
  assert.deepEqual(doc.sources.pr, { number: 197, url: 'https://github.com/o/r/pull/197' });
  assert.equal(doc.sources.auditComment.id, 555);
  const fields = ledgerFieldsFrom(r);
  assert.deepEqual(fields.subject, { coolapkUid: '10086001', username: '被处置作者' });
  assert.equal(fields.evidence[0].pr, 197);
  const v = verifyWithRealZip(doc);
  assert.equal(v.ok, true, JSON.stringify(v.problems));
});

/* ------------------------------------------------------------------ 失败矩阵（fail-closed） */

test('缺任何定位输入：拒写并给出可操作指引', async () => {
  const r = await collect({ locations: normalizeLocationRequests({}) });
  assert.equal(r.ok, false);
  assert.match(r.why, /没有任何定位输入/);
  assert.match(r.why, /--quote-entry/);
});

test('引用在包里逐字找不到：报「找不到」而不是写空 hits', async () => {
  const r = await collect({ locations: normalizeLocationRequests({ quoteTexts: ['这段原文在包里根本不存在\n第二行'] }) });
  assert.equal(r.ok, false);
  assert.match(r.why, /逐字找不到/);
  assert.match(r.why, /不做空格\/标点\/换行折叠/);
});

test('限定条目不存在 / 限定条目里找不到：错误分开', async () => {
  const missing = await collect({
    locations: normalizeLocationRequests({ quoteEntries: ['no-such-entry.sh'] }),
  });
  assert.equal(missing.ok, false);
  assert.match(missing.why, /读不出来/);

  const scoped = await collect({
    locations: normalizeLocationRequests({ quoteTexts: [SERVICE_QUOTE], entryRestriction: 'module.prop' }),
  });
  assert.equal(scoped.ok, false);
  assert.match(scoped.why, /逐字找不到/);
});

test('--quote-entry 指向 0 字节条目（空文件/目录条目）：拒写，不产 quoteBytes=0 的无效 hit', async () => {
  const emptyZip = makeZip([
    { name: 'module.prop', data: PROP },
    { name: 'empty.sh', data: '' },
    { name: 'dir/', data: '' },
  ]);
  const emptySha = sha256Hex(emptyZip);
  const s = sandbox();
  seedIndex(s.dir, { sha: emptySha, zipUrl: `https://github.com/x/y/releases/download/assets-v1/${emptySha}.zip` });
  for (const entryName of ['empty.sh', 'dir/']) {
    const r = await collect({
      sandbox: s,
      selectors: selectors({ sha256: emptySha }),
      download: async () => emptyZip,
      locations: normalizeLocationRequests({ quoteEntries: [entryName] }),
    });
    assert.equal(r.ok, false, `${entryName} 应被拒`);
    assert.match(r.why, /0 字节/);
    assert.match(r.why, /quoteBytes/);
  }
});

test('索引锚点缺失：id 不存在 / sha 不匹配 / 无 zipUrl 都在取包前拒绝', async () => {
  const noId = await collect({ selectors: selectors({ id: 'ghost_mod' }) });
  assert.equal(noId.ok, false);
  assert.match(noId.why, /索引里没有 id=ghost_mod/);

  const noSha = await collect({ selectors: selectors({ sha256: 'd'.repeat(64) }) });
  assert.equal(noSha.ok, false);
  assert.match(noSha.why, /没有 [0-9a-f]{12} 这一枚产物/);

  // 直接手写索引 JSON：buildIndex 会把非法 zipUrl 的版本丢掉，那样测不到 zipUrl 这一格。
  const s = sandbox();
  const badPath = path.join(s.dir, 'json', 'modules.json');
  fs.writeFileSync(badPath, JSON.stringify({
    name: 'x', lastUpdate: 0,
    modules: [{
      id: ID,
      versions: [{ version: '1.0', versionCode: VC, zipUrl: 'not-a-url', size: 1, time: 1, sha256: ZIP_SHA }],
    }],
  }));
  const noUrl = await collect({ sandbox: s, indexFile: badPath });
  assert.equal(noUrl.ok, false);
  assert.match(noUrl.why, /zipUrl/);
});

test('下载字节实算摘要不符 / 下载抛错 / 索引损坏：全部 fail-closed', async () => {
  const mismatch = await collect({ download: async () => Buffer.from('wrong package bytes') });
  assert.equal(mismatch.ok, false);
  assert.match(mismatch.why, /实算 sha256/);

  const boom = await collect({ download: async () => { throw new Error('network down'); } });
  assert.equal(boom.ok, false);
  assert.match(boom.why, /下载索引锚定的处置包失败/);
  assert.match(boom.why, /network down/);

  const s = sandbox();
  const broken = path.join(s.dir, 'json', 'modules.json');
  fs.writeFileSync(broken, '{ this is not json');
  const badIndex = await collect({ sandbox: s, indexFile: broken });
  assert.equal(badIndex.ok, false);
  assert.match(badIndex.why, /读不懂索引/);

  const noIndex = await collectReportEvidence({
    selectors: selectors(),
    locations: normalizeLocationRequests({ quoteTexts: [SERVICE_QUOTE] }),
    deps: { harvest: noHarvest },
  });
  assert.equal(noIndex.ok, false);
  assert.match(noIndex.why, /缺少索引文件/);
});

test('--report 指向另一枚产物（id/sha 不一致）时拒绝挂载', async () => {
  const first = await collect({});
  const doc = JSON.parse(JSON.stringify(first.files[0].evidence));
  doc.package.id = 'other_mod';
  const r1 = await collect({ locations: normalizeLocationRequests({ report: doc }) });
  assert.equal(r1.ok, false);
  assert.match(r1.why, /不是同一个/);

  const doc2 = JSON.parse(JSON.stringify(first.files[0].evidence));
  doc2.package.sha256 = 'e'.repeat(64);
  const r2 = await collect({ locations: normalizeLocationRequests({ report: doc2 }) });
  assert.equal(r2.ok, false);
  assert.match(r2.why, /不是同一枚产物/);
});

/* ------------------------------------------------------------------ 字节级定位语义 */

test('resolveHitsInZip：中文按 UTF-8 字节偏移定位（不是字符下标）', () => {
  const text = '备注：你好世界\n';
  const zip = makeZip([{ name: 'note.txt', data: text }]);
  const needle = Buffer.from('你好世界', 'utf8');
  const hit = resolveHitsInZip(zip, [{ kind: 'quote', bytes: needle }])[0];
  const bytes = Buffer.from(text, 'utf8');
  assert.equal(hit.entryOffset, bytes.indexOf(needle));
  assert.equal(hit.quoteBytes, needle.length);
  assert.equal(checkOneHit(hit, bytes), null);
});

test('resolveHitsInZip：大条目（>1MiB 默认读取上限）不会挡住小条目里的引用', () => {
  // 第一个条目 2MiB 全是同一字节（deflate 后极小），验证报告扫描用的是 24MiB 宽上限，
  // 而不是 module.prop 读取路径的 1MiB。
  const big = Buffer.alloc(2 * 1024 * 1024, 0x61);
  const zip = makeZip([
    { name: 'big.bin', data: big },
    { name: 'module.prop', data: `${PROP}\nUNIQUE_MARKER_42\n` },
  ]);
  const hits = resolveHitsInZip(zip, [{ kind: 'quote', bytes: Buffer.from('UNIQUE_MARKER_42') }]);
  assert.equal(hits.length, 1);
  assert.equal(hits[0].entry, 'module.prop');
});

test('resolveHitsInZip：不是 zip 容器时抛错（由 collect 转成清晰失败）', () => {
  assert.throws(() => resolveHitsInZip(Buffer.from('plain text, not zip'), [{ kind: 'quote', bytes: Buffer.from('x') }]), /zip/);
});

/* ------------------------------------------------------------------ 文件输入 */

test('loadLocationInputs：从临时 JSON 读 --quote-file 数组与 --report，坏文件/缺文件报错', () => {
  const s = sandbox();
  const quotesFile = path.join(s.dir, 'quotes.json');
  fs.writeFileSync(quotesFile, JSON.stringify([SERVICE_QUOTE, { entry: 'module.prop' }]));
  const loaded = loadLocationInputs({ 'quote-file': 'quotes.json' }, { root: s.dir });
  assert.equal(loaded.requests.length, 2);

  const reportFile = path.join(s.dir, 'report.json');
  fs.writeFileSync(reportFile, JSON.stringify({
    schema: REPORT_TODO_SCHEMA,
    reportId: 'r',
    verdict: { established: true, hits: [{ entry: 'service.sh', entryOffset: 0, quoteBytes: 1, quoteSha256: SHA('a') }] },
  }));
  const rep = loadLocationInputs({ report: 'report.json' }, { root: s.dir });
  assert.equal(rep.requests[0].kind, 'hit');

  assert.throws(() => loadLocationInputs({ 'quote-file': 'missing.json' }, { root: s.dir }), /读不到/);
  const bad = path.join(s.dir, 'bad.json');
  fs.writeFileSync(bad, '{oops');
  assert.throws(() => loadLocationInputs({ 'quote-file': 'bad.json' }, { root: s.dir }), /不是合法 JSON/);

  // --entry 缺值被 parseArgs 记成 true：要清晰报错，而不是去定位名为 "true" 的条目。
  assert.throws(() => loadLocationInputs({ entry: true }, { root: s.dir }), /--entry 必须跟一个 zip 内条目名/);
});

test('revoke parseArgs：--quote / --quote-entry 可重复收集为数组；缺值给 true 由使用处报错', () => {
  const a = parseRevokeArgs(['--id', ID, '--quote', 'one', '--quote', 'two', '--quote-entry', 'module.prop']);
  assert.deepEqual(a.quote, ['one', 'two']);
  assert.deepEqual(a['quote-entry'], ['module.prop']);
  const b = parseRevokeArgs(['--quote', '--quote-entry', 'module.prop']);
  assert.deepEqual(b.quote, [true]);
});

/* ------------------------------------------------------------------ revoke.main 端到端 */

function revokeArgs(s, extra) {
  return [
    '--ledger', s.ledgerPath, '--index', s.indexPath, '--pending', s.pendingPath,
    '--evidence-dir', s.evidenceDir,
    '--id', ID, '--version-code', String(VC), '--sha256', ZIP_SHA,
    '--kind', 'revoke', '--by', BY, '--note', '维护者处置',
    ...extra,
  ];
}

async function runRevoke(s, extra, deps = {}) {
  const io = quietIo();
  const rc = await revokeMain(revokeArgs(s, extra), io, {
    download: async () => ZIP_BYTES,
    harvest: noHarvest,
    ...deps,
  });
  return { rc, io };
}

function readLedger(s) {
  return JSON.parse(fs.readFileSync(s.ledgerPath, 'utf8'));
}
function readWrittenEvidence(s, ref) {
  const abs = path.join(s.evidenceDir, ...ref.file.split('/'));
  return JSON.parse(fs.readFileSync(abs, 'utf8'));
}

test('revoke.main reason=other --quote-entry：rc=0，台账与证据落盘且证据通过复核', async () => {
  const s = sandbox();
  const { rc, io } = await runRevoke(s, ['--reason', 'other', '--quote-entry', 'module.prop']);
  assert.equal(rc, 0, io.out.join('\n'));
  const ledger = readLedger(s);
  const entry = ledger.dispositions[0];
  assert.equal(entry.reason, 'other');
  assert.equal(entry.by, BY);
  assert.equal(entry.evidence.length, 1);
  assert.match(entry.evidence[0].file, /^evidence\/[0-9a-f]{64}\.json$/);
  const doc = readWrittenEvidence(s, entry.evidence[0]);
  assert.equal(doc.schema, REPORT_EVIDENCE_SCHEMA);
  const v = verifyWithRealZip(doc);
  assert.equal(v.ok, true, JSON.stringify(v.problems));
  assert.ok(io.out.some((l) => l.includes('报告证据')), '日志要区分报告证据与探针证据');
  fs.rmSync(s.dir, { recursive: true, force: true });
});

test('revoke.main reason=malware --quote：rc=0 且逐字证据通过', async () => {
  const s = sandbox();
  const { rc, io } = await runRevoke(s, ['--reason', 'malware', '--quote', SERVICE_QUOTE]);
  assert.equal(rc, 0, io.out.join('\n'));
  const entry = readLedger(s).dispositions[0];
  const doc = readWrittenEvidence(s, entry.evidence[0]);
  const v = verifyWithRealZip(doc);
  assert.equal(v.ok, true, JSON.stringify(v.problems));
  assert.equal(doc.verdict.hits[0].entry, 'service.sh');
  fs.rmSync(s.dir, { recursive: true, force: true });
});

test('reason 枚举里除 test-probe 外的全部常规项：生产者都出报告证据并通过复核', async () => {
  const normalReasons = REASONS.filter((r) => r !== 'test-probe');
  assert.deepEqual(normalReasons.sort(), ['abandoned', 'copyright', 'impersonation', 'malware', 'other', 'policy', 'security']);
  for (const reason of normalReasons) {
    const r = await collect({ reason, locations: normalizeLocationRequests({ quoteEntries: ['module.prop'] }) });
    assert.equal(r.ok, true, `${reason}: ${r.why}`);
    const doc = r.files[0].evidence;
    assert.equal(doc.schema, REPORT_EVIDENCE_SCHEMA, reason);
    // doc.reason 与线上样例同形：放公示说明文案；处置分类码（reason）在台账条目上。
    assert.equal(doc.reason, '维护者处置', reason);
    const v = verifyWithRealZip(doc);
    assert.equal(v.ok, true, `${reason}: ${JSON.stringify(v.problems)}`);
  }
});

test('revoke.main --quote-file（JSON 数组）同样走报告证据链', async () => {
  const s = sandbox();
  const qf = path.join(s.dir, 'quotes.json');
  fs.writeFileSync(qf, JSON.stringify([{ entry: 'service.sh', quote: SERVICE_QUOTE }]));
  const { rc, io } = await runRevoke(s, ['--reason', 'policy', '--quote-file', qf]);
  assert.equal(rc, 0, io.out.join('\n'));
  const entry = readLedger(s).dispositions[0];
  const doc = readWrittenEvidence(s, entry.evidence[0]);
  assert.equal(doc.schema, REPORT_EVIDENCE_SCHEMA);
  assert.equal(doc.verdict.hits[0].entry, 'service.sh');
  fs.rmSync(s.dir, { recursive: true, force: true });
});

test('revoke.main 普通处置缺定位：rc=5，台账与证据都不写', async () => {
  const s = sandbox();
  const { rc, io } = await runRevoke(s, ['--reason', 'other']);
  assert.equal(rc, 5);
  assert.match(io.out.join('\n'), /没法生成能过 approve 复核的/);
  assert.match(io.out.join('\n'), /--quote-entry/);
  assert.equal(fs.existsSync(s.ledgerPath), false, '证据失败时不许写台账（半套状态比不写更糟）');
  assert.equal(fs.existsSync(s.evidenceDir), false, '证据目录也不该被创建');
  fs.rmSync(s.dir, { recursive: true, force: true });
});

test('revoke.main 普通处置引用找不到：rc=5 且不写台账', async () => {
  const s = sandbox();
  const { rc } = await runRevoke(s, ['--reason', 'security', '--quote', '包内绝对没有的一句话zzz']);
  assert.equal(rc, 5);
  assert.equal(fs.existsSync(s.ledgerPath), false);
  fs.rmSync(s.dir, { recursive: true, force: true });
});

test('revoke.main --dry-run 普通处置：先收集证据但不落任何文件、不重算索引', async () => {
  const s = sandbox();
  const before = fs.readFileSync(s.indexPath, 'utf8');
  const { rc, io } = await runRevoke(s, ['--reason', 'other', '--quote-entry', 'module.prop', '--dry-run']);
  assert.equal(rc, 0, io.out.join('\n'));
  assert.match(io.out.join('\n'), /--dry-run：没写任何文件/);
  assert.equal(fs.existsSync(s.ledgerPath), false);
  assert.equal(fs.existsSync(s.evidenceDir), false);
  assert.equal(fs.readFileSync(s.indexPath, 'utf8'), before, 'dry-run 不许重算索引');
  fs.rmSync(s.dir, { recursive: true, force: true });
});

test('revoke.main test-probe 回归：仍写 sukisu-evidence-v1，且不下载/不跑报告定位', async () => {
  const s = sandbox({ index: false });
  fs.writeFileSync(s.indexPath, JSON.stringify({ name: 'x', lastUpdate: 0, modules: [] }));
  const probeEvidence = {
    schema: 'sukisu-evidence-v1',
    subject: { coolapkUid: '10086001', username: '探针作者' },
    package: { sha256: ZIP_SHA },
    pr: { number: 7, url: 'https://github.com/o/r/pull/7' },
    pending: { path: 'pending/probe-x/1.json', commitSha: 'a'.repeat(40), commitSubject: 'pending: probe-x 1 (#7)' },
    report: { commentId: 5001, commentUrl: 'https://github.com/o/r/pull/7#issuecomment-5001' },
  };
  const bytes = canonicalBytes(probeEvidence);
  const harvest = async () => ({
    ok: true,
    files: [{
      path: evidencePathFor(bytes), bytes, evidence: probeEvidence,
      pr: 7, subject: probeEvidence.subject,
    }],
    notes: [], matched: 1, scanned: 1,
  });
  const io = quietIo();
  const rc = await revokeMain([
    '--ledger', s.ledgerPath, '--index', s.indexPath, '--pending', s.pendingPath,
    '--evidence-dir', s.evidenceDir,
    '--id', 'probe-x', '--sha256', ZIP_SHA,
    '--kind', 'revoke', '--reason', 'test-probe', '--by', BY,
  ], io, {
    harvest,
    download: async () => { throw new Error('探针链路不应下载报告证据包'); },
  });
  assert.equal(rc, 0, io.out.join('\n'));
  const entry = readLedger(s).dispositions[0];
  assert.equal(entry.reason, 'test-probe');
  const doc = readWrittenEvidence(s, entry.evidence[0]);
  assert.equal(doc.schema, 'sukisu-evidence-v1');
  assert.equal(doc.subject.coolapkUid, '10086001');
  assert.ok(io.out.some((l) => l.includes('探针审核证据')));
  fs.rmSync(s.dir, { recursive: true, force: true });
});

test('revoke.main deny+test-probe 矛盾组合：rc=2 拒绝，不写台账/证据（与复核器 isProbe 分支对齐）', async () => {
  const s = sandbox({ index: false });
  fs.writeFileSync(s.indexPath, JSON.stringify({ name: 'x', lastUpdate: 0, modules: [] }));
  const io = quietIo();
  const rc = await revokeMain([
    '--ledger', s.ledgerPath, '--index', s.indexPath, '--pending', s.pendingPath,
    '--evidence-dir', s.evidenceDir,
    '--id', 'probe-x', '--sha256', ZIP_SHA,
    '--kind', 'deny', '--reason', 'test-probe', '--by', BY,
  ], io, { download: async () => { throw new Error('不应进入证据收集'); } });
  assert.equal(rc, 2);
  assert.match(io.out.join('\n'), /探针档只用于 kind=revoke/);
  assert.equal(fs.existsSync(s.ledgerPath), false);
  assert.equal(fs.existsSync(s.evidenceDir), false);
  fs.rmSync(s.dir, { recursive: true, force: true });
});

test('revoke.main --no-harvest 逃生口：普通处置照写台账但不带 evidence（语义不变）', async () => {
  const s = sandbox();
  const { rc } = await runRevoke(s, ['--reason', 'other', '--no-harvest']);
  assert.equal(rc, 0);
  const entry = readLedger(s).dispositions[0];
  assert.equal(entry.reason, 'other');
  assert.equal('evidence' in entry, false);
  assert.equal(fs.existsSync(s.evidenceDir), false);
  fs.rmSync(s.dir, { recursive: true, force: true });
});

/* ------------------------------------------------------------------ 真 git 整步复核 */

const G = (cwd, ...args) => execFileSync('git', args, { cwd, encoding: 'utf8' });

test('真 git：revoke 写出的 reason=other 台账 PR 能被 reviewLedgerPr 复核 ok（首次 approve 链路）', async () => {
  const s = sandbox();
  // 台账里的 evidence.file 是相对仓库根的 evidence/<sha>.json；git 复核从 HEAD 取这个路径，
  // 所以真 git 夹具的证据目录必须就是仓库根（非 git 的落盘测试才用 evidence-out 子目录）。
  s.evidenceDir = s.dir;
  // 基线提交：含目标版本的索引 + 空 v2 台账。
  fs.writeFileSync(s.ledgerPath, JSON.stringify({
    schema: 'sukisu-dispositions-v2', lastUpdate: 0, dispositions: [],
  }, null, 2) + '\n');
  G(s.dir, 'init', '-q', '-b', 'main');
  G(s.dir, 'config', 'user.name', 't');
  G(s.dir, 'config', 'user.email', 't@example.invalid');
  G(s.dir, 'add', '-A');
  G(s.dir, 'commit', '-qm', 'chore: base index and empty ledger');
  // 真实 CI 里 baseRef 是 origin/main（PR 基线），HEAD 在 PR 分支上；本地夹具用固定分支模拟，
  // 否则直接在 main 上提交会让 main 与 HEAD 指向同一枚提交，touched 永远为空。
  G(s.dir, 'branch', 'base-main');

  const { rc, io } = await runRevoke(s, ['--reason', 'other', '--quote-entry', 'module.prop']);
  assert.equal(rc, 0, io.out.join('\n'));
  G(s.dir, 'add', '-A');
  G(s.dir, 'commit', '-qm', 'chore(dispose): revoke revoke_demo');

  const result = await reviewLedgerPr({
    cwd: s.dir,
    baseRef: 'base-main',
    headRef: 'HEAD',
    deps: {
      download: async () => ZIP_BYTES,
      // 仓库内没有 audit/scan.mjs（CI 由 audit-bundle 落到 audit/），两个接缝都注入以绕过加载。
      readEntry: (zipPath, name) => readZipEntry(fs.readFileSync(zipPath), name),
      readAll: () => { throw new Error('报告证据路径不应调用 readAll'); },
    },
  });
  assert.ok(!result.fatal, result.notes.join('\n'));
  const review = result.reviews[SEAL_SHA];
  assert.ok(review, `应产出 ${SEAL_SHA} 的复核结论：${JSON.stringify(result.reviews)}`);
  assert.equal(review.ok, true, review.reason);
  assert.match(review.summary, /逐字复核：1 段引用/);
  fs.rmSync(s.dir, { recursive: true, force: true });
});

test('真 git：报告证据与处置 sha 不一致时 reviewLedgerPr 判红（防自带包/错挂）', async () => {
  const s = sandbox();
  s.evidenceDir = s.dir;
  fs.writeFileSync(s.ledgerPath, JSON.stringify({
    schema: 'sukisu-dispositions-v2', lastUpdate: 0, dispositions: [],
  }, null, 2) + '\n');
  G(s.dir, 'init', '-q', '-b', 'main');
  G(s.dir, 'config', 'user.name', 't');
  G(s.dir, 'config', 'user.email', 't@example.invalid');
  G(s.dir, 'add', '-A');
  G(s.dir, 'commit', '-qm', 'base');
  G(s.dir, 'branch', 'base-main');

  // 正常生成后篡改台账选择器 sha（模拟错挂到另一枚产物）：复核器在「base 索引锚点」这一步判红。
  const { rc } = await runRevoke(s, ['--reason', 'other', '--quote-entry', 'module.prop']);
  assert.equal(rc, 0);
  const ledger = readLedger(s);
  ledger.dispositions[0].sha256 = 'f'.repeat(64);
  fs.writeFileSync(s.ledgerPath, JSON.stringify(ledger, null, 2) + '\n');
  G(s.dir, 'add', '-A');
  G(s.dir, 'commit', '-qm', 'tamper selector sha');

  const result = await reviewLedgerPr({
    cwd: s.dir,
    baseRef: 'base-main',
    headRef: 'HEAD',
    deps: {
      download: async () => ZIP_BYTES,
      readEntry: (zipPath, name) => readZipEntry(fs.readFileSync(zipPath), name),
      readAll: () => { throw new Error('unused'); },
    },
  });
  const review = result.reviews[SEAL_SHA];
  assert.equal(review.ok, false);
  assert.match(review.reason, /没有 ffffffffffff 这一枚产物/);
  fs.rmSync(s.dir, { recursive: true, force: true });
});
