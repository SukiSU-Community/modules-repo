#!/usr/bin/env node
/**
 * report-evidence.mjs —— 非探针处置的「举报证据」生产者（schema: sukisu-report-evidence-v1）。
 *
 * 为什么要有这个模块：
 *   `harvest-evidence.mjs` 固化的是 §8 审核证据 `sukisu-evidence-v1`（pending 记录 + 审核评论），
 *   它只服务 `reason=test-probe` 那一条窄路。`verify-report-evidence.mjs` 对**所有其他 reason**
 *   （malware / policy / copyright / impersonation / security / abandoned / other，以及 deny）
 *   只认 `sukisu-report-evidence-v1`：`verdict.established===true`、`thresholds.locatedAll===true`、
 *   非空 `hits`（每条都有真实的 `entry` / `entryOffset` / `quoteBytes` / `quoteSha256`），
 *   且 `package.sha256` 必须等于处置点名、base 索引里那枚已发布产物。
 *
 *   2026-12-27 之前 revoke.mjs 对非探针处置也调 harvest()，写出的却是探针 schema，
 *   于是 reason=other 的处置 PR 第一次 approve 必挂（复核器直接判 schema 不符）。
 *   本模块把「从真实数据算证据」这条生产链补齐：
 *
 *     1. 锚点：读工作树 `json/modules.json`（revoke 在重算索引之前跑，它就是 main 那份索引），
 *        用与复核器**同一份** `publishedVersion` 找到处置点名的已发布产物 —— 取包地址只认索引，
 *        不认输入 JSON 自带的 zipUrl（第 0 跳，防「自带一枚包给自己造绿结论」）；
 *     2. 取包：按索引 zipUrl 下载，实算 sha256 必须等于处置/索引声明的那一枚；
 *     3. 解压：用仓库自带的 `lib/zip.mjs` 先读中央目录，再**按需解压**命中的条目并按名缓存
 *        （不一次性展开整包；单条目上限 24MiB，与复核器 ENTRY_LIMIT 同值）。口径对齐 Worker
 *        `locateQuoteInZip`：按中央目录顺序逐条扫描、命中即停；条目解压失败记 unread 并继续，
 *        若最终在别的条目命中则不影响结论，若没命中且存在 unread 则报「读不动」而非「不在包里」；
 *     4. 定位：引用来源四种、可叠加 ——
 *          · `--quote <包内原文>`（可重复，字节级逐字搜索，不做折叠；可用 `--entry <条目>` 限定）；
 *          · `--quote-entry <条目名>`（可重复，整条解压条目作为一段引用，偏移 0；0 字节条目直接拒）；
 *          · `--quote-file <JSON>`（字符串数组 / `{entry,file,quote}` 对象数组 / `{quotes|evidence:[...]}`，
 *            也可直接是 report/evidence JSON）；
 *          · `--report <JSON>`（Worker 的 `sukisu-report-todo-v1` 举报待办，或已有的
 *            `sukisu-report-evidence-v1` 证据；坐标会**重新逐字节复核**，不轻信坐标）；
 *     5. 任何一步取不到、对不上、或压根没有定位输入 ⇒ 返回 `{ok:false, why}`，
 *        revoke.mjs 拒写台账与证据。**绝不写一份空 hits / 假坐标的证据**：那种文件在 approve
 *        复核时必红，还会把一次本可补救的处置卡在 PR 外面。
 *
 * 幂等：证据文件字节只由不可变事实决定（包字节、定位坐标、pending/PR 来源、分类文案），
 * 不含运行时间戳；文件名 = 自身字节的 sha256，同输入重跑落回同一文件。
 * 台账里的 `evidence[].at` 时间戳挂在台账侧（见 harvest-evidence.ledgerFieldsFrom）。
 *
 * 只用 node: 内置模块（本仓库硬约束）。
 */
import fs from 'node:fs';
import path from 'node:path';

import {
  ROOT,
  harvest,
  canonicalBytes,
  evidencePathFor,
  sha256Hex,
} from './harvest-evidence.mjs';
import { assertDownloadUrl, downloadToBuffer } from './fetch-pending-zip.mjs';
import { listZipEntries, inflateZipEntry } from './lib/zip.mjs';

/** 与 verify-report-evidence.mjs 的 REPORT_EVIDENCE_SCHEMA 同一个值；测试钉着两处漂移。 */
export const REPORT_EVIDENCE_SCHEMA = 'sukisu-report-evidence-v1';
/** Worker 举报待办记录的 schema（contrib/worker/src/index.ts buildReportRecord）。 */
export const REPORT_TODO_SCHEMA = 'sukisu-report-todo-v1';

/** 非探针 reason 的兜底中文分类名（仅在没有举报原文 / --note 时作为证据里的 reason 文案）。 */
export const REASON_LABELS = {
  malware: '恶意行为（维护者处置分类，逐字定位见 verdict.hits）',
  policy: '违反本站收录规则（维护者处置分类，逐字定位见 verdict.hits）',
  copyright: '版权/授权争议（维护者处置分类，逐字定位见 verdict.hits）',
  impersonation: '冒充他人或既有模块（维护者处置分类，逐字定位见 verdict.hits）',
  security: '存在安全风险或会损坏设备（维护者处置分类，逐字定位见 verdict.hits）',
  abandoned: '作者要求下架，或长期无人维护且有害（维护者处置分类，逐字定位见 verdict.hits）',
  other: '其他（维护者处置分类，逐字定位见 verdict.hits）',
};

/** 展示用摘录上限（字符）；它不参与哈希，哈希永远按完整引用字节计算。 */
const MAX_EXCERPT_CHARS = 500;

function isNonEmptyUrl(s) {
  return typeof s === 'string' && /^https:\/\//i.test(s.trim());
}

/**
 * 这一枚下架指的是「base 的索引里用户真能下到的那一包」吗。
 *
 * 2026-12-27 从 verify-report-evidence.mjs 原样移到这里（生产者与复核器共用同一份锚点判据，
 * 不许在生产侧再抄一份漂移）；verify-report-evidence.mjs 仍然 re-export 它，旧导入路径不变。
 *
 * 为什么必须有这一格：举报证据记录里的 `package.sha256` 与 `assetUrl` 都是**文本**，
 * 一条台账 PR 如果照记录里写的地址去取包，那么一个有写权限的人可以自己在 releases 上
 * 传一枚 `<自己算的 sha>.zip`、再写一条引用它的处置 —— 逐字节复核会全绿，因为它验的
 * 是他自己造的那一包。把对照物换成索引里同 id 同 sha 的**已发布产物**之后，
 * 「验的字节」必须由 main 上那条索引记录决定。取不到对照 ⇒ 这一枚章不成立（宁可不下架）。
 *
 * @returns {{ok:true, version:object}|{ok:false, why:string}}
 */
export function publishedVersion(modules, d) {
  if (!d.id) return { ok: false, why: '处置只有 sha256/uid 选择器，索引里定位不到「下架的是哪一枚已发布产物」；报告证据是产物级复核，请补 --id 与 --sha256（只按 uid 的拉黑过不了这一道）' };
  if (!/^[0-9a-f]{64}$/.test(String(d.sha256 || ''))) {
    return { ok: false, why: `处置没有带 64 位十六进制的 sha256（收到 ${JSON.stringify(d.sha256)}），无从与索引对照；报告证据必须锚定一枚具体产物，请补 --sha256` };
  }
  const versions = modules.filter((m) => m && m.id === d.id)
    .flatMap((m) => (Array.isArray(m.versions) ? m.versions : []));
  if (!versions.length) return { ok: false, why: `索引里没有 id=${d.id} 的任何产物（json/modules.json 读不到或该模块从未发布）` };
  const hit = versions.find((v) => String(v.sha256 || '').trim().toLowerCase() === d.sha256
    && (d.versionCode === undefined || Number(v.versionCode) === Number(d.versionCode)));
  if (!hit) {
    return {
      ok: false,
      why: `索引里 id=${d.id} 没有 ${d.sha256.slice(0, 12)} 这一枚产物`
        + `（索引里是 ${versions.map((v) => String(v.sha256 || '').slice(0, 12)).join(', ') || '空'}）`,
    };
  }
  if (!isNonEmptyUrl(hit.zipUrl)) return { ok: false, why: `索引里那一枚产物没有可取的 zipUrl，逐字复核没有取包地址` };
  return { ok: true, version: hit };
}

/** 一条引用在字节上的复核：坐标合法 + 那段实算摘要对得上。（自 verify-report-evidence.mjs 移入，原样保留。） */
export function checkOneHit(hit, bytes) {
  const where = `${hit.entry}@${hit.entryOffset}`;
  if (!Number.isInteger(hit.entryOffset) || hit.entryOffset < 0) return `${where}：偏移不是非负整数`;
  if (!Number.isInteger(hit.quoteBytes) || hit.quoteBytes <= 0) return `${where}：长度不是正整数`;
  if (!/^[0-9a-f]{64}$/.test(String(hit.quoteSha256 || ''))) return `${where}：那段内容的 sha256 不是 64 位十六进制`;
  const to = hit.entryOffset + hit.quoteBytes;
  if (to > bytes.length) return `${where}：条目只有 ${bytes.length} 字节，切不出 [${hit.entryOffset}, ${to})`;
  const got = sha256Hex(bytes.subarray(hit.entryOffset, to));
  if (got !== String(hit.quoteSha256).toLowerCase()) {
    return `${where}：那 ${hit.quoteBytes} 个字节实算是 ${got.slice(0, 12)}，与记录里的 ${String(hit.quoteSha256).slice(0, 12)} 不是同一段`;
  }
  return null;
}

/** 从 GitHub Release 直链里取回 tag（索引 version 不存 releaseTag 时用它补下载校验）。 */
export function releaseTagFromUrl(zipUrl) {
  const m = String(zipUrl || '').match(/\/releases\/download\/([^/]+)\//);
  return m ? decodeURIComponent(m[1]) : '';
}

function excerptOf(bytes) {
  return bytes.subarray(0, MAX_EXCERPT_CHARS).toString('utf8');
}

/**
 * 把各种定位输入归一成内部请求列表：
 *   { kind:'quote', bytes, entry?, claimedFile? }
 *   { kind:'whole-entry', entry, claimedFile }
 *   { kind:'hit', hit }  —— 已带坐标，稍后重新逐字节复核
 *
 * 同时把 --report / --quote-file 里的举报元信息（reportId/reporter/reason/package）带出来。
 * 输入不合法直接抛错（调用方负责转成清晰的退出信息），绝不静默丢弃。
 */
export function normalizeLocationRequests(input = {}) {
  const {
    quoteTexts = [],
    quoteEntries = [],
    quoteFile = null,
    report = null,
    entryRestriction = null,
  } = input;
  const requests = [];
  let reportMeta = null;

  // 互斥要在吸收任何一份报告之前判：否则 --report 先因坐标不合法抛错，用户看不到「二选一」的指引。
  const quoteFileIsReport = quoteFile && typeof quoteFile === 'object'
    && (quoteFile.schema === REPORT_TODO_SCHEMA || quoteFile.schema === REPORT_EVIDENCE_SCHEMA);
  if (report && quoteFileIsReport) {
    throw new Error('--report 与 --quote-file 同时给了两份报告/证据 JSON：二选一，避免两份坐标互相覆盖');
  }

  const absorbReportDoc = (doc, sourceLabel) => {
    if (!doc || typeof doc !== 'object') throw new Error(`${sourceLabel} 不是 JSON 对象`);
    const schema = String(doc.schema || '');
    if (schema === REPORT_TODO_SCHEMA) {
      const v = doc.verdict || {};
      if (v.established !== true) {
        throw new Error(`${sourceLabel} 的举报 ${doc.reportId || '(无 reportId)'} verdict.established 不是 true（code=${JSON.stringify(v.code || null)}）：未成立或未定位的举报不能作为下架证据；请先用 --quote/--quote-entry 提供包内逐字定位，或让举报在服务端成立后再导出`);
      }
      const hits = Array.isArray(v.hits) ? v.hits : [];
      if (!hits.length) {
        throw new Error(`${sourceLabel} 的举报 ${doc.reportId || '(无 reportId)'} 没有已定位的 verdict.hits：举报记录里只有中和后的摘录、没有可复核坐标，请改用 --quote 或 --quote-entry 从包内取证`);
      }
      for (const hit of hits) requests.push({ kind: 'hit', hit });
      reportMeta = {
        reportId: doc.reportId || null,
        reporter: doc.reporter || null,
        reason: typeof doc.reason === 'string' ? doc.reason : '',
        package: doc.reported || null,
      };
      return;
    }
    if (schema === REPORT_EVIDENCE_SCHEMA) {
      const v = doc.verdict || {};
      const hits = Array.isArray(v.hits) ? v.hits : [];
      if (v.established !== true || v.thresholds?.locatedAll !== true || !hits.length) {
        throw new Error(`${sourceLabel} 不是一份成立且全部定位的 ${REPORT_EVIDENCE_SCHEMA}（需要 established=true、thresholds.locatedAll=true、非空 hits）`);
      }
      for (const hit of hits) requests.push({ kind: 'hit', hit });
      reportMeta = {
        reportId: doc.reportId || null,
        reporter: doc.reporter || null,
        reason: typeof doc.reason === 'string' ? doc.reason : '',
        package: doc.package || null,
      };
      return;
    }
    throw new Error(`${sourceLabel} 的 schema 是 ${JSON.stringify(schema)}，本命令只认 ${REPORT_TODO_SCHEMA} 或 ${REPORT_EVIDENCE_SCHEMA}`);
  };

  if (report) absorbReportDoc(report, '--report');

  if (quoteFile) {
    if (quoteFileIsReport) {
      absorbReportDoc(quoteFile, '--quote-file');
    } else {
      for (const item of normalizeQuoteItems(quoteFile, entryRestriction)) requests.push(item);
    }
  }

  for (const text of [].concat(quoteTexts || [])) {
    if (typeof text !== 'string' || !text.length) {
      throw new Error('--quote 必须跟一段非空的包内原文（可重复传多次）；多条引用建议用 --quote-file');
    }
    requests.push({
      kind: 'quote',
      bytes: Buffer.from(text, 'utf8'),
      ...(entryRestriction ? { entry: String(entryRestriction) } : {}),
    });
  }
  for (const name of [].concat(quoteEntries || [])) {
    if (typeof name !== 'string' || !name.trim()) throw new Error('--quote-entry 必须跟一个 zip 内条目名（如 module.prop）');
    requests.push({ kind: 'whole-entry', entry: name.trim(), claimedFile: name.trim() });
  }

  return { requests, reportMeta };
}

/**
 * 解析 --quote-file 的 JSON：
 *   - 字符串数组：每条是一段原文，在全部条目里逐字搜索；
 *   - 对象数组：{ file?/claimedFile?, entry?/path?, quote?/text? }；
 *     只给 entry 不给 quote = 整条条目取证；
 *   - 或 { quotes: [...] } / { evidence: [...] } 包一层。
 */
export function normalizeQuoteItems(json, entryRestriction = null) {
  let list;
  if (Array.isArray(json)) list = json;
  else if (json && typeof json === 'object' && Array.isArray(json.quotes)) list = json.quotes;
  else if (json && typeof json === 'object' && Array.isArray(json.evidence)) list = json.evidence;
  else throw new Error('--quote-file 必须是数组，或 { quotes: [...] } / { evidence: [...] } 对象');
  return list.map((item, i) => {
    const where = `--quote-file 第 ${i + 1} 条`;
    if (typeof item === 'string') {
      if (!item.length) throw new Error(`${where} 是空字符串`);
      return { kind: 'quote', bytes: Buffer.from(item, 'utf8'), ...(entryRestriction ? { entry: entryRestriction } : {}) };
    }
    if (!item || typeof item !== 'object') throw new Error(`${where} 必须是字符串或对象`);
    const entry = item.entry || item.path || item.file || entryRestriction || null;
    const claimedFile = item.claimedFile || item.claimed || item.file || entry || null;
    const quote = item.quote ?? item.text ?? item.content ?? null;
    if (quote === null || quote === undefined || quote === '') {
      if (!entry) throw new Error(`${where} 既没有 quote 原文，也没有 entry 条目名：无法定位`);
      return { kind: 'whole-entry', entry: String(entry), claimedFile: String(claimedFile || entry) };
    }
    if (typeof quote !== 'string') throw new Error(`${where} 的 quote 必须是字符串`);
    return {
      kind: 'quote',
      bytes: Buffer.from(quote, 'utf8'),
      ...(entry ? { entry: String(entry) } : {}),
      ...(claimedFile ? { claimedFile: String(claimedFile) } : {}),
    };
  });
}

/**
 * 报告证据扫描单条目时的解压上限，与 verify-report-evidence.mjs 的 ENTRY_LIMIT 同值（24 MiB）。
 * 比 module.prop 读取用的 1 MiB 宽：报告证据要在任意条目里找引用，不能被一个大条目挡住。
 */
export const REPORT_ENTRY_LIMIT = 24 * 1024 * 1024;

/**
 * 把定位请求解析成复核器要的 hits（坐标全部来自真实字节计算/复核）。
 *
 * 扫描口径与 Worker `locateQuoteInZip` 对齐：
 *  - 按中央目录顺序逐条解压、逐字节 `indexOf`，命中即停（不需要读全包）；
 *  - 某条目解压失败先记为 unread 并继续；若引用最终在别的条目命中，该 unread 不影响结论
 *    （复核器只验 hits 点名的条目）；若没命中且存在 unread，按「读不动」报错而不是「不在包里」；
 *  - 任何一条请求无法定位/复核都抛错，调用方据此拒写 —— 不允许产出「部分命中」的证据。
 *
 * 条目字节按名字缓存，多条引用不重复解压。
 */
export function resolveHitsInZip(buffer, requests, { entryLimit = REPORT_ENTRY_LIMIT } = {}) {
  const central = listZipEntries(buffer);
  const byName = new Map(central.map((e) => [e.name, e]));
  const inflated = new Map();
  const inflate = (name) => {
    if (inflated.has(name)) return inflated.get(name);
    const entry = byName.get(name);
    if (!entry) {
      const r = { error: `包里没有条目 ${JSON.stringify(name)}` };
      inflated.set(name, r);
      return r;
    }
    try {
      inflated.set(name, { bytes: inflateZipEntry(buffer, entry, entryLimit, name) });
    } catch (e) {
      inflated.set(name, { error: e.message });
    }
    return inflated.get(name);
  };
  const names = () => central.map((e) => e.name).join(', ') || '空';

  const hits = [];
  const seen = new Set();
  const pushHit = (hit) => {
    const key = `${hit.entry}:${hit.entryOffset}:${hit.quoteSha256}`;
    if (seen.has(key)) return;
    seen.add(key);
    hits.push(hit);
  };

  for (const req of requests) {
    if (req.kind === 'hit') {
      const h = req.hit || {};
      const r = inflate(h.entry);
      if (r.error) throw new Error(`举报坐标指向的条目 ${JSON.stringify(h.entry)} 读不出来：${r.error}（包内条目：${names()}）`);
      const problem = checkOneHit(h, r.bytes);
      if (problem) throw new Error(`举报证据里的坐标复核失败：${problem}`);
      pushHit({
        claimedFile: typeof h.claimedFile === 'string' && h.claimedFile ? h.claimedFile : h.entry,
        entry: h.entry,
        entryOffset: h.entryOffset,
        quoteBytes: h.quoteBytes,
        quoteSha256: h.quoteSha256.toLowerCase(),
        ...(typeof h.excerpt === 'string' && h.excerpt ? { excerpt: h.excerpt } : {}),
      });
      continue;
    }

    if (req.kind === 'whole-entry') {
      const r = inflate(req.entry);
      if (r.error) {
        throw new Error(`--quote-entry 指定的条目 ${JSON.stringify(req.entry)} 读不出来：${r.error}（包内条目：${names()}）`);
      }
      if (r.bytes.length === 0) {
        // 复核器要求 quoteBytes 是正整数；目录条目（名字以 / 结尾）或空文件会产出 0 字节 hit，
        // 那种证据写出去 approve 必红，不如在这里明确拒绝。
        throw new Error(`--quote-entry 指定的条目 ${JSON.stringify(req.entry)} 解压后是 0 字节（可能是目录条目或空文件）：`
          + '空引用过不了复核器的 quoteBytes 正整数校验，请改选一个有内容的文件条目，或用 --quote 定位具体原文');
      }
      pushHit({
        claimedFile: req.claimedFile || req.entry,
        entry: req.entry,
        entryOffset: 0,
        quoteBytes: r.bytes.length,
        quoteSha256: sha256Hex(r.bytes),
        excerpt: excerptOf(r.bytes),
      });
      continue;
    }

    // quote：字节级逐字搜索（不 trim、不折叠空白/标点，与 Worker locateQuoteInZip 同口径）。
    const needle = req.bytes;
    if (!needle.length) throw new Error('存在空引用：quote 必须是非空字节串');
    const scanNames = req.entry ? [req.entry] : central.map((e) => e.name);
    const unread = [];
    let found = null;
    for (const name of scanNames) {
      const r = inflate(name);
      if (r.error) {
        unread.push({ name, reason: r.error });
        continue;
      }
      const at = r.bytes.indexOf(needle);
      if (at >= 0) {
        found = { entry: name, entryOffset: at };
        break;
      }
    }
    if (!found) {
      if (req.entry && !byName.has(req.entry)) {
        throw new Error(`引用限定在条目 ${JSON.stringify(req.entry)}，但包里没有这个条目（包内条目：${names()}）`);
      }
      if (unread.length) {
        throw new Error(`在${req.entry ? `条目 ${JSON.stringify(req.entry)}` : '全部条目'}里没能完成逐字搜索：${unread.map((u) => `${u.name}（${u.reason}）`).join('；')}。读不动的条目不能当成「引用不在包里」，请改用 --quote-entry 指向可读条目，或换一枚包`);
      }
      const preview = JSON.stringify(needle.subarray(0, 80).toString('utf8'));
      const scope = req.entry ? `条目 ${JSON.stringify(req.entry)}` : '全部条目';
      throw new Error(`在${scope}里逐字找不到这段 ${needle.length} 字节的引用（预览 ${preview}）。逐字匹配不做空格/标点/换行折叠：请从包内原样复制，或用 --quote-entry <条目名> 对整条条目取证`);
    }
    pushHit({
      claimedFile: req.claimedFile || found.entry,
      entry: found.entry,
      entryOffset: found.entryOffset,
      quoteBytes: needle.length,
      quoteSha256: sha256Hex(needle),
      excerpt: excerptOf(needle),
    });
  }
  return hits;
}

async function defaultDownload(pkg) {
  // 与 verify-report-evidence.mjs reviewLedgerPr 的默认下载同一条校验链。
  const checked = assertDownloadUrl(pkg.assetUrl || '', {
    assetName: pkg.assetName, sha256: pkg.sha256, releaseTag: pkg.releaseTag,
  });
  if (!checked.ok) throw new Error(`归档地址不被接受：${checked.error}`);
  return downloadToBuffer(checked.url);
}

/**
 * 报告证据主流程。返回 harvest 同形结果（{ok, files:[{path,bytes,evidence,pr?,subject?}], notes,...}），
 * 这样 revoke.mjs 可以复用 ledgerFieldsFrom 与同一套落盘/撞名保护。
 * 预期内的失败（锚点缺失、下载/摘要不符、定位失败等）一律 {ok:false, why}，不抛异常。
 */
export async function collectReportEvidence({
  cwd = ROOT,
  selectors = {},
  indexFile,
  note = '',
  reason = 'other',
  locations,
  deps = {},
} = {}) {
  const fail = (why) => ({ ok: false, why });
  if (!locations || !Array.isArray(locations.requests) || locations.requests.length === 0) {
    return fail('没有任何定位输入：非 test-probe 处置必须给出包内逐字定位（--quote <原文> 可重复 / --quote-entry <条目名> 可重复 / --quote-file <JSON> / --report <举报或证据 JSON>）。没有定位的证据在 approve 复核那一步必红，所以这里拒写；确实要先写无证据台账请显式加 --no-harvest。');
  }
  if (!indexFile) return fail('缺少索引文件路径（revoke.mjs 应传入 --index 解析后的 json/modules.json）');

  // 1) 索引锚点：与复核器同一个 publishedVersion（第 0 跳）。
  const readFile = deps.readFile || fs.readFileSync;
  let indexDoc;
  try {
    indexDoc = JSON.parse(readFile(indexFile, 'utf8'));
  } catch (e) {
    return fail(`读不到/读不懂索引 ${indexFile}：${e.message}`);
  }
  const anchor = publishedVersion(Array.isArray(indexDoc.modules) ? indexDoc.modules : [], selectors);
  if (!anchor.ok) return fail(anchor.why);

  // 2) pending 历史固化只做来源与作者署名增强；它失败不阻断「索引包 + 实算定位」这条复核主线。
  const notes = [];
  let harvested = null;
  const harvestFn = deps.harvest || harvest;
  try {
    const h = await harvestFn({ cwd, selectors, deps: deps.harvestDeps || {} });
    if (h && h.ok) harvested = h;
    else if (h) notes.push(`pending 历史没有匹配到投稿记录（${h.whyEmpty || '无命中'}）；证据仍由索引包与实算定位生成，sources 来源块省略`);
  } catch (e) {
    notes.push(`pending 历史固化跳过（${String((e && e.message) || e)}）；证据仍由索引包与实算定位生成，sources 来源块省略`);
  }
  const hFile = harvested?.files.find((f) => f.evidence?.package?.sha256 === selectors.sha256)
    || harvested?.files[0]
    || null;

  // 3) 下载索引锚定的那一枚包，并实算摘要。
  const version = anchor.version;
  const pkg = {
    ...version,
    sha256: selectors.sha256,
    assetUrl: version.zipUrl,
    assetName: version.assetName || `${selectors.sha256}.zip`,
    releaseTag: version.releaseTag || releaseTagFromUrl(version.zipUrl),
  };
  const download = deps.download || defaultDownload;
  let bytes;
  try {
    bytes = Buffer.from(await download(pkg));
  } catch (e) {
    return fail(`下载索引锚定的处置包失败：${String((e && e.message) || e)}`);
  }
  const actualSha = sha256Hex(bytes);
  if (actualSha !== String(selectors.sha256).toLowerCase()) {
    return fail(`下载到的包实算 sha256=${actualSha}，与处置/索引声明的 ${selectors.sha256} 不一致：拒绝写证据（可能下载错包，或索引/Release 资产被替换）`);
  }

  // 4) 逐字定位：按需解压条目（含对 --report 坐标的重新复核）。
  //    容器本身损坏（不是 zip / 中央目录读不出）在这里抛出并转成清晰错误。
  let hits;
  try {
    hits = resolveHitsInZip(bytes, locations.requests, {
      ...(deps.entryLimit ? { entryLimit: deps.entryLimit } : {}),
    });
  } catch (e) {
    return fail(`解析/定位包内条目失败：${String((e && e.message) || e)}`);
  }
  if (!hits.length) return fail('定位结果为空：没有一条引用在包内找到，拒绝写证据');

  // 6) 举报来源与处置选择器必须是同一枚产物，防止把别人的举报挂到这条处置上。
  const meta = locations.reportMeta || null;
  if (meta && meta.package) {
    const rp = meta.package;
    if (rp.id && String(rp.id) !== String(selectors.id)) {
      return fail(`--report 指向模块 ${rp.id}，与处置点名的 ${selectors.id} 不是同一个`);
    }
    if (rp.sha256 && String(rp.sha256).toLowerCase() !== String(selectors.sha256).toLowerCase()) {
      return fail(`--report 指向包 ${String(rp.sha256).slice(0, 12)}，与处置包 ${String(selectors.sha256).slice(0, 12)} 不是同一枚产物`);
    }
  }

  // 7) 署名分两层，别混：
  //    · 台账 subject（被处置作者）永远取 pending 投稿记录里的上传者；
  //    · 证据 doc.reporter 是「举报/取证主体」：用户举报时是举报人，维护者自行取证时是投稿作者。
  const pendingSubject = hFile?.evidence?.subject?.coolapkUid
    ? {
      coolapkUid: String(hFile.evidence.subject.coolapkUid),
      ...(hFile.evidence.subject.username ? { username: String(hFile.evidence.subject.username) } : {}),
    }
    : null;
  const reportReporter = meta?.reporter && typeof meta.reporter === 'object'
    && (meta.reporter.coolapkUid || meta.reporter.uploader)
    ? {
      ...(meta.reporter.coolapkUid ? { coolapkUid: String(meta.reporter.coolapkUid) } : {}),
      ...(meta.reporter.uploader ? { uploader: String(meta.reporter.uploader) } : {}),
    }
    : null;
  const reporter = reportReporter || pendingSubject;

  const reasonText = (meta?.reason && String(meta.reason).trim())
    || (note && String(note).trim())
    || REASON_LABELS[reason]
    || String(reason);
  const reportId = (meta?.reportId && String(meta.reportId))
    || `maintainer-takedown-${selectors.id}-${selectors.versionCode ?? String(selectors.sha256).slice(0, 12)}`;

  // 8) 不可变来源块：pending 坐标 / PR / 审核评论，全部来自真实 git 历史与评论。
  const sources = {};
  const pe = hFile?.evidence || null;
  if (pe?.pending) {
    sources.pending = {
      path: pe.pending.path,
      commitSha: pe.pending.commitSha,
      commitSubject: pe.pending.commitSubject,
    };
  }
  if (pe?.pr?.number) sources.pr = { number: pe.pr.number, url: pe.pr.url || null };
  if (pe?.report?.commentId) {
    sources.auditComment = { id: pe.report.commentId, url: pe.report.commentUrl || null };
  }

  // 9) 组装证据文档。字段顺序对齐 Worker buildLedgerEvidence，方便跨侧对照与未来自动台账化。
  const doc = {
    schema: REPORT_EVIDENCE_SCHEMA,
    reportId,
    package: {
      id: selectors.id,
      versionCode: selectors.versionCode ?? (Number.isInteger(version.versionCode) ? version.versionCode : null),
      sha256: selectors.sha256,
      assetName: pkg.assetName,
      ...(pkg.releaseTag ? { releaseTag: pkg.releaseTag } : {}),
      assetUrl: version.zipUrl,
      size: Number.isInteger(version.size) ? version.size : bytes.length,
    },
    ...(reporter ? { reporter } : {}),
    reason: reasonText,
    verdict: {
      established: true,
      code: 'located',
      thresholds: { identified: true, locatedAll: true },
      hits,
      misses: [],
      unreadableEntries: [],
    },
    ...(Object.keys(sources).length ? { sources } : {}),
  };

  const fileBytes = canonicalBytes(doc);
  const file = { path: evidencePathFor(fileBytes), bytes: fileBytes, evidence: doc };
  // 真实 harvest 产物的 pr 是 evidence.pr 对象（{number,url}）；兼容测试/旧形状里包装层直接给数字。
  const prNumber = pe?.pr?.number
    ?? (typeof hFile?.pr === 'number' ? hFile.pr : hFile?.pr?.number)
    ?? null;
  if (prNumber) file.pr = prNumber;
  if (pendingSubject) file.subject = pendingSubject;

  return {
    ok: true,
    files: [file],
    notes,
    matched: harvested?.matched ?? 0,
    scanned: harvested?.scanned ?? 0,
  };
}

/**
 * 从 revoke.mjs 的 flags 里读定位输入文件（--report / --quote-file），解析并归一化。
 * 路径按 revoke 既有约定相对 ROOT 解析；测试传绝对路径即可。
 */
export function loadLocationInputs(flags = {}, { root = process.cwd(), readFile = fs.readFileSync } = {}) {
  const readJson = (p, label) => {
    const abs = path.resolve(root, String(p));
    let text;
    try {
      text = readFile(abs, 'utf8');
    } catch (e) {
      throw new Error(`${label} 读不到（${abs}）：${e.message}`);
    }
    try {
      return JSON.parse(text);
    } catch (e) {
      throw new Error(`${label} 不是合法 JSON（${abs}）：${e.message}`);
    }
  };
  const quoteTexts = [].concat(flags.quote || []);
  const quoteEntries = [].concat(flags['quote-entry'] || []);
  const report = flags.report ? readJson(flags.report, '--report') : null;
  const quoteFile = flags['quote-file'] ? readJson(flags['quote-file'], '--quote-file') : null;
  // parseArgs 对缺值的裸 flag 记 true；不能把它 String 成条目名 "true" 去做一次必然失败的定位。
  const entryRaw = flags.entry;
  if (entryRaw === true) {
    throw new Error('--entry 必须跟一个 zip 内条目名（如 module.prop），用于把 --quote 限定在该条目内；不能只写 --entry');
  }
  const entryRestriction = typeof entryRaw === 'string' && entryRaw.trim() ? entryRaw.trim() : null;
  return normalizeLocationRequests({
    quoteTexts,
    quoteEntries,
    report,
    quoteFile,
    entryRestriction,
  });
}
