#!/usr/bin/env node
/**
 * revoke.mjs —— 下处置的唯一入口（下架 revoke / 拉黑 deny）。
 *
 * 它存在的理由是一条不变式：**json/modules.json 只能由 build-index 从 pending + 台账推导**。
 * 所以这个脚本只做三件事：
 *   1. 往 json/dispositions.json 追加一条**有署名、有时间、有分类**的处置记录；
 *   2. 把被处置那一包的证据落成 `evidence/<sha256>.json`，并给这条记录带上 `subject` / `evidence`。
 *      证据按 reason 分两个 schema（verify-report-evidence.mjs 分别复核，互不走串）：
 *        · kind=revoke 且 reason=test-probe：§8 审核证据 `sukisu-evidence-v1`
 *          （harvest-evidence.mjs，pending + 审核评论）；deny+test-probe 是矛盾组合，rc=2 拒绝；
 *        · 其他组合（malware/policy/copyright/impersonation/security/abandoned/other，含 deny）：
 *          报告证据 `sukisu-report-evidence-v1`（report-evidence.mjs，从索引锚定的已发布包与包内
 *          逐字定位实算；缺定位信息直接拒写，不产无效证据）。
 *      显式 `--no-harvest` 可跳过证据（台账照写、CI 复核会红，事后必须补）；
 *   3. 用子进程调 scripts/build-index.mjs 重算索引（不自己写索引 —— 免得这里成为第二份写路径）。
 * 然后打印该走的分支/PR 步骤。索引最终对不对，由 CI 的 derive（verify-index-pr）说了算，
 * 不由这个脚本说了算 —— 它的作者也是人，人也会写错。
 *
 * 用法：
 *   # 探针包（test-probe 走 sukisu-evidence-v1 探针链路，无需定位输入）
 *   node scripts/revoke.mjs --id e2e_probe_min --kind revoke --reason test-probe \
 *        --by ci:audit@<40hex> --note "流水线验证留下的探针包" [--dry-run]
 *   # 普通处置（其他 reason 走 sukisu-report-evidence-v1，必须给真实包内定位）
 *   node scripts/revoke.mjs --id some_mod --version-code 12 --sha256 <64hex> --kind revoke \
 *        --reason malware --by ci:audit@<40hex> --note "…" \
 *        --quote-entry module.prop \
 *        [--quote "<包内原样摘录，可重复>"] [--quote-file quotes.json] [--report report.json]
 *   # 只按 uid 的拉黑 / 只按 id 的整模块下架没有产物锚点，过不了报告证据复核：
 *   # 要么补 --sha256（产物级处置），要么显式 --no-harvest 先写台账（approve 会红）。
 *
 * 只用 node: 内置模块（本仓库硬约束）。
 */
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { DISPOSITIONS_SCHEMA, REASONS, loadDispositions, parseDispositions } from './dispositions.mjs';
import { harvest, ledgerFieldsFrom } from './harvest-evidence.mjs';
import { collectReportEvidence, loadLocationInputs, REPORT_EVIDENCE_SCHEMA } from './report-evidence.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const ROOT = path.resolve(__dirname, '..');

/**
 * 处置指针的规范形态：**机器章 = `ci:audit@<这一条台账 PR 的 head commit sha>`**。
 *
 * 换代过程（两版，都是被平台逼的，不是审美）：
 *   1. `gh:<login>@issuecomment-<id>` —— 评论 id 单独拼不出 URL，公示页上是一段死文本。
 *   2. `https://github.com/<o>/<r>/issues/<n>#issuecomment-<id>` —— 点得开了，但它把「谁看过」
 *      当成了下架的凭据。人工双签已取消（owner 2026-10-21：只有机器审核），而这根凭据的正向支
 *      在生产上从来不可达：有 write 权限的人只有 1 个，要求的签数是 2（2026-10-17 实测）。
 *   3. 现在这一版：`by` 指向**这一次把这条记录带上 head 的运行**。它不是「有个有名的人看过」的
 *      替身，而是「有一次运行把证据钉死了」的指针 —— 回访路径是
 *      `gh api repos/<o>/<r>/commits/<sha>/check-runs`，看 `approve` 在这一枚 sha 上的结论。
 *
 * 绑 commit 而不是绑 run-id：run-id 在写入之后才存在（台账条目是推分支时写的，那一次 audit run
 * 是这条 PR 自己触发的），拿它当 `by` 就成了先有鸡还是先有蛋。绑 sha 不需要二次编辑条目，
 * 可回访性一字不损。
 *
 * 校验放在**写入端**而不是 dispositions.mjs 的通用校验里：台账里已经有 5 条旧形状的记录，
 * 让校验器拒收旧记录 = 读不懂台账 = 推导停住 = 索引冻死（那条失效方向是设计好的），
 * 而写入端收紧只影响以后下的处置。
 */
export const MACHINE_SEAL_PREFIX = 'ci:audit@';
export const MACHINE_SEAL_RE = /^ci:audit@[0-9a-f]{40}$/;

/**
 * 「实体已经写下、章还没盖上」时 `by` 里放的那一个值。
 *
 * 为什么需要它：`by` 绑的是 commit，而一条处置**自己所在的那个提交**的 sha 要等提交完成才知道，
 * 写进条目就变成自哈希循环（永远算不出）。所以台账 PR 走两枚提交：
 *   C1 = 处置实体 + 证据文件，`by` 填下面这个显式的待盖值；
 *   C2 = 只把这一枚待盖值换成 `ci:audit@<C1>`，别的字节一个都不动。
 * 判定端（verify-index-pr 的 judgeLedgerSeal）因此能问出一件有内容的问题：
 * 「你指的那一枚 commit 上，这条处置的实体就已经在等着盖章了吗？」—— 而不是让 `by`
 * 退化成「随便指一枚绿的 commit」。待盖值本身**不是**一枚章：带着它进台账 PR 的 head 就是红。
 */
export const SEAL_PENDING_BY = `${MACHINE_SEAL_PREFIX}pending`;

/**
 * 探针命名空间：`--reason test-probe` 只许用在这几个前缀开头的模块 id 上。
 *
 * 为什么光有「必须带 --sha256」不够：那条判据问的是**这一枚包什么也不做**，而它对一枚
 * 真模块的包也照样成立 —— 谁都能拿一个内容无害的真包来当「探针」，然后把这个正经模块
 * 标成 test-probe 下架。机器章的四条判据只核「复核成立」，核不出「这枚包本来就是我方的」。
 * 所以这一档再加一道身份约束：id 必须落在流水线自检自己造出来的那几个命名空间里。
 *
 * 给真模块下架请用 malware / policy / copyright / impersonation / security / abandoned / other。
 */
export const PROBE_ID_RE = /^(probe|e2e|canary|selftest)[-_]/i;

/**
 * 组一条处置记录。
 *
 * `by` 是**这一次把这条记录带上 head 的运行**的机器章，不是「admin 说的」。
 * 无主章在追责链上是零价值 —— 与 pending 章 isApproved() 同一条理由，
 * 而处置比放行更需要留名：放行错了顶多多一个包，下架错了是把别人的作品抹掉。
 */
export function buildDisposition(flags, now = new Date()) {
  const kind = flags.kind || 'revoke';
  const by = String(flags.by || '').trim();
  if (by !== SEAL_PENDING_BY && !MACHINE_SEAL_RE.test(by)) {
    throw new Error(
      `--by 必须是机器章 ${MACHINE_SEAL_PREFIX}<40 位十六进制的 head commit sha>，或者第一枚提交用的 ${SEAL_PENDING_BY}，收到 ${JSON.stringify(flags.by)}。`
      + 'sha 的拿法见本文件 MACHINE_SEAL_RE 上面那段：先以 ' + SEAL_PENDING_BY
      + ' 提交实体与证据，再在第二枚提交里把它换成那一枚提交的 sha（人工双签已取消，见 GOVERNANCE.md）。'
    );
  }
  const d = {
    kind,
    reason: flags.reason,
    by,
    at: now.toISOString(),
  };
  if (flags.id) d.id = String(flags.id).trim();
  if (flags['version-code'] !== undefined) d.versionCode = Number(flags['version-code']);
  if (flags.sha256) d.sha256 = String(flags.sha256).trim().toLowerCase();
  if (flags.uid) d.coolapkUid = String(flags.uid).trim();
  if (flags.note) d.note = String(flags.note).trim();
  if (flags.verify) d.verify = String(flags.verify).trim();
  return d;
}

/**
 * 两条记录的选择器是否完全相同（用来挡重复下处置）。
 * 只比选择器不比 reason/by：同一件事被下两次，后果是台账里出现两条互相矛盾的记录，
 * 而公示页会把同一个模块列两次。
 */
export function sameSelectors(a, b) {
  const keys = ['id', 'versionCode', 'sha256', 'coolapkUid'];
  return keys.every((k) => String(a[k] ?? '') === String(b[k] ?? ''));
}

/** 可重复传的参数：收集成数组（--quote / --quote-entry 支持多条定位）。 */
const ARRAY_KEYS = new Set(['quote', 'quote-entry']);

export function parseArgs(argv) {
  const o = { kind: 'revoke' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) continue;
    const k = a.slice(2);
    if (k === 'dry-run' || k === 'no-harvest') { o[k] = true; continue; }
    const v = argv[i + 1];
    if (ARRAY_KEYS.has(k)) {
      const arr = Array.isArray(o[k]) ? o[k] : [];
      // 缺值时记 true（与裸 flag 同形），真正使用处会给出「必须跟一段原文」的清晰报错。
      arr.push(v === undefined || v.startsWith('--') ? true : v);
      o[k] = arr;
      if (v !== undefined && !v.startsWith('--')) i++;
      continue;
    }
    if (v === undefined || v.startsWith('--')) { o[k] = true; continue; }
    o[k] = v;
    i++;
  }
  return o;
}

export async function main(argv = process.argv.slice(2), io = console, deps = {}) {
  const flags = parseArgs(argv);
  const now = deps.now ? deps.now() : new Date();
  const ledgerFile = path.resolve(ROOT, flags.ledger || 'json/dispositions.json');
  const indexFile = path.resolve(ROOT, flags.index || 'json/modules.json');

  const usage = `用法: node scripts/revoke.mjs --id <id> [--version-code <n>] [--sha256 <64hex>] [--uid <酷安UID>]
          --kind revoke|deny --reason ${REASONS.join('|')}
          --by ${MACHINE_SEAL_PREFIX}<这条台账 PR 的 head commit sha>
          [--note <公示说明>] [--verify <复核命令>] [--dry-run] [--no-harvest]
          非 test-probe 原因默认生成 ${REPORT_EVIDENCE_SCHEMA}，还必须给真实包内定位（可组合）：
            --quote "<包内原样摘录>"（可重复） | --quote-entry <zip 条目名，如 module.prop>（可重复）
            | --quote-file <quotes.json> | --report <sukisu-report-todo-v1/证据 JSON>
          （--reason test-probe 走探针证据 sukisu-evidence-v1，必须同时带 --id 与 --sha256，
            且 id 要落在 probe- / e2e- / canary- / selftest- 命名空间；--no-harvest 可跳过全部证据）`;
  if (!flags.id && !flags.sha256 && !flags.uid) {
    io.error(`[revoke] 必须至少给一个选择器（--id / --sha256 / --uid）。\n${usage}`);
    return 2;
  }
  if (flags['version-code'] !== undefined && !flags.id) {
    io.error('[revoke] --version-code 必须与 --id 同时给：脱离 id 的版本号会变成按数字全局下架');
    return 2;
  }
  if (!REASONS.includes(flags.reason)) {
    io.error(`[revoke] --reason 必须是公示分类之一（${REASONS.join(' / ')}），收到 ${JSON.stringify(flags.reason)}`);
    return 2;
  }
  // 探针档（test-probe）是**流水线自检留下的包**那一条窄路，三件事都得先满足：
  //   ① 必须点名 id：台账里那条处置要能回访到「它属于哪个探针模块」；
  //   ② 必须点名 sha256：verify-report-evidence 要按 sha256 定位到 base 索引里的**那一枚产物**
  //      才谈得上判内容，只按 id 抹整个模块过不了台账 PR 的复核；
  //   ③ id 必须落在探针命名空间（PROBE_ID_RE）里：这条 reason 的判据是「包内什么也不做」，
  //      它对一枚真模块的包也照样成立 —— 没有这道身份约束，一个内容无害的真包就能被标成
  //      test-probe 下架，而机器章只核「复核成立」，核不出「这枚包本来就是我方的」。
  // 探针档在复核器里的分支条件是 `kind==='revoke' && reason==='test-probe'`（见
  // verify-report-evidence.mjs 的 isProbe），写入端必须用同一个条件分流，否则 deny+test-probe
  // 会写出一份复核器按报告证据 schema 校验、必然判红的探针证据。
  const isProbeReason = flags.reason === 'test-probe';
  if (isProbeReason && flags.kind === 'deny') {
    io.error('[revoke] reason=test-probe 探针档只用于 kind=revoke 的探针包清理；kind=deny 拉黑请改用其他 reason'
      + '（默认走 sukisu-report-evidence-v1 报告证据，需给包内定位），或显式 --no-harvest 先写无证据台账。');
    return 2;
  }
  if (isProbeReason && !flags.id) {
    io.error('[revoke] --reason test-probe 必须同时给 --id：探针档要同时点名「哪一枚包」（--sha256）'
      + '与「它属于哪个探针模块」（--id），只给摘要的话台账里那条处置没有可以回访的模块。');
    return 2;
  }
  if (isProbeReason && !flags.sha256) {
    io.error('[revoke] --reason test-probe 必须同时给 --sha256：探针档复核的是「这一枚具体包什么也不做」，'
      + '只按 id 抹整个模块过不了台账 PR 的复核。');
    return 2;
  }
  if (isProbeReason && !PROBE_ID_RE.test(String(flags.id).trim())) {
    io.error('[revoke] --reason test-probe 只用于流水线自检留下的探针包，模块 id 必须以 probe- / e2e- / '
      + 'canary- / selftest- 开头（收到 ' + JSON.stringify(flags.id) + '）。'
      + '给真模块下架请用 reason=malware|policy|copyright|impersonation|security|abandoned|other。');
    return 2;
  }
  if (!flags.by || flags.by === true) {
    io.error(`[revoke] --by 不能为空：下了处置必须留下可以回访的机器章。\n${usage}`);
    return 2;
  }

  let entry;
  try {
    entry = buildDisposition(flags, now);
  } catch (e) {
    io.error(`[revoke] ${e.message}`);
    return 2;
  }
  // 归一化+校验走同一条 parseDispositions：脚本不能有一套比 CI 松的校验，
  // 否则「本地能写进去、CI 判红」的台账会一直留在 main 的历史里。
  let normalized;
  try {
    [normalized] = parseDispositions({ schema: DISPOSITIONS_SCHEMA, dispositions: [entry] }, 'revoke.mjs 新条目');
  } catch (e) {
    io.error(`[revoke] 这条记录不合格，拒写：${e.message}`);
    return 2;
  }

  let list = [];
  try {
    list = loadDispositions(ledgerFile); // 已存在的台账坏了 -> 抛；不修好就别往上追加
  } catch (e) {
    io.error(`[revoke] 现有台账读不懂，先修好它再来追加：${e.message}`);
    return 3;
  }
  const dup = list.find((d) => sameSelectors(d, normalized));
  if (dup) {
    io.error('[revoke] 台账里已经有同样选择器的记录了，不重复下处置：\n  '
      + JSON.stringify({ kind: dup.kind, id: dup.id, versionCode: dup.versionCode, sha256: dup.sha256, coolapkUid: dup.coolapkUid, by: dup.by, at: dup.at }));
    io.error('  要改理由/补说明请另开一条并只写要改的那部分选择器；要撤销处置就删掉那条记录并走同一条 PR 流程。');
    return 4;
  }

  // ---- 证据固化：在写台账之前，把「这条处置凭什么成立」落成 evidence/<sha256>.json。
  // 顺序是有意的：台账里那条 `evidence[].file` 必须指向**同一条 PR 里真的写出来的文件**。
  // 两条 schema 路互不走串（verify-report-evidence.mjs 按 reason 分别复核）：
  //   · test-probe → §8 审核证据 sukisu-evidence-v1（harvest-evidence.mjs），固化不到时退回
  //     「不带 evidence 的处置」（schema v2 里该字段可选；CI 复核会红，事后用打印的命令补）；
  //   · 其他 reason → 报告证据 sukisu-report-evidence-v1（report-evidence.mjs），从索引锚定的
  //     已发布包 + 真实定位实算；缺定位/锚点/字节对不上时**拒写台账**（退出 5），不产无效证据。
  //     显式 --no-harvest 是唯一的「先写无证据台账」逃生口，语义与历史版本一致。
  const harvestSelectors = {
    ...(normalized.id ? { id: normalized.id } : {}),
    ...(normalized.versionCode !== undefined ? { versionCode: normalized.versionCode } : {}),
    ...(normalized.sha256 ? { sha256: normalized.sha256 } : {}),
    ...(normalized.coolapkUid ? { coolapkUid: normalized.coolapkUid } : {}),
  };
  let harvested = null;
  if (flags['no-harvest']) {
    io.log('[revoke] --no-harvest：跳过证据固化，这条处置不带 subject / evidence');
  } else if (normalized.kind === 'revoke' && normalized.reason === 'test-probe') {
    try {
      const run = deps.harvest || harvest;
      harvested = await run({ cwd: ROOT, selectors: harvestSelectors, deps: deps.harvestDeps || {} });
    } catch (e) {
      io.error(`[revoke] 固化这一步跑挂了：${String((e && e.message) || e)}`);
      harvested = null;
    }
    if (harvested && !harvested.ok) {
      io.error(`[revoke] 没固化到探针证据：${harvested.whyEmpty}`);
      io.error(`  这条处置照写（evidence 是可选字段），但事后要补回来：\n`
        + `    node scripts/harvest-evidence.mjs ${Object.entries(harvestSelectors).map(([k, v]) => `--${k === 'coolapkUid' ? 'uid' : k === 'versionCode' ? 'version-code' : k} ${v}`).join(' ')} --write`);
      harvested = null;
    }
  } else {
    let locations;
    try {
      locations = loadLocationInputs(flags, { root: ROOT, readFile: deps.readFile || fs.readFileSync });
    } catch (e) {
      io.error(`[revoke] 定位输入读不出来：${String((e && e.message) || e)}`);
      return 2;
    }
    try {
      harvested = await collectReportEvidence({
        cwd: ROOT,
        selectors: harvestSelectors,
        indexFile,
        note: normalized.note || '',
        reason: normalized.reason,
        locations,
        deps: {
          harvest: deps.harvest,
          harvestDeps: deps.harvestDeps,
          download: deps.download,
          readFile: deps.readFile,
          entryLimit: deps.entryLimit,
        },
      });
    } catch (e) {
      harvested = { ok: false, why: String((e && e.message) || e) };
    }
    if (!harvested.ok) {
      io.error(`[revoke] 没法生成能过 approve 复核的 ${REPORT_EVIDENCE_SCHEMA} 报告证据，已拒写台账与证据：`);
      io.error(`  ${harvested.why}`);
      io.error('  请补齐从真实包字节计算的定位后重跑（不能手写占位坐标）：');
      io.error('    --quote "<包内原样摘录，可重复>"  或  --quote-entry <zip 条目名，如 module.prop>');
      io.error('    或 --quote-file <quotes.json>（[{"entry":"module.prop","quote":"..."}]）');
      io.error('    或 --report <sukisu-report-todo-v1 / sukisu-report-evidence-v1 JSON>');
      io.error('  确实要先写无证据台账（approve 会红，事后必须补）请显式加 --no-harvest。');
      return 5;
    }
  }
  let finalEntry = normalized;
  if (harvested) {
    const fields = ledgerFieldsFrom(harvested, now);
    finalEntry = { ...normalized, ...fields };
    // 带上新字段再走一遍同一份校验：脚本这里不能比 CI 松（上面那句注释的同一条理由）。
    try {
      [finalEntry] = parseDispositions({ schema: DISPOSITIONS_SCHEMA, dispositions: [finalEntry] }, 'revoke.mjs 固化后的条目');
    } catch (e) {
      io.error(`[revoke] 固化带出来的 subject / evidence 不合格，拒写：${e.message}`);
      return 5;
    }
    for (const n of harvested.notes) io.log(`[revoke] 证据注意：${n}`);
    const label = normalized.reason === 'test-probe' ? '探针审核证据' : '报告证据';
    io.log(`[revoke] 固化到 ${harvested.files.length} 份${label}（扫了 ${harvested.scanned ?? 0} 条 pending 提交）`);
  }

  const next = {
    schema: DISPOSITIONS_SCHEMA,
    lastUpdate: now.getTime(),
    dispositions: [...list, finalEntry],
  };
  const text = `${JSON.stringify(next, null, 2)}\n`;

  io.log(`[revoke] 准备写入 ${path.relative(ROOT, ledgerFile)}：新增 1 条（现有 ${list.length} 条）`);
  io.log(`  ${JSON.stringify(finalEntry)}`);
  if (flags['dry-run']) {
    io.log('[revoke] --dry-run：没写任何文件，也没重算索引');
    return 0;
  }

  // 证据文件落在台账之前：文件名是它自己字节的哈希，已存在且同内容就跳过（同一份内容必然同名），
  // 已存在但**内容不同**必须停下来问人 —— 那是有人在改一份已经被人引用过的证据。
  if (harvested) {
    // 证据落在**仓库根**（白名单与互指认都按 `evidence/**` 这个根相对路径判），
    // --evidence-dir 只是给单测留的接缝：它不改变台账里写的路径，只改变落在哪儿。
    const evidenceRoot = flags['evidence-dir'] ? path.resolve(ROOT, String(flags['evidence-dir'])) : ROOT;
    for (const f of harvested.files) {
      const abs = path.join(evidenceRoot, ...f.path.split('/'));
      if (fs.existsSync(abs)) {
        const cur = fs.readFileSync(abs);
        if (cur.equals(f.bytes)) { io.log(`[revoke] ${f.path} 已存在且逐字节一致，跳过`); continue; }
        io.error(`[revoke] ${f.path} 已存在但内容不同 —— 同名不同物只有一种解释：有人改过证据。停下来问人，不覆盖。`);
        return 6;
      }
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, f.bytes);
      io.log(`[revoke] 已写 ${path.relative(ROOT, abs)}`);
    }
  }

  fs.mkdirSync(path.dirname(ledgerFile), { recursive: true });
  fs.writeFileSync(ledgerFile, text, 'utf8');

  // 索引交给 build-index 自己算 —— 写路径只有一份。
  const script = path.join(ROOT, 'scripts', 'build-index.mjs');
  const pendingDir = path.resolve(ROOT, flags.pending || 'pending');
  const out = execFileSync(process.execPath, [
    script, '--pending', pendingDir, '--index', indexFile, '--dispositions', ledgerFile,
  ], { cwd: ROOT, encoding: 'utf8' });
  io.log(out.trimEnd());

  const validate = path.join(ROOT, 'scripts', 'validate-index.mjs');
  const v = execFileSync(process.execPath, [validate, indexFile], { cwd: ROOT, encoding: 'utf8' });
  io.log(v.trimEnd());

  io.log('');
  io.log('[revoke] 文件已改好，还没有提交。下一步（索引对不对由 CI 的 derive 判定，不由这个脚本判定）：');
  const what = finalEntry.id || finalEntry.sha256?.slice(0, 12) || finalEntry.coolapkUid;
  io.log(`  git checkout -b revoke/${what}`);
  // 证据文件必须和台账**同一条 PR**：verify-index-pr 的白名单只在「这条 PR 同时改了台账」时
  // 才放行 evidence/**，而互指认那一步要求台账引用的文件真的在 head 上。漏掉这一格 = PR 直接红。
  io.log('  git add json/dispositions.json json/modules.json' + (finalEntry.evidence ? ' evidence/' : ''));
  io.log('  git commit -m "chore(dispose): revoke ' + what + '"');
  io.log('  git push -u origin HEAD && gh pr create --title "chore(dispose): 下架 …" --body "…"');
  io.log('  然后看 approve 是否绿：它会重算一遍并逐字段比对（verify-index-pr 的台账驱动模式）。');
  io.log('  ⚠️ 动了台账的 PR 不算索引重建，它换了一道准入：这条处置要**两枚提交**才能盖上机器章。');
  io.log('     C1 用 --by ' + SEAL_PENDING_BY + ' 写下实体与证据；C2 只把这一枚待盖值换成 `ci:audit@<C1 的 sha>`。');
  io.log('     判定端会回到 C1 那枚提交核对「实体当时就在等盖章」，所以 by 不能随便指一枚绿的提交。');
  io.log('     C2 之后 approve 仍然要红着，除非这一条 run 真的跑完了逐字复验与 AI 复核并给出成立结论；');
  io.log('     那一步没跑（没有 --reviews 文件）就是红 —— 红比「绿着等人来点」安全。判据在 scripts/verify-index-pr.mjs。');
  return 0;
}

const invokedDirectly = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedDirectly) {
  // main 现在是 async（§8 固化要读 git 历史与 PR 评论），所以退出码要等它。
  process.exitCode = await main();
}
