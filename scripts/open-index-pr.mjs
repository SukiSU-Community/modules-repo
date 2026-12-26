#!/usr/bin/env node
/**
 * open-index-pr.mjs
 *
 * 把「工作树里已经算好的索引改动」开成索引 PR。
 *
 * 两条写分支通道（计划 §14.1 C2/C3，PAT 优先、Worker 显式兜底）：
 *   1. 【默认，推荐】AUTO_PR_TOKEN：fine-grained PAT（modules-repo 的 Contents +
 *      Pull requests 读写），由 scripts/lib/open-pr.mjs 走 Git Data API 原子提交并开 PR。
 *      为什么不用 Actions 自带 GITHUB_TOKEN：org 禁止它创建 PR（409 organization does not
 *      allow），且 GITHUB_TOKEN 推的提交不触发 pull_request checks；PAT 开出的 PR 与普通
 *      用户 PR 一样会跑 audit.yml。
 *   2. 【兜底】未配 AUTO_PR_TOKEN 时，POST Worker `/rebuild-index`（x-rebuild-token，
 *      密钥 REBUILD_TOKEN），由 Worker 的 GitHub App 写分支开 PR。端点下线前一直保留。
 *
 * 这个脚本只做一件事：**从 git 里取改动集**，自检形状后交给上述通道。
 * 它不改工作树（--dry-run 只打印改动集）。
 *
 * 用法：
 *   # PAT 直开（workflow 默认，无需 --worker）：
 *   node scripts/open-index-pr.mjs --branch index/rebuild-<runId> \
 *        --base-sha <main 上的提交> [--root <仓库目录>] [--repo owner/repo] \
 *        [--title ...] [--body ...] [--out-file ...] [--dry-run]
 *   # Worker 兜底（显式 --worker，且配 REBUILD_TOKEN）：
 *   node scripts/open-index-pr.mjs --worker <https url> ...
 *
 * 密钥只从环境变量读（AUTO_PR_TOKEN / REBUILD_TOKEN，Actions secret），**绝不进命令行** ——
 * 命令行参数会出现在 runner 的进程列表和日志回显里。
 *
 * 退出码：0 = PR 已就绪（新开或复用），1 = 没做成（原因打在 stderr）。
 * 只用 node: 内置模块（本仓库硬性约束）。
 */
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';

import { PENDING_PATH_RE } from './lib/pending-path.mjs';
import { openIndexPr, parseRepoSlug } from './lib/open-pr.mjs';

export const INDEX_FILE = 'json/modules.json';
export const PENDING_DIR = 'pending';
const BRANCH_RE = /^index\/rebuild-\d{1,20}$/;

function git(root, args) {
  return execFileSync('git', ['-C', root, ...args], { encoding: 'utf8' });
}

/**
 * ref 里被跟踪的 pending 文件。
 *
 * 用 `ls-tree` 而不是 `git diff`：diff 会把工作树里的未跟踪脏文件也算进来，
 * 而那些东西从没经过审核，不该出现在索引 PR 里。
 */
export function trackedPending(root, ref = 'HEAD') {
  const out = git(root, ['ls-tree', '-r', '--name-only', ref, '--', PENDING_DIR]);
  return out
    .split('\n')
    .map((s) => s.trim())
    .filter((s) => PENDING_PATH_RE.test(s));
}

/**
 * 从 ref 与工作树的差集里取改动集。
 *
 * 删除 = ref 里跟踪、工作树里已不存在（那就是被索引消费掉的条目）；
 * 修改 = 两边都在但内容不同（盖章后的条目）；未跟踪的新文件一律忽略。
 *
 * @returns {{files: Array<{path: string, content: string|null}>, deleted: string[], modified: string[]}}
 */
export function collectChanges(root, ref = 'HEAD') {
  const deleted = [];
  const modified = [];
  for (const p of trackedPending(root, ref)) {
    const abs = path.resolve(root, p);
    if (!fs.existsSync(abs)) { deleted.push(p); continue; }
    let atRef = '';
    try { atRef = git(root, ['show', `${ref}:${p}`]); } catch { atRef = ''; }
    if (atRef !== fs.readFileSync(abs, 'utf8')) modified.push(p);
  }

  const indexPath = path.resolve(root, INDEX_FILE);
  if (!fs.existsSync(indexPath)) throw new Error(`${INDEX_FILE} 不存在，不能开「索引 PR」`);
  const indexContent = fs.readFileSync(indexPath, 'utf8');
  let indexAtRef = null;
  try { indexAtRef = git(root, ['show', `${ref}:${INDEX_FILE}`]); } catch { indexAtRef = null; }

  const files = [];
  // 索引文件没变就不列它：只消费 pending 而索引一字未动，说明那次合并没带来新条目。
  if (indexAtRef !== indexContent) files.push({ path: INDEX_FILE, content: indexContent });
  for (const p of deleted) files.push({ path: p, content: null });
  for (const p of modified) files.push({ path: p, content: fs.readFileSync(path.resolve(root, p), 'utf8') });
  return { files, deleted, modified };
}

/**
 * 端点侧的白名单在这里先自检一遍：省一次必然失败的往返，也让错误更早、更可解释。
 * @returns {string} 空串=合格，否则是拒绝理由
 */
export function validatePayload(payload) {
  const o = payload && typeof payload === 'object' ? payload : {};
  if (!BRANCH_RE.test(String(o.branch ?? ''))) return `branch 必须是 index/rebuild-<数字>，收到「${String(o.branch).slice(0, 60)}」`;
  if (!/^[0-9a-f]{40}$/.test(String(o.base_sha ?? ''))) return 'base_sha 必须是 40 位小写十六进制';
  if (!Array.isArray(o.files) || !o.files.length) return 'files 是空的：没有改动就别开索引 PR';
  const paths = o.files.map((f) => String((f && f.path) || ''));
  if (!paths.includes(INDEX_FILE)) return `files 里必须有 ${INDEX_FILE}`;
  if (!o.files.some((f) => f && f.content === null)) return '没有消费任何 pending 条目：这不是索引重建，是一次手改索引';
  const bad = paths.filter((p) => p !== INDEX_FILE && !PENDING_PATH_RE.test(p));
  if (bad.length) return `路径不在允许列表内：${bad.slice(0, 3).join(', ')}`;
  return '';
}

export function parseArgs(argv) {
  const opts = { _: [], dryRun: false, root: '.', title: 'chore(index): rebuild after merge [skip ci]', body: '' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => argv[++i];
    if (a === '--worker') opts.worker = next();
    else if (a === '--branch') opts.branch = next();
    else if (a === '--base-sha') opts.baseSha = next();
    else if (a === '--root') opts.root = next();
    else if (a === '--repo') opts.repo = next();
    else if (a === '--title') opts.title = next();
    else if (a === '--body') opts.body = next();
    else if (a === '--out-file') opts.outFile = next();
    else if (a === '--dry-run') opts.dryRun = true;
    else opts._.push(a);
  }
  return opts;
}

export async function main(argv = process.argv.slice(2), deps = {}) {
  const opts = parseArgs(argv);
  const log = deps.log || console;
  const fetchImpl = deps.fetch || ((u, init) => globalThis.fetch(u, init));
  const env = deps.env || process.env;

  // 两条通道的凭据分别解析（deps 注入优先，便于测试；生产从 Actions env 读）。
  const autoPrToken = deps.autoPrToken !== undefined
    ? String(deps.autoPrToken)
    : String(env.AUTO_PR_TOKEN || '');
  // deps.token 是旧测试/旧调用方使用的 Worker token 别名（= REBUILD_TOKEN），保留。
  const workerToken = deps.token !== undefined
    ? String(deps.token)
    : String(env.REBUILD_TOKEN || '');
  const workerBase = opts.worker || env.WORKER_URL || env.SUBMIT_WORKER_URL || '';
  const hasPat = Boolean(autoPrToken.trim());
  const hasWorker = Boolean(String(workerBase).trim()) && Boolean(workerToken.trim());

  if (!hasPat && !hasWorker) {
    log.error('[open-index-pr] 没有可用的开 PR 通道：请配置 AUTO_PR_TOKEN（fine-grained PAT，modules-repo 的 Contents + Pull requests 读写）；或配置 REBUILD_TOKEN 并通过 --worker / WORKER_URL 指定 https 的 Worker 地址，走 /rebuild-index 兜底。');
    return 1;
  }
  // 只有 Worker 兜底通道才要求 https；PAT 通道直连 api.github.com，不需要 --worker。
  if (!hasPat && !/^https:\/\//i.test(String(workerBase))) {
    log.error('[open-index-pr] Worker 兜底地址必须是一个 https URL（--worker 或 WORKER_URL/SUBMIT_WORKER_URL）');
    return 1;
  }

  let changes;
  try {
    changes = collectChanges(opts.root, 'HEAD');
  } catch (e) {
    log.error(`[open-index-pr] 取改动集失败：${e.message}`);
    return 1;
  }
  const payload = {
    base_sha: String(opts.baseSha ?? ''),
    branch: String(opts.branch ?? ''),
    title: opts.title,
    body: opts.body || '',
    files: changes.files,
  };
  log.log(`[open-index-pr] 改动 ${payload.files.length} 项：删除 ${changes.deleted.length}，修改 ${changes.modified.length}`);

  const err = validatePayload(payload);
  if (err) { log.error(`[open-index-pr] 载荷不合格：${err}`); return 1; }
  if (opts.dryRun) {
    log.log('[open-index-pr] --dry-run：' + JSON.stringify(payload.files.map((f) => ({ path: f.path, kind: f.content === null ? 'delete' : 'write' }))));
    return 0;
  }

  // PAT 通道需要 owner/repo：--repo 优先，其次 GITHUB_REPOSITORY / ASSETS_REPO。
  let owner = '';
  let repo = '';
  if (hasPat) {
    const slug = opts.repo
      ? parseRepoSlug({ GITHUB_REPOSITORY: opts.repo })
      : parseRepoSlug(env);
    if (!slug) {
      log.error('[open-index-pr] PAT 直开需要 owner/repo：请传 --repo owner/repo，或设置 GITHUB_REPOSITORY=owner/repo');
      return 1;
    }
    owner = slug.owner;
    repo = slug.repo;
  }

  let result;
  try {
    result = await openIndexPr({
      fetchImpl,
      env,
      autoPrToken,
      rebuildToken: workerToken,
      workerBase,
      owner,
      repo,
      base: env.BASE_BRANCH || 'main',
      branch: payload.branch,
      baseSha: payload.base_sha,
      title: payload.title,
      body: payload.body,
      files: payload.files,
      log: (msg) => log.log(msg),
    });
  } catch (e) {
    log.error(`[open-index-pr] ${e.message}`);
    return 1;
  }

  const prUrl = result.prUrl;
  log.log(`[open-index-pr] 索引 PR ${result.status === 'exists' ? '已存在，复用' : '已创建'}（通道：${result.transport}）：${prUrl}`);
  if (deps.onPr) deps.onPr(prUrl);
  // 写文件而不是只打日志：workflow 下一步要拿这个号去 `gh pr checks --watch`，
  // 从 stdout 里 sed 出来是最先坏掉的那种耦合。
  if (opts.outFile) fs.writeFileSync(opts.outFile, String(prUrl) + '\n');
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().then((rc) => { process.exitCode = rc; });
}
