#!/usr/bin/env node
/**
 * cleanup-import-branches.mjs
 *
 * 清理仓库导入功能留下的临时状态分支 `import-<ticket>`（计划 §5.3）。
 *
 * 这些分支每个 ticket 一个 orphan 根提交，只放一个公开的 status.json；客户端轮询结束后
 * （done/failed/error）就没有保留价值。策略：
 *   1. `git ls-remote --heads origin 'import-*'` 列出远端分支与分支头 commit；
 *   2. 用 GitHub API 取每个头 commit 的最后提交时间（committer.date，退回 author.date）；
 *   3. 最后提交超过 24 小时的，`DELETE /repos/{o}/{r}/git/refs/heads/<branch>` 删除。
 *
 * 安全收口：只处理 `import-` 前缀 + 安全分支名字符（Git 分支名的保守子集），
 * 不碰 main / assets-v1 / pending/* 等任何其它 ref。
 *
 * 只用 node: 内置模块与现有 scripts/lib/*（本仓库硬性约束）。
 */

import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { GITHUB_API, githubHeaders, parseRepoUrl } from './lib/github.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, '..');

/** 分支最后提交超过这个年龄就删（计划 §5.3：24 小时）。 */
export const MAX_AGE_MS = 24 * 60 * 60 * 1000;

/**
 * 允许清理的分支名：`import-` 前缀 + 1~64 个 Git 安全字符（字母数字 . _ -）。
 * 我们自己创建的是 `import-<32hex>`；放宽到安全字符子集是为了兼容手工/旧版命名，
 * 同时拒绝 `/`、`..`、空格、控制字符等一切可能污染 API 路径或误删的名字。
 */
export const IMPORT_BRANCH_RE = /^import-[A-Za-z0-9._-]{1,64}$/;

/** 从 `git ls-remote --heads` 一行（`<sha>\trefs/heads/<name>`）解析出分支名；不匹配返回 null。 */
export function parseLsRemoteLine(line) {
  const text = String(line || '').trim();
  if (!text) return null;
  const tab = text.indexOf('\t');
  if (tab < 0) return null;
  const sha = text.slice(0, tab).trim();
  const ref = text.slice(tab + 1).trim();
  const prefix = 'refs/heads/';
  if (!ref.startsWith(prefix)) return null;
  const name = ref.slice(prefix.length);
  if (!/^[0-9a-f]{40}$/i.test(sha) || !IMPORT_BRANCH_RE.test(name)) return null;
  return { name, sha };
}

/**
 * 纯函数：从候选分支里挑出最后提交时间早于 cutoff 的。
 *
 * @param {Array<{name:string, sha?:string, lastCommitAt?:string|number}>} branches
 * @param {number} nowMs 当前时间戳（注入，测试固定）
 * @param {number} [maxAgeMs] 最大保留年龄，默认 24h
 * @returns {Array<{name:string, sha?:string, ageMs:number}>}
 */
export function selectStaleBranches(branches, nowMs, maxAgeMs = MAX_AGE_MS) {
  const now = Number(nowMs);
  const out = [];
  for (const b of Array.isArray(branches) ? branches : []) {
    if (!b || !IMPORT_BRANCH_RE.test(String(b.name || ''))) continue;
    const t = Date.parse(b.lastCommitAt);
    if (!Number.isFinite(t)) continue; // 取不到时间宁可保留，不误删
    const ageMs = now - t;
    if (ageMs > maxAgeMs) out.push({ name: b.name, sha: b.sha, ageMs });
  }
  return out.sort((a, b) => b.ageMs - a.ageMs);
}

function defaultRunGit(args, options = {}) {
  return execFileSync('git', args, {
    cwd: options.cwd || REPO_ROOT,
    encoding: 'utf8',
    env: { ...process.env, ...(options.env || {}) },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
}

/** 列出远端 `import-*` 分支（git ls-remote 不需要 checkout 历史）。 */
export function listRemoteImportBranches(runGit = defaultRunGit, cwd = REPO_ROOT) {
  const out = String(runGit(['ls-remote', '--heads', 'origin', 'import-*'], { cwd }) || '');
  return out
    .split(/\r?\n/)
    .map(parseLsRemoteLine)
    .filter(Boolean);
}

/** 取一个 commit 的最后提交时间（ISO 字符串）；committer.date 缺失时退回 author.date。 */
export async function fetchCommitDate(fetchImpl, token, owner, repo, sha) {
  const url = `${GITHUB_API}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/commits/${encodeURIComponent(sha)}`;
  const res = await fetchImpl(url, { method: 'GET', headers: githubHeaders(token) });
  if (!res.ok) throw new Error(`读取 commit ${sha.slice(0, 8)} 失败：HTTP ${res.status}`);
  const json = await res.json().catch(() => null);
  const date = json && json.commit && (json.commit.committer?.date || json.commit.author?.date);
  if (!date) throw new Error(`commit ${sha.slice(0, 8)} 没有提交时间`);
  return date;
}

/** 删除远端分支（DELETE git refs，204 为成功；422 通常是分支已不存在，按幂等成功处理）。 */
export async function deleteRemoteBranch(fetchImpl, token, owner, repo, branch) {
  if (!IMPORT_BRANCH_RE.test(branch)) throw new Error(`拒绝删除非法分支名：${branch}`);
  const url = `${GITHUB_API}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/refs/heads/${encodeURIComponent(branch)}`;
  const res = await fetchImpl(url, { method: 'DELETE', headers: githubHeaders(token) });
  if (res.status === 204 || res.status === 404 || res.status === 422) return { ok: true, status: res.status };
  const text = await res.text().catch(() => '');
  throw new Error(`删除分支 ${branch} 失败：HTTP ${res.status} ${text.slice(0, 200)}`);
}

function resolveRepo(env, runGit) {
  const fromEnv = String(env.GITHUB_REPOSITORY || '').trim();
  const m = /^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)$/.exec(fromEnv);
  if (m) return { owner: m[1], repo: m[2] };
  const remote = String(runGit(['remote', 'get-url', 'origin']) || '').trim();
  const parsed = parseRepoUrl(remote);
  if (!parsed.ok) throw new Error('无法确定目标仓库：GITHUB_REPOSITORY 缺失且 origin 不是 github.com 地址');
  return { owner: parsed.owner, repo: parsed.repo };
}

export async function main(options = {}) {
  const env = options.env || process.env;
  const argv = options.argv || process.argv.slice(2);
  const dryRun = argv.includes('--dry-run');
  const runGit = options.runGit || defaultRunGit;
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const now = options.now || Date.now();
  const cwd = options.cwd || REPO_ROOT;
  const token = env.GITHUB_TOKEN || '';
  const { owner, repo } = resolveRepo(env, runGit);

  const remoteBranches = listRemoteImportBranches(runGit, cwd);
  if (remoteBranches.length === 0) {
    console.log('[cleanup-import-branches] 没有 import-* 分支，结束');
    return 0;
  }

  const dated = [];
  for (const b of remoteBranches) {
    try {
      const lastCommitAt = await fetchCommitDate(fetchImpl, token, owner, repo, b.sha);
      dated.push({ ...b, lastCommitAt });
    } catch (err) {
      // 单个分支取时间失败不影响其它分支：保守跳过，下次定时任务再试。
      console.error(`[cleanup-import-branches] 跳过 ${b.name}：${err && err.message ? err.message : err}`);
    }
  }

  const stale = selectStaleBranches(dated, now, MAX_AGE_MS);
  console.log(
    `[cleanup-import-branches] 远端 ${remoteBranches.length} 个 import-* 分支，` +
      `其中 ${stale.length} 个超过 24h${dryRun ? '（dry-run，不实际删除）' : ''}`,
  );

  let deleted = 0;
  for (const b of stale) {
    if (dryRun) {
      console.log(`[dry-run] 将删除 ${b.name}（age=${Math.round(b.ageMs / 3600000)}h）`);
      continue;
    }
    await deleteRemoteBranch(fetchImpl, token, owner, repo, b.name);
    deleted += 1;
    console.log(`[cleanup-import-branches] 已删除 ${b.name}`);
  }
  console.log(`[cleanup-import-branches] 完成，实际删除 ${deleted} 个`);
  return 0;
}

const invokedDirectly = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedDirectly) {
  main()
    .then((code) => process.exit(code || 0))
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}
