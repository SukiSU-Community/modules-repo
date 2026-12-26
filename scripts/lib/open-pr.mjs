/**
 * open-pr.mjs
 *
 * 用 fine-grained PAT（AUTO_PR_TOKEN）直接通过 GitHub REST API 创建/更新 PR，
 * 替代旧的 Worker `/auto/pr` 与 `/rebuild-index` 两条写分支通道（计划 §14.1 C2/C3）。
 *
 * 为什么 PAT 能替代 Worker 的 GitHub App：
 *   org 禁止 GitHub Actions 用自带 GITHUB_TOKEN 创建 PR（409 organization does not allow），
 *   且 GITHUB_TOKEN 推的提交不触发 pull_request checks。fine-grained PAT 以真人/机器人身份
 *   调 API，开出的 PR 与普通用户 PR 一样触发 audit.yml；PAT 只授 modules-repo 的
 *   Contents + Pull requests 读写，爆炸半径远小于旧 Worker 上的 App 私钥。
 *
 * 兜底策略（线上最稳妥、可测试）：
 *   * 配了 AUTO_PR_TOKEN  → 一律走 PAT 直开（即使同时配了 Worker，也不静默回退，
 *     避免「以为在用 PAT 其实走了旧链路」）；
 *   * 没配 AUTO_PR_TOKEN，但 WORKER_BASE + AUTO_PR_KEY（自动更新/复验）或
 *     WORKER_URL/SUBMIT_WORKER_URL + REBUILD_TOKEN（索引 PR）齐全 → 显式走旧 Worker 兜底；
 *   * 两边都不齐 → 抛可操作的错误，绝不静默成功。
 *
 * 写文件用 Git Data API（blob → tree → commit → ref），一次提交原子包含新增/修改/删除：
 * 删除项 `content: null` 也必须带 mode/type（GitHub 对 tree 每个条目都校验 mode）。
 * 语义对齐 Worker 的 rebuildIndexAsPr / openFilesPr（只读搬运其行为，Worker 源码不改）。
 *
 * 只用 node: 内置模块（本仓库硬性约束）。
 */

import crypto from 'node:crypto';
import process from 'node:process';

import { MAX_JSON_BYTES } from './http-safe.mjs';
import { checkAutoPrFiles, postAutoPr } from './auto-pr.mjs';

export const GITHUB_API = 'https://api.github.com';

/**
 * 提交信息里不许出现 skip-ci 标记（与 Worker commitMessageFor 同一套正则）：
 * GitHub 对 pull_request 事件也认提交信息里的 [skip ci]，会让整条 audit 不跑；
 * 标记只允许留在 PR 标题上。
 */
const SKIP_CI_TOKEN_RE = /\s*\[(?:skip ci|ci skip|no ci|skip actions|actions skip)\]/gi;

/** `auto/<yyyymmddHHmm>-<8 位随机 hex>`（UTC），与 Worker autoPrBranch 完全同形。 */
export function autoPrBranch(now = Date.now()) {
  const d = new Date(now);
  const p = (n) => String(n).padStart(2, '0');
  const stamp =
    `${d.getUTCFullYear()}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}` +
    `${p(d.getUTCHours())}${p(d.getUTCMinutes())}`;
  const rand = crypto.randomBytes(4).toString('hex');
  return `auto/${stamp}-${rand}`;
}

/** PR 标题 → 提交信息：剥掉 skip-ci 标记；剥空了给默认值（对齐 Worker commitMessageFor）。 */
export function prCommitMessage(title) {
  return String(title || '').replace(SKIP_CI_TOKEN_RE, '').trim()
    || 'chore(index): rebuild after merge';
}

/** 从 GITHUB_REPOSITORY / ASSETS_REPO 解析 owner/repo；非法返回 null。 */
export function parseRepoSlug(env = {}) {
  const raw = String(env.ASSETS_REPO || env.GITHUB_REPOSITORY || '').trim();
  const parts = raw.split('/').filter(Boolean);
  // 字符集之外还要拒绝 . 与 ..（否则 "../evil" 会被当成合法 owner/repo）。
  const valid = (s) => /^[A-Za-z0-9._-]+$/.test(s) && s !== '.' && s !== '..';
  if (parts.length === 2 && valid(parts[0]) && valid(parts[1])) {
    return { owner: parts[0], repo: parts[1] };
  }
  return null;
}

/* ----------------------------------------------------------- 传输层 */

function parseResponse(status, bodyBuf) {
  const text = bodyBuf ? Buffer.from(bodyBuf).toString('utf8') : '';
  let json = null;
  if (text) {
    try { json = JSON.parse(text); } catch { json = null; }
  }
  return { status, json, text };
}

/**
 * 统一两种 HTTP 后端：
 *   - 注入 SafeHttp 实例（auto-update / verify-repos 已有的 SSRF 安全客户端，有 .request）；
 *   - 或注入 fetch 实现（open-index-pr 的测试与 CLI 默认 globalThis.fetch）。
 */
function createApi({ http, fetchImpl, token }) {
  const headers = () => ({
    accept: 'application/vnd.github+json',
    'user-agent': 'suki-su-actions-pr',
    'x-github-api-version': '2022-11-28',
    authorization: `Bearer ${token}`,
  });

  async function request(method, rawPath, body) {
    const url = rawPath.startsWith('http') ? rawPath : `${GITHUB_API}${rawPath}`;
    const h = headers();
    const payload = body === undefined || body === null ? null : Buffer.from(JSON.stringify(body), 'utf8');
    if (payload) h['content-type'] = 'application/json';

    if (http && typeof http.request === 'function') {
      const res = await http.request(method, url, {
        headers: h,
        body: payload,
        maxBytes: MAX_JSON_BYTES,
      });
      return parseResponse(res.status, res.body);
    }

    const doFetch = fetchImpl || globalThis.fetch;
    const res = await doFetch(url, {
      method,
      headers: h,
      body: payload ? payload.toString('utf8') : undefined,
    });
    const buf = Buffer.from(await res.arrayBuffer());
    return parseResponse(res.status, buf);
  }

  return { request };
}

function githubError(action, res) {
  const detail = res.json && typeof res.json.message === 'string'
    ? res.json.message
    : String(res.text || '').slice(0, 300);
  return new Error(`${action} 失败：HTTP ${res.status}${detail ? `：${detail}` : ''}`);
}

/** 写仓库的文件路径再做一次形状校验（调用方已有业务白名单，这里是写原语的兜底）。 */
function assertSafeFilePath(p) {
  const s = String(p || '');
  if (!s || s.startsWith('/') || s.includes('\\') || /^[A-Za-z]:/.test(s)) {
    throw new Error(`非法文件路径：${JSON.stringify(p)}`);
  }
  if (s.split('/').some((seg) => seg === '' || seg === '.' || seg === '..')) {
    throw new Error(`非法文件路径（含空段/./..）：${s}`);
  }
}

async function findOpenPr(api, repoPath, headRef) {
  const res = await api.request(
    'GET',
    `${repoPath}/pulls?state=open&head=${encodeURIComponent(headRef)}`,
  );
  if (res.status !== 200) throw githubError('查询已有 PR', res);
  return Array.isArray(res.json) ? (res.json[0] || null) : null;
}

/* ----------------------------------------------------------- 核心：PAT 开/更新 PR */

/**
 * 用 PAT 直接创建或更新一个 PR（Git Data API 原子提交 + PR upsert）。
 *
 * @param {object} opts
 * @param {string} opts.token AUTO_PR_TOKEN（缺省抛错）
 * @param {string} opts.owner / opts.repo
 * @param {string} [opts.base='main']
 * @param {string} opts.branch  head 分支（如 auto/202612261130-ab12cd34）
 * @param {string} opts.title / opts.body
 * @param {Array<{path:string, content:string|null, mode?:string}>} opts.files
 *        content 为 null 表示删除（仅索引 PR 的 pending 消费会用到）
 * @param {string[]} [opts.labels=[]] 标签，best-effort
 * @param {string} [opts.commitMessage] 缺省由 title 剥 skip-ci 得到
 * @param {string} [opts.baseSha] 新分支的起始提交（索引链路传当前 main HEAD）；缺省取 base tip
 * @param {boolean} [opts.idempotentExistingBranch=false]
 *        true 时分支已存在就只找回 open PR 复用（无 PR 则冲突报错），不做二次写入；
 *        索引 PR 用它对齐 Worker /rebuild-index 的幂等语义。
 * @returns {Promise<{ok:true, status:'created'|'updated'|'exists', prUrl:string, number?:number, branch:string, commitSha?:string}>}
 */
export async function openPullRequest(opts = {}) {
  const {
    http, fetchImpl, token, owner, repo,
    base = 'main', branch, title, body = '',
    files = [], labels = [], commitMessage,
    idempotentExistingBranch = false,
    baseSha: suppliedBaseSha = '',
    log = () => {},
  } = opts;

  if (!token) {
    throw new Error('缺少 AUTO_PR_TOKEN：PAT 直开 PR 需要 fine-grained PAT（modules-repo 的 Contents + Pull requests 读写）');
  }
  if (!owner || !repo) throw new Error('缺少 owner/repo：请传 owner/repo 或设置 GITHUB_REPOSITORY=owner/repo');
  if (!branch || !/^[A-Za-z0-9._/-]+$/.test(branch) || branch.includes('..')) {
    throw new Error(`非法分支名：${JSON.stringify(branch)}`);
  }
  if (!String(title || '').trim()) throw new Error('PR title 不能为空');
  if (!Array.isArray(files) || files.length === 0) throw new Error('files 必须是非空数组');
  for (const f of files) {
    if (!f || typeof f !== 'object') throw new Error('files 每一项必须是 { path, content }');
    assertSafeFilePath(f.path);
    if (f.content !== null && typeof f.content !== 'string') {
      throw new Error(`files[${f.path}].content 必须是字符串或 null（删除）`);
    }
  }

  const api = createApi({ http, fetchImpl, token });
  const repoPath = `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;
  const headRef = `${owner}:${branch}`;
  // 注意 GitHub 这两个路径单复数不同：GET 单个引用是 /git/ref/...（单数），
  // PATCH 更新引用是 /git/refs/...（复数），写错会 404/405。
  const refPath = `${repoPath}/git/ref/heads/${encodeURIComponent(branch)}`;
  const updateRefPath = `${repoPath}/git/refs/heads/${encodeURIComponent(branch)}`;

  // 1) 查分支是否存在。
  let branchExists = false;
  let currentTip = '';
  const branchRes = await api.request('GET', refPath);
  if (branchRes.status === 200) {
    branchExists = true;
    currentTip = String(branchRes.json?.object?.sha || '');
  } else if (branchRes.status !== 404) {
    throw githubError(`查询分支 ${branch}`, branchRes);
  }

  // 索引 PR 幂等：分支已存在 = 上一次 run 做过了，找回 open PR 直接复用；
  // 有分支但没有 open PR 属于半截状态冲突，不做二次写入（与 Worker 行为一致）。
  if (branchExists && idempotentExistingBranch) {
    const pr = await findOpenPr(api, repoPath, headRef);
    if (pr) {
      log(`索引 PR 已存在，复用：${pr.html_url}`);
      return { ok: true, status: 'exists', prUrl: pr.html_url, number: pr.number, branch };
    }
    throw new Error(
      `分支 ${branch} 已存在（${currentTip.slice(0, 8)}）但找不到它的 open PR；为避免在半截状态上二次写入，本次不做写入（换新 run 或人工处理）`,
    );
  }

  // 2) 起始提交：调用方给的 baseSha（索引链路）优先，否则取 base 分支当前 tip。
  let parentSha = /^[0-9a-f]{40}$/.test(String(suppliedBaseSha || '').toLowerCase())
    ? String(suppliedBaseSha).toLowerCase()
    : '';
  if (!parentSha) {
    const baseRes = await api.request(
      'GET',
      `${repoPath}/git/ref/heads/${encodeURIComponent(base)}`,
    );
    if (baseRes.status !== 200 || !baseRes.json?.object?.sha) {
      throw githubError(`读取基线分支 ${base} 的 tip`, baseRes);
    }
    parentSha = baseRes.json.object.sha;
  }

  // 3) 分支不存在则从起始提交创建；422 already exists 是并发竞态，转成复用。
  if (!branchExists) {
    const createRes = await api.request('POST', `${repoPath}/git/refs`, {
      ref: `refs/heads/${branch}`,
      sha: parentSha,
    });
    if (createRes.status === 422 && /already exists/i.test(createRes.text)) {
      branchExists = true;
      const again = await api.request('GET', refPath);
      currentTip = String(again.json?.object?.sha || '');
      if (!currentTip) throw githubError(`分支 ${branch} 已存在但读不到 tip`, again);
    } else if (createRes.status >= 400) {
      throw githubError(`创建分支 ${branch}`, createRes);
    } else {
      // 创建成功（2xx）：远端 ref 已存在且指向 parentSha。必须同步 branchExists/currentTip，
      // 否则下面 non-ff 重试时 `branchExists ? currentTip : parentSha` 仍走 parentSha 旧基线，
      // 并发推进后第二次 PATCH 会再次 non-fast-forward（重试等于没重建）。
      branchExists = true;
      currentTip = parentSha;
    }
  }

  // 4) 原子提交。ref 更新遇到 non-fast-forward（分支被并发推进）时，基于新 tip 重建一次。
  const message = commitMessage || prCommitMessage(title);
  let commitSha = '';
  let lastUpdateRes = null;

  for (let attempt = 0; attempt < 2; attempt += 1) {
    const tipSha = branchExists ? currentTip : parentSha;
    const commitRes = await api.request('GET', `${repoPath}/git/commits/${tipSha}`);
    if (commitRes.status !== 200 || !commitRes.json?.tree?.sha) {
      throw githubError(`读取提交 ${tipSha.slice(0, 8)} 的 tree`, commitRes);
    }
    const baseTree = commitRes.json.tree.sha;

    const treeEntries = [];
    for (const f of files) {
      if (f.content === null) {
        // 删除项也必须带 mode/type，否则 GitHub 整棵 tree 422（实测 Must supply a valid tree.mode）。
        treeEntries.push({ path: f.path, mode: '100644', type: 'blob', sha: null });
        continue;
      }
      const blobRes = await api.request('POST', `${repoPath}/git/blobs`, {
        content: Buffer.from(f.content, 'utf8').toString('base64'),
        encoding: 'base64',
      });
      if (blobRes.status !== 201 || !blobRes.json?.sha) {
        throw githubError(`写入 blob ${f.path}`, blobRes);
      }
      treeEntries.push({
        path: f.path,
        mode: f.mode === '100755' ? '100755' : '100644',
        type: 'blob',
        sha: blobRes.json.sha,
      });
    }

    const treeRes = await api.request('POST', `${repoPath}/git/trees`, {
      base_tree: baseTree,
      tree: treeEntries,
    });
    if (treeRes.status !== 201 || !treeRes.json?.sha) throw githubError('创建 tree', treeRes);

    const newCommitRes = await api.request('POST', `${repoPath}/git/commits`, {
      message,
      tree: treeRes.json.sha,
      parents: [tipSha],
    });
    if (newCommitRes.status !== 201 || !newCommitRes.json?.sha) {
      throw githubError('创建提交', newCommitRes);
    }
    commitSha = newCommitRes.json.sha;

    const updateRes = await api.request('PATCH', updateRefPath, { sha: commitSha, force: false });
    if (updateRes.status === 200) break;
    lastUpdateRes = updateRes;
    if (updateRes.status !== 422 || attempt === 1) {
      throw githubError(`更新分支 ${branch}（提交 ${commitSha.slice(0, 8)} 已生成，可人工处理）`, updateRes);
    }
    const tipRes = await api.request('GET', refPath);
    currentTip = String(tipRes.json?.object?.sha || '');
    if (!currentTip) throw githubError(`并发更新后重读分支 ${branch} tip 失败`, tipRes);
    // 能收到 non-ff 的 422，说明 ref 在远端必然存在（PATCH 目标不是 404）。显式置真，
    // 保证「本 run 新建分支 + 创建成功」这条路径下，重试也用刚重读的 currentTip 重建。
    branchExists = true;
    log(`分支 ${branch} 被并发推进，基于新 tip 重建提交后重试一次。`);
  }

  // 5) PR upsert：已有 open PR 就更新标题/正文（同一分支重跑），否则新建。
  const existingPr = await findOpenPr(api, repoPath, headRef);
  let pr;
  let status;
  if (existingPr) {
    const patchRes = await api.request('PATCH', `${repoPath}/pulls/${existingPr.number}`, {
      title,
      body,
    });
    if (patchRes.status !== 200 || !patchRes.json?.html_url) {
      throw githubError(`更新已有 PR #${existingPr.number}`, patchRes);
    }
    pr = patchRes.json;
    status = 'updated';
  } else {
    const createPrRes = await api.request('POST', `${repoPath}/pulls`, {
      title,
      body,
      head: branch,
      base,
    });
    if (createPrRes.status !== 201 || !createPrRes.json?.html_url) {
      throw githubError(
        `创建 PR 失败（提交已留在分支 ${branch} 上，可人工开 PR）`,
        createPrRes,
      );
    }
    pr = createPrRes.json;
    status = 'created';
  }

  // 6) 标签 best-effort：失败不影响 PR 已建成的事实（与 Worker openFilesPr 一致）。
  if (Array.isArray(labels) && labels.length > 0) {
    try {
      const labelRes = await api.request('POST', `${repoPath}/issues/${pr.number}/labels`, { labels });
      if (labelRes.status >= 400) {
        log(`::warning::给 PR #${pr.number} 打标签失败（不影响 PR）：HTTP ${labelRes.status}`);
      }
    } catch (e) {
      log(`::warning::给 PR #${pr.number} 打标签失败（不影响 PR）：${e.message}`);
    }
  }

  return { ok: true, status, prUrl: pr.html_url, number: pr.number, branch, commitSha };
}

/* ----------------------------------------------------------- 传输选择（PAT 优先，Worker 兜底） */

function maskToken(t) {
  return t ? `已配置（${String(t).slice(0, 4)}…）` : '未配置';
}

/** 自动更新 / 源码复验链路的通道选择：AUTO_PR_TOKEN 优先，Worker /auto/pr 兜底。 */
export function resolveAutoPrTransport(env = {}, deps = {}) {
  const pat = String(deps.autoPrToken ?? env.AUTO_PR_TOKEN ?? '').trim();
  if (pat) return { kind: 'pat', token: pat };

  const workerBase = String(deps.workerBase ?? env.WORKER_BASE ?? env.SUBMIT_WORKER_URL ?? '').trim();
  const autoKey = String(deps.autoKey ?? env.AUTO_PR_KEY ?? '').trim();
  if (workerBase && autoKey) return { kind: 'worker', workerBase, autoKey };
  if (workerBase || autoKey) {
    return {
      kind: 'misconfigured',
      workerBase,
      autoKey,
      error: 'Worker 兜底配置不完整：WORKER_BASE 与 AUTO_PR_KEY 必须同时配置（或直接配置 AUTO_PR_TOKEN 走 PAT）。',
    };
  }
  return { kind: 'none' };
}

/** 索引 PR 链路的通道选择：AUTO_PR_TOKEN 优先，Worker /rebuild-index 兜底。 */
export function resolveIndexPrTransport(env = {}, deps = {}) {
  const pat = String(deps.autoPrToken ?? env.AUTO_PR_TOKEN ?? '').trim();
  if (pat) return { kind: 'pat', token: pat };

  const workerBase = String(
    deps.workerBase ?? env.WORKER_URL ?? env.SUBMIT_WORKER_URL ?? '',
  ).trim();
  const rebuildToken = String(deps.rebuildToken ?? env.REBUILD_TOKEN ?? '').trim();
  if (workerBase && rebuildToken) return { kind: 'worker', workerBase, token: rebuildToken };
  if (workerBase || rebuildToken) {
    return {
      kind: 'misconfigured',
      workerBase,
      rebuildToken,
      error: 'Worker 兜底配置不完整：WORKER_URL/SUBMIT_WORKER_URL 与 REBUILD_TOKEN 必须同时配置（或直接配置 AUTO_PR_TOKEN 走 PAT）。',
    };
  }
  return { kind: 'none' };
}

/**
 * 自动更新 / 复验开 PR 的统一入口：先做与 Worker 同口径的文件契约预检，再选通道。
 * 返回形状与旧 postAutoPr 兼容（{ ok, prUrl, branch }），额外带 transport/status。
 */
export async function openAutoUpdatePr(opts = {}) {
  const {
    http, fetchImpl, env = process.env, owner, repo,
    title, body, files, labels = [], log = () => {}, now = Date.now,
    autoPrToken, workerBase, autoKey,
  } = opts;

  const problems = checkAutoPrFiles(files);
  if (problems.length > 0) {
    throw new Error(`自动更新 PR 的文件不合契约：\n- ${problems.join('\n- ')}`);
  }

  const transport = resolveAutoPrTransport(env, { autoPrToken, workerBase, autoKey });
  if (transport.kind === 'pat') {
    const branch = autoPrBranch(now());
    log(`使用 AUTO_PR_TOKEN 直开 PR（分支 ${branch}，${files.length} 个文件）`);
    const r = await openPullRequest({
      http, fetchImpl, token: transport.token, owner, repo,
      branch, title, body, files, labels, log,
    });
    return { ok: true, prUrl: r.prUrl, branch: r.branch, status: r.status, transport: 'pat' };
  }

  if (transport.kind === 'worker') {
    // 显式兜底分支：旧 Worker /auto/pr 仍在线，PAT 未配置时保持线上可用。
    log(`AUTO_PR_TOKEN 未配置，回退 Worker /auto/pr（${transport.workerBase}）`);
    const r = await postAutoPr({
      http,
      workerBase: transport.workerBase,
      autoKey: transport.autoKey,
      title,
      body,
      files,
      log,
    });
    return { ...r, transport: 'worker' };
  }

  if (transport.kind === 'misconfigured') {
    throw new Error(`${transport.error} 当前：AUTO_PR_TOKEN=${maskToken(env.AUTO_PR_TOKEN)}，WORKER_BASE=${env.WORKER_BASE || env.SUBMIT_WORKER_URL ? '已配' : '未配'}，AUTO_PR_KEY=${maskToken(env.AUTO_PR_KEY)}`);
  }

  throw new Error(
    '没有可用的开 PR 通道：请配置 GitHub secret AUTO_PR_TOKEN（fine-grained PAT，'
    + 'modules-repo 的 Contents + Pull requests 读写）；或同时配置 WORKER_BASE 与 AUTO_PR_KEY '
    + '走 Worker /auto/pr 兜底。',
  );
}

/**
 * 索引 PR 的统一入口。PAT 走 Git Data API（幂等：分支已存在则复用 PR）；
 * 未配 PAT 时显式回退 Worker POST /rebuild-index（x-rebuild-token）。
 */
export async function openIndexPr(opts = {}) {
  const {
    http, fetchImpl, env = process.env, owner, repo,
    base = 'main', branch, baseSha, title, body, files,
    log = () => {}, autoPrToken, workerBase, rebuildToken,
  } = opts;

  const transport = resolveIndexPrTransport(env, { autoPrToken, workerBase, rebuildToken });

  if (transport.kind === 'pat') {
    const r = await openPullRequest({
      http, fetchImpl, token: transport.token, owner, repo,
      base, branch, baseSha, title, body, files,
      idempotentExistingBranch: true, log,
    });
    return { ok: true, prUrl: r.prUrl, status: r.status, transport: 'pat', number: r.number };
  }

  if (transport.kind === 'worker') {
    const url = `${transport.workerBase.replace(/\/+$/, '')}/rebuild-index`;
    log(`AUTO_PR_TOKEN 未配置，回退 Worker /rebuild-index（${url}）`);
    const doFetch = fetchImpl || globalThis.fetch;
    const res = await doFetch(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-rebuild-token': transport.token,
      },
      body: JSON.stringify({ base_sha: baseSha, branch, title, body, files }),
    });
    let json = null;
    try { json = await res.json(); } catch { json = { ok: false, status: `http_${res.status}` }; }
    if (!json || json.ok !== true || !json.pr) {
      throw new Error(
        `Worker /rebuild-index 拒绝：status=${(json && json.status) || '?'} `
        + `${(json && json.error) || ''}（HTTP ${res.status}）`,
      );
    }
    return {
      ok: true,
      prUrl: json.pr,
      status: json.status === 'exists' ? 'exists' : 'created',
      transport: 'worker',
    };
  }

  if (transport.kind === 'misconfigured') {
    throw new Error(`${transport.error} 当前：AUTO_PR_TOKEN=${maskToken(env.AUTO_PR_TOKEN)}，`
      + `WORKER_URL=${env.WORKER_URL || env.SUBMIT_WORKER_URL ? '已配' : '未配'}，`
      + `REBUILD_TOKEN=${maskToken(env.REBUILD_TOKEN)}`);
  }

  throw new Error(
    '没有可用的索引 PR 通道：请配置 GitHub secret AUTO_PR_TOKEN（fine-grained PAT，'
    + 'modules-repo 的 Contents + Pull requests 读写）；或配置 WORKER_URL/SUBMIT_WORKER_URL '
    + '与 REBUILD_TOKEN 走 Worker /rebuild-index 兜底。',
  );
}
