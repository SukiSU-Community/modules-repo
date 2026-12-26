#!/usr/bin/env node
/**
 * repo-import.mjs
 *
 * 「从 GitHub 仓库导入模块投稿」的 Actions 侧脚本（实施计划 §5.2，唯一契约来源：
 * H:\sukisu\contrib\docs\plans\2026-12-26-repo-import-via-actions.md）。
 *
 * 两段式：
 *   - mode=resolve：列上游仓库最近 10 个 Release → 选 zip 候选 → 下载 → 校验/解析
 *     module.prop → 把 status.json 以 orphan 分支 `import-<ticket>` force push 上去。
 *   - mode=archive：提交人填完表单后，重新下载上游 asset，比对 size/sha256，上传到
 *     modules-repo 的存放 Release，再回调 Worker /repo-import/complete，最后写 done/failed。
 *
 * 状态文件是公开的（分支根目录 status.json），里面只允许出现 ticket、仓库坐标、release/asset
 * 标识、sha256、模块元数据与 PR 链接；session token / hook 密钥一律不进状态文件与日志。
 *
 * 设计约束：
 *   - 只用 node: 内置模块与现有 scripts/lib/*（本仓库硬性约束，不引入 npm 依赖）；
 *   - 所有业务失败都写 error/failed 状态后 exit 0 —— 状态文件本身就是结论，不制造红色噪音；
 *     只有「连状态都写不出去」这类基础设施异常才抛给 workflow 的失败兜底 step；
 *   - 网络 / git / 时钟 / sleep 全部可注入，单测离线可跑（见 test/repo-import.test.mjs）。
 */

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { readZipEntry, parseModuleProp } from './lib/zip.mjs';
import {
  GITHUB_API,
  GITHUB_UPLOADS,
  githubHeaders,
  parseRepoUrl,
  repoApiUrl,
} from './lib/github.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, '..');

// ── 常量（口径来源写在注释里，改值前先核对出处） ─────────────────────────────

/** 单枚 zip 硬上限 16MiB，与 Worker `src/index.ts` 的 MAX_TOTAL_BYTES 同源（2026-12-26 核对为 16 * 1024 * 1024）。 */
export const MAX_TOTAL_BYTES = 16 * 1024 * 1024;

/** module.prop 解压后上限 64KiB，与 Worker MAX_MODULE_PROP_BYTES 同源。 */
export const MODULE_PROP_MAX_BYTES = 64 * 1024;

/** 候选最多 20 条（计划 §4.6）。 */
export const MAX_CANDIDATES = 20;

/** 只看最近 10 个 Release（计划 §1 第 1 条）。 */
export const RELEASES_PER_PAGE = 10;

/** ticket：Worker 生成的 128-bit 随机 hex（计划 §4.1）。同时是分支名的唯一合法后缀，防分支注入。 */
export const TICKET_RE = /^[0-9a-f]{32}$/;

/** versionCode 规范形状，与 Worker VERSION_CODE_RE 逐字一致：0 或 12 位以内非负整数，无前导零。 */
export const VERSION_CODE_RE = /^(0|[1-9][0-9]{0,11})$/;

export const SHA256_RE = /^[0-9a-f]{64}$/;

/**
 * 安装器条目表，与 Worker `INSTALLER_ENTRY_NAMES`（src/index.ts）及 App 端
 * ModuleProp.INSTALLER_ENTRIES 逐字同源：精确匹配、大小写敏感、不带尾随斜杠。
 * 少任何一个都说明这是从已安装模块目录现打的包（安装后脚本已被宿主删掉），站点不收。
 */
export const INSTALLER_ENTRY_NAMES = [
  'customize.sh',
  'install.sh',
  'META-INF/com/google/android/update-binary',
];

/** 与 Worker INSTALL_SCRIPT_MISSING_ERROR 同口径的中文说明（状态文件直接展示给用户）。 */
export const INSTALL_SCRIPT_MISSING_MESSAGE =
  '包里没有安装脚本（customize.sh / install.sh / META-INF/com/google/android/update-binary）。这通常是从手机上已安装的模块目录现打的包——安装完成后宿主已经把安装脚本删掉了，这种包装不上，站点不收。请上传作者发布的原始 zip。';

/** module.prop 字段截断上限（计划 §4.6），按 Unicode 码点截断，截断不报错。 */
export const FIELD_LIMITS = {
  id: 64,
  name: 200,
  version: 200,
  author: 200,
  description: 2000,
  updateJson: 500,
};

/** 状态机（计划 §3.1 / §4.6）。 */
export const STATUS_STATES = [
  'queued',
  'choose',
  'resolving',
  'ready',
  'error',
  'archiving',
  'done',
  'failed',
];

export const DEFAULT_WORKER_BASE = 'https://sukisu-module-api.pages.dev';

/** 回调 Worker 的超时与重试：15s 超时，失败后再试 2 次，间隔 2s（计划 §5.2）。 */
export const NOTIFY_TIMEOUT_MS = 15_000;
export const NOTIFY_ATTEMPTS = 3; // 首次 + 2 次重试
export const NOTIFY_RETRY_DELAY_MS = 2_000;

/** 下载上游 asset 的总超时（16MiB 包，给足 2 分钟）。 */
export const DOWNLOAD_TIMEOUT_MS = 120_000;

export const FALLBACK_MESSAGE = '处理脚本异常，请稍后重试';
export const ASSET_CHANGED_MESSAGE = '仓库里的包在提交期间发生了变化';
export const NO_ZIP_MESSAGE =
  '该仓库最近 10 个 Release 里没有找到符合要求的 .zip 模块包（需要是 Release 附件、不超过 16MiB；源码压缩包不算）。';

const GIT_IDENTITY = ['-c', 'user.name=TsukiSU Repo Import', '-c', 'user.email=repo-import@users.noreply.github.com'];

// ── 纯工具 ─────────────────────────────────────────────────────────────────

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * 把 `https://github.com/owner/repo` 或简写 `owner/repo` 解析成 {owner, repo, url}。
 * 完整 URL 走 lib/github.mjs 的 parseRepoUrl（与自动更新/复验同一把尺）；简写补上前缀后复用。
 */
export function parseOwnerRepo(input) {
  const raw = String(input || '').trim();
  if (!raw) return { ok: false, error: '仓库为空' };
  const candidate = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw)
    ? raw
    : `https://github.com/${raw.replace(/^\/+/, '')}`;
  const parsed = parseRepoUrl(candidate);
  if (!parsed.ok) return { ok: false, error: parsed.error };
  return { ok: true, owner: parsed.owner, repo: parsed.repo, url: parsed.url };
}

/** 按码点截断字符串（emoji 代理对不会被切坏）；非字符串归一为空串。 */
export function capField(value, maxChars) {
  const s = value === null || value === undefined ? '' : String(value);
  const chars = Array.from(s);
  return chars.length > maxChars ? chars.slice(0, maxChars).join('') : s;
}

export function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

/** GitHub release 的发布时间排序键：published_at 优先，退回 created_at，都没有按 0。 */
function releaseTimeMs(release) {
  const t = Date.parse(release && (release.published_at || release.created_at) || '');
  return Number.isFinite(t) ? t : 0;
}

/** 资产是否符合候选门槛：.zip（扩展名大小写不敏感，与 auto-update.mjs zipAssetsOf 同口径）且 ≤16MiB。 */
export function isEligibleZipAsset(asset) {
  if (!asset || typeof asset.name !== 'string' || !asset.name.toLowerCase().endsWith('.zip')) return false;
  const size = Number(asset.size);
  return Number.isFinite(size) && size >= 0 && size <= MAX_TOTAL_BYTES;
}

function toCandidate(release, asset) {
  return {
    releaseId: release.id,
    tag: release.tag_name || '',
    prerelease: release.prerelease === true,
    publishedAt: release.published_at || release.created_at || '',
    assetId: asset.id,
    assetName: asset.name,
    size: Number(asset.size) || 0,
    // 旧资产可能没有 digest（计划 §13.3）：归一为空串，sha 一律由 Action 实算。
    digest: typeof asset.digest === 'string' ? asset.digest : '',
  };
}

/**
 * 从最近 10 个 Release 里挑 zip 候选（计划 §1 第 1 条、§5.2）。
 *
 * 规则（严格按契约）：
 *   1. 跳 draft；Release 按发布时间新→旧；
 *   2. 锚点 = 最新正式版；一个正式版都没有时才用最新预发布（正式版优先于预发布；
 *      比锚点更新的预发布不参与，避免新版本预发布抢在正式版前面）；
 *   3. 锚点恰好 1 个合格 zip → `auto`（直接下载）；多个 → `candidates`（让用户选）；
 *   4. 锚点 0 个 → 沿时间序继续回扫「比锚点更早」的全部 Release（含更老的预发布），
 *      把找到的 zip 汇总成候选（Release 新→旧、asset 名升序，最多 20 条）；
 *      全网恰好 1 个时仍给 `auto`；
 *   5. 一个都没有 → `{ auto: null, candidates: [] }`，调用方写 error/no_zip_asset。
 *
 * @returns {{auto: object|null, candidates: object[]}}
 */
export function pickCandidates(releases) {
  const all = Array.isArray(releases) ? releases : [];
  const ordered = all
    .filter((r) => r && r.draft !== true)
    .slice()
    .sort((a, b) => releaseTimeMs(b) - releaseTimeMs(a));

  const zipsOf = (release) => (Array.isArray(release.assets) ? release.assets : [])
    .filter(isEligibleZipAsset)
    .slice()
    .sort((a, b) => String(a.name).localeCompare(String(b.name), 'en'));

  if (ordered.length === 0) return { auto: null, candidates: [] };

  // 正式版存在时锚点取最新正式版；一个正式版都没有时才用最新预发布。
  const stable = ordered.filter((r) => r.prerelease !== true);
  const prereleases = ordered.filter((r) => r.prerelease === true);
  const anchor = stable[0] || prereleases[0] || null;
  if (!anchor) return { auto: null, candidates: [] };

  const anchorZips = zipsOf(anchor);
  if (anchorZips.length === 1) {
    return { auto: toCandidate(anchor, anchorZips[0]), candidates: [] };
  }
  if (anchorZips.length > 1) {
    return {
      auto: null,
      candidates: anchorZips.slice(0, MAX_CANDIDATES).map((a) => toCandidate(anchor, a)),
    };
  }

  // 锚点没有合格 zip：沿时间序回扫比锚点更早的 Release（ordered 已按新→旧排序）。
  const anchorIndex = ordered.indexOf(anchor);
  const older = ordered.slice(anchorIndex + 1);
  const found = [];
  for (const release of older) {
    for (const asset of zipsOf(release)) {
      found.push(toCandidate(release, asset));
      if (found.length >= MAX_CANDIDATES) break;
    }
    if (found.length >= MAX_CANDIDATES) break;
  }
  if (found.length === 1) return { auto: found[0], candidates: [] };
  return { auto: null, candidates: found };
}

/**
 * 校验并解析一个模块 zip（计划 §5.2 inspectZip）。
 *
 * 检查顺序（与计划 §5.2 枚举顺序一致）：zip 可解析 → 根目录 module.prop 存在且 ≤64KiB →
 * id 非空 → 三个安装器条目之一存在 → versionCode 规范形状。
 *
 * @returns {{ok:true, module:object, installer:string, prop:object}|{ok:false, code:string, message:string}}
 */
export function inspectZip(buffer) {
  let propRaw;
  try {
    propRaw = readZipEntry(buffer, 'module.prop');
  } catch (err) {
    return { ok: false, code: 'bad_zip', message: `压缩包无法解析：${err && err.message ? err.message : String(err)}` };
  }
  if (propRaw === null) {
    return { ok: false, code: 'missing_module_prop', message: '压缩包根目录缺少 module.prop（请确认是模块作者发布的原始 zip，而不是 GitHub 源码包）' };
  }
  if (propRaw.length > MODULE_PROP_MAX_BYTES) {
    return { ok: false, code: 'module_prop_too_large', message: `module.prop 超过 ${MODULE_PROP_MAX_BYTES / 1024}KiB 上限，不猜它的内容` };
  }

  const prop = parseModuleProp(propRaw.toString('utf8'));
  const id = String(prop.id || '').trim();
  if (!id) {
    return { ok: false, code: 'missing_module_id', message: 'module.prop 里缺少 id 字段（KernelSU 约定 id 是模块的唯一身份）' };
  }

  // 安装器条目检查（计划 §5.2 枚举顺序在 versionCode 之前）。
  let installer = null;
  for (const name of INSTALLER_ENTRY_NAMES) {
    let entry = null;
    try {
      entry = readZipEntry(buffer, name);
    } catch {
      // 单个条目解析异常时按「不存在」继续找下一个；中央目录能读 module.prop 时通常不会走到这。
      entry = null;
    }
    if (entry !== null) {
      installer = name;
      break;
    }
  }
  if (!installer) {
    return { ok: false, code: 'install_script_missing', message: INSTALL_SCRIPT_MISSING_MESSAGE };
  }

  const versionCodeText = String(prop.versionCode || '').trim();
  if (!VERSION_CODE_RE.test(versionCodeText)) {
    return {
      ok: false,
      code: 'missing_version_code',
      message: 'module.prop 的 versionCode 缺失或不合法：必须是 0 或 12 位以内的非负整数（不接受负数、小数、指数写法或前导零，例如 123）',
    };
  }

  const module = {
    id: capField(id, FIELD_LIMITS.id),
    name: capField(prop.name || '', FIELD_LIMITS.name),
    version: capField(prop.version || '', FIELD_LIMITS.version),
    versionCode: Number(versionCodeText),
    author: capField(prop.author || '', FIELD_LIMITS.author),
    description: capField(prop.description || '', FIELD_LIMITS.description),
    updateJson: capField(prop.updateJson || '', FIELD_LIMITS.updateJson),
  };
  return { ok: true, module, installer, prop };
}

/**
 * 构造 status.json 对象（纯函数，计划 §4.6）。
 * 所有字段始终存在（缺省值兜底），客户端可以直接按固定形状读；JSON 严格转义由 JSON.stringify 保证。
 *
 * @param {string} ticket 32hex
 * @param {string} state STATUS_STATES 之一
 * @param {object} [extra] 覆盖默认字段（repo/candidates/chosen/module/sha256/size/message/code/result）
 * @param {number} [now] 注入时间戳（测试用）
 */
export function statusObject(ticket, state, extra = {}, now = Date.now()) {
  if (!TICKET_RE.test(String(ticket || ''))) throw new Error('statusObject: ticket 必须是 32 位 hex');
  if (!STATUS_STATES.includes(state)) throw new Error(`statusObject: 未知状态 ${String(state)}`);
  const at = Number.isFinite(Number(now)) ? Number(now) : Date.now();
  return {
    v: 1,
    ticket,
    state,
    repo: '',
    at,
    candidates: [],
    chosen: null,
    module: null,
    sha256: '',
    size: 0,
    message: '',
    code: '',
    result: null,
    ...extra,
    // 这四个键不允许被 extra 改写，保证状态文件身份字段可信。
    v: 1,
    ticket,
    state,
    at,
  };
}

// ── git：orphan 分支 + force push（不碰工作区） ─────────────────────────────

/** 默认 git 执行器：execFileSync，返回 stdout 字符串。 */
function defaultRunGit(args, options = {}) {
  return execFileSync('git', args, {
    cwd: options.cwd || REPO_ROOT,
    encoding: 'utf8',
    input: options.input,
    env: { ...process.env, ...(options.env || {}) },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
}

/**
 * 把 status 对象写成 `import-<ticket>` orphan 分支根目录的 status.json 并 force push（计划 §4.6/§5.2）。
 *
 * 用 git plumbing（hash-object → 临时 index → write-tree → commit-tree → push），
 * 全程不 checkout、不污染 actions/checkout 的工作区；每个状态都是一个只含 status.json 的
 * 根提交，force push 覆盖上一版。
 *
 * @param {string} ticket
 * @param {object} obj statusObject() 产出的完整对象
 * @param {object} [opts] runGit 可注入（测试 mock）；cwd 仓库目录
 * @returns {Promise<{branch:string, commit:string, blob:string}>}
 */
export async function writeStatus(ticket, obj, opts = {}) {
  if (!TICKET_RE.test(String(ticket || ''))) throw new Error('writeStatus: ticket 必须是 32 位 hex');
  if (!obj || typeof obj !== 'object' || obj.ticket !== ticket) {
    throw new Error('writeStatus: obj.ticket 必须与 ticket 一致');
  }
  const runGit = opts.runGit || defaultRunGit;
  const cwd = opts.cwd || REPO_ROOT;
  const content = `${JSON.stringify(obj, null, 2)}\n`;

  const blob = String(runGit(['hash-object', '-w', '--stdin'], { cwd, input: Buffer.from(content, 'utf8') })).trim();

  const indexFile = path.join(
    os.tmpdir(),
    `repo-import-index-${ticket}-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
  );
  const indexEnv = { GIT_INDEX_FILE: indexFile };
  try {
    runGit(['read-tree', '--empty'], { cwd, env: indexEnv });
    runGit(['update-index', '--add', '--cacheinfo', `100644,${blob},status.json`], { cwd, env: indexEnv });
    const tree = String(runGit(['write-tree'], { cwd, env: indexEnv })).trim();
    const commit = String(
      runGit([...GIT_IDENTITY, 'commit-tree', tree, '-m', `import: ${ticket} ${obj.state}`], { cwd }),
    ).trim();
    const branch = `import-${ticket}`;
    runGit(['push', '--force', 'origin', `${commit}:refs/heads/${branch}`], { cwd });
    return { branch, commit, blob };
  } finally {
    try {
      fs.rmSync(indexFile, { force: true });
    } catch {
      /* 临时 index 清理失败不影响结果 */
    }
  }
}

// ── GitHub API / 下载 / 上传 ───────────────────────────────────────────────

/** 带 GitHub 头的 GET JSON（fetch 可注入，测试离线 mock）。 */
async function githubGetJson(url, token, fetchImpl) {
  const res = await fetchImpl(url, {
    method: 'GET',
    headers: githubHeaders(token),
    redirect: 'follow',
  });
  const text = await res.text();
  let json = null;
  if (text) {
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
  }
  return { status: res.status, ok: res.ok, json, text };
}

/**
 * 下载上游 Release asset 到内存，边读边计数，超过 maxBytes 立即中止（计划 §5.2）。
 *
 * 走 `GET /repos/{o}/{r}/releases/assets/{id}`（Accept: application/octet-stream），
 * GitHub 会 302 到签名下载域，这里按计划用 redirect:'follow' 交给 fetch 跟随。
 *
 * @param {{owner:string, repo:string}|string} repo 上游仓库（对象或 owner/repo 字符串）
 * @param {{id:number}|{assetId:number}} asset 上游 asset
 * @param {string} [readToken] REPO_IMPORT_READ_TOKEN，缺省匿名
 * @param {object} [opts] fetchImpl/maxBytes/timeoutMs
 * @returns {Promise<Buffer>}
 */
export async function downloadAsset(repo, asset, readToken = '', opts = {}) {
  const parsed = typeof repo === 'string' ? parseOwnerRepo(repo) : { ok: true, ...repo };
  if (!parsed.ok) throw new Error(`非法仓库坐标：${parsed.error}`);
  const assetId = asset && (asset.id ?? asset.assetId);
  if (!Number.isInteger(Number(assetId)) || Number(assetId) <= 0) throw new Error('缺少合法的上游 asset id');

  const maxBytes = opts.maxBytes ?? MAX_TOTAL_BYTES;
  const timeoutMs = opts.timeoutMs ?? DOWNLOAD_TIMEOUT_MS;
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  const apiBase = opts.apiBase || GITHUB_API;
  const url = `${apiBase}/repos/${encodeURIComponent(parsed.owner)}/${encodeURIComponent(parsed.repo)}/releases/assets/${encodeURIComponent(assetId)}`;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let res;
  try {
    res = await fetchImpl(url, {
      method: 'GET',
      redirect: 'follow',
      signal: controller.signal,
      headers: githubHeaders(readToken, { accept: 'application/octet-stream' }),
    });
  } finally {
    clearTimeout(timer);
  }

  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw new Error(`下载上游资产失败：HTTP ${res.status} ${text.slice(0, 200)}`);
  }

  const declaredLen = Number(res.headers && res.headers.get && res.headers.get('content-length'));
  if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
    try {
      if (res.body && typeof res.body.cancel === 'function') await res.body.cancel();
    } catch {
      /* 忽略取消错误 */
    }
    throw new Error(`资产过大：声明 ${declaredLen} 字节 > 上限 ${maxBytes} 字节（16MiB），已中止`);
  }

  const reader = res.body && typeof res.body.getReader === 'function' ? res.body.getReader() : null;
  if (!reader) {
    const all = Buffer.from(await res.arrayBuffer());
    if (all.length > maxBytes) throw new Error(`资产过大：${all.length} 字节 > 上限 ${maxBytes} 字节（16MiB），已中止`);
    return all;
  }

  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > maxBytes) {
      try {
        await reader.cancel();
      } catch {
        /* 取消失败也继续抛超限错误 */
      }
      throw new Error(`资产过大：累计 ${total} 字节 > 上限 ${maxBytes} 字节（16MiB），已中止下载`);
    }
    chunks.push(Buffer.isBuffer(value) ? value : Buffer.from(value));
  }
  return Buffer.concat(chunks);
}

/**
 * 把归档 zip 上传到 modules-repo 的存放 Release（计划 §5.2）。
 *
 * 先对 API origin 做一次 HEAD 预检确认 release 存在（404/401/403 直接失败；405 等不支持 HEAD
 * 的情况继续走 POST）；POST 到 uploads.github.com；422 already_exists 与 Worker uploadAsset
 * 同口径视为幂等成功，并回查 release 拿到已存在 asset 的 id（供 Worker 记账/清理）。
 *
 * @returns {Promise<{assetId:number, reused:boolean, json?:object}>}
 */
/**
 * 把归档 zip 上传到 modules-repo 的存放 Release（计划 §5.2）。
 *
 * 支持两种调用形态（行为一致）：
 *   - 选项对象：uploadAsset({ owner, repo, releaseId, assetName, buffer, token, ... })
 *   - 计划 §5.2 的位置参数简写：uploadAsset(releaseId, assetName, buffer, { owner, repo, token, ... })
 *
 * 先对 API origin 做一次 HEAD 预检确认 release 存在（404/401/403 直接失败；405 等不支持 HEAD
 * 的情况继续走 POST）；POST 到 uploads.github.com；422 already_exists 与 Worker uploadAsset
 * 同口径视为幂等成功，并回查 release 拿到已存在 asset 的 id（供 Worker 记账/清理）。
 *
 * @returns {Promise<{assetId:number, reused:boolean, json?:object}>}
 */
export async function uploadAsset(releaseIdOrOpts, maybeAssetName, maybeBuffer, maybeOpts = {}) {
  const opts =
    releaseIdOrOpts && typeof releaseIdOrOpts === 'object'
      ? releaseIdOrOpts
      : { releaseId: releaseIdOrOpts, assetName: maybeAssetName, buffer: maybeBuffer, ...maybeOpts };
  const {
    owner,
    repo,
    releaseId,
    assetName,
    buffer,
    token = '',
    fetchImpl = globalThis.fetch,
    apiBase = GITHUB_API,
    uploadsBase = GITHUB_UPLOADS,
  } = opts;
  if (!owner || !repo || !releaseId || !assetName) throw new Error('uploadAsset 缺少 owner/repo/releaseId/assetName');

  const apiReleaseUrl = `${apiBase}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/releases/${encodeURIComponent(releaseId)}`;

  // HEAD 到 API origin 预检（计划 §5.2「HEAD 到 origin」）。
  const head = await fetchImpl(apiReleaseUrl, { method: 'HEAD', headers: githubHeaders(token) });
  if (head.status === 404) throw new Error(`目标 Release ${releaseId} 不存在（HEAD 404），无法上传资产`);
  if (head.status === 401 || head.status === 403) {
    throw new Error(`上传预检被拒：HEAD Release 返回 HTTP ${head.status}（GITHUB_TOKEN 可能缺少 contents:write）`);
  }

  const uploadUrl = `${uploadsBase}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/releases/${encodeURIComponent(releaseId)}/assets?name=${encodeURIComponent(assetName)}`;
  const res = await fetchImpl(uploadUrl, {
    method: 'POST',
    headers: githubHeaders(token, {
      'content-type': 'application/zip',
      'content-length': String(buffer.length),
    }),
    body: buffer,
  });

  if (res.status === 201) {
    const json = await res.json().catch(() => null);
    return { assetId: Number(json && json.id) || 0, reused: false, json };
  }

  const text = await res.text().catch(() => '');
  if (res.status === 422 && /already_exists/i.test(text)) {
    // 幂等成功：回查 release 取同名 asset id（Worker 同口径，且 complete 失败清理时要靠它）。
    let assetId = 0;
    const rel = await fetchImpl(apiReleaseUrl, { method: 'GET', headers: githubHeaders(token) });
    if (rel.ok) {
      const json = await rel.json().catch(() => null);
      const found = (json && Array.isArray(json.assets) ? json.assets : []).find((a) => a && a.name === assetName);
      if (found) assetId = Number(found.id) || 0;
    }
    return { assetId, reused: true };
  }
  throw new Error(`上传 release asset 失败：HTTP ${res.status} ${text.slice(0, 200)}`);
}

// ── 回调 Worker ───────────────────────────────────────────────────────────

/**
 * 通知 Worker 归档结果（计划 §5.2）。
 *
 * 超时 15s，网络错误 / 5xx / 429 重试 2 次（间隔 2s）；400/401/403/410 是确定性失败，不重试。
 * 永不抛异常（调用方靠返回值决定写 done/failed）。
 *
 * @returns {Promise<{ok:boolean, httpOk:boolean, status?:number, json?:object|null, error?:string}>}
 */
export async function notifyWorker(ticket, ok, uploadedAssetId = 0, error = '', opts = {}) {
  const workerBase = String(opts.workerBase || process.env.WORKER_BASE || DEFAULT_WORKER_BASE).replace(/\/+$/, '');
  const hookKey = opts.hookKey !== undefined ? opts.hookKey : process.env.REPO_IMPORT_HOOK_KEY || '';
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  const sleepImpl = opts.sleep || sleep;
  const attempts = opts.attempts ?? NOTIFY_ATTEMPTS;
  const delayMs = opts.retryDelayMs ?? NOTIFY_RETRY_DELAY_MS;
  const timeoutMs = opts.timeoutMs ?? NOTIFY_TIMEOUT_MS;

  if (!hookKey) {
    return { ok: false, httpOk: false, error: '未配置 REPO_IMPORT_HOOK_KEY，无法回调 Worker' };
  }

  // 字段双义拆分：uploadedAssetId 是「本次归档上传到 modules-repo 目标 Release 的资产 id」，
  // Worker 仅在 ok:false 清理时读取。过渡期同时镜像旧字段 assetId，让尚未升级的 Worker 也能清理
  // （新 Worker 以 uploadedAssetId 为准，并兼容只发 assetId 的旧 Actions）。
  const uploadedId = Number(uploadedAssetId) || 0;
  const body = { ticket, ok: ok === true, uploadedAssetId: uploadedId, assetId: uploadedId };
  if (ok !== true && error) body.error = String(error).slice(0, 500);
  const url = `${workerBase}/repo-import/complete`;

  let lastError = '通知 Worker 失败';
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let res;
    try {
      res = await fetchImpl(url, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-repo-import-key': hookKey,
        },
        body: JSON.stringify(body),
        signal: controller.signal,
      });
    } catch (err) {
      lastError = err && err.name === 'AbortError' ? `请求超时（${timeoutMs}ms）` : (err && err.message ? err.message : String(err));
      res = null;
    } finally {
      clearTimeout(timer);
    }

    if (res) {
      const text = await res.text().catch(() => '');
      let json = null;
      if (text) {
        try {
          json = JSON.parse(text);
        } catch {
          json = null;
        }
      }
      // Worker 业务结果固定 HTTP 200 + {ok:boolean}（计划 §4.4）。
      if (res.ok && json && typeof json === 'object') {
        return { ok: json.ok === true, httpOk: true, status: res.status, json };
      }
      // 确定性客户端错误（密钥错 / plan 已消费 / 请求非法）重试无意义。
      if ([400, 401, 403, 404, 410].includes(res.status)) {
        return {
          ok: false,
          httpOk: false,
          status: res.status,
          json,
          error: (json && json.error) || `HTTP ${res.status}`,
        };
      }
      lastError = `HTTP ${res.status} ${text.slice(0, 200)}`;
    }

    if (attempt < attempts) await sleepImpl(delayMs);
  }
  return { ok: false, httpOk: false, error: lastError };
}

// ── 主流程 ─────────────────────────────────────────────────────────────────

/** 解析 PAYLOAD_JSON（env 传入，不拼 shell；计划 §5.1 防注入）。 */
export function parsePayload(raw) {
  let obj;
  try {
    obj = typeof raw === 'string' ? JSON.parse(raw) : raw;
  } catch (err) {
    return { ok: false, error: `PAYLOAD_JSON 不是合法 JSON：${err && err.message ? err.message : err}` };
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return { ok: false, error: 'PAYLOAD_JSON 不是对象' };
  if (!TICKET_RE.test(String(obj.ticket || ''))) return { ok: false, error: 'ticket 非法（应为 32 位 hex）' };
  if (obj.mode !== 'resolve' && obj.mode !== 'archive') return { ok: false, error: `mode 非法：${String(obj.mode)}` };
  return { ok: true, payload: obj };
}

/** 从 GITHUB_REPOSITORY（Actions 注入）确定目标仓库（modules-repo）；本地/测试退回 origin remote。 */
export function resolveDestinationRepo(env, runGit) {
  const fromEnv = String(env.GITHUB_REPOSITORY || '').trim();
  const m = /^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)$/.exec(fromEnv);
  if (m) return { owner: m[1], repo: m[2] };
  const remote = String(runGit(['remote', 'get-url', 'origin']) || '').trim();
  const parsed = parseRepoUrl(remote);
  if (!parsed.ok) throw new Error('无法确定目标仓库：GITHUB_REPOSITORY 缺失且 origin 不是 github.com 地址');
  return { owner: parsed.owner, repo: parsed.repo };
}

function notifyOptions(ctx) {
  return {
    fetchImpl: ctx.deps.fetchImpl,
    sleep: ctx.deps.sleep,
    workerBase: ctx.env.WORKER_BASE,
    hookKey: ctx.env.REPO_IMPORT_HOOK_KEY,
  };
}

/**
 * 上游只读 token：workflow 按 §5.1 以 `READ_TOKEN` 注入（secret 名是 REPO_IMPORT_READ_TOKEN）；
 * 同时兼容直接用 REPO_IMPORT_READ_TOKEN 作为 env 名的本地/其它调用方式。
 */
function readTokenFromEnv(env) {
  return env.READ_TOKEN || env.REPO_IMPORT_READ_TOKEN || env.GITHUB_TOKEN || '';
}

async function saveStatus(ctx, state, extra = {}) {
  const obj = statusObject(
    ctx.ticket,
    state,
    { repo: ctx.repo.url, ...extra },
    ctx.deps.now(),
  );
  await writeStatus(ctx.ticket, obj, { runGit: ctx.deps.runGit, cwd: ctx.deps.cwd });
  return obj;
}

async function writeTerminalError(ctx, state, code, message, extra = {}) {
  await saveStatus(ctx, state, { code, message, ...extra });
  console.error(`[repo-import] ${state}/${code}: ${message}`);
  return 0;
}

/** Worker 已确认开 PR 后写 done 状态失败时留下的完成标记（跨 step 交给 --fail-fallback 补写 done）。 */
function doneMarkerPath(ticket) {
  return path.join(os.tmpdir(), `repo-import-done-${ticket}.json`);
}

function readDoneMarker(ticket) {
  try {
    const raw = fs.readFileSync(doneMarkerPath(ticket), 'utf8');
    const obj = JSON.parse(raw);
    if (!obj || obj.ticket !== ticket || typeof obj.pr !== 'string') return null;
    if (!/^[0-9a-f]{64}$/.test(String(obj.sha256 || ''))) return null;
    if (!Number.isInteger(obj.size) || obj.size <= 0) return null;
    return obj;
  } catch {
    return null;
  }
}

function clearDoneMarker(ticket) {
  try {
    fs.unlinkSync(doneMarkerPath(ticket));
  } catch {
    /* 标记不存在或清理失败不影响状态结论 */
  }
}

/**
 * Worker 已回 ok:true 后的收尾：先写完成标记，再重试写 done 状态。
 * 关键约束：绝不能因为最后一次 push 失败就反发 ok:false 或用 failed 覆盖已完成结论。
 */
async function persistDoneState(ctx, pr, sha256, size) {
  const marker = { ticket: ctx.ticket, pr, sha256, size, repoUrl: ctx.repo.url };
  try {
    fs.writeFileSync(doneMarkerPath(ctx.ticket), JSON.stringify(marker), 'utf8');
  } catch (err) {
    console.error(`[repo-import] 写完成标记失败（仍继续重试写 done）：${err && err.message ? err.message : err}`);
  }
  let lastErr = null;
  for (let attempt = 1; attempt <= 3; attempt += 1) {
    try {
      await saveStatus(ctx, 'done', { result: { pr }, sha256, size });
      clearDoneMarker(ctx.ticket);
      return true;
    } catch (err) {
      lastErr = err;
      if (attempt < 3) await ctx.deps.sleep(500 * attempt);
    }
  }
  console.error(
    `[repo-import] 写 done 状态失败（已保留完成标记等待失败兜底重试）：${
      lastErr && lastErr.message ? lastErr.message : lastErr
    }`,
  );
  return false;
}

/** chosen 复核：GET release，确认 asset 确实属于该 release/repo（计划 §4.2/§5.2 安全清单）。 */
async function verifyChosen(ctx, chosen) {
  const releaseId = Number(chosen && chosen.releaseId);
  const assetId = Number(chosen && chosen.assetId);
  if (!Number.isInteger(releaseId) || releaseId <= 0 || !Number.isInteger(assetId) || assetId <= 0) {
    throw new Error('chosen 的 releaseId/assetId 必须是正整数');
  }
  const url = repoApiUrl(ctx.repo.owner, ctx.repo.repo, `/releases/${releaseId}`);
  const r = await githubGetJson(url, ctx.readToken, ctx.deps.fetchImpl);
  if (r.status === 404) throw new Error('指定的 Release 不存在或当前不可见');
  if (!r.ok || !r.json) throw new Error(`读取指定 Release 失败：HTTP ${r.status}`);
  const release = r.json;
  const asset = (Array.isArray(release.assets) ? release.assets : []).find((a) => Number(a.id) === assetId);
  if (!asset) throw new Error('指定的资产不属于该 Release（可能已被删除或更换）');
  if (chosen.assetName && asset.name !== chosen.assetName) {
    throw new Error(`资产名不一致：票据声明「${chosen.assetName}」，Release 实际为「${asset.name}」`);
  }
  if (chosen.tag && release.tag_name !== chosen.tag) {
    throw new Error(`Release tag 不一致：票据声明「${chosen.tag}」，实际为「${release.tag_name}」`);
  }
  return {
    asset,
    chosen: { releaseId: release.id, assetId: asset.id, tag: release.tag_name || '', assetName: asset.name },
  };
}

async function downloadInspectAndReady(ctx, asset, chosen) {
  await saveStatus(ctx, 'resolving', { chosen });
  let buffer;
  try {
    buffer = await downloadAsset(ctx.repo, asset, ctx.readToken, {
      fetchImpl: ctx.deps.fetchImpl,
      maxBytes: MAX_TOTAL_BYTES,
    });
  } catch (err) {
    return writeTerminalError(ctx, 'error', 'download_failed', `下载上游资产失败：${err && err.message ? err.message : err}`, { chosen });
  }

  const inspected = inspectZip(buffer);
  const sha256 = sha256Hex(buffer);
  if (!inspected.ok) {
    return writeTerminalError(ctx, 'error', inspected.code, inspected.message, {
      chosen,
      sha256,
      size: buffer.length,
    });
  }

  await saveStatus(ctx, 'ready', {
    chosen,
    module: inspected.module,
    sha256,
    size: buffer.length,
  });
  console.log(
    `[repo-import] ready: ${inspected.module.id} ${inspected.module.version} ` +
      `vc=${inspected.module.versionCode} ${buffer.length}B sha256=${sha256.slice(0, 12)}…`,
  );
  return 0;
}

async function runResolve(ctx) {
  const { payload } = ctx;

  if (payload.chosen) {
    let verified;
    try {
      verified = await verifyChosen(ctx, payload.chosen);
    } catch (err) {
      return writeTerminalError(ctx, 'error', 'chosen_verify_failed', err && err.message ? err.message : String(err));
    }
    return downloadInspectAndReady(ctx, verified.asset, verified.chosen);
  }

  const listUrl = repoApiUrl(ctx.repo.owner, ctx.repo.repo, `/releases?per_page=${RELEASES_PER_PAGE}`);
  let releases;
  try {
    const r = await githubGetJson(listUrl, ctx.readToken, ctx.deps.fetchImpl);
    if (!r.ok || !Array.isArray(r.json)) {
      throw new Error(`HTTP ${r.status}${r.json && r.json.message ? `：${r.json.message}` : ''}`);
    }
    releases = r.json;
  } catch (err) {
    return writeTerminalError(ctx, 'error', 'releases_failed', `读取上游 Release 列表失败：${err && err.message ? err.message : err}`);
  }

  const picked = pickCandidates(releases);
  if (picked.candidates.length > 0) {
    await saveStatus(ctx, 'choose', { candidates: picked.candidates, chosen: null });
    console.log(`[repo-import] 多候选 ${picked.candidates.length} 个，等待用户在客户端选择`);
    return 0;
  }
  if (!picked.auto) {
    return writeTerminalError(ctx, 'error', 'no_zip_asset', NO_ZIP_MESSAGE);
  }
  const candidate = picked.auto;
  return downloadInspectAndReady(ctx, candidate, {
    releaseId: candidate.releaseId,
    assetId: candidate.assetId,
    tag: candidate.tag,
    assetName: candidate.assetName,
  });
}

async function runArchive(ctx) {
  const { payload, env, deps, ticket } = ctx;
  const destination = ctx.destination;
  const token = env.GITHUB_TOKEN || '';
  const opts = notifyOptions(ctx);

  await saveStatus(ctx, 'archiving', {
    sha256: String(payload.sha256 || '').toLowerCase(),
    size: Number(payload.size) || 0,
  });

  const sha256 = String(payload.sha256 || '').toLowerCase();
  const size = Number(payload.size);
  const releaseId = Number(payload.releaseId);
  const assetName = String(payload.assetName || '');
  // upstreamAssetId = 上游 Release 资产 id（Worker submit dispatch 时取自 status.chosen.assetId）。
  // 兼容旧版 Worker dispatch 一版：新字段缺省时回退读旧的双义字段 assetId。
  const upstreamAssetId = Number(payload.upstreamAssetId ?? payload.assetId);

  if (
    !SHA256_RE.test(sha256) ||
    !Number.isInteger(size) || size <= 0 ||
    !Number.isInteger(releaseId) || releaseId <= 0 ||
    !assetName ||
    !Number.isInteger(upstreamAssetId) || upstreamAssetId <= 0
  ) {
    const error = '归档参数不完整或不合法（releaseId / upstreamAssetId / sha256 / size / assetName 缺失）';
    await notifyWorker(ticket, false, 0, error, opts);
    return writeTerminalError(ctx, 'failed', 'bad_payload', error);
  }

  // 1) 重新下载上游 asset 并复核 size/sha（计划 §5.2 archive 第 1 步；防提交期间被掉包）。
  let buffer;
  try {
    buffer = await downloadAsset(ctx.repo, { id: upstreamAssetId }, ctx.readToken, {
      fetchImpl: deps.fetchImpl,
      maxBytes: MAX_TOTAL_BYTES,
    });
  } catch (err) {
    const error = `下载上游资产失败：${err && err.message ? err.message : err}`;
    await notifyWorker(ticket, false, 0, error, opts);
    return writeTerminalError(ctx, 'failed', 'download_failed', error, { sha256, size });
  }

  if (buffer.length !== size || sha256Hex(buffer) !== sha256) {
    await notifyWorker(ticket, false, 0, ASSET_CHANGED_MESSAGE, opts);
    return writeTerminalError(ctx, 'failed', 'asset_changed', ASSET_CHANGED_MESSAGE, { sha256, size: buffer.length });
  }

  // 2) 上传到 modules-repo 存放 Release（assetName = <sha256>.zip，内容寻址）。
  let uploadedAssetId = 0;
  try {
    const up = await uploadAsset({
      owner: destination.owner,
      repo: destination.repo,
      releaseId,
      assetName,
      buffer,
      token,
      fetchImpl: deps.fetchImpl,
    });
    uploadedAssetId = Number(up.assetId) || 0;
  } catch (err) {
    const error = `上传归档资产失败：${err && err.message ? err.message : err}`;
    // 没有拿到 uploadedAssetId（可能根本没建成，也可能响应丢失）；Worker 侧按 0 处理，不做删除。
    await notifyWorker(ticket, false, 0, error, opts);
    return writeTerminalError(ctx, 'failed', 'upload_failed', error, { sha256, size });
  }

  // 3) 回调 Worker 开 PR / 失败清理。收尾段任何意外异常都按计划 §5.2 archive 第 4 步处理：
  //    已拿到 uploadedAssetId 就带 id 通知 Worker 清理，再尽力写 failed。
  //    但 Worker 已 ok:true（PR 已开）之后的收尾失败不属于失败路径：只能补写 done，不得反发 false。
  let acceptedPr = null;
  try {
    const notified = await notifyWorker(ticket, true, uploadedAssetId, '', opts);
    if (notified.json && notified.json.ok === true) {
      const pr = typeof notified.json.pr === 'string' ? notified.json.pr : '';
      acceptedPr = pr;
      if (await persistDoneState(ctx, pr, sha256, buffer.length)) {
        console.log(`[repo-import] done：${pr || '(Worker 未返回 PR 链接)'}`);
        return 0;
      }
      // 留给 workflow 的 --fail-fallback：它看到完成标记后会先重试写 done，不会发 false。
      return 1;
    }

    // Worker 业务失败（HTTP 200 ok:false，Worker 自己删 asset）或回调网络失败（已重试 2 次）。
    const error =
      (notified.json && notified.json.error) ||
      notified.error ||
      'Worker 未能完成归档（开 PR 失败）';
    await writeTerminalError(ctx, 'failed', notified.json ? 'worker_rejected' : 'notify_failed', error, {
      sha256,
      size: buffer.length,
    });
    return 0;
  } catch (err) {
    if (acceptedPr !== null) {
      // Worker 已确认成功；外层异常只可能是收尾写 done 链路，补写 done 后返回非零交给兜底，
      // 绝不能走下面的 notify false / 写 failed。
      if (await persistDoneState(ctx, acceptedPr, sha256, buffer.length)) return 0;
      return 1;
    }
    const error = `归档收尾异常：${err && err.message ? err.message : err}`;
    console.error(`[repo-import] ${error}`);
    if (uploadedAssetId > 0) {
      await notifyWorker(ticket, false, uploadedAssetId, error, opts);
    }
    try {
      await writeTerminalError(ctx, 'failed', 'archive_finalize_failed', error, {
        sha256,
        size: buffer.length,
      });
    } catch {
      /* 状态写入也失败时交给 workflow 失败兜底 step */
    }
    return 0;
  }
}

/** --fail-fallback：workflow 某步异常退出时由最后一个 step 调用（计划 §5.2）。 */
async function runFailFallback(env, deps) {
  let ticket = '';
  let repoUrl = '';
  try {
    const parsed = parsePayload(env.PAYLOAD_JSON);
    if (parsed.ok) {
      ticket = parsed.payload.ticket;
      const r = parseOwnerRepo(parsed.payload.repo);
      if (r.ok) repoUrl = r.url;
    } else {
      // 即使 mode 非法，只要能抠出 ticket 也尽力通知。
      const m = /"ticket"\s*:\s*"([0-9a-f]{32})"/.exec(String(env.PAYLOAD_JSON || ''));
      if (m) ticket = m[1];
    }
  } catch {
    /* PAYLOAD_JSON 缺失/损坏：没有 ticket，什么也写不了 */
  }

  if (!ticket) {
    console.error('[repo-import] --fail-fallback：PAYLOAD_JSON 中没有合法 ticket，跳过通知');
    return 0;
  }

  // 若主 step 已拿到 Worker ok:true，但 done 状态最终没写成功：只补写 done，绝不发 false 回调。
  const marker = readDoneMarker(ticket);
  if (marker) {
    const markerRepoUrl = typeof marker.repoUrl === 'string' && marker.repoUrl ? marker.repoUrl : repoUrl;
    for (let attempt = 1; attempt <= 3; attempt += 1) {
      try {
        await saveStatus(
          { ticket, repo: { url: markerRepoUrl }, env, deps },
          'done',
          { result: { pr: marker.pr }, sha256: marker.sha256, size: marker.size },
        );
        clearDoneMarker(ticket);
        console.log(`[repo-import] --fail-fallback：补写 done 成功（PR ${marker.pr || '未知'}）`);
        return 0;
      } catch (err) {
        if (attempt < 3) await deps.sleep(500 * attempt);
        else {
          console.error(
            `[repo-import] --fail-fallback 补写 done 失败：${err && err.message ? err.message : err}`,
          );
        }
      }
    }
    return 1;
  }

  await notifyWorker(ticket, false, 0, FALLBACK_MESSAGE, {
    fetchImpl: deps.fetchImpl,
    sleep: deps.sleep,
    workerBase: env.WORKER_BASE,
    hookKey: env.REPO_IMPORT_HOOK_KEY,
  });

  try {
    await saveStatus(
      { ticket, repo: { url: repoUrl }, env, deps },
      'failed',
      { message: FALLBACK_MESSAGE, code: 'action_failed' },
    );
  } catch (err) {
    // best-effort：写不进状态就留在原状态，客户端超时兜底（计划 §5.2）。
    console.error(`[repo-import] --fail-fallback 写 failed 状态失败：${err && err.message ? err.message : err}`);
  }
  return 0;
}

/**
 * 主入口。任何业务异常都尽量落 error/failed 并返回 0；
 * 只有状态文件本身写不出去时才抛错（让 workflow 失败兜底 step 接管）。
 */
export async function runRepoImport(options = {}) {
  const env = options.env || process.env;
  const argv = options.argv || process.argv.slice(2);
  const deps = {
    fetchImpl: options.fetchImpl || globalThis.fetch,
    runGit: options.runGit || defaultRunGit,
    now: options.now || (() => Date.now()),
    sleep: options.sleep || sleep,
    cwd: options.cwd || REPO_ROOT,
  };

  if (argv.includes('--fail-fallback')) {
    return runFailFallback(env, deps);
  }

  const parsed = parsePayload(env.PAYLOAD_JSON);
  if (!parsed.ok) {
    console.error(`[repo-import] ${parsed.error}`);
    return 0;
  }
  const payload = parsed.payload;
  const repoParsed = parseOwnerRepo(payload.repo);
  if (!repoParsed.ok) {
    // ticket 合法但 repo 非法：仍尝试把结论写进状态文件（需要目标仓库，拿不到就只能日志）。
    console.error(`[repo-import] bad_repo_url：${repoParsed.error}`);
    try {
      const destination = resolveDestinationRepo(env, deps.runGit);
      await saveStatus(
        { ticket: payload.ticket, repo: { url: '' }, env, deps, destination },
        'error',
        { code: 'bad_repo_url', message: `仓库地址不合法：${repoParsed.error}` },
      );
    } catch (err) {
      console.error(`[repo-import] 写 error 状态失败：${err && err.message ? err.message : err}`);
    }
    return 0;
  }

  const destination = resolveDestinationRepo(env, deps.runGit);
  const ctx = {
    ticket: payload.ticket,
    payload,
    env,
    deps,
    repo: { owner: repoParsed.owner, repo: repoParsed.repo, url: repoParsed.url },
    destination,
    readToken: readTokenFromEnv(env),
  };

  try {
    if (payload.mode === 'archive') return await runArchive(ctx);
    return await runResolve(ctx);
  } catch (err) {
    // 最后一道网：未预期异常也要给状态文件一个结论，而不是只 exit 1。
    const message = `处理脚本异常：${err && err.message ? err.message : String(err)}`;
    console.error(`[repo-import] 未捕获异常：${err && err.stack ? err.stack : err}`);
    try {
      if (payload.mode === 'archive') {
        // Worker 已 ok:true 之后的收尾异常已经写完成标记：交给兜底补写 done，不能反发 false。
        if (readDoneMarker(payload.ticket)) throw err;
        await notifyWorker(payload.ticket, false, 0, message, notifyOptions(ctx));
        await saveStatus(ctx, 'failed', { code: 'unexpected_error', message });
      } else {
        await saveStatus(ctx, 'error', { code: 'unexpected_error', message });
      }
    } catch (writeErr) {
      console.error(`[repo-import] 兜底写状态失败：${writeErr && writeErr.message ? writeErr.message : writeErr}`);
      throw err;
    }
    return 0;
  }
}

const invokedDirectly = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedDirectly) {
  runRepoImport()
    .then((code) => process.exit(code || 0))
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}
