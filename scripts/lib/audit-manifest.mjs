/**
 * audit-manifest.mjs
 *
 * audit-bundle 快照分支的清单生成与校验（计划 §14.1 C1）。
 *
 * 背景：审核引擎（audit/ 下的 scan.mjs、risk-rules.mjs、AI prompt 等）只存在于私有仓
 * modules-backend。旧链路是 audit.yml 用 REBUILD_TOKEN 向 Worker 的 /audit-bundle 拉 JSON；
 * 新链路改为 modules-backend 的 `.github/workflows/sync-audit-bundle.yml` 在 main 的 audit/
 * 变更后，把 audit/ 快照连同 `audit-bundle.manifest`（每个文件的 sha256 + 模式）推到
 * modules-repo 的独立分支 `audit-bundle`；audit.yml / ai-budget-calibrate.yml 只用
 * `git fetch origin audit-bundle` + `git archive` 取这份**受保护分支**里的代码，绝不使用
 * PR HEAD 里的 audit/，解包后再用本模块逐文件核对「文件集合 + sha256」。
 *
 * 清单文件在 audit-bundle 分支根目录，文件名固定为 `audit-bundle.manifest`（JSON）：
 *
 * {
 *   "version": 1,
 *   "source": "SukiSU-Community/modules-backend",
 *   "sourceRef": "main",
 *   "sourceCommit": "<40 位 sha>",
 *   "generatedAt": "<ISO 时间>",
 *   "files": [ { "path": "audit/scan.mjs", "sha256": "<64 hex>", "mode": "100644" } ]
 * }
 *
 * 只用 node: 内置模块（本仓库硬性约束）。
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

export const MANIFEST_VERSION = 1;
export const AUDIT_DIR = 'audit';
export const MANIFEST_NAME = 'audit-bundle.manifest';
export const SHA256_RE = /^[0-9a-f]{64}$/;
export const MODE_RE = /^(100644|100755)$/;
export const COMMIT_RE = /^[0-9a-f]{40}$/;

/** 计算 Buffer 的 sha256 小写十六进制。 */
export function sha256Buffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

/** 计算文件的 sha256（流式，避免大文件一次性入内存）。 */
export function sha256File(absPath) {
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(absPath, 'r');
  try {
    const buf = Buffer.allocUnsafe(64 * 1024);
    let bytes;
    while ((bytes = fs.readSync(fd, buf, 0, buf.length, null)) > 0) {
      hash.update(buf.subarray(0, bytes));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest('hex');
}

/**
 * 清单里的路径必须是 audit/ 下的相对路径。
 * 拒绝：绝对路径、反斜杠、盘符、`..` / 空段（`a//b`、`a/./b` 也不允许）、越出 audit/。
 * 返回拒绝理由（空串 = 合法）。
 */
export function auditPathProblem(p) {
  const s = typeof p === 'string' ? p : '';
  if (!s) return 'path 不能为空';
  if (s.startsWith('/') || s.includes('\\') || /^[A-Za-z]:/.test(s)) {
    return `path 必须是 audit/ 下的相对路径，收到：${s.slice(0, 120)}`;
  }
  const segs = s.split('/');
  if (segs.some((seg) => seg === '' || seg === '.' || seg === '..')) {
    return `path 含空段 / '.' / '..'：${s.slice(0, 120)}`;
  }
  if (segs[0] !== AUDIT_DIR) {
    return `path 必须以 ${AUDIT_DIR}/ 开头：${s.slice(0, 120)}`;
  }
  if (segs.length < 2) return `path 不能就是 ${AUDIT_DIR}/ 目录本身：${s.slice(0, 120)}`;
  return '';
}

/** 把 fs 的 mode 归一成 git 风格的 100644 / 100755（只看可执行位）。 */
export function gitModeFromStat(mode) {
  return (mode & 0o111) ? '100755' : '100644';
}

/**
 * 递归列出 rootDir/audit 下的全部普通文件（含符号链接检查）。
 *
 * @returns {{files: Array<{path:string, abs:string, mode:string}>, error?: string}}
 *   path 统一用正斜杠且带 `audit/` 前缀，与清单口径一致；按 path 排序。
 *   遇到符号链接 / 非普通文件直接返回 error（审核代码不允许软链，软链可能指向 audit/ 外）。
 */
export function walkAuditDir(rootDir) {
  const auditRoot = path.join(rootDir, AUDIT_DIR);
  const files = [];
  let error = '';

  const walk = (dir, relPrefix) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (e) {
      error = `读不到 ${AUDIT_DIR}/ 目录（${auditRoot}）：${e.message}`;
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      const abs = path.join(dir, ent.name);
      const rel = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;
      if (ent.isSymbolicLink()) {
        error = `${AUDIT_DIR}/${rel} 是符号链接：audit-bundle 只允许普通文件`;
        return;
      }
      if (ent.isDirectory()) {
        walk(abs, rel);
        if (error) return;
      } else if (ent.isFile()) {
        const st = fs.statSync(abs);
        files.push({
          path: `${AUDIT_DIR}/${rel.split(path.sep).join('/')}`,
          abs,
          mode: gitModeFromStat(st.mode),
        });
      }
      // 其它类型（socket/fifo/device）忽略：git 快照里本来也不会有。
    }
  };

  let st;
  try {
    st = fs.lstatSync(auditRoot);
  } catch {
    return { files: [], error: `解包后找不到 ${AUDIT_DIR}/ 目录：${auditRoot}` };
  }
  if (st.isSymbolicLink()) {
    return { files: [], error: `${AUDIT_DIR}/ 本身是符号链接，拒绝校验` };
  }
  if (!st.isDirectory()) {
    return { files: [], error: `${AUDIT_DIR}/ 不是目录` };
  }
  walk(auditRoot, '');
  files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return { files, error };
}

/**
 * 由文件列表生成清单对象（纯函数，便于单测与 sync workflow 内联脚本对齐口径）。
 *
 * @param {object} p
 * @param {Array<{path:string, sha256:string, mode?:string}>} p.files
 * @param {string} [p.source]
 * @param {string} [p.sourceRef]
 * @param {string} [p.sourceCommit]
 * @param {string} [p.generatedAt] ISO 时间；缺省取当前时间
 */
export function buildAuditManifest({
  files = [], source = '', sourceRef = '', sourceCommit = '', generatedAt = '',
} = {}) {
  if (!Array.isArray(files)) throw new Error('buildAuditManifest：files 必须是数组');
  const seen = new Set();
  const normalized = [];
  for (const f of files) {
    const problem = auditPathProblem(f && f.path);
    if (problem) throw new Error(`buildAuditManifest：${problem}`);
    const sha = String((f && f.sha256) || '').toLowerCase();
    if (!SHA256_RE.test(sha)) throw new Error(`buildAuditManifest：${f.path} 的 sha256 非法`);
    const mode = f.mode ? String(f.mode) : '100644';
    if (!MODE_RE.test(mode)) throw new Error(`buildAuditManifest：${f.path} 的 mode 非法（${mode}）`);
    if (seen.has(f.path)) throw new Error(`buildAuditManifest：路径重复 ${f.path}`);
    seen.add(f.path);
    normalized.push({ path: f.path, sha256: sha, mode });
  }
  normalized.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return {
    version: MANIFEST_VERSION,
    ...(source ? { source } : {}),
    ...(sourceRef ? { sourceRef } : {}),
    ...(sourceCommit ? { sourceCommit: String(sourceCommit).toLowerCase() } : {}),
    generatedAt: generatedAt || new Date().toISOString(),
    files: normalized,
  };
}

/**
 * 解析并校验清单 JSON 的形状。
 * @returns {{ok:true, manifest:object} | {ok:false, errors:string[]}}
 */
export function parseAuditManifest(raw) {
  const errors = [];
  let manifest;
  try {
    manifest = JSON.parse(typeof raw === 'string' ? raw : '');
  } catch (e) {
    return { ok: false, errors: [`清单不是合法 JSON：${e.message}`] };
  }
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    return { ok: false, errors: ['清单根节点必须是 JSON 对象'] };
  }
  if (manifest.version !== MANIFEST_VERSION) {
    errors.push(`清单 version 必须是 ${MANIFEST_VERSION}，收到：${String(manifest.version)}`);
  }
  if (manifest.sourceCommit !== undefined && manifest.sourceCommit !== ''
    && !COMMIT_RE.test(String(manifest.sourceCommit).toLowerCase())) {
    errors.push(`sourceCommit 必须是 40 位小写 hex（或省略），收到：${String(manifest.sourceCommit).slice(0, 60)}`);
  }
  if (!Array.isArray(manifest.files) || manifest.files.length === 0) {
    errors.push('清单 files 必须是非空数组');
    return { ok: false, errors };
  }
  const seen = new Set();
  manifest.files.forEach((f, i) => {
    if (!f || typeof f !== 'object') {
      errors.push(`files[${i}] 必须是对象`);
      return;
    }
    const problem = auditPathProblem(f.path);
    if (problem) errors.push(`files[${i}] ${problem}`);
    if (seen.has(f.path)) errors.push(`files[${i}] 路径重复：${f.path}`);
    seen.add(f.path);
    if (!SHA256_RE.test(String(f.sha256 || '').toLowerCase())) {
      errors.push(`files[${i}] ${f.path} 的 sha256 必须是 64 位小写 hex`);
    }
    if (f.mode !== undefined && !MODE_RE.test(String(f.mode))) {
      errors.push(`files[${i}] ${f.path} 的 mode 只允许 100644/100755，收到：${String(f.mode)}`);
    }
  });
  if (errors.length) return { ok: false, errors };
  return { ok: true, manifest };
}

/**
 * 把解包后的 audit/ 目录与清单逐文件比对：
 *   1. 清单里每个文件都存在、sha256 一致、（清单给了 mode 时）可执行位一致；
 *   2. audit/ 下不允许出现清单之外的文件（多出来的文件同样可能是被塞进来的审核代码）。
 *
 * @param {object} p
 * @param {object} p.manifest 已 parseAuditManifest 过的清单对象
 * @param {string} p.rootDir 解包根目录（其下有 audit/）
 * @returns {{ok:boolean, errors:string[], checked:number, sourceCommit?:string}}
 */
export function verifyAuditBundle({ manifest, rootDir }) {
  const errors = [];
  if (!manifest || !Array.isArray(manifest.files)) {
    return { ok: false, errors: ['verifyAuditBundle：manifest.files 缺失'], checked: 0 };
  }
  const walked = walkAuditDir(rootDir);
  if (walked.error) errors.push(walked.error);
  const actual = new Map(walked.files.map((f) => [f.path, f]));

  const listed = new Map();
  for (const entry of manifest.files) {
    listed.set(entry.path, entry);
    const found = actual.get(entry.path);
    if (!found) {
      errors.push(`清单列出的文件在解包目录中缺失：${entry.path}`);
      continue;
    }
    const digest = sha256File(found.abs);
    if (digest !== String(entry.sha256).toLowerCase()) {
      errors.push(`sha256 不一致：${entry.path}（清单 ${entry.sha256}，实际 ${digest}）`);
    }
    if (entry.mode && found.mode !== entry.mode) {
      errors.push(`文件模式不一致：${entry.path}（清单 ${entry.mode}，实际 ${found.mode}）`);
    }
  }

  for (const actualFile of walked.files) {
    if (!listed.has(actualFile.path)) {
      errors.push(`解包目录里有清单未列出的文件（拒绝执行）：${actualFile.path}`);
    }
  }

  return {
    ok: errors.length === 0,
    errors,
    checked: manifest.files.length,
    ...(manifest.sourceCommit ? { sourceCommit: manifest.sourceCommit } : {}),
  };
}

/**
 * 读清单文件并校验解包目录的便捷封装（CLI 用）。
 * @returns {{ok:boolean, errors:string[], checked:number, sourceCommit?:string}}
 */
export function verifyAuditBundleFile(manifestPath, rootDir) {
  let raw;
  try {
    raw = fs.readFileSync(manifestPath, 'utf8');
  } catch (e) {
    return { ok: false, errors: [`读不到清单 ${manifestPath}：${e.message}`], checked: 0 };
  }
  const parsed = parseAuditManifest(raw);
  if (!parsed.ok) return { ok: false, errors: parsed.errors, checked: 0 };
  return verifyAuditBundle({ manifest: parsed.manifest, rootDir });
}
