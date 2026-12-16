/**
 * pending 路径形状的唯一口径（repo 侧）。
 *
 * 路径形状 = `pending/<id>/<versionCode>.json`：
 *   - id 段：`[A-Za-z0-9._-]{1,64}`
 *   - versionCode 段：`0` 或非零整数（首位非 0），最多 12 位 → `(?:0|[1-9][0-9]{0,11})`
 *
 * 三处以上写过同一份正则（open-index-pr.mjs、lib/auto-pr.mjs、Worker 端点），
 * 分散后字符集/位数很容易漂成「一边认、一边拒」。repo 侧统一从这里取；
 * Worker 侧（worker/src/index.ts）必须保持同一口径，改这里先两边同步。
 *
 * 只用 node: 内置模块（本仓库硬性约束）。
 */

export const PENDING_ID_RE = /[A-Za-z0-9._-]{1,64}/;
export const PENDING_VERSION_CODE_RE = /(?:0|[1-9][0-9]{0,11})/;
export const PENDING_PATH_RE = /^pending\/[A-Za-z0-9._-]{1,64}\/(?:0|[1-9][0-9]{0,11})\.json$/;

/**
 * 解析 pending 路径。
 * @returns {{ id: string, versionCode: number } | null} 不匹配返回 null。
 */
export function matchPendingPath(p) {
  const m = /^pending\/([A-Za-z0-9._-]{1,64})\/(0|[1-9][0-9]{0,11})\.json$/.exec(String(p || ''));
  if (!m) return null;
  return { id: m[1], versionCode: Number(m[2]) };
}
