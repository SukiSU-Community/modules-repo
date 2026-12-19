#!/usr/bin/env node
/**
 * 自动检查摘要（autoCheck）
 *
 * 把审核报告里「机器扫出来的能力/覆盖缺口」压成一份用户看得懂的小标签：
 *   - 会不会联网、会不会执行脚本/命令、有没有二进制、会不会改系统设置……
 *   - 最后给一个参考风险等级（low / medium / high）
 *
 * 这份摘要只用于「给用户一个大致参考」，不代表模块有恶意，也不替代人工审查。
 * 它只从工作流下载下来的审核报告 JSON 计算，不读投稿者自己填的任何字段。
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const AUTO_CHECK_SCHEMA = 'sukisu-auto-check-v1';
export const AUTO_CHECK_BACKFILL_SCHEMA = 'sukisu-auto-check-backfill-v1';
export const AUTO_CHECK_RISKS = ['low', 'medium', 'high'];
export const AUTO_CHECK_FEATURES = [
  'network',   // 会联网
  'exec',      // 含可执行脚本/命令
  'binary',    // 含二进制文件
  'system',    // 会改系统设置（启动属性 / SELinux 等）
  'delete',    // 会删除文件
  'privacy',   // 含邮箱、路径、密钥等隐私字串
  'partial',   // 没完全读完（文件太多 / 压缩 / 加密等）
];

const FEATURE_RULES = {
  network: [
    'NETWORK_FETCH', 'SUSPICIOUS_DOMAIN', 'HARDCODED_IP', 'NET_REDIRECT',
    'NET_REDIRECT_WITH_MAC_RELAX', 'DOWNLOAD_TO_STDOUT', 'DOWNLOAD_TO_MODULE_EXEC',
    'DOWNLOAD_THEN_EXEC', 'INLINE_REMOTE_EXEC',
  ],
  exec: [
    'EXEC_BUNDLED_FILE', 'EXEC_INDIRECT', 'MODDIR_RUNTIME_WRITE',
    'DOWNLOAD_THEN_EXEC', 'DOWNLOAD_TO_MODULE_EXEC', 'INLINE_REMOTE_EXEC',
    'PIPE_TO_SHELL',
  ],
  binary: ['STRUCT_BINARY'],
  system: [
    'PROP_BOOT_SPOOF', 'VERIFIED_BOOT_SPOOF', 'MAGISK_POLICY_LIVE',
    'SELINUX_POLICY_RELAX', 'SELINUX_TYPE_PERMISSIVE', 'SELINUX_DISABLE',
    'PROP_SECURITY_WEAKEN', 'KERNEL_SYSCTL_WRITE',
  ],
  delete: ['RM_RF_MUTABLE'],
  privacy: ['PRIVACY_EMAIL', 'PRIVACY_HOME_USER', 'PRIVACY_SECRET'],
  partial: [
    'STRUCT_ENCRYPTED', 'STRUCT_RATIO', 'STRUCT_ENTRY_COUNT', 'STRUCT_UNSUPPORTED_METHOD',
    'STRUCT_UNREADABLE', 'AUDIT_COVERAGE_TRUNCATED', 'AUDIT_COVERAGE_METADATA',
  ],
};

function toCount(value) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
}

function readTime(value, fallback) {
  const parsed = typeof value === 'string' ? Date.parse(value) : Number(value);
  return Number.isFinite(parsed) && parsed > 0 ? Math.floor(parsed) : fallback;
}

function collectSignals(report) {
  const signals = new Set();
  const annotation = report && report.annotation && typeof report.annotation === 'object'
    ? report.annotation : {};
  for (const key of ['capabilities', 'contextQuestions', 'coverageGaps']) {
    const list = Array.isArray(annotation[key]) ? annotation[key] : [];
    for (const item of list) if (typeof item === 'string' && item) signals.add(item);
  }
  if (Array.isArray(report && report.findings)) {
    for (const finding of report.findings) {
      if (finding && typeof finding.ruleId === 'string' && finding.ruleId) signals.add(finding.ruleId);
    }
  }
  if (report && Array.isArray(report.revokedBundledRefs) && report.revokedBundledRefs.length > 0) {
    signals.add('_EXECUTES_BUNDLED');
  }
  if (report && Array.isArray(report.binaries) && report.binaries.length > 0) {
    signals.add('STRUCT_BINARY');
  }
  const inv = report && report.inventory && typeof report.inventory === 'object' ? report.inventory : null;
  if (inv) {
    for (const key of ['canonicalScripts', 'otherScripts', 'handlers']) {
      const v = inv[key];
      const nonEmpty = Array.isArray(v) ? v.length > 0 : (Number.isFinite(v) && v > 0);
      if (nonEmpty) signals.add('_HAS_EXECUTABLE_SCRIPT');
    }
  }
  return signals;
}

function hasAny(signals, list) {
  return list.some((id) => signals.has(id));
}

/**
 * 从一份 scanZip 报告算标签和参考风险。
 * @param {object} report
 * @param {{now?: number}} [opts]
 */
export function summarizeAuditReport(report, opts = {}) {
  const signals = collectSignals(report || {});
  const features = [];
  for (const [key, rules] of Object.entries(FEATURE_RULES)) {
    if (hasAny(signals, rules)) features.push(key);
  }
  if (signals.has('_HAS_EXECUTABLE_SCRIPT') || signals.has('_EXECUTES_BUNDLED')) {
    if (!features.includes('exec')) features.push('exec');
  }
  // 固定顺序，避免同一份报告因为集合遍历顺序不同而产生不同输出
  features.sort((a, b) => AUTO_CHECK_FEATURES.indexOf(a) - AUTO_CHECK_FEATURES.indexOf(b));

  const rawCounts = report && report.counts && typeof report.counts === 'object' ? report.counts : {};
  const counts = {
    high: toCount(rawCounts.high),
    medium: toCount(rawCounts.medium),
    low: toCount(rawCounts.low),
    info: toCount(rawCounts.info),
  };
  const checkedAt = readTime(report && report.generatedAt, opts.now || Date.now());

  // 参考风险：改系统设置（启动属性 / SELinux 等）最高；有任意一项可观察特征为中；
  // 什么都没扫出来为低。只是参考值，不代表恶意与否。
  let risk = 'low';
  if (features.includes('system')) risk = 'high';
  else if (features.length > 0) risk = 'medium';

  return { risk, features, counts, checkedAt };
}

/** 严格归一化索引/盖章用的 autoCheck 对象；不合法返回 null。 */
export function normalizeAutoCheck(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  if (raw.schema !== AUTO_CHECK_SCHEMA) return null;
  if (!AUTO_CHECK_RISKS.includes(raw.risk)) return null;
  if (!Array.isArray(raw.features)) return null;
  const features = [];
  for (const item of raw.features) {
    if (typeof item !== 'string' || !AUTO_CHECK_FEATURES.includes(item)) return null;
    if (!features.includes(item)) features.push(item);
  }
  features.sort((a, b) => AUTO_CHECK_FEATURES.indexOf(a) - AUTO_CHECK_FEATURES.indexOf(b));
  const countsRaw = raw.counts && typeof raw.counts === 'object' && !Array.isArray(raw.counts)
    ? raw.counts : null;
  if (!countsRaw) return null;
  const counts = {};
  for (const key of ['high', 'medium', 'low', 'info']) {
    const n = countsRaw[key];
    if (!Number.isInteger(n) || n < 0) return null;
    counts[key] = n;
  }
  if (!Number.isInteger(raw.checkedAt) || raw.checkedAt <= 0) return null;
  return { schema: AUTO_CHECK_SCHEMA, risk: raw.risk, features, counts, checkedAt: raw.checkedAt };
}

/**
 * 归一「旧模块自动检查回填文件」（json/auto-check-backfill.json）。
 *
 * 回填文件是历史模块的只读事实表：每条都必须带完整合法的 autoCheck，key 是 id@versionCode。
 * 读不懂/重复 key 一律抛错（fail closed），不能让坏回填悄悄把旧标签擦掉或覆盖。
 * 返回 Map<`${id}@${versionCode}`, autoCheck>，空文件也接受（没有回填）。
 */
export function normalizeAutoCheckBackfill(doc) {
  const out = new Map();
  if (doc == null) return out;
  if (typeof doc !== 'object' || Array.isArray(doc)) throw new Error('回填文件顶层必须是对象');
  if (doc.schema !== AUTO_CHECK_BACKFILL_SCHEMA) {
    throw new Error(`回填文件 schema 必须是 ${AUTO_CHECK_BACKFILL_SCHEMA}`);
  }
  if (!Array.isArray(doc.entries)) throw new Error('回填文件 entries 必须是数组');
  for (let i = 0; i < doc.entries.length; i++) {
    const raw = doc.entries[i];
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error(`entries[${i}] 不是对象`);
    const id = typeof raw.id === 'string' ? raw.id.trim() : '';
    if (!id) throw new Error(`entries[${i}].id 为空`);
    const versionCode = Number(raw.versionCode);
    if (!Number.isInteger(versionCode) || versionCode < 0) {
      throw new Error(`entries[${i}].versionCode 不是非负整数`);
    }
    const autoCheck = normalizeAutoCheck(raw.autoCheck);
    if (!autoCheck) throw new Error(`entries[${i}].autoCheck 形状不合法`);
    const key = `${id}@${versionCode}`;
    if (out.has(key)) throw new Error(`回填文件有重复条目：${key}`);
    out.set(key, autoCheck);
  }
  return out;
}

/** 把回填 Map 写回 JSON 形状（按 id、versionCode 降序稳定输出）。 */
export function autoCheckBackfillDocument(entries) {
  const list = [];
  const pairs = entries instanceof Map ? [...entries.entries()] : [];
  for (const [key, autoCheck] of pairs) {
    const at = key.lastIndexOf('@');
    const id = key.slice(0, at);
    const versionCode = Number(key.slice(at + 1));
    if (!id || !Number.isInteger(versionCode)) throw new Error(`回填 key 不合法：${key}`);
    list.push({ id, versionCode, autoCheck: normalizeAutoCheck(autoCheck) || autoCheck });
  }
  list.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : b.versionCode - a.versionCode));
  return { schema: AUTO_CHECK_BACKFILL_SCHEMA, entries: list };
}

function findManifest(dir) {
  for (const rel of ['zips/manifest.json', 'audit-out/zips/manifest.json', 'manifest.json']) {
    const p = path.join(dir, rel);
    if (fs.existsSync(p)) return p;
  }
  return null;
}

function readJson(file) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return null; }
}

/**
 * 读取一个 audit-out 目录（或下载后的 module-audit-report artifact 目录），
 * 返回 { schema, generatedAt, packages: [{ id, versionCode, autoCheck }] }。
 */
export function summarizeAuditDir(dir, opts = {}) {
  const manifestPath = findManifest(dir);
  const packages = [];
  if (!manifestPath) return { schema: AUTO_CHECK_SCHEMA, generatedAt: opts.now || Date.now(), packages };
  const manifest = readJson(manifestPath);
  const records = Array.isArray(manifest) ? manifest
    : (manifest && Array.isArray(manifest.packages) ? manifest.packages : []);
  // 报告和 manifest 里的 zip 在同一层；依次尝试几个可能的相对位置
  const candidates = [
    path.dirname(path.dirname(manifestPath)), // <audit-out>/<zip>.audit.json
    path.join(path.dirname(manifestPath), '..', 'audit-out', 'zips'),
    path.join(path.dirname(manifestPath), 'zips'),
    path.dirname(manifestPath),
    dir,
  ];
  for (const rec of records) {
    if (!rec || typeof rec !== 'object') continue;
    const id = typeof rec.id === 'string' ? rec.id.trim() : '';
    const versionCode = Number(rec.versionCode);
    if (!id || !Number.isInteger(versionCode) || versionCode < 0) continue;
    const zipName = typeof rec.zip === 'string' ? path.basename(rec.zip) : '';
    if (!zipName) continue;
    let report = null;
    for (const base of candidates) {
      const p = path.join(base, `${zipName}.audit.json`);
      if (fs.existsSync(p)) { report = readJson(p); break; }
    }
    if (!report) {
      const p2 = path.join(dir, `${zipName}.audit.json`);
      if (fs.existsSync(p2)) report = readJson(p2);
    }
    if (!report) continue;
    const summary = summarizeAuditReport(report, opts);
    const autoCheck = normalizeAutoCheck({ schema: AUTO_CHECK_SCHEMA, ...summary });
    if (!autoCheck) continue;
    // 同一模块同一版本只留一条
    const existing = packages.findIndex((p) => p.id === id && p.versionCode === versionCode);
    const row = { id, versionCode, autoCheck };
    if (existing >= 0) packages[existing] = row; else packages.push(row);
  }
  return { schema: AUTO_CHECK_SCHEMA, generatedAt: opts.now || Date.now(), packages };
}

/** 建立 id -> Map(versionCode -> autoCheck) 的索引，供盖章时按投稿版本取摘要。 */
export function loadAutoCheckIndex(dir) {
  const byId = new Map();
  const summaryDir = path.resolve(dir);
  if (!fs.existsSync(summaryDir)) return byId;
  const summary = summarizeAuditDir(summaryDir);
  for (const pkg of summary.packages) {
    if (!byId.has(pkg.id)) byId.set(pkg.id, new Map());
    byId.get(pkg.id).set(pkg.versionCode, pkg.autoCheck);
  }
  return byId;
}

/**
 * 给一条 pending 条目挑出「包含的版本里最新那个、且有审核摘要」的 autoCheck。
 * 找不到返回 null。
 */
export function pickAutoCheckForEntry(index, entry) {
  if (!(index instanceof Map) || !entry || typeof entry !== 'object') return null;
  const id = typeof entry.id === 'string' ? entry.id : '';
  if (!id || !index.has(id)) return null;
  const versions = Array.isArray(entry.versions) ? entry.versions : [];
  const wanted = versions
    .map((v) => Number(v && v.versionCode))
    .filter((n) => Number.isInteger(n) && n >= 0);
  if (!wanted.length) return null;
  const map = index.get(id);
  const hits = wanted.filter((n) => map.has(n)).sort((a, b) => b - a);
  if (!hits.length) return null;
  return normalizeAutoCheck(map.get(hits[0]));
}

function parseCliArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) continue;
    const key = a.slice(2);
    const eq = key.indexOf('=');
    if (eq >= 0) { opts[key.slice(0, eq)] = key.slice(eq + 1); continue; }
    const next = argv[i + 1];
    if (next && !next.startsWith('--')) { opts[key] = next; i++; } else opts[key] = true;
  }
  return opts;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const opts = parseCliArgs(process.argv.slice(2));
  if (!opts['audit-dir'] || !opts.out) {
    console.error('用法: node scripts/auto-check.mjs --audit-dir <audit-out> --out <auto-check.json>');
    process.exit(2);
  }
  const summary = summarizeAuditDir(path.resolve(opts['audit-dir']));
  fs.writeFileSync(path.resolve(opts.out), `${JSON.stringify(summary, null, 2)}\n`, 'utf8');
  console.log(`[auto-check] 已生成 ${summary.packages.length} 条模块摘要 -> ${opts.out}`);
}