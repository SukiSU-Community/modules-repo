#!/usr/bin/env node
/**
 * verify-audit-manifest.mjs
 *
 * audit.yml / ai-budget-calibrate.yml 在 `git fetch origin audit-bundle` +
 * `git archive ... | tar -x` 之后调用：校验解包出来的 audit/ 与 audit-bundle.manifest
 * 完全一致（文件集合、sha256、可选 mode）。任何不一致都以非 0 退出，审核流程 fail closed。
 *
 * 用法：
 *   node scripts/verify-audit-manifest.mjs [manifestPath] [rootDir]
 *   默认：audit-bundle.manifest 与当前工作目录。
 *
 * 只用 node: 内置模块。
 */

import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

import { MANIFEST_NAME, verifyAuditBundleFile } from './lib/audit-manifest.mjs';

export function run(argv = process.argv.slice(2), cwd = process.cwd()) {
  const manifestArg = argv[0] || MANIFEST_NAME;
  const rootArg = argv[1] || '.';
  const manifestPath = path.resolve(cwd, manifestArg);
  const rootDir = path.resolve(cwd, rootArg);

  const result = verifyAuditBundleFile(manifestPath, rootDir);
  if (result.ok) {
    const src = result.sourceCommit ? `（来源提交 ${result.sourceCommit.slice(0, 12)}）` : '';
    console.log(`[audit-bundle] 校验通过：${result.checked} 个文件与 ${MANIFEST_NAME} 完全一致${src}`);
    return 0;
  }
  console.error(`::error::audit-bundle 清单校验失败（${result.errors.length} 项），拒绝运行审核代码：`);
  for (const msg of result.errors) console.error(`::error:: - ${msg}`);
  return 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = run();
}
