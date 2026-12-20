// 发布 PR 评论：既要让普通投稿者一眼看懂（先讲人话结论，内部术语收进折叠块），
// 又必须保住下游解析依赖的结构（第一行标题 + `静态报告 · <包>` / `AI 安全员 · <包>` 折叠块）。
// 这里直接抽出 audit.yml 里「发布 PR 评论」那段 github-script 真跑一遍（mock github/context），
// 不靠正则只检查源码里有没有某句话。

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const WF = path.resolve(import.meta.dirname, '../.github/workflows/audit.yml');

function extractGithubScriptBlocks(src) {
  const lines = src.replace(/\r\n/g, '\n').split('\n');
  const out = [];
  let i = 0;
  while (i < lines.length) {
    if (/^\s*uses:\s*actions\/github-script/.test(lines[i])) {
      let j = i + 1;
      while (j < lines.length && !/^\s*script:\s*\|/.test(lines[j])) j++;
      if (j < lines.length) {
        const base = lines[j].match(/^(\s*)script:/)[1].length;
        const body = [];
        let k = j + 1;
        while (k < lines.length) {
          const L = lines[k];
          if (L.trim() !== '' && L.match(/^(\s*)/)[1].length <= base) break;
          body.push(L);
          k++;
        }
        const ind = Math.min(...body.filter((x) => x.trim()).map((x) => x.match(/^(\s*)/)[1].length));
        out.push(body.map((x) => (x.trim() ? x.slice(ind) : '')).join('\n'));
        i = k;
        continue;
      }
    }
    i++;
  }
  return out;
}

const COMMENT_SCRIPT = (() => {
  const blocks = extractGithubScriptBlocks(fs.readFileSync(WF, 'utf8'));
  const hit = blocks.find((b) => b.includes('issues.createComment') && b.includes('## 模块投稿安全审核'));
  assert.ok(hit, '没有在 audit.yml 里找到「发布 PR 评论」的 github-script 块');
  return hit;
})();

const ENV_KEYS = [
  'TRIAGE_CONCLUSION', 'PROOF_CONCLUSION', 'SCAN_CONCLUSION', 'AI_CONCLUSION', 'DISPOSE_CONCLUSION',
  'DISPOSITION', 'DISPOSITION_REASON', 'RISK', 'ACTION', 'LABEL', 'CHANGE_TYPE', 'AI_NOTE',
  'MODULE_ID', 'PACKAGE_COUNT', 'REASONS',
];

const fixtureReport = (over = {}) => ({
  schema: 'module-audit-report/v1',
  meta: {
    id: 'zygisk_lsposed',
    version: 'v2.2.3 (7982)',
    name: 'LSPosed',
    author: 'LSPosed',
    description: 'A Riru module trying to provide an ART hooking framework',
  },
  counts: { high: 16, medium: 0, low: 0, info: 0 },
  riskLevel: 'high',
  riskReasons: ['16 条 high 级发现'],
  changeType: 'first',
  malice: { malicious: false, hits: [], basis: [], reason: '未命中上架拦截名单' },
  annotation: {
    axis: 'capability-coverage',
    level: 'high',
    capabilities: ['NETWORK_FETCH', 'STRUCT_BINARY', 'SUSPICIOUS_DOMAIN', 'RM_RF_MUTABLE', 'PRIVACY_EMAIL'],
    coverageGaps: ['AUDIT_COVERAGE_TRUNCATED'],
    contextQuestions: [],
    unreadTraced: 0,
  },
  revokedBundledRefs: [{ resolvedEntry: 'verify.sh' }, { resolvedEntry: 'daemon' }],
  decision: { action: 'auto-approve', label: 'auto-approved', reason: '未命中上架拦截名单' },
  ...over,
});

async function runCommentStep({ report, env }) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pr-comment-'));
  const prevCwd = process.cwd();
  const savedEnv = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]));
  const mk = (rel, content) => {
    const p = path.join(tmp, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, content, 'utf8');
  };
  const pkg = 'zygisk_lsposed-7982.zip';
  mk('audit-out/ai.mode', 'off\n');
  mk(`audit-out/${pkg}.audit.md`, '# 模块投稿安全审核报告\n\n## 结论\n\n- 风险等级：HIGH\n');
  mk(`audit-out/${pkg}.audit.json`, `${JSON.stringify(report, null, 2)}\n`);
  mk('audit-out/zips/manifest.json', `${JSON.stringify([{
    id: 'zygisk_lsposed', version: 'v2.2.3 (7982)', versionCode: 7982,
    zip: `audit-out/zips/${pkg}`, pending: 'pending/demo.json',
  }], null, 2)}\n`);
  mk('pending/demo.json', `${JSON.stringify({
    id: 'zygisk_lsposed', name: 'LSPosed',
    repoUrl: 'https://github.com/LSPosed/LSPosed',
    repoVerified: true, repoLicense: 'GPL-3.0',
    versions: [{
      version: 'v2.2.3 (7982)', versionCode: 7982,
      repoTag: 'v2.2.3',
      repoDigest: 'sha256:1851c6e7a7decdb08620ee51377c2afc7051facfcd9a31d385bc7f8097190d31',
    }],
  }, null, 2)}\n`);
  for (const k of ENV_KEYS) delete process.env[k];
  Object.assign(process.env, env);
  let body = null;
  try {
    process.chdir(tmp);
    const fn = new Function('require', 'process', 'github', 'context',
      `return (async () => {\n${COMMENT_SCRIPT}\n})();`);
    await fn(require, process, {
      rest: { issues: { createComment: async (args) => { body = args.body; } } },
    }, { issue: { number: 118 }, repo: { owner: 'SukiSU-Community', repo: 'modules-repo' } });
  } finally {
    process.chdir(prevCwd);
    for (const k of ENV_KEYS) {
      if (savedEnv[k] === undefined) delete process.env[k];
      else process.env[k] = savedEnv[k];
    }
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  assert.equal(typeof body, 'string', '评论步骤没有调用 createComment');
  return body;
}

const PASS_ENV = {
  TRIAGE_CONCLUSION: 'success',
  PROOF_CONCLUSION: 'success', SCAN_CONCLUSION: 'success',
  AI_CONCLUSION: 'skipped', DISPOSE_CONCLUSION: 'success',
  DISPOSITION: 'clear', DISPOSITION_REASON: '',
  RISK: 'high', ACTION: 'auto-approve', LABEL: 'auto-approved',
  CHANGE_TYPE: 'first',
  AI_NOTE: 'AI 安全员未启用（已按开关下线：AI_REVIEW_ENABLED 不是 on）',
  MODULE_ID: 'zygisk_lsposed', PACKAGE_COUNT: '1',
  REASONS: '静态扫描未发现高风险；每份投稿都是首次收录',
};

test('通过评论：先给通俗结论 + 源码核对信息，内部术语收进折叠块，结构化块原样保留', async () => {
  const body = await runCommentStep({ report: fixtureReport(), env: PASS_ENV });
  assert.ok(body.startsWith('## 模块投稿安全审核\n'), '第一行标题必须保持不变（harvest-evidence.mjs 的切段锚点）');
  const plain = body.split('<details><summary>技术读数')[0];
  assert.ok(plain.includes('### 一句话结论'));
  assert.ok(plain.includes('审核通过'));
  assert.ok(plain.includes('源码已核对'));
  assert.ok(plain.includes('v2.2.3'));
  assert.ok(plain.includes('GPL-3.0'));
  assert.ok(plain.includes('没有命中'));
  assert.ok(plain.includes('共 16 条'));
  assert.ok(plain.includes('高 16 / 中 0 / 低 0 / 信息 0'));
  assert.ok(plain.includes('不等于恶意'));
  assert.ok(plain.includes('超出读取上限，只检查了前面部分'));
  assert.ok(!/auto-approve|风险等级|HIGH/.test(plain), '人话摘要里不应直接出现内部术语/等级词');
  assert.ok(body.includes('<summary>技术读数'));
  assert.ok(body.includes('- 静态标注等级（只表示扫出的提示数量，不等于上架结论）：**HIGH**'));
  assert.ok(body.includes('<details><summary>静态报告 · zygisk_lsposed-7982.zip</summary>'));
  assert.ok(body.includes('<details><summary>AI 安全员 · zygisk_lsposed-7982.zip</summary>'));
});

test('未通过评论：把命中的拦截规则翻译成人话，并告诉投稿者重新投稿', async () => {
  const body = await runCommentStep({
    report: fixtureReport({
      malice: { malicious: true, hits: [{ source: 'static', ruleId: 'PIPE_TO_SHELL' }] },
      decision: { action: 'block', label: 'rejected', reason: '命中恶意行为链名单：PIPE_TO_SHELL' },
    }),
    env: {
      ...PASS_ENV,
      ACTION: 'block', LABEL: 'rejected',
      REASONS: '命中恶意行为链名单：PIPE_TO_SHELL（取严：任一命中就不上架）',
    },
  });
  const plain = body.split('<details><summary>技术读数')[0];
  assert.ok(plain.includes('未通过'));
  assert.ok(plain.includes('上架拦截名单'));
  assert.ok(plain.includes('把网络或管道里的内容直接喂给 shell 执行'));
  assert.ok(plain.includes('重新投稿'));
  assert.ok(!plain.includes('审核通过'));
});