// workflow 里内嵌的 JS（`node -e '…'` 与 actions/github-script 的 `script: |`）必须先过语法检查，
// 再谈「这一步跑没跑」。
//
// 2026-12-19 真实事故（PR #118）：audit.yml「分流决策」里那段 node -e 脚本多写了一个 `)`，
//   ).filter((c)=>typeof c==="string"&&blockingGapSet.has(c))))];
// 语法错误让整步以 exit code 1 退出，GITHUB_OUTPUT 一行都没写 ⇒ 评论里风险等级 / 处置全空、
// 标签是 pending-review、PR 既不合并也不关闭；而 selftest 全绿 —— 在此之前没有任何一条用例
// 执行（甚至解析）过这棵 YAML 里的 JS。这条测试就是补上那一格：
//   * 把每份 workflow 的内嵌脚本抽出来交给 vm.Script 解析；
//   * 解析不了 = 红，错误信息里点名是哪个文件第几块；
//   * 自带一条负例哨兵（把出事故的那一行原样喂进去必须抛 SyntaxError），证明这道检查有牙，
//     而不是正则没匹配上任何块也能绿。

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

const WF_AUDIT = path.resolve(import.meta.dirname, '../.github/workflows/audit.yml');
const WF_INDEX = path.resolve(import.meta.dirname, '../.github/workflows/index.yml');
const WF_AUDIT_TEMPLATE = path.resolve(import.meta.dirname, '../../audit/workflows/audit.yml');
const WF_INDEX_TEMPLATE = path.resolve(import.meta.dirname, '../../audit/workflows/index.yml');

/** 生效副本 + （monorepo 布局下才存在的）母本。独立 clone 的 modules-repo 没有 ../../audit，跳过而不是 ENOENT。 */
const AUDIT_COPIES = [WF_AUDIT, WF_AUDIT_TEMPLATE].filter((f) => fs.existsSync(f));
const INDEX_COPIES = [WF_INDEX, WF_INDEX_TEMPLATE].filter((f) => fs.existsSync(f));

/**
 * 抽出 shell 里 `node -e '` + 换行 + 脚本 + 换行 + `'` 的内嵌脚本。
 * yml 里这几段都是单引号 heredoc 形状（脚本自身不含单独成行的 `'`），所以按行边界收口足够。
 */
function extractNodeEBlocks(src) {
  const out = [];
  const re = /node\s+-e\s+'\r?\n([\s\S]*?)\r?\n\s*'/g;
  let m;
  while ((m = re.exec(src))) out.push(m[1]);
  return out;
}

/** 抽出 actions/github-script 的 `script: |` 块（按缩进收口，去掉公共缩进）。 */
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

/** 一段脚本能否被 JS 引擎解析（只解析、不执行）。 */
function parseCheck(code, label) {
  // node -e 走 CommonJS 脚本语义；github-script 的正文是 async 函数体（可用 await）。
  new vm.Script(code, { filename: label });
}

test('workflow 内嵌的 node -e 脚本都通过 JS 语法检查（含母本）', () => {
  for (const f of [...AUDIT_COPIES, ...INDEX_COPIES]) {
    const blocks = extractNodeEBlocks(fs.readFileSync(f, 'utf8'));
    assert.ok(blocks.length > 0, `${f} 里一块 node -e 都没抽到：抽取正则失效了，这条检查等于没跑`);
    blocks.forEach((code, idx) => {
      let err = null;
      try { parseCheck(code, `${path.basename(f)}#node-e-${idx + 1}`); } catch (e) { err = e; }
      assert.equal(err, null, `${f} 第 ${idx + 1} 段 node -e 脚本语法错误：${err && err.message}`);
    });
  }
});

test('workflow 内嵌的 github-script 正文都通过 JS 语法检查（含母本）', () => {
  for (const f of [...AUDIT_COPIES, ...INDEX_COPIES]) {
    const blocks = extractGithubScriptBlocks(fs.readFileSync(f, 'utf8'));
    assert.ok(blocks.length > 0, `${f} 里一块 github-script 都没抽到：抽取逻辑失效了，这条检查等于没跑`);
    blocks.forEach((code, idx) => {
      let err = null;
      try { parseCheck(`(async () => {\n${code}\n})`, `${path.basename(f)}#github-script-${idx + 1}`); } catch (e) { err = e; }
      assert.equal(err, null, `${f} 第 ${idx + 1} 段 github-script 正文语法错误：${err && err.message}`);
    });
  }
});

test('负例哨兵：事故那一行（多余右括号）必须被同一条解析检查抓住', () => {
  const incident = 'const blockingGaps=[...new Set(reports.flatMap((x)=>\n'
    + '  (Array.isArray(x.r.findings)?x.r.findings:[]).map((f)=>f&&f.ruleId)\n'
    + ').filter((c)=>typeof c==="string"&&blockingGapSet.has(c))))];';
  assert.throws(() => parseCheck(incident, 'incident'), /Unexpected token '\)'/);
  // 修好之后的那一行必须能过 —— 证明哨兵盯的是「多余的那个括号」而不是整段代码坏掉
  const fixed = incident.replace('has(c))))', 'has(c)))');
  assert.doesNotThrow(() => parseCheck(fixed, 'incident-fixed'));
});