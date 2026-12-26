// 标定工具独立测试：calibration-probe 生成合法 zip，calibration-budget 能读该 zip 并输出预算 JSON。
// 不联网、不写仓库（产物落在系统临时目录）。

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import { readZip } from './scan.mjs';

const AUDIT_DIR = dirname(fileURLToPath(import.meta.url));

test('calibration-probe：按 --text-bytes 生成可被 readZip 读出的探针包', () => {
  const dir = mkdtempSync(join(tmpdir(), 'audit-calib-'));
  try {
    const out = join(dir, 'probe.zip');
    const r = spawnSync(process.execPath, ['calibration-probe.mjs', '--out', out, '--text-bytes', '5000'], {
      cwd: AUDIT_DIR,
      encoding: 'utf8',
    });
    assert.equal(r.status, 0, r.stderr || r.stdout);
    assert.ok(existsSync(out), '探针 zip 必须写到 --out');
    assert.match(r.stdout, /entries=3\b/);

    const z = readZip(out);
    assert.equal(z.unread.length, 0, JSON.stringify(z.unread));
    assert.deepEqual(
      z.files.map((f) => f.name).sort(),
      ['module.prop', 'payload/part-000.txt', 'post-fs-data.sh']
    );
    const prop = z.files.find((f) => f.name === 'module.prop');
    assert.match(prop.content, /^id=calibrationprobe$/m);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('calibration-budget：对探针 zip 计算 neededBytes / byteSize / fileCount', () => {
  const dir = mkdtempSync(join(tmpdir(), 'audit-calib-'));
  try {
    const out = join(dir, 'probe.zip');
    const probe = spawnSync(process.execPath, ['calibration-probe.mjs', '--out', out, '--text-bytes', '5000'], {
      cwd: AUDIT_DIR,
      encoding: 'utf8',
    });
    assert.equal(probe.status, 0, probe.stderr || probe.stdout);

    const reportPath = join(dir, 'report.json');
    const minimalReport = {
      riskLevel: 'low',
      changeType: 'first',
      counts: {},
      structure: {},
      findings: [],
      scripts: [],
      unread: [],
      binaries: [],
    };
    writeFileSync(reportPath, JSON.stringify(minimalReport), 'utf8');

    const r = spawnSync(process.execPath, ['calibration-budget.mjs', reportPath, out], {
      cwd: AUDIT_DIR,
      encoding: 'utf8',
    });
    assert.equal(r.status, 0, r.stderr || r.stdout);
    const result = JSON.parse(r.stdout.trim());
    assert.equal(result.fileCount, 3);
    assert.ok(Number.isInteger(result.neededBytes) && result.neededBytes > 0, JSON.stringify(result));
    assert.ok(Number.isInteger(result.byteSize) && result.byteSize > 0, JSON.stringify(result));
    assert.ok(result.neededBytes >= result.byteSize, JSON.stringify(result));
    assert.ok(Number.isInteger(result.textClipped), JSON.stringify(result));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('calibration-probe / calibration-budget：坏参数 / 缺参数时以退出码 2 明确报用法', () => {
  const probe = spawnSync(process.execPath, ['calibration-probe.mjs', '--out', 'x.zip', '--text-bytes', '0'], {
    cwd: AUDIT_DIR,
    encoding: 'utf8',
  });
  assert.equal(probe.status, 2);
  assert.match(probe.stderr, /正数/);

  const budget = spawnSync(process.execPath, ['calibration-budget.mjs'], { cwd: AUDIT_DIR, encoding: 'utf8' });
  assert.equal(budget.status, 2);
  assert.match(budget.stderr, /用法/);
});