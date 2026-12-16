import { test } from 'node:test';
import assert from 'node:assert/strict';

import { PENDING_PATH_RE, matchPendingPath } from '../scripts/lib/pending-path.mjs';

test('matchPendingPath：合法路径解析出 id 与 versionCode', () => {
  assert.deepEqual(matchPendingPath('pending/demo/100.json'), { id: 'demo', versionCode: 100 });
  assert.deepEqual(matchPendingPath('pending/mod_x/0.json'), { id: 'mod_x', versionCode: 0 });
  assert.equal(PENDING_PATH_RE.test('pending/a-b.c/12.json'), true);
});

test('matchPendingPath：拒绝前导零、超长版本号、非法 id 段', () => {
  for (const bad of [
    'pending/demo/05.json',          // 前导零
    'pending/demo/0001.json',
    'pending/demo/1234567890123.json', // 13 位
    'pending/demo/1.jsonx',
    'pending/demo/1.json/extra',
    'pending/demo/1.JSON',
    'pending//demo/1.json',
    'pending/demo/.json',
  ]) {
    assert.equal(matchPendingPath(bad), null, `应当拒绝：${bad}`);
  }
});

test('matchPendingPath：id 段字符集边界', () => {
  assert.equal(matchPendingPath('pending/ok-mod_1.2/1.json').id, 'ok-mod_1.2');
  assert.equal(matchPendingPath('pending/has space/1.json'), null);
  assert.equal(matchPendingPath('pending/has/slash/1.json'), null);
});
