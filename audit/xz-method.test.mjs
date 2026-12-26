// 2026-12-19 PR #118：官方 LSPosed v2.2.3 release zip 的 27 个条目用 ZIP method 95（XZ）压缩
// （action.sh / customize.sh / *.so / dex2oat / manager.apk …）。扫描器此前只认 stored(0)/deflate(8)，
// 其余一律「不支持的压缩方式」⇒ 27 条进 unread ⇒ 覆盖缺口 ⇒ block；而这个包本身是原封未动的官方包
// （sha256 与 LSPosed/LSPosed v2.2.3 release asset 一致）。
//
// 这组用例钉住三件事：
//   1) method 95 走系统 xz -dc 解流（node:zlib 没有 xz 解压器），读到内容就不再算覆盖缺口；
//   2) 上限失效方向与既有通道一致：输出超限 ⇒ err.overLimit ⇒ 进覆盖缺口并写进报告，
//      但按 2026-12-20 统一口径只是标注、不拦上架（危险行为没命中时照样放行）；
//   3) 读不到（缺 xz / xz 非零退出 / 半个流）⇒ 普通 Error ⇒ 条目进 unread ⇒ STRUCT_UNREADABLE，
//      绝不静默变成「读到了没事」；同样只作为覆盖标注。本机没有 xz 时端到端那两条里「有 xz」的一条 skip，注入假子进程的用例照跑。
import test from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { crc32 } from 'node:zlib';

import { inflateXz, readZip, scanZip, ZIP_METHOD_XZ } from './scan.mjs';

const XZ_TEXT = Buffer.from('#!/system/bin/sh\necho xz-ok\n', 'utf8');
// python: base64(lzma.compress(XZ_TEXT, format=lzma.FORMAT_XZ))。写死夹具，测试不依赖本机有没有 xz 来「造」数据。
const XZ_BYTES = Buffer.from(
  '/Td6WFoAAATm1rRGAgAhARYAAAB0L+WjAQAbIyEvc3lzdGVtL2Jpbi9zaAplY2hvIHh6LW9rCgBZmrDR/8RQ2wABNByTGq2PH7bzfQEAAAAABFla',
  'base64',
);

const crc32buf = (b) => { try { return crc32(b); } catch { return 0; } };
const hasXz = () => { const r = spawnSync('xz', ['--version']); return !r.error && r.status === 0; };

/** 最小 zip 缓冲：每条可指定 method（0=stored / 95=XZ）与对应的压缩后字节。 */
function mixedZip(entries) {
  const locals = [];
  const central = [];
  let offset = 0;
  for (const e of entries) {
    const nameBuf = Buffer.from(e.name, 'utf8');
    const dataBuf = Buffer.isBuffer(e.data) ? e.data : Buffer.from(String(e.data ?? ''), 'utf8');
    const comp = e.comp || dataBuf;
    const method = e.method || 0;
    const crc = crc32buf(dataBuf);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4); lh.writeUInt16LE(0, 6); lh.writeUInt16LE(method, 8);
    lh.writeUInt32LE(crc, 14); lh.writeUInt32LE(comp.length, 18); lh.writeUInt32LE(dataBuf.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26); lh.writeUInt16LE(0, 28);
    locals.push(lh, nameBuf, comp);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(0, 8); ch.writeUInt16LE(method, 10);
    ch.writeUInt32LE(crc, 16); ch.writeUInt32LE(comp.length, 20); ch.writeUInt32LE(dataBuf.length, 24);
    ch.writeUInt16LE(nameBuf.length, 28); ch.writeUInt32LE(0, 38); ch.writeUInt32LE(offset, 42);
    central.push(ch, nameBuf);
    offset += 30 + nameBuf.length + comp.length;
  }
  const cd = Buffer.concat(central);
  const body = Buffer.concat(locals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8); eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cd.length, 12); eocd.writeUInt32LE(body.length, 16);
  return Buffer.concat([body, cd, eocd]);
}

test('method 95：xz 可用时 readZip 读出条目内容，不再落入 unread', (t) => {
  if (!hasXz()) return t.skip('本机没有 xz：端到端解流在这台机器上跑不了（CI ubuntu runner 自带 xz）');
  assert.equal(ZIP_METHOD_XZ, 95);
  const dir = mkdtempSync(join(tmpdir(), 'xz-method-'));
  const p = join(dir, 'xz.zip');
  writeFileSync(p, mixedZip([
    { name: 'module.prop', data: 'id=xzdemo\nname=xz\nversion=v1\nversionCode=1\nauthor=a\n' },
    { name: 'action.sh', method: 95, data: XZ_TEXT, comp: XZ_BYTES },
  ]));

  const z = readZip(p);
  const action = z.files.find((f) => f.name === 'action.sh');
  assert.ok(action, `action.sh 必须解出来，unread=${JSON.stringify(z.unread)}`);
  assert.equal(action.content, XZ_TEXT.toString('utf8'));
  assert.equal(z.unread.length, 0);

  const rep = scanZip(p, { changeType: 'first' });
  const ids = rep.findings.map((f) => f.ruleId);
  assert.ok(!ids.includes('STRUCT_UNSUPPORTED_METHOD'), `method 95 不该再被判不支持：${JSON.stringify(ids)}`);
  assert.ok(!ids.includes('STRUCT_UNREADABLE'), `method 95 不该再进 unread：${JSON.stringify(ids)}`);
});

test('method 95：xz 不可用 / 解流失败时如实记覆盖缺口（STRUCT_UNREADABLE），但仍放行', (t) => {
  if (hasXz()) return t.skip('本机有 xz：这条用例要的环境是「没有 xz 的机器」');
  const dir = mkdtempSync(join(tmpdir(), 'xz-method-noxz-'));
  const p = join(dir, 'xz.zip');
  writeFileSync(p, mixedZip([
    { name: 'module.prop', data: 'id=xzdemo\nname=xz\nversion=v1\nversionCode=1\nauthor=a\n' },
    { name: 'action.sh', method: 95, data: XZ_TEXT, comp: XZ_BYTES },
  ]));
  const z = readZip(p);
  assert.equal(z.files.some((f) => f.name === 'action.sh'), false);
  const u = z.unread.find((x) => x.name === 'action.sh');
  assert.ok(u, '缺 xz 时 action.sh 必须进 unread');
  assert.match(u.reason, /xz/);
  assert.equal(Boolean(u.overLimit), false, '缺 xz 不是「超限」，不许走 overLimit 那一格');
  const rep = scanZip(p, { changeType: 'first' });
  assert.ok(rep.findings.some((f) => f.ruleId === 'STRUCT_UNREADABLE'), '读不到必须作为覆盖缺口进报告');
  assert.ok(rep.annotation.coverageGaps.includes('STRUCT_UNREADABLE'));
  assert.equal(rep.decision.action, 'auto-approve', '2026-12-20 口径：未命中危险行为且读不全时统一放行');
  assert.match(rep.decision.reason, /STRUCT_UNREADABLE/, '放行理由必须点名覆盖缺口，不许静默');
});

test('inflateXz 注入假 spawn：参数形状 + 超限/缺 xz/非零退出三种失效方向', () => {
  let seen = null;
  const fake = (ret) => (...args) => { seen = args; return ret; };

  // 正常：xz -dc，stdin=压缩字节，maxBuffer = limit + 1
  const ok = inflateXz(Buffer.from('abc'), 100, fake({ status: 0, stdout: XZ_TEXT }));
  assert.ok(Buffer.isBuffer(ok));
  assert.equal(ok.toString('utf8'), XZ_TEXT.toString('utf8'));
  assert.equal(seen[0], 'xz');
  assert.deepEqual(seen[1], ['-dc']);
  assert.equal(seen[2].maxBuffer, 101);
  assert.equal(seen[2].input.toString(), 'abc');

  // 超限（spawnSync 输出超过 maxBuffer → err.code = ENOBUFS）→ overLimit=true
  const e1 = (() => { try { inflateXz(Buffer.from('a'), 10, fake({ error: Object.assign(new Error('spawnSync xz ENOBUFS'), { code: 'ENOBUFS' }) })); return null; } catch (e) { return e; } })();
  assert.ok(e1, '超限必须抛');
  assert.equal(e1.overLimit, true);

  // 机器上没有 xz → 普通 Error（不是 overLimit）→ 条目进 unread
  const e2 = (() => { try { inflateXz(Buffer.from('a'), 10, fake({ error: Object.assign(new Error('spawnSync xz ENOENT'), { code: 'ENOENT' }) })); return null; } catch (e) { return e; } })();
  assert.ok(e2);
  assert.notEqual(e2.overLimit, true);
  assert.match(e2.message, /xz/);

  // xz 非零退出（比如流坏了）→ 普通 Error，消息带 xz 的 stderr 末行
  const e3 = (() => { try { inflateXz(Buffer.from('a'), 10, fake({ status: 1, stderr: Buffer.from('xz: (stdin): File format not recognized\n') })); return null; } catch (e) { return e; } })();
  assert.ok(e3);
  assert.notEqual(e3.overLimit, true);
  assert.match(e3.message, /File format not recognized/);

  // 兜底：假 spawn 无视 maxBuffer、返回的 stdout 本身就超限 → 仍必须 overLimit
  const e4 = (() => { try { inflateXz(Buffer.from('a'), 4, fake({ status: 0, stdout: Buffer.alloc(5) })); return null; } catch (e) { return e; } })();
  assert.ok(e4);
  assert.equal(e4.overLimit, true);
});