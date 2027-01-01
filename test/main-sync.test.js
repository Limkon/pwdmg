'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const P = require('../src/shared/backup-providers');
const C = require('../src/shared/crypto');
const V = require('../src/shared/vault');
const M = require('../src/shared/main-sync');

function server() {
  const files = new Map(); let version = 0, interrupt = false;
  return {
    files, setInterrupt(v) { interrupt = v; },
    async fetch(url, options) {
      const file = files.get(url), headers = options.headers || {};
      if (options.method === 'GET') return file ? new Response(file.text, { headers: { etag: file.etag, 'last-modified': new Date(file.modifiedAt || Date.now()).toUTCString() } }) : new Response('', { status: 404 });
      if (options.method === 'PUT') {
        if ((headers['If-None-Match'] === '*' && file) || (headers['If-Match'] && (!file || file.etag !== headers['If-Match']))) return new Response('', { status: 412 });
        const broken = interrupt && /-sync-history-\d/.test(url);
        files.set(url, { text: broken ? options.body.slice(0, 12) : options.body, etag: '"' + ++version + '"', modifiedAt: Date.now() });
        if (broken) throw new Error('interrupted');
        return new Response('', { status: 201 });
      }
      if (options.method === 'DELETE') {
        if (headers['If-Match'] && (!file || file.etag !== headers['If-Match'])) return new Response('', { status: 412 });
        files.delete(url); return new Response('', { status: 200 });
      }
      if (options.method === 'PROPFIND') {
        const requested = new URL(url), directoryPath = requested.pathname.slice(0, requested.pathname.lastIndexOf('/') + 1);
        const escape = value => String(value).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
        const entries = [...files.keys()].filter(target => {
          try { const parsed = new URL(target); return parsed.origin === requested.origin && parsed.pathname.slice(0, parsed.pathname.lastIndexOf('/') + 1) === directoryPath; }
          catch (_) { return false; }
        });
        const collection = '<d:response><d:href>' + escape(requested.origin + directoryPath) + '</d:href></d:response>';
        const responses = collection + entries.map(target => '<d:response><d:href>' + escape(target) + '</d:href></d:response>').join('');
        return new Response('<?xml version="1.0"?><d:multistatus xmlns:d="DAV:">' + responses + '</d:multistatus>', {
          status: 207, headers: { 'Content-Type': 'application/xml' },
        });
      }
      throw new Error('unexpected method');
    },
    seed(url, text, modifiedAt = Date.now()) { files.set(url, { text, etag: '"' + ++version + '"', modifiedAt }); },
  };
}

test('vault:list 暴露同步组状态供手动替换确认使用', async () => {
  const { loadBackground } = require('./helpers/background-harness');
  const fake = loadBackground();
  fake.store.set('settings', { syncGroupEnabled: true });
  const result = await fake.send({ type: 'vault:list' });
  assert.equal(result.ok, true);
  assert.equal(result.settings.syncGroupEnabled, true);
});

test('主同步保留旧文件，写后回读，拒绝过时版本，断网回退', async () => {
  const old = global.fetch, dav = server(); global.fetch = dav.fetch;
  const source = { name: 'main', type: 'webdav', mainSync: true, url: 'https://example.com/vault.json' };
  const paths = P.rotationUrls(source), sync = M.create(source, P, C, V);
  const legacy = V.serialize(V.empty()); dav.seed(paths.base, legacy);
  try {
    const initial = await sync.read(); assert.equal(initial.legacy, true);
    await sync.write(initial.text, legacy, { encrypted: false }, null);
    assert.equal(dav.files.get(paths.base).text, legacy);
    await assert.rejects(sync.write(legacy, legacy, { encrypted: false }, null), err => err.code === 'conflict');
    const before = await sync.read(); dav.setInterrupt(true);
    await assert.rejects(sync.write(before.text, legacy, { encrypted: false }, null), /interrupted/);
    dav.setInterrupt(false);
    const recovered = await sync.read(); assert.equal(recovered.text, before.text); assert.equal(recovered.fallback, true);
  } finally { global.fetch = old; }
});

test('主同步按已验证的 createdAt 从新到旧读取，而不是按槽号或序号', async () => {
  const old = global.fetch, dav = server(); global.fetch = dav.fetch;
  const source = { name: 'main', type: 'webdav', mainSync: true, url: 'https://example.com/vault.json' };
  const paths = P.rotationUrls(source), sync = M.create(source, P, C, V);
  const older = V.serialize(V.upsert(V.empty(), {url: 'https://older.example', username: 'older', password: 'old'}).vault);
  const newer = V.serialize(V.upsert(V.empty(), {url: 'https://newer.example', username: 'newer', password: 'new'}).vault);
  const originalDecode = C.decodeSyncSlot, attempts = [];
  try {
    dav.seed(paths.slots[0], await C.encodeSyncSlot(newer, 4, {encrypted: false}, [], '2026-01-03T00:00:00.000Z'));
    dav.seed(paths.slots[1], await C.encodeSyncSlot(older, 99, {encrypted: false}, [], '2026-01-02T00:00:00.000Z'));
    C.decodeSyncSlot = async (text, key) => {
      attempts.push(JSON.parse(text).sequence);
      return originalDecode(text, key);
    };
    const result = await sync.read();
    C.decodeSyncSlot = originalDecode;
    assert.deepEqual(attempts, [4, 99], '先尝试 createdAt 较新的版本，再回退验证较旧版本');
    assert.equal(result.vault.entries[0].username, 'newer');
    assert.equal((await C.decodeSyncSlot(result.text)).sequence, 4);
  } finally { C.decodeSyncSlot = originalDecode; global.fetch = old; }
});

test('最新时间戳对应的损坏同步文件回退到旧版本，修复同步只追加新文件', async () => {
  const old = global.fetch, dav = server(); global.fetch = dav.fetch;
  const source = { name: 'main', type: 'webdav', mainSync: true, url: 'https://example.com/vault.json' };
  const paths = P.rotationUrls(source), sync = M.create(source, P, C, V);
  const older = V.serialize(V.upsert(V.empty(), {url: 'https://older.example', username: 'older', password: 'old'}).vault);
  const current = V.serialize(V.upsert(V.empty(), {url: 'https://current.example', username: 'current', password: 'current'}).vault);
  const repaired = V.serialize(V.upsert(V.empty(), {url: 'https://repaired.example', username: 'repaired', password: 'repaired'}).vault);
  try {
    const good = await C.encodeSyncSlot(older, 1, {encrypted: false}, [], '2026-01-01T00:00:00.000Z');
    const badSlot = JSON.parse(await C.encodeSyncSlot(current, 2, {encrypted: false}, [], '2026-01-02T00:00:00.000Z'));
    badSlot.checksum = 'A'.repeat(44);
    dav.seed(paths.slots[0], good);
    dav.seed(paths.slots[1], JSON.stringify(badSlot));
    const fallback = await sync.read();
    assert.equal(fallback.vault.entries[0].username, 'older');
    assert.equal(fallback.fallback, true);
    const oldGood = dav.files.get(paths.slots[0]).text, damaged = dav.files.get(paths.slots[1]).text;
    await sync.write(fallback.text, repaired, {encrypted: false}, null);
    assert.equal(dav.files.get(paths.slots[0]).text, oldGood);
    assert.equal(dav.files.get(paths.slots[1]).text, damaged);
    assert.equal((await C.decodeSyncSlot(dav.files.get(paths.slots[2]).text)).sequence, 3);
    assert.equal((await sync.read()).vault.entries[0].username, 'repaired');
  } finally { global.fetch = old; }
});

test('WebDAV 同步验证新文件后清理到最近 10 份', async () => {
  const old = global.fetch, dav = server(); global.fetch = dav.fetch;
  const source = { name: 'main', type: 'webdav', mainSync: true, url: 'https://example.com/vault.json' };
  const paths = P.rotationUrls(source), sync = M.create(source, P, C, V), text = V.serialize(V.empty());
  try {
    let remote = await sync.read();
    for (let index = 1; index <= 11; index++) {
      await sync.write(remote.etag, text, {encrypted: false}, null);
      remote = await sync.read();
      const count = paths.slots.filter(url => dav.files.has(url)).length;
      assert.equal(count, Math.min(index, 10), '第 ' + index + ' 次新版本验证后历史数量符合 10 份保留');
    }
    const sequences = paths.slots.filter(url => dav.files.has(url))
      .map(url => JSON.parse(dav.files.get(url).text).sequence).sort((a, b) => a - b);
    assert.deepEqual(sequences, [2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
  } finally { global.fetch = old; }
});

test('未验证的历史文件不会因为其未认证时间戳而被清理', async () => {
  const old = global.fetch, dav = server(); global.fetch = dav.fetch;
  const source = { name: 'main', type: 'webdav', mainSync: true, url: 'https://example.com/vault.json' };
  const paths = P.rotationUrls(source), sync = M.create(source, P, C, V), text = V.serialize(V.empty());
  const base = Date.now() - 20 * 24 * 60 * 60 * 1000;
  try {
    for (let index = 0; index < 10; index++) {
      const createdAt = new Date(base + index * 24 * 60 * 60 * 1000).toISOString();
      dav.seed(paths.slots[index], await C.encodeSyncSlot(text, index + 1, { encrypted: false }, [], createdAt), base + index * 24 * 60 * 60 * 1000);
    }
    const damaged = JSON.parse(await C.encodeSyncSlot(text, 11, { encrypted: false }, [], new Date(base - 24 * 60 * 60 * 1000).toISOString()));
    damaged.checksum = 'A'.repeat(44);
    const damagedText = JSON.stringify(damaged);
    dav.seed(paths.slots[10], damagedText, base - 24 * 60 * 60 * 1000);

    const remote = await sync.read();
    await sync.write(remote.text, text, { encrypted: false }, null);

    assert.equal(dav.files.get(paths.slots[10]).text, damagedText, '无法验证的文件不会按未认证 createdAt 被误删');
    assert.equal(paths.slots.filter(url => dav.files.has(url)).length, 11, '未知历史保留时允许暂时超过 10 份');
    const validSequences = [];
    for (const url of paths.slots) {
      const file = dav.files.get(url);
      if (!file) continue;
      try { validSequences.push((await C.decodeSyncSlot(file.text)).sequence); } catch (_) { /* damaged history is retained */ }
    }
    assert.deepEqual(validSequences.sort((a, b) => a - b), [2, 3, 4, 5, 6, 7, 8, 9, 10, 12]);
    assert.equal((await sync.read()).text, dav.files.get(paths.slots[11]).text);
  } finally { global.fetch = old; }
});

test('S3/R2 清理时保留无法验证时间戳的历史文件', async () => {
  const old = global.fetch, object = objectServer(); global.fetch = object.fetch;
  const source = objectSource('s3'), sync = M.create(source, P, C, V), text = V.serialize(V.empty());
  const base = Date.now() - 20 * 24 * 60 * 60 * 1000;
  const historyUrl = slot => 'https://test-bucket.s3.us-east-1.amazonaws.com/test/pwdmg-history-' + slot + '.json';
  try {
    for (let index = 0; index < 10; index++) {
      const createdAt = new Date(base + index * 24 * 60 * 60 * 1000).toISOString();
      object.seed(historyUrl(index + 1), await C.encodeSyncSlot(text, index + 1, { encrypted: false }, [], createdAt), { modifiedAt: base + index * 24 * 60 * 60 * 1000 });
    }
    const damaged = JSON.parse(await C.encodeSyncSlot(text, 11, { encrypted: false }, [], new Date(base - 24 * 60 * 60 * 1000).toISOString()));
    damaged.checksum = 'A'.repeat(44);
    const damagedText = JSON.stringify(damaged);
    object.seed(historyUrl(11), damagedText, { modifiedAt: base - 24 * 60 * 60 * 1000 });

    const remote = await sync.read(null);
    const result = await sync.write(remote.etag, text, { encrypted: false }, null);

    assert.equal(object.files.get(historyUrl(11)).text, damagedText);
    const retained = [...object.files.entries()].filter(([url]) => /pwdmg-history-\d+\.json$/.test(url));
    assert.equal(retained.length, 11, '保留未知历史时可暂时超过 10 份');
    assert.match(result.warning, /未删除以免误删可恢复版本/);
    const validSequences = [];
    for (const [, file] of retained) {
      try { validSequences.push((await C.decodeSyncSlot(file.text)).sequence); } catch (_) { /* damaged history is retained */ }
    }
    assert.deepEqual(validSequences.sort((a, b) => a - b), [2, 3, 4, 5, 6, 7, 8, 9, 10, 12]);
    const latest = await sync.read(null);
    assert.equal((await C.decodeSyncSlot(latest.text)).sequence, 12);
  } finally { global.fetch = old; }
});

test('S3/R2 同步各自验证新文件后清理到最近 10 份', async () => {
  for (const type of ['s3', 'r2']) {
    const old = global.fetch, object = objectServer(); global.fetch = object.fetch;
    try {
      const sync = M.create(objectSource(type), P, C, V), text = V.serialize(V.empty());
      let remote = await sync.read(null);
      for (let index = 1; index <= 11; index++) {
        await sync.write(remote.etag, text, {encrypted:false}, null);
        remote = await sync.read(null);
        const snapshots = [...object.files.entries()].filter(([url]) => /pwdmg-history-\d+\.json$/.test(url));
        assert.equal(snapshots.length, Math.min(index, 10), type + ' 第 ' + index + ' 次写入后保留正确数量');
      }
      const sequences = await Promise.all([...object.files.entries()]
        .filter(([url]) => /pwdmg-history-\d+\.json$/.test(url))
        .map(([, file]) => C.decodeSyncSlot(file.text).then(slot => slot.sequence)));
      assert.deepEqual(sequences.sort((a, b) => a - b), [2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    } finally { global.fetch = old; }
  }
});

test('WebDAV 条件创建不可用时转入可发现的不可变版本协议，认证失败仍停止', async () => {
  const originalFetch = global.fetch;
  const compatibleStatuses = [400, 404, 405, 409, 412, 501];
  try {
    for (const probeStatus of compatibleStatuses) {
      const dav = server();
      let probePuts = 0, slotPuts = 0, versionPuts = 0, probePath = '';
      global.fetch = async (url, options) => {
        const pathname = new URL(String(url)).pathname;
        if (options.method === 'PUT' && pathname.includes('-probe-')) {
          probePuts++; probePath = pathname;
          return new Response('', { status: probeStatus });
        }
        if (options.method === 'PUT' && /-sync-history-\d+\.json$/.test(pathname)) slotPuts++;
        if (options.method === 'PUT' && /-sync-v2-[0-9a-f-]+\.json$/.test(pathname)) versionPuts++;
        return dav.fetch(String(url), options);
      };
      const source = { name: 'main', type: 'webdav', mainSync: true, url: 'https://example.com/vault.json' };
      const sync = M.create(source, P, C, V);
      const result = await sync.write(null, V.serialize(V.empty()), { encrypted: false }, null);
      assert.equal(result.versionProtocol, 2);
      assert.equal(probePuts, 1);
      assert.match(probePath, /-sync-history-probe-[a-f0-9-]+\.json$/);
      assert.equal(slotPuts, 0, '不再写入共享固定槽');
      assert.equal(versionPuts, 1, '以唯一版本名追加一次');
      assert.ok(![...dav.files.keys()].some(url => url.includes('-probe-')));
      assert.equal((await sync.read()).vault.entries.length, 0);
    }
    for (const authStatus of [401, 403]) {
      const dav = server(); let versionPuts = 0;
      global.fetch = async (url, options) => {
        const pathname = new URL(String(url)).pathname;
        if (options.method === 'PUT' && pathname.includes('-probe-')) return new Response('', { status: authStatus });
        if (options.method === 'PUT' && /-sync-v2-[0-9a-f-]+\.json$/.test(pathname)) versionPuts++;
        return dav.fetch(String(url), options);
      };
      const sync = M.create({ name: 'main', type: 'webdav', mainSync: true, url: 'https://example.com/vault.json' }, P, C, V);
      await assert.rejects(sync.write(null, V.serialize(V.empty()), { encrypted: false }, null), new RegExp('HTTP ' + authStatus));
      assert.equal(versionPuts, 0, '认证或权限错误不能被当作能力探测失败');
    }
  } finally { global.fetch = originalFetch; }
});

test('WebDAV 条件探测或网络失败时不尝试无条件写入', async () => {
  const originalFetch = global.fetch;
  const source = { name: 'main', type: 'webdav', mainSync: true, url: 'https://example.com/vault.json' };
  const text = V.serialize(V.empty());
  let slotPuts = 0, versionPuts = 0;
  global.fetch = async (url, options) => {
    const pathname = new URL(String(url)).pathname;
    if (options.method === 'PUT' && pathname.includes('-probe-')) return new Response('', { status: 401 });
    if (options.method === 'PUT' && /-sync-history-\d+\.json$/.test(pathname)) slotPuts++;
    if (options.method === 'PUT' && /-sync-v2-[0-9a-f-]+\.json$/.test(pathname)) versionPuts++;
    return new Response('', { status: 404 });
  };
  try {
    const sync = M.create(source, P, C, V);
    await assert.rejects(sync.write(null, text, { encrypted: false }, null), /HTTP 401/);
    assert.equal(slotPuts, 0, '认证失败后不触碰真实同步文件');
    assert.equal(versionPuts, 0, '认证失败后不降级到唯一版本写入');

    global.fetch = async () => { throw new TypeError('Failed to fetch'); };
    await assert.rejects(sync.write(null, text, { encrypted: false }, null), /网络请求失败/);
    assert.equal(slotPuts, 0, '服务器离线时不尝试固定槽写入');
    assert.equal(versionPuts, 0, '服务器离线时不尝试不可变版本写入');
  } finally { global.fetch = originalFetch; }
});

test('WebDAV 不完整或不可见的 PROPFIND 列表不能被误判为空历史', async () => {
  const originalFetch = global.fetch;
  try {
    for (const response of [
      new Response('', { status: 404 }),
      new Response('<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"></d:multistatus>', { status: 207 }),
    ]) {
      const dav = server();
      let markerPuts = 0, versionPuts = 0, slotPuts = 0;
      global.fetch = async (url, options) => {
        const pathname = new URL(String(url)).pathname;
        if (options.method === 'PUT' && pathname.includes('-probe-')) return new Response('', { status: 405 });
        if (options.method === 'PROPFIND') return response;
        if (options.method === 'PUT' && /-sync-protocol\.json$/.test(pathname)) markerPuts++;
        if (options.method === 'PUT' && /-sync-v2-[0-9a-f-]+\.json$/.test(pathname)) versionPuts++;
        if (options.method === 'PUT' && /-sync-history-\d+\.json$/.test(pathname)) slotPuts++;
        return dav.fetch(String(url), options);
      };
      const sync = M.create({name: 'main', type: 'webdav', mainSync: true, url: 'https://example.com/vault.json'}, P, C, V);
      await assert.rejects(sync.write(null, V.serialize(V.empty()), {encrypted: false}, null), /PROPFIND/);
      assert.equal(markerPuts, 0, '目录状态未确认前不写协议标记');
      assert.equal(versionPuts, 0, '不可枚举时不追加唯一版本');
      assert.equal(slotPuts, 0, '也不回退到共享固定槽');
    }
  } finally { global.fetch = originalFetch; }
});

test('WebDAV 忽略条件创建时复用一次固定槽扫描并追加可发现的唯一版本', async () => {
  const originalFetch = global.fetch, dav = server();
  const source = {name: 'main', type: 'webdav', mainSync: true, url: 'https://example.com/vault.json'};
  const text = V.serialize(V.empty()), slotGets = new Map(), versionGets = new Map();
  let slotPuts = 0, versionPuts = 0;
  global.fetch = async (url, options) => {
    const pathname = new URL(String(url)).pathname;
    if (options.method === 'PUT' && pathname.includes('-probe-')) {
      const headers = {...(options.headers || {})};
      delete headers['If-None-Match']; // 模拟忽略条件创建的 WebDAV
      return dav.fetch(String(url), {...options, headers});
    }
    if (options.method === 'GET' && /-sync-history-\d+\.json$/.test(pathname)) {
      const count = (slotGets.get(pathname) || 0) + 1;
      slotGets.set(pathname, count);
      if (versionPuts === 0 && count > 1) throw new DOMException('unexpected duplicate fixed-slot GET', 'TimeoutError');
    }
    if (options.method === 'GET' && /-sync-v2-[0-9a-f-]+\.json$/.test(pathname)) {
      const count = (versionGets.get(pathname) || 0) + 1;
      versionGets.set(pathname, count);
    }
    if (options.method === 'PUT' && /-sync-history-\d+\.json$/.test(pathname)) slotPuts++;
    if (options.method === 'PUT' && /-sync-v2-[0-9a-f-]+\.json$/.test(pathname)) versionPuts++;
    return dav.fetch(String(url), options);
  };
  try {
    const kdf = C.createKdf(10000), key = await C.deriveKey('initial-create-password', kdf);
    const sync = M.create(source, P, C, V);
    const result = await sync.write(null, text, {encrypted: true, key, kdf, createOnly: true, remoteExists: false}, null);
    assert.equal(result.versionProtocol, 2);
    assert.equal(slotPuts, 0, '兼容协议不再写共享固定槽');
    assert.equal(versionPuts, 1);
    assert.equal(dav.files.size, 2, '只保留协议标记和唯一版本文件，临时探测文件已清理');
    const writtenPath = [...dav.files.keys()].find(path => /-sync-v2-[0-9a-f-]+\.json$/.test(new URL(path).pathname));
    assert.ok(writtenPath);
    assert.equal(versionGets.get(new URL(writtenPath).pathname), 2, '唯一版本仅执行碰撞预检和写后回读，没有重复固定槽 GET');
    assert.ok([...slotGets.values()].every(count => count === 1), '12 个固定槽各复用一次扫描结果');
    assert.equal((await sync.read(key)).encrypted, true);
  } finally { global.fetch = originalFetch; }
});

test('Koofr 式忽略条件创建后，后续普通同步继续追加并读取合并版本', async t => {
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer({ignoreIfNoneMatch: true, return201OnOverwrite: true});
  t.after(() => dav.close());
  const source = {name: 'main', type: 'webdav', mainSync: true, authType: 'none', url: dav.baseUrl + '/vault.json'};
  const sync = M.create(source, P, C, V);
  const kdf = C.createKdf(10000), key = await C.deriveKey('initial-create-password', kdf);
  const initialVault = V.upsert(V.empty(), {url: 'https://first.example', username: 'first', password: 'first-secret'}).vault;
  const initialText = V.serialize(initialVault);
  const firstWrite = await sync.write(null, initialText, {encrypted: true, key, kdf, createOnly: true, remoteExists: false}, null);
  assert.equal(firstWrite.versionProtocol, 2);
  assert.equal(dav.files.has('/vault-sync-protocol.json'), true, '协议标记可由所有设备发现');
  assert.equal([...dav.files.keys()].filter(path => /-sync-v2-[0-9a-f-]+\.json$/.test(path)).length, 1);
  assert.equal(dav.files.has('/vault.json'), false, '不创建或覆盖旧版根文件');
  assert.equal([...dav.files.keys()].some(path => path.includes('-probe-')), false, '临时条件探测文件已清理');

  const firstRead = await sync.read(key);
  assert.equal(firstRead.encrypted, true);
  assert.deepEqual(firstRead.vault.entries.map(entry => entry.username), ['first']);
  const updatedVault = V.upsert(firstRead.vault, {url: 'https://second.example', username: 'second', password: 'second-secret'}).vault;
  const secondWrite = await sync.write(firstRead.etag, V.serialize(updatedVault), {
    encrypted: true, key, kdf, versionProtocol: firstRead.versionProtocol, expectedHeads: firstRead.versionHeads,
  }, key);
  assert.equal(secondWrite.versionProtocol, 2);
  assert.equal([...dav.files.keys()].filter(path => /-sync-v2-[0-9a-f-]+\.json$/.test(path)).length, 2);
  const final = await sync.read(key);
  assert.equal(final.locked, false);
  assert.deepEqual(final.vault.entries.map(entry => entry.username).sort(), ['first', 'second']);
  assert.equal(final.versionHeads.length, 1, '第二次快照继承并合并了首个版本');
});

test('唯一版本协议发现并收敛两个设备并发写入的分支', async t => {
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer({ignoreIfNoneMatch: true, return201OnOverwrite: true});
  t.after(() => dav.close());
  const source = {name: 'main', type: 'webdav', mainSync: true, authType: 'none', url: dav.baseUrl + '/vault.json'};
  const deviceA = M.create(source, P, C, V), deviceB = M.create(source, P, C, V);
  const first = await deviceA.read(), second = await deviceB.read();
  const branchA = V.upsert(V.empty(), {url: 'https://device-a.example', username: 'a', password: 'a-secret'}).vault;
  const branchB = V.upsert(V.empty(), {url: 'https://device-b.example', username: 'b', password: 'b-secret'}).vault;
  const writes = await Promise.allSettled([
    deviceA.write(first.etag, V.serialize(branchA), {encrypted: false, versionProtocol: first.versionProtocol, expectedHeads: first.versionHeads}, null),
    deviceB.write(second.etag, V.serialize(branchB), {encrypted: false, versionProtocol: second.versionProtocol, expectedHeads: second.versionHeads}, null),
  ]);
  assert.ok(writes.some(item => item.status === 'fulfilled'), '至少一个设备完成追加');

  async function pushMerged(sync, initial, local) {
    let remote = initial;
    for (let attempt = 0; attempt < 3; attempt++) {
      const merged = V.merge(remote.vault || V.empty(), local);
      try {
        await sync.write(remote.etag, V.serialize(merged), {
          encrypted: false, versionProtocol: remote.versionProtocol, expectedHeads: remote.versionHeads,
        }, null);
        return;
      } catch (error) {
        if (error.code !== 'conflict') throw error;
        remote = await sync.read();
      }
    }
    throw new Error('并发分支合并重试耗尽');
  }
  for (const [index, result] of writes.entries()) {
    if (result.status === 'rejected') await pushMerged(index === 0 ? deviceA : deviceB, index === 0 ? first : second, index === 0 ? branchA : branchB);
  }
  const merged = await deviceA.read();
  assert.deepEqual(merged.vault.entries.map(entry => entry.username).sort(), ['a', 'b']);
  assert.equal(merged.versionHeads.length, 2, '不同随机文件名使并发快照都可发现');

  await deviceA.write(merged.etag, V.serialize(merged.vault), {
    encrypted: false, versionProtocol: merged.versionProtocol, expectedHeads: merged.versionHeads,
  }, null);
  const consolidated = await deviceB.read();
  assert.deepEqual(consolidated.vault.entries.map(entry => entry.username).sort(), ['a', 'b']);
  assert.equal(consolidated.versionHeads.length, 1, '后续完整快照收敛并继承两个分支');
});

test('不可变版本历史达到 256 个时仍能追加验证后回收旧祖先', async t => {
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const source = {name: 'main', type: 'webdav', mainSync: true, authType: 'none', url: dav.baseUrl + '/vault.json'};
  const paths = P.rotationUrls(source);
  dav.seed(new URL(paths.versionMarker).pathname, '{"format":"pwdmg-sync-protocol","version":2}');
  let parent = null;
  for (let sequence = 1; sequence <= 256; sequence++) {
    const versionId = randomUUID();
    const parents = parent ? [parent] : [];
    const createdAt = new Date(Date.UTC(2026, 0, 1, 0, 0, sequence)).toISOString();
    const text = await C.encodeSyncSlot(V.serialize(V.empty()), sequence, {encrypted: false}, [], createdAt, {versionId, parents});
    const url = new URL(paths.base);
    url.pathname = paths.versionPrefix + versionId + paths.versionSuffix;
    dav.seed(url.pathname, text);
    parent = versionId;
  }
  const sync = M.create(source, P, C, V);
  const current = await sync.read();
  assert.equal(current.versionHeads.length, 1);
  const result = await sync.write(current.etag, V.serialize(current.vault), {
    encrypted: false, versionProtocol: 2, expectedHeads: current.versionHeads,
  }, null);
  assert.equal(result.versionProtocol, 2);
  assert.equal(dav.immutableVersions('/vault.json').length, 10, '先确认新版本可发现，再回收到保留目标');
});

test('服务器忽略 If-Match 时不可变版本追加继续，但不会清理旧历史', async t => {
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer({ignoreIfMatch: true}); t.after(() => dav.close());
  const source = {name: 'main', type: 'webdav', mainSync: true, authType: 'none', url: dav.baseUrl + '/vault.json'};
  const sync = M.create(source, P, C, V);
  let current = await sync.read(), lastWrite;
  for (let index = 0; index < 11; index++) {
    const next = V.upsert(current.vault, {
      url: 'https://entry-' + index + '.example', username: 'user-' + index, password: 'password-' + index,
    }).vault;
    lastWrite = await sync.write(current.etag, V.serialize(next), {
      encrypted: false, versionProtocol: current.versionProtocol, expectedHeads: current.versionHeads,
    }, null);
    current = await sync.read();
  }
  assert.equal(lastWrite.versionProtocol, 2);
  assert.match(lastWrite.warning, /If-Match/);
  assert.equal(dav.immutableVersions('/vault.json').length, 11, '未验证条件删除时保留所有版本');
});

test('服务器拒绝 If-Match 时不可变版本追加继续，但不会清理旧历史', async t => {
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer({rejectIfMatch: true}); t.after(() => dav.close());
  const source = {name: 'main', type: 'webdav', mainSync: true, authType: 'none', url: dav.baseUrl + '/vault.json'};
  const sync = M.create(source, P, C, V);
  let current = await sync.read(), lastWrite;
  for (let index = 0; index < 11; index++) {
    const next = V.upsert(current.vault, {
      url: 'https://entry-' + index + '.example', username: 'user-' + index, password: 'password-' + index,
    }).vault;
    lastWrite = await sync.write(current.etag, V.serialize(next), {
      encrypted: false, versionProtocol: current.versionProtocol, expectedHeads: current.versionHeads,
    }, null);
    current = await sync.read();
  }
  assert.equal(lastWrite.versionProtocol, 2);
  assert.match(lastWrite.warning, /If-Match/);
  assert.equal(dav.immutableVersions('/vault.json').length, 11, '无法安全执行条件删除时保留所有版本');
});

test('并发删除墓碑在分支合并和历史回收后仍保留', async t => {
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer({ignoreIfNoneMatch: true, return201OnOverwrite: true});
  t.after(() => dav.close());
  const source = {name: 'main', type: 'webdav', mainSync: true, authType: 'none', url: dav.baseUrl + '/vault.json'};
  const deviceA = M.create(source, P, C, V), deviceB = M.create(source, P, C, V);
  const original = V.upsert(V.empty(), {url: 'https://deleted.example', username: 'deleted', password: 'secret'}).vault;
  const initial = await deviceA.read();
  await deviceA.write(initial.etag, V.serialize(original), {encrypted: false}, null);
  const readA = await deviceA.read(), readB = await deviceB.read();
  const deletedId = readA.vault.entries[0].id;
  const deleteBranch = V.remove(readA.vault, deletedId);
  const addBranch = V.upsert(readB.vault, {url: 'https://kept.example', username: 'kept', password: 'kept-secret'}).vault;
  const writes = await Promise.allSettled([
    deviceA.write(readA.etag, V.serialize(deleteBranch), {encrypted: false, versionProtocol: readA.versionProtocol, expectedHeads: readA.versionHeads}, null),
    deviceB.write(readB.etag, V.serialize(addBranch), {encrypted: false, versionProtocol: readB.versionProtocol, expectedHeads: readB.versionHeads}, null),
  ]);
  async function retryBranch(sync, initialRead, local) {
    let remote = initialRead;
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        await sync.write(remote.etag, V.serialize(V.merge(remote.vault || V.empty(), local)), {
          encrypted: false, versionProtocol: remote.versionProtocol, expectedHeads: remote.versionHeads,
        }, null);
        return;
      } catch (error) {
        if (error.code !== 'conflict') throw error;
        remote = await sync.read();
      }
    }
    throw new Error('删除分支合并重试耗尽');
  }
  for (const [index, result] of writes.entries()) {
    if (result.status === 'rejected') await retryBranch(index === 0 ? deviceA : deviceB, index === 0 ? readA : readB, index === 0 ? deleteBranch : addBranch);
  }
  let latest = await deviceA.read();
  assert.equal(latest.vault.entries.some(entry => entry.id === deletedId), false, '删除墓碑压过离线分支中的旧账号');
  assert.ok(latest.vault.tombstones[deletedId]);
  assert.ok(latest.vault.entries.some(entry => entry.username === 'kept'));

  for (let index = 0; index < 11; index++) {
    latest = await deviceA.read();
    const nextVault = V.upsert(latest.vault, {
      url: 'https://keep-' + index + '.example', username: 'keep-' + index, password: 'password-' + index,
    }).vault;
    await deviceA.write(latest.etag, V.serialize(nextVault), {
      encrypted: false, versionProtocol: latest.versionProtocol, expectedHeads: latest.versionHeads,
    }, null);
  }
  latest = await deviceB.read();
  const versionFiles = [...dav.files.keys()].filter(path => /-sync-v2-[0-9a-f-]+\.json$/.test(path));
  assert.ok(versionFiles.length <= 10, '完整快照写入并验证后安全回收旧的非 head 历史');
  assert.equal(latest.versionHeads.length, 1);
  assert.equal(latest.vault.entries.some(entry => entry.id === deletedId), false);
  assert.ok(latest.vault.tombstones[deletedId], '历史文件回收后当前完整版本仍携带删除墓碑');
});

test('改密后旧密钥不能回退覆盖新版本，新密码能读取并继续写入', async () => {
  const old = global.fetch, dav = server(); global.fetch = dav.fetch;
  const source = { name: 'main', type: 'webdav', mainSync: true, url: 'https://example.com/vault.json' };
  const sync = M.create(source, P, C, V), text = V.serialize(V.empty());
  const k1 = C.createKdf(10000), k2 = C.createKdf(10000);
  const key1 = await C.deriveKey('old password', k1), key2 = await C.deriveKey('new password', k2);
  try {
    await sync.write(null, text, { encrypted: true, key: key1, kdf: k1 }, null);
    const first = await sync.read(key1);
    await sync.write(first.text, text, { encrypted: true, key: key2, kdf: k2 }, key1);
    await assert.rejects(sync.read(key1), err => err.code === 'bad-key');
    await assert.rejects(sync.read(null, 'old password'), err => err.code === 'bad-key');
    const fresh = await sync.read(null, 'new password');
    assert.equal(fresh.envelope.kdf.salt, k2.salt);
    await sync.write(fresh.text, text, { encrypted: true, key: key2, kdf: k2 }, key2);
  } finally { global.fetch = old; }
});

test('KDF 字段顺序不同但参数相同时，不会误判为远端换密', async () => {
  const originalFetch = global.fetch, dav = server(); global.fetch = dav.fetch;
  const source = { name: 'main', type: 'webdav', mainSync: true, url: 'https://example.com/vault.json' };
  const paths = P.rotationUrls(source), sync = M.create(source, P, C, V);
  const kdf = C.createKdf(10000);
  const currentKey = await C.deriveKey('current-password', kdf);
  const vaultText = V.serialize(V.empty());
  try {
    dav.seed(paths.slots[0], await C.encodeSyncSlot(vaultText, 1, { encrypted: true, key: currentKey, kdf }));
    const newer = JSON.parse(await C.encodeSyncSlot(vaultText, 2, { encrypted: true, key: currentKey, kdf }));
    const damagedBytes = C.base64ToBytes(newer.envelope.data);
    damagedBytes[0] ^= 0xff;
    newer.envelope.data = C.bytesToBase64(damagedBytes);
    newer.envelope.kdf = { salt: kdf.salt, iterations: kdf.iterations, hash: kdf.hash, name: kdf.name };
    dav.seed(paths.slots[1], JSON.stringify(newer));
    const result = await sync.read(currentKey);
    assert.equal((await C.decodeSyncSlot(result.text, currentKey)).sequence, 1);
    assert.equal(result.fallback, true);
  } finally { global.fetch = originalFetch; }
});

test('加密同步槽的单次读取校验异常会重新读取一次再判定', async () => {
  const originalFetch = global.fetch, dav = server();
  const source = { name: 'main', type: 'webdav', mainSync: true, url: 'https://example.com/vault.json' };
  const paths = P.rotationUrls(source), sync = M.create(source, P, C, V);
  const kdf = C.createKdf(10000), key = await C.deriveKey('stable-password', kdf);
  const slotText = await C.encodeSyncSlot(V.serialize(V.empty()), 1, { encrypted: true, key, kdf });
  dav.seed(paths.slots[0], slotText);
  let corruptedResponse = false;
  global.fetch = async (url, options) => {
    const response = await dav.fetch(String(url), options);
    if (!corruptedResponse && options.method === 'GET' && String(url) === paths.slots[0]) {
      corruptedResponse = true;
      const slot = JSON.parse(await response.text());
      const bytes = C.base64ToBytes(slot.envelope.data);
      bytes[0] ^= 0x01;
      slot.envelope.data = C.bytesToBase64(bytes);
      return new Response(JSON.stringify(slot), {
        status: 200,
        headers: { etag: dav.files.get(paths.slots[0]).etag },
      });
    }
    return response;
  };
  try {
    const result = await sync.read(key);
    assert.equal(corruptedResponse, true);
    assert.equal((await C.decodeSyncSlot(result.text, key)).sequence, 1);
    assert.equal(result.fallback, false);
  } finally { global.fetch = originalFetch; }
});

test('同步历史验证失败时说明是主密码校验失败还是同步槽损坏', async () => {
  const originalFetch = global.fetch, dav = server(); global.fetch = dav.fetch;
  const source = { name: 'main', type: 'webdav', mainSync: true, url: 'https://example.com/vault.json' };
  const paths = P.rotationUrls(source), sync = M.create(source, P, C, V);
  const kdf = C.createKdf(10000), key = await C.deriveKey('correct source password', kdf);
  try {
    const slot = await C.encodeSyncSlot(V.serialize(V.empty()), 1, { encrypted: true, key, kdf });
    dav.seed(paths.slots[0], slot);
    await assert.rejects(sync.read(null, 'wrong source password'), error => {
      assert.equal(error.code, 'bad-key');
      assert.match(error.message, /1 个加密同步槽未能通过当前输入的密码校验/);
      assert.match(error.message, /槽位 1，序号 1/);
      assert.match(error.message, /可能是密码不匹配、远端密钥不同或密文已损坏/);
      assert.match(error.message, /无法判断密码是否正确/);
      assert.match(error.message, /远端文件未修改/);
      return true;
    });

    dav.seed(paths.slots[0], '{ damaged slot');
    await assert.rejects(sync.read(null, 'correct source password'), error => {
      assert.equal(error.code, 'invalid-sync-history');
      assert.match(error.message, /1 个同步槽格式或完整性校验失败/);
      assert.doesNotMatch(error.message, /主密码不正确/);
      return true;
    });
  } finally { global.fetch = originalFetch; }
});

test('常规 vault:sync 仍合并本地与远端独有账号', async t => {
  const { loadBackground } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json';
  const source = { name: 'main', type: 'webdav', mainSync: true, url };
  const remoteClient = M.create(source, P, C, V);
  const fake = loadBackground();

  await fake.send({ type: 'vault:saveEntry', entry: {
    url: 'https://local.example', username: 'local-user', password: 'local-secret',
  } });
  const noSourceSync = await fake.send({ type: 'vault:sync' });
  assert.equal(noSourceSync.configured, false);
  fake.store.set('settings', { webdavUrl: url, authType: 'none', createDirs: true });
  const remoteVault = V.upsert(V.empty(), {
    url: 'https://remote.example', username: 'remote-user', password: 'remote-secret',
  }).vault;
  const empty = await remoteClient.read();
  await remoteClient.write(empty.etag, V.serialize(remoteVault), { encrypted: false }, null);

  const synced = await fake.send({ type: 'vault:sync' });
  assert.equal(synced.ok, true, synced.error);
  const latest = await remoteClient.read();
  assert.deepEqual(latest.vault.entries.map(entry => entry.username).sort(), ['local-user', 'remote-user']);
});

test('手动强制推送以本地为准并保留远端历史快照', async t => {
  const { loadBackground } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json';
  const source = { name: 'main', type: 'webdav', mainSync: true, url };
  const remoteClient = M.create(source, P, C, V);
  const fake = loadBackground();

  // First create a local-only entry while no sync source is configured.
  const localSave = await fake.send({ type: 'vault:saveEntry', entry: {
    url: 'https://local.example', username: 'local-user', password: 'local-secret',
  } });
  assert.equal(localSave.ok, true, localSave.error);
  const noSourceSync = await fake.send({ type: 'vault:sync' });
  assert.equal(noSourceSync.configured, false);
  fake.store.set('settings', { webdavUrl: url, authType: 'none', createDirs: true });

  // Seed a valid remote version with an entry that exists only remotely.
  const remoteVault = V.upsert(V.empty(), {
    url: 'https://remote.example', username: 'remote-user', password: 'remote-secret',
  }).vault;
  const empty = await remoteClient.read();
  await remoteClient.write(empty.etag, V.serialize(remoteVault), { encrypted: false }, null);
  const paths = P.rotationUrls(source);
  const firstSlotPath = new URL(paths.slots[0]).pathname;
  const secondSlotPath = new URL(paths.slots[1]).pathname;
  const oldSlotText = dav.files.get(firstSlotPath).content;

  const pushed = await fake.send({ type: 'vault:push' });
  assert.equal(pushed.ok, true, pushed.error);
  const latest = await remoteClient.read();
  assert.deepEqual(latest.vault.entries.map(entry => entry.username), ['local-user'], '远端结果以本地为准，不合并远端独有账号');
  assert.equal(dav.files.get(firstSlotPath).content, oldSlotText, '覆盖前的远端历史文件保持不变');
  assert.ok(dav.files.get(secondSlotPath), '替换结果追加到新历史槽');

  const history = fake.store.get('vaultHistory') || [];
  const remoteSnapshot = history.find(item => item.kind === 'remote');
  assert.ok(remoteSnapshot, '本地快照留存覆盖前的远端版本');
  assert.deepEqual(V.parse(remoteSnapshot.text).entries.map(entry => entry.username), ['remote-user']);
});

test('WebDAV 不执行条件创建时，手动本地推送写入唯一版本并保留旧历史', async t => {
  const { loadBackground } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer({ ignoreIfNoneMatch: true, return201OnOverwrite: true }); t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json';
  const source = { name: 'main', type: 'webdav', mainSync: true, url };
  const remoteVault = V.upsert(V.empty(), {
    url: 'https://remote.example', username: 'remote-user', password: 'remote-secret',
  }).vault;
  const oldSlotPath = '/vault-sync-history-1.json';
  const oldSlotText = await C.encodeSyncSlot(V.serialize(remoteVault), 1, { encrypted: false }, [], '2026-01-01T00:00:00.000Z');
  dav.seed(oldSlotPath, oldSlotText);

  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: {
    url: 'https://local.example', username: 'local-user', password: 'local-secret',
  } });
  const noSourceSync = await fake.send({ type: 'vault:sync' });
  assert.equal(noSourceSync.configured, false);
  fake.store.set('settings', { webdavUrl: url, authType: 'none', createDirs: true });

  const pushed = await fake.send({ type: 'vault:push' });
  assert.equal(pushed.ok, true, pushed.error);
  assert.equal(dav.files.get(oldSlotPath).content, oldSlotText, '不支持条件创建时也不能覆盖已有历史槽');
  const newPath = [...dav.files.keys()].find(path => /-sync-v2-[0-9a-f-]+\.json$/.test(path));
  assert.ok(newPath, '新版本写入随机唯一文件，而不是共享空槽');
  const newest = await M.create(source, P, C, V).read();
  assert.deepEqual(newest.vault.entries.map(entry => entry.username), ['local-user']);
  assert.equal([...dav.files.keys()].some(path => path.includes('-probe-')), false, '条件探测临时文件已清理');
  const newPut = dav.calls.find(call => call.method === 'PUT' && call.path === newPath);
  assert.ok(newPut);
  assert.equal(newPut.ifNoneMatch, null, '随机且写前确认不存在的唯一路径不依赖不可靠条件头');
  const status = await fake.send({ type: 'vault:list' });
  assert.doesNotMatch(status.notice, /没有跨设备写入锁/);
});

test('条件创建不支持且远端密钥不匹配时，手动本地推送追加新密文并保留旧槽', async t => {
  const { loadBackground } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer({ ignoreIfNoneMatch: true, return201OnOverwrite: true }); t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json';
  const source = { name: 'main', type: 'webdav', mainSync: true, url };
  const localKdf = C.createKdf(10000), remoteKdf = C.createKdf(10000);
  const localKey = await C.deriveKey('local-master-password', localKdf);
  const remoteKey = await C.deriveKey('remote-master-password', remoteKdf);
  const localVault = V.upsert(V.empty(), {
    url: 'https://local.example', username: 'local-user', password: 'local-secret',
  }).vault;
  const remoteVault = V.upsert(V.empty(), {
    url: 'https://remote.example', username: 'remote-user', password: 'remote-secret',
  }).vault;
  const localCipher = await C.encryptText(V.serialize(localVault), localKey, localKdf);
  const oldSlotPath = '/vault-sync-history-1.json';
  const oldSlotText = await C.encodeSyncSlot(V.serialize(remoteVault), 1, {
    encrypted: true, key: remoteKey, kdf: remoteKdf,
  }, [], '2026-01-01T00:00:00.000Z');
  dav.seed(oldSlotPath, oldSlotText);
  const store = new Map([
    ['settings', { webdavUrl: url, webdavRotationConsent: url, authType: 'none', createDirs: true, encryptVault: true }],
    ['vaultCache', { encrypted: true, kdf: localKdf, cipher: localCipher, dirty: true, rev: 1,
      lastSyncAt: null, lastError: '远端密钥未通过校验', notice: '', remoteKeyConflict: true }],
  ]);
  const session = new Map([['vaultKey', await C.exportKey(localKey)]]);
  const fake = loadBackground({ store, session });

  const pushed = await fake.send({ type: 'vault:push' });
  assert.equal(pushed.ok, true, pushed.error);
  assert.equal(dav.files.get(oldSlotPath).content, oldSlotText, '无法用本地密钥解密的旧槽仍原样保留');
  const newPath = [...dav.files.keys()].find(path => /-sync-v2-[0-9a-f-]+\.json$/.test(path));
  assert.ok(newPath, '以不可变协议写入新密文版本');
  const latest = await M.create(source, P, C, V).read(localKey);
  assert.deepEqual(latest.vault.entries.map(entry => entry.username), ['local-user']);
  const status = await fake.send({ type: 'vault:list' });
  assert.equal(status.remoteKeyConflict, false);
  assert.equal(status.locked, false);
  assert.equal(status.vault.entries[0].password, 'local-secret');
});

test('WebDAV 忽略条件创建且旧固定槽已满时追加唯一版本，不覆盖任何旧槽', async t => {
  const { loadBackground } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer({ ignoreIfNoneMatch: true, return201OnOverwrite: true }); t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json';
  const source = { name: 'main', type: 'webdav', mainSync: true, url };
  const oldVault = V.upsert(V.empty(), {
    url: 'https://remote.example', username: 'remote-user', password: 'remote-secret',
  }).vault;
  const paths = P.rotationUrls(source).slots.map(value => new URL(value).pathname);
  const before = new Map();
  for (let index = 0; index < paths.length; index++) {
    const text = await C.encodeSyncSlot(V.serialize(oldVault), index + 1, { encrypted: false }, [], new Date(Date.now() - (paths.length - index) * 1000).toISOString());
    dav.seed(paths[index], text);
    before.set(paths[index], text);
  }
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: {
    url: 'https://local.example', username: 'local-user', password: 'local-secret',
  } });
  const noSourceSync = await fake.send({ type: 'vault:sync' });
  assert.equal(noSourceSync.configured, false);
  fake.store.set('settings', { webdavUrl: url, authType: 'none', createDirs: true });

  const pushed = await fake.send({ type: 'vault:push' });
  assert.equal(pushed.ok, true, pushed.error);
  for (const [path, text] of before) assert.equal(dav.files.get(path).content, text, '满槽时每一份固定历史均原样保留');
  const unique = [...dav.files.keys()].filter(path => /-sync-v2-[0-9a-f-]+\.json$/.test(path));
  assert.equal(unique.length, 1, '满固定槽不妨碍追加唯一版本');
  const newest = await M.create(source, P, C, V).read();
  assert.deepEqual(newest.vault.entries.map(entry => entry.username), ['local-user']);
  assert.equal(dav.calls.some(call => call.method === 'PUT' && paths.includes(call.path)), false);
});

test('后台 WebDAV 同步保留原始 vault.json，并把新版本写入独立历史文件', async t => {
  const { loadBackground } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json';
  const legacy = V.serialize(V.empty()); dav.seed('/vault.json', legacy);
  const fake = loadBackground();
  fake.store.set('settings', { webdavUrl: url, authType: 'none', createDirs: true });
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.org', username: 'alice', password: 'p123' } });
  const result = await fake.send({ type: 'vault:sync' });
  assert.equal(result.ok, true, result.error);
  const legacyFile = dav.files.get('/vault.json');
  assert.ok(legacyFile); assert.equal(legacyFile.content, legacy, '原始 vault.json 只读保留');
  const slot = dav.files.get('/vault-sync-history-1.json'); assert.ok(slot);
  assert.equal(V.parse((await C.decodeSyncSlot(slot.content)).vault).entries[0].username, 'alice');
});

test('WebDAV 同步写入新历史文件，不按大小或数据时间回写原文件', async t => {
  const { loadBackground } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json';
  const large = V.empty();
  for (let i = 0; i < 12; i++) {
    large.entries.push({ id: 'entry-' + i, host: 'site' + i + '.example', origin: 'https://site' + i + '.example', url: 'https://site' + i + '.example', username: 'user' + i, password: 'long-password-' + i, title: 'site' + i, notes: '', createdAt: '2025-01-01T00:00:00.000Z', updatedAt: '2025-01-01T00:00:00.000Z', useCount: 0, lastUsedAt: null });
  }
  large.updatedAt = '2025-01-01T00:00:00.000Z';
  const largeText = V.serialize(large); dav.seed('/vault.json', largeText);
  let fake = loadBackground(); fake.store.set('settings', { webdavUrl: url, authType: 'none', createDirs: true });
  const kept = await fake.send({ type: 'vault:push' });
  assert.equal(kept.ok, true, kept.error);
  assert.equal(dav.files.get('/vault.json').content, largeText, '不论新库大小，原始文件都不回写');
  assert.ok(dav.files.get('/vault-sync-history-1.json'), '新版本写入独立同步历史文件');

  const second = await startWebDavServer(); t.after(() => second.close());
  const sameUrl = second.baseUrl + '/vault.json';
  const older = Object.assign({}, V.empty(), { updatedAt: '2025-01-01T00:00:00.000Z' });
  const olderText = V.serialize(older);
  second.seed('/vault.json', olderText);
  fake = loadBackground(); fake.store.set('settings', { webdavUrl: sameUrl, authType: 'none', createDirs: true });
  const updated = await fake.send({ type: 'vault:push' });
  assert.equal(updated.ok, true, updated.error);
  assert.equal(second.files.get('/vault.json').content, olderText, '原文件始终保持只读');
  const newSlot = second.files.get('/vault-sync-history-1.json'); assert.ok(newSlot);
  const newestVault = V.parse((await C.decodeSyncSlot(newSlot.content)).vault);
  assert.ok(Date.parse(newestVault.updatedAt) > Date.parse(older.updatedAt), '新库内容写入独立历史文件');
});

test('并发写入期间主同步不回写旧 WebDAV 文件', async t => {
  const { loadBackground } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer();
  const originalFetch = global.fetch;
  let raced = false, legacyPuts = 0;
  global.fetch = async (input, options) => {
    if (options && options.method === 'PUT' && new URL(String(input)).pathname === '/vault.json') {
      legacyPuts++;
      if (!raced) { raced = true; dav.seed('/vault.json', 'L'.repeat(4096)); }
    }
    return originalFetch(input, options);
  };
  t.after(async () => { global.fetch = originalFetch; await dav.close(); });
  dav.seed('/vault.json', '{}');
  const fake = loadBackground();
  fake.store.set('settings', { webdavUrl: dav.baseUrl + '/vault.json', authType: 'none', createDirs: true });
  const pushed = await fake.send({ type: 'vault:push' });
  assert.equal(pushed.ok, true, pushed.error);
  assert.equal(raced, false, '同步不向原文件发 PUT');
  assert.equal(legacyPuts, 0);
  assert.equal(dav.files.get('/vault.json').content, '{}', '远端原文件没有被覆盖');
  assert.ok(dav.files.get('/vault-sync-history-1.json'));
});

test('历史版本已验证后，主同步不尝试回写或回读原始文件', async t => {
  const { loadBackground } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer();
  const originalFetch = global.fetch;
  let changedAfterPut = false;
  global.fetch = async (input, options) => {
    const response = await originalFetch(input, options);
    if (!changedAfterPut && options && options.method === 'PUT' && new URL(String(input)).pathname === '/vault.json') {
      changedAfterPut = true;
      dav.seed('/vault.json', 'concurrent write');
    }
    return response;
  };
  t.after(async () => { global.fetch = originalFetch; await dav.close(); });
  dav.seed('/vault.json', '{}');
  const fake = loadBackground();
  fake.store.set('settings', { webdavUrl: dav.baseUrl + '/vault.json', authType: 'none', createDirs: true });
  const pushed = await fake.send({ type: 'vault:push' });
  assert.equal(pushed.ok, true, pushed.error);
  assert.equal(changedAfterPut, false, '原始文件没有被尝试写入');
  assert.equal(dav.files.get('/vault.json').content, '{}');
  assert.ok(dav.files.get('/vault-sync-history-1.json'));
});

test('后台主同步启用加密、改密码和新设备解锁', async t => {
  const { loadBackground } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json';
  const settings = { webdavUrl: url, webdavRotationConsent: url, authType: 'none', createDirs: true };
  const fake = loadBackground(); fake.store.set('settings', settings);
  assert.equal((await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.org', username: 'alice', password: 'p123' } })).ok, true);
  const synced = await fake.send({ type: 'vault:sync' }); assert.equal(synced.ok, true, synced.error);
  const enabled = await fake.send({ type: 'vault:enableEncryption', password: 'first-password' }); assert.equal(enabled.ok, true, enabled.error);
  const changed = await fake.send({ type: 'vault:changeMasterPassword', oldPassword: 'first-password', newPassword: 'second-password' }); assert.equal(changed.ok, true, changed.error);
  const fresh = loadBackground(); fresh.store.set('settings', settings);
  const unlocked = await fresh.send({ type: 'vault:unlock', password: 'second-password' }); assert.equal(unlocked.ok, true, unlocked.error);
  assert.equal((await fresh.send({ type: 'vault:list' })).vault.entries[0].username, 'alice');
});

test('满槽改密码后新设备仍可继续更新', async () => {
  const old = global.fetch, dav = server(); global.fetch = dav.fetch;
  const source = { name: 'main', type: 'webdav', mainSync: true, url: 'https://example.com/vault.json' };
  const sync = M.create(source, P, C, V), text = V.serialize(V.empty());
  const oldKdf = C.createKdf(10000), nextKdf = C.createKdf(10000);
  const oldKey = await C.deriveKey('old password', oldKdf), nextKey = await C.deriveKey('new password', nextKdf);
  try {
    let current = await sync.read();
    for (let i = 0; i < 3; i++) {
      await sync.write(current.text, text, { encrypted: true, key: oldKey, kdf: oldKdf }, oldKey);
      current = await sync.read(oldKey);
    }
    await sync.write(current.text, text, { encrypted: true, key: nextKey, kdf: nextKdf }, oldKey);
    current = await sync.read(nextKey);
    await sync.write(current.text, text, { encrypted: true, key: nextKey, kdf: nextKdf }, nextKey);
  } finally { global.fetch = old; }
});

test('改密认证只允许替换当时已验证且内容未变的旧槽', async () => {
  const old = global.fetch, dav = server(); global.fetch = dav.fetch;
  const source = { name: 'main', type: 'webdav', mainSync: true, url: 'https://example.com/vault.json' };
  const paths = P.rotationUrls(source), sync = M.create(source, P, C, V), text = V.serialize(V.empty());
  const k1 = C.createKdf(10000), k2 = C.createKdf(10000);
  const key1 = await C.deriveKey('old password', k1), key2 = await C.deriveKey('new password', k2);
  try {
    let current = await sync.read();
    for (let i = 0; i < 3; i++) {
      await sync.write(current.text, text, { encrypted: true, key: key1, kdf: k1 }, key1);
      current = await sync.read(key1);
    }
    await sync.write(current.text, text, { encrypted: true, key: key2, kdf: k2 }, key1);
    const oldSlot = paths.slots.find(url => C.inspectSyncSlot(dav.files.get(url).text).envelope.kdf.salt === k1.salt);
    dav.seed(oldSlot, dav.files.get(oldSlot).text + ' ');
    current = await sync.read(key2);
    await sync.write(current.text, text, { encrypted: true, key: key2, kdf: k2 }, key2);
    assert.ok(dav.files.get(oldSlot).text.endsWith(' '));
  } finally { global.fetch = old; }
});

test('同一远端的并发设备不能把先完成的修改静默覆盖', async () => {
  const old = global.fetch, dav = server(); global.fetch = dav.fetch;
  const source = { name: 'main', type: 'webdav', mainSync: true, url: 'https://example.com/vault.json' };
  const a = M.create(source, P, C, V), b = M.create(source, P, C, V);
  const text = V.serialize(V.empty());
  try {
    const firstA = await a.read(), firstB = await b.read();
    const results = await Promise.allSettled([a.write(firstA.text, text, {}, null), b.write(firstB.text, text, {}, null)]);
    assert.equal(results.filter(r => r.status === 'fulfilled').length, 1);
    assert.equal(results.filter(r => r.status === 'rejected').length, 1);
    assert.equal((await a.read()).exists, true);
  } finally { global.fetch = old; }
});

test('后台关闭主密码后以明文槽继续同步', async t => {
  const { loadBackground } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json';
  const fake = loadBackground(); fake.store.set('settings', { webdavUrl: url, webdavRotationConsent: url, authType: 'none', createDirs: true });
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.org', username: 'alice', password: 'p123' } });
  const enabled = await fake.send({ type: 'vault:enableEncryption', password: 'first-password' }); assert.equal(enabled.ok, true, enabled.error);
  const disabled = await fake.send({ type: 'vault:disableEncryption' }); assert.equal(disabled.ok, true, disabled.error);
  const source = { name: 'main', type: 'webdav', mainSync: true, url };
  const latest = await M.create(source, P, C, V).read();
  assert.equal(latest.encrypted, false); assert.equal(latest.vault.entries[0].username, 'alice');
});

test('强制上传绕开损坏的原始文件并写入新同步版本', async t => {
  const { loadBackground } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json', damaged = '{"entries":[';
  dav.seed('/vault.json', damaged);
  const fake = loadBackground(); fake.store.set('settings', { webdavUrl: url, webdavRotationConsent: url, authType: 'none', createDirs: true });
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.org', username: 'alice', password: 'p123' } });
  const pushed = await fake.send({ type: 'vault:push' }); assert.equal(pushed.ok, true, pushed.error);
  assert.equal(dav.files.get('/vault.json').content, damaged, '原始损坏文件也保持不变，便于取证');
  const source = { name: 'main', type: 'webdav', mainSync: true, url };
  assert.equal((await M.create(source, P, C, V).read()).vault.entries[0].username, 'alice');
});

test('vault:push 在远端满槽、密钥不匹配且含损坏槽时仍只写入本地数据', async t => {
  const { loadBackground } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json';
  const source = { name: 'main', type: 'webdav', mainSync: true, url };
  const paths = P.rotationUrls(source);
  const localPassword = 'local-master-password', remotePassword = 'other-master-password';
  const localKdf = C.createKdf(10000), remoteKdf = C.createKdf(10000);
  const localKey = await C.deriveKey(localPassword, localKdf), remoteKey = await C.deriveKey(remotePassword, remoteKdf);
  const localVault = V.upsert(V.empty(), {
    url: 'https://local.example', username: 'local-user', password: 'local-secret',
  }).vault;
  const remoteVault = V.upsert(V.empty(), {
    url: 'https://remote.example', username: 'remote-user', password: 'remote-secret',
  }).vault;
  const localCipher = await C.encryptText(V.serialize(localVault), localKey, localKdf);
  const remoteText = V.serialize(remoteVault);

  for (let index = 0; index < paths.slots.length; index++) {
    const path = new URL(paths.slots[index]).pathname;
    if (index === 4) dav.seed(path, '{ damaged encrypted history');
    else {
      const createdAt = new Date(Date.now() - 60_000 + index * 1000).toISOString();
      dav.seed(path, await C.encodeSyncSlot(remoteText, index + 1, {
        encrypted: true, key: remoteKey, kdf: remoteKdf,
      }, [], createdAt));
    }
  }

  const fake = loadBackground({ store: new Map([
    ['settings', { webdavUrl: url, webdavRotationConsent: url, authType: 'none', createDirs: true, encryptVault: true }],
    ['vaultCache', {
      encrypted: true, kdf: localKdf, cipher: localCipher, dirty: true, rev: 1,
      lastSyncAt: null, lastError: null, notice: '', remoteKeyConflict: false,
    }],
  ]) });
  const unlocked = await fake.send({ type: 'vault:unlock', password: localPassword });
  assert.equal(unlocked.ok, true, unlocked.error);
  const pushed = await fake.send({ type: 'vault:push' });
  assert.equal(pushed.ok, true, pushed.error);

  const latest = await M.create(source, P, C, V).read(localKey);
  assert.deepEqual(latest.vault.entries.map(entry => entry.username), ['local-user'], '远端独有账号不会被合并进本地权威版本');
  const retained = paths.slots.filter(slot => dav.files.has(new URL(slot).pathname));
  assert.equal(retained.length, 10, '已满的历史池可以覆盖并按保留策略清理');
  for (const path of retained) {
    const row = await C.decodeSyncSlot(dav.files.get(new URL(path).pathname).content, localKey);
    assert.deepEqual(V.parseStrict(row.vault).entries.map(entry => entry.username), ['local-user']);
  }
  const list = await fake.send({ type: 'vault:list' });
  assert.equal(list.dirty, false);
  assert.equal(list.remoteKeyConflict, false, '成功强制替换后清除旧远端密钥冲突状态');
});

test('对象存储 vault:push 覆盖满槽且无法用本地密钥验证的历史', async () => {
  for (const type of ['s3', 'r2']) {
    const originalFetch = global.fetch, object = objectServer(); global.fetch = object.fetch;
    try {
      const source = objectSource(type), sync = M.create(source, P, C, V);
      const root = type === 's3'
        ? 'https://test-bucket.s3.us-east-1.amazonaws.com/test/'
        : 'https://' + source.accountId + '.r2.cloudflarestorage.com/test-bucket/test/';
      const paths = Array.from({ length: 12 }, (_, index) => root + 'pwdmg-history-' + (index + 1) + '.json');
      const localKdf = C.createKdf(10000), remoteKdf = C.createKdf(10000);
      const localKey = await C.deriveKey('local-object-password', localKdf);
      const remoteKey = await C.deriveKey('remote-object-password', remoteKdf);
      const localText = V.serialize(V.upsert(V.empty(), {
        url: 'https://local.example', username: 'local-user', password: 'local-secret',
      }).vault);
      const remoteText = V.serialize(V.upsert(V.empty(), {
        url: 'https://remote.example', username: 'remote-user', password: 'remote-secret',
      }).vault);
      for (let index = 0; index < paths.length; index++) {
        if (index === 4) object.seed(paths[index], '{ damaged object history');
        else object.seed(paths[index], await C.encodeSyncSlot(remoteText, index + 1, {
          encrypted: true, key: remoteKey, kdf: remoteKdf,
        }, [], new Date(Date.now() - 60_000 + index * 1000).toISOString()));
      }

      const written = await sync.write('stale expected text is ignored for an explicit replacement', localText, {
        encrypted: true, key: localKey, kdf: localKdf, forceReplace: true,
      }, localKey);
      assert.ok(written);
      const latest = await sync.read(localKey);
      assert.deepEqual(latest.vault.entries.map(entry => entry.username), ['local-user'], type + ' 未合并远端独有数据');
      const retained = paths.filter(path => object.files.has(path));
      assert.equal(retained.length, 10, type + ' 已满历史池允许覆盖并按保留策略清理');
      for (const path of retained) {
        const row = await C.decodeSyncSlot(object.files.get(path).text, localKey);
        assert.deepEqual(V.parseStrict(row.vault).entries.map(entry => entry.username), ['local-user']);
      }
    } finally { global.fetch = originalFetch; }
  }
});

test('明确本地替换可修复重复序号冲突的同步历史', async () => {
  const originalFetch = global.fetch, dav = server(); global.fetch = dav.fetch;
  const source = { name: 'main', type: 'webdav', mainSync: true, url: 'https://example.com/vault.json' };
  const paths = P.rotationUrls(source), sync = M.create(source, P, C, V);
  const remoteA = V.serialize(V.upsert(V.empty(), { url: 'https://a.example', username: 'remote-a', password: 'a' }).vault);
  const remoteB = V.serialize(V.upsert(V.empty(), { url: 'https://b.example', username: 'remote-b', password: 'b' }).vault);
  const local = V.serialize(V.upsert(V.empty(), { url: 'https://local.example', username: 'local-user', password: 'local' }).vault);
  try {
    dav.seed(paths.slots[0], await C.encodeSyncSlot(remoteA, 4, { encrypted: false }, [], '2026-01-01T00:00:00.000Z'));
    dav.seed(paths.slots[1], await C.encodeSyncSlot(remoteB, 4, { encrypted: false }, [], '2026-01-02T00:00:00.000Z'));
    await assert.rejects(sync.read(), /序号冲突/);
    await sync.write('ignored', local, { encrypted: false, forceReplace: true }, null);
    assert.deepEqual((await sync.read()).vault.entries.map(entry => entry.username), ['local-user']);
  } finally { global.fetch = originalFetch; }
});

test('明确本地替换不会因单个历史槽读取错误而中止', async () => {
  const originalFetch = global.fetch, dav = server();
  const source = { name: 'main', type: 'webdav', mainSync: true, url: 'https://example.com/vault.json' };
  const paths = P.rotationUrls(source), text = V.serialize(V.upsert(V.empty(), {
    url: 'https://local.example', username: 'local-user', password: 'local-secret',
  }).vault);
  let failedSlotRead = false, slotWritten = false;
  global.fetch = async (input, options) => {
    if (String(input) === paths.slots[0] && options.method === 'GET' && !slotWritten && !failedSlotRead) {
      failedSlotRead = true;
      return new Response('temporarily unreadable', { status: 503 });
    }
    if (String(input) === paths.slots[0] && options.method === 'PUT') slotWritten = true;
    return dav.fetch(String(input), options);
  };
  try {
    const result = await M.create(source, P, C, V).write('ignored expected version', text, {
      encrypted: false, forceReplace: true,
    }, null);
    assert.ok(result);
    assert.equal(failedSlotRead, true);
    assert.equal(slotWritten, true);
    assert.equal((await M.create(source, P, C, V).read()).vault.entries[0].username, 'local-user');
  } finally { global.fetch = originalFetch; }
});

test('后台拉取损坏历史时回退并显示提示，不删除受损槽', async t => {
  const { loadBackground } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json';
  const vault = V.upsert(V.empty(), { url: 'https://example.org', username: 'alice', password: 'p123' }).vault;
  dav.seed('/vault-sync-history-1.json', await C.encodeSyncSlot(V.serialize(vault), 1, {}));
  dav.seed('/vault-sync-history-2.json', '{"broken":');
  const fake = loadBackground();
  fake.store.set('settings', { webdavUrl: url, webdavRotationConsent: url, authType: 'none', createDirs: true });
  const pulled = await fake.send({ type: 'vault:pull' }); assert.equal(pulled.ok, true, pulled.error);
  const list = await fake.send({ type: 'vault:list' });
  assert.equal(list.vault.entries[0].username, 'alice'); assert.match(list.notice, /回退/);
  assert.equal(dav.files.get('/vault-sync-history-2.json').content, '{"broken":');
});

for (const stage of ['put', 'readback']) {
  test('槽位已创建后' + (stage === 'put' ? '上传' : '回读') + '超时，保留待同步并可安全重试', async () => {
    const { loadBackground } = require('./helpers/background-harness');
    const old = global.fetch, dav = server();
    const url = 'https://example.com/vault.json';
    const source = { name: 'main', type: 'webdav', mainSync: true, url };
    const paths = P.rotationUrls(source);
    const fake = loadBackground();
    await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://site.example', username: 'alice', password: 'secret' } });
    await new Promise(resolve => setTimeout(resolve, 25));
    fake.store.set('settings', { webdavUrl: url, webdavRotationConsent: url, authType: 'none', createDirs: false });
    let slotWritten = false, injected = false;
    global.fetch = async (target, options) => {
      if (paths.slots.includes(target) && options.method === 'PUT') {
        const result = await dav.fetch(target, options); slotWritten = true;
        if (stage === 'put' && !injected) { injected = true; throw new DOMException('signal timed out', 'TimeoutError'); }
        return result;
      }
      if (stage === 'readback' && slotWritten && !injected && paths.slots.includes(target) && options.method === 'GET') {
        injected = true; throw new DOMException('signal timed out', 'TimeoutError');
      }
      return dav.fetch(target, options);
    };
    try {
      const result = await fake.send({ type: 'vault:sync' });
      assert.equal(result.ok, false);
      assert.match(result.error, stage === 'put' ? /写入新同步文件超时/ : /写入后回读新同步文件超时/);
      assert.match(result.error, /远端可能已收到写入/);
      assert.equal(fake.store.get('vaultCache').dirty, true);
      const written = dav.files.get(paths.slots[0]); assert.ok(written);
      assert.equal((await C.decodeSyncSlot(written.text)).sequence, 1);
      assert.equal(dav.files.has(paths.lock), false);
      const retry = await fake.send({ type: 'vault:sync' });
      assert.equal(retry.ok, true, retry.error);
      assert.equal(fake.store.get('vaultCache').dirty, false);
      assert.equal(dav.files.get(paths.slots[0]).text, written.text);
      assert.ok(dav.files.has(paths.slots[1]));
    } finally { global.fetch = old; }
  });
}

test('读取同步历史超时明确是读取未确认，不误称远端收到写入', async () => {
  const old = global.fetch;
  const source = { name: 'archive', type: 'webdav', mainSync: true, url: 'https://example.com/vault.json' };
  global.fetch = async (target, options) => {
    if (options.method === 'GET' && /-sync-history-[0-9]+[.]json$/.test(new URL(target).pathname)) {
      throw new DOMException('signal timed out', 'TimeoutError');
    }
    return new Response('', { status: 404 });
  };
  try {
    await assert.rejects(M.create(source, P, C, V).read(), error => {
      assert.match(error.message, /WebDAV读取历史槽超时/);
      assert.match(error.message, /此请求是读取操作，远端文件内容未能读取确认/);
      assert.doesNotMatch(error.message, /远端可能已收到写入/);
      return true;
    });
  } finally { global.fetch = old; }
});

test('回读响应体超时也标明阶段，未确认同步', async () => {
  const { loadBackground } = require('./helpers/background-harness');
  const old = global.fetch, dav = server();
  const url = 'https://example.com/vault.json';
  const source = { name: 'main', type: 'webdav', mainSync: true, url };
  const paths = P.rotationUrls(source), fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://site.example', username: 'alice', password: 'secret' } });
  await new Promise(resolve => setTimeout(resolve, 25));
  fake.store.set('settings', { webdavUrl: url, webdavRotationConsent: url, authType: 'none', createDirs: false });
  let written = false, injected = false;
  global.fetch = async (target, options) => {
    if (paths.slots.includes(target) && options.method === 'PUT') {
      const response = await dav.fetch(target, options); written = true; return response;
    }
    if (written && !injected && paths.slots.includes(target) && options.method === 'GET') {
      injected = true;
      return new Response(new ReadableStream({ start(controller) { controller.error(new DOMException('signal timed out', 'TimeoutError')); } }), { status: 200 });
    }
    return dav.fetch(target, options);
  };
  try {
    const result = await fake.send({ type: 'vault:sync' });
    assert.equal(result.ok, false); assert.match(result.error, /写入后回读新同步文件超时/);
    assert.equal(fake.store.get('vaultCache').dirty, true);
    assert.ok(dav.files.get(paths.slots[0]));
  } finally { global.fetch = old; }
});

test('存在历史槽后不再读取旧文件，旧文件读取卡住不阻塞同步', async () => {
  const old = global.fetch, dav = server();
  const url = 'https://example.com/vault.json';
  const source = { name: 'main', type: 'webdav', mainSync: true, url }, paths = P.rotationUrls(source);
  const text = V.serialize(V.empty());
  dav.seed(paths.base, text);
  dav.seed(paths.slots[0], await C.encodeSyncSlot(text, 1, {}));
  global.fetch = async (target, options) => {
    if (target === paths.base && options.method === 'GET') throw new Error('旧文件读取不应发生');
    return dav.fetch(target, options);
  };
  try {
    const sync = M.create(source, P, C, V);
    const current = await sync.read(); assert.equal(current.exists, true);
    await sync.write(current.text, text, { encrypted: false }, null);
    assert.equal((await sync.read()).vault.entries.length, 0);
    assert.equal(dav.files.get(paths.base).text, text);
  } finally { global.fetch = old; }
});

test('无历史槽时旧文件读取失败不得当成远端不存在', async () => {
  const old = global.fetch, dav = server();
  const url = 'https://example.com/vault.json';
  const source = { name: 'main', type: 'webdav', mainSync: true, url };
  global.fetch = (target, options) => target === url && options.method === 'GET' ? Promise.reject(new Error('旧文件网络错误')) : dav.fetch(target, options);
  try {
    await assert.rejects(M.create(source, P, C, V).read(), /旧文件网络错误/);
    assert.equal(dav.files.size, 0);
  } finally { global.fetch = old; }
});

test('WebDAV 慢响应不再按旧的 15 秒限制提前中止', async () => {
  const oldFetch = global.fetch, originalTimeout = AbortSignal.timeout, dav = server();
  const url = 'https://example.com/vault.json';
  const source = { name: 'main', type: 'webdav', mainSync: true, url };
  const text = V.serialize(V.empty()); dav.seed(url, text);
  const observed = [];
  // Scale the deadlines down to exercise an actual aborted signal without
  // making the regression suite wait 16 seconds on every run.
  AbortSignal.timeout = ms => { observed.push(ms); return originalTimeout.call(AbortSignal, ms === 60000 ? 300 : 10); };
  global.fetch = async (target, options) => {
    if (target === url && options.method === 'GET') {
      await new Promise((resolve, reject) => {
        const timer = setTimeout(resolve, 40);
        options.signal.addEventListener('abort', () => { clearTimeout(timer); reject(options.signal.reason); }, { once: true });
      });
    }
    return dav.fetch(target, options);
  };
  try {
    const result = await M.create(source, P, C, V).read();
    assert.equal(result.legacy, true);
    assert.ok(observed.length >= 4); assert.ok(observed.every(ms => ms === 60000));
  } finally { global.fetch = oldFetch; AbortSignal.timeout = originalTimeout; }
});

test('远端 KDF 元数据与本地密钥状态不一致时保留本地 KDF 并暂停写入', async t => {
  const { loadBackground } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json';
  const C = require('../src/shared/crypto');
  const V = require('../src/shared/vault');
  const kdf = C.createKdf(10000), remoteKdf = C.createKdf(10000);
  const key = await C.deriveKey('master-password', kdf);
  const localVault = V.upsert(V.empty(), { url: 'https://local.example', username: 'alice', password: 'local-secret' }).vault;
  const cipher = await C.encryptText(V.serialize(localVault), key, kdf);
  const slot = JSON.parse(await C.encodeSyncSlot(V.serialize(V.empty()), 1, { encrypted: true, key, kdf }));
  // Simulate metadata drift: the raw session key can still decrypt AES-GCM,
  // but the published KDF would no longer derive that key after a fresh unlock.
  slot.envelope.kdf = remoteKdf;
  dav.seed('/vault-sync-history-1.json', JSON.stringify(slot));
  const record = { encrypted: true, kdf, cipher, dirty: true, rev: 1, lastSyncAt: null, notice: '', remoteKeyConflict: false };
  const store = new Map([
    ['settings', { webdavUrl: url, authType: 'none', createDirs: true, encryptVault: true }],
    ['vaultCache', record],
  ]);
  const session = new Map([['vaultKey', await C.exportKey(key)]]);
  const fake = loadBackground({ store, session });
  const remoteBefore = dav.files.get('/vault-sync-history-1.json').content;

  const failed = await fake.send({ type: 'vault:sync' });
  assert.equal(failed.ok, false);
  assert.equal(failed.code, 'remote-kdf-mismatch');
  assert.match(failed.error, /远端加密参数与本地密钥状态不一致/);
  assert.match(failed.error, /先导出本地备份/);
  assert.equal(dav.files.get('/vault-sync-history-1.json').content, remoteBefore);
  assert.equal(dav.calls.some(call => call.method === 'PUT' && /-sync-history-\d+\.json$/.test(call.path)), false);

  let status = await fake.send({ type: 'vault:list' });
  assert.equal(status.locked, false);
  assert.equal(status.kdfIterations, kdf.iterations);
  assert.equal(status.vault.entries[0].password, 'local-secret');
  const rejected = await fake.send({ type: 'vault:verifyRemote', password: 'master-password' });
  assert.equal(rejected.ok, false);
  assert.equal(rejected.code, 'remote-verify');
  status = await fake.send({ type: 'vault:list' });
  assert.equal(status.locked, false, '遠端驗證失敗也保留本地解鎖狀態');
  assert.equal(status.kdfIterations, kdf.iterations);
  assert.equal(status.vault.entries[0].password, 'local-secret');
  assert.equal(dav.files.get('/vault-sync-history-1.json').content, remoteBefore);
});

test('远端已清空时验证入口提示从本地重建，不假称密码错误或改动远端', async t => {
  const { loadBackground } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer({ ignoreIfNoneMatch: true, return201OnOverwrite: true }); t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json';
  const kdf = C.createKdf(10000), key = await C.deriveKey('master-password', kdf);
  const localVault = V.upsert(V.empty(), {
    url: 'https://local.example', username: 'local-user', password: 'local-secret',
  }).vault;
  const cipher = await C.encryptText(V.serialize(localVault), key, kdf);
  const store = new Map([
    ['settings', { webdavUrl: url, webdavRotationConsent: url, authType: 'none', createDirs: true, encryptVault: true }],
    ['vaultCache', { encrypted: true, kdf, cipher, dirty: true, rev: 1, lastSyncAt: null, notice: '', remoteKeyConflict: true }],
  ]);
  const session = new Map([['vaultKey', await C.exportKey(key)]]);
  const fake = loadBackground({ store, session });

  const result = await fake.send({ type: 'vault:verifyRemote', password: 'master-password' });
  assert.equal(result.ok, false);
  assert.equal(result.code, 'remote-verify');
  assert.match(result.error, /远端同步文件不存在，无法验证主密码/);
  assert.match(result.error, /立即同步（以本地为准）/);
  assert.match(result.error, /本地仍保持解锁/);
  assert.equal(dav.files.size, 0, '验证远端不会向空远端写入任何文件');
  assert.equal(dav.calls.some(call => call.method === 'PUT'), false);
  const status = await fake.send({ type: 'vault:list' });
  assert.equal(status.locked, false);
  assert.equal(status.remoteKeyConflict, true);
  assert.equal(status.vault.entries[0].password, 'local-secret');

  const pushed = await fake.send({ type: 'vault:push' });
  assert.equal(pushed.ok, true, pushed.error);
  const source = { name: 'main', type: 'webdav', mainSync: true, url };
  const latest = await M.create(source, P, C, V).read(key);
  assert.deepEqual(latest.vault.entries.map(entry => entry.username), ['local-user']);
  const recoveredStatus = await fake.send({ type: 'vault:list' });
  assert.equal(recoveredStatus.remoteKeyConflict, false, '本地重建成功后清除远端冲突状态');
  assert.doesNotMatch(recoveredStatus.notice, /没有跨设备写入锁/);
});

test('远端使用同一主密码重新派生密钥时，可在本地保持解锁下验证并恢复同步', async t => {
  const { loadBackground, waitFor } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json';
  const fake = loadBackground(); fake.store.set('settings', { webdavUrl: url, webdavRotationConsent: url, authType: 'none', createDirs: true });
  assert.equal((await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://site.example', username: 'alice', password: 'secret' } })).ok, true);
  assert.equal((await fake.send({ type: 'vault:sync' })).ok, true);
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'same-password' })).ok, true);
  const session = await fake.send({ type: 'configBackup:session' }); assert.equal(session.ok, true, session.error);
  await fake.send({ type: 'vault:sync' });
  const plain = (await fake.send({ type: 'vault:export' })).text;
  const kdf = C.createKdf(10000), key = await C.deriveKey('same-password', kdf);
  const slots = [...dav.files.entries()].filter(([p]) => /-sync-history-\d+\.json$/.test(p));
  const seq = Math.max(...slots.map(([, v]) => JSON.parse(v.content).sequence));
  const available = [1,2,3].map(i => '/vault-sync-history-' + i + '.json').find(p => !dav.files.has(p));
  assert.ok(available);
  const remoteText = await C.encodeSyncSlot(plain, seq + 1, { encrypted: true, key, kdf }, [], new Date(Date.now() + 5000).toISOString());
  dav.seed(available, remoteText);
  const before = [...dav.files.entries()].map(([p,v]) => [p,v.content]);
  const failure = await fake.send({ type: 'vault:sync' });
  assert.equal(failure.ok, false); assert.equal(failure.code, 'bad-key');
  assert.match(failure.error, /本地仍保持解锁/);
  let list = await fake.send({ type: 'vault:list' });
  assert.equal(list.locked, false); assert.equal(list.vault.entries[0].username, 'alice');
  assert.deepEqual([...dav.files.entries()].map(([p,v]) => [p,v.content]), before);
  const rejected = await fake.send({ type: 'vault:verifyRemote', password: 'not-the-master-password' });
  assert.equal(rejected.ok, false);
  assert.equal(rejected.code, 'remote-verify');
  list = await fake.send({ type: 'vault:list' });
  assert.equal(list.locked, false, '驗證失敗也不能鎖定本機');
  assert.equal(list.remoteKeyConflict, true);
  assert.deepEqual([...dav.files.entries()].map(([p,v]) => [p,v.content]), before);

  const verified = await fake.send({ type: 'vault:verifyRemote', password: 'same-password' });
  assert.equal(verified.ok, true, verified.error);
  assert.equal(verified.remoteVerificationRequired, true);
  assert.equal(verified.remoteVerified, true);
  list = await fake.send({ type: 'vault:list' });
  assert.equal(list.locked, false, '驗證遠端期間沒有鎖定本機');
  assert.equal(list.remoteKeyConflict, false);
  await waitFor(async () => (await fake.send({ type: 'vault:sync' })).ok, { timeout: 6000 });
  list = await fake.send({ type: 'vault:list' });
  assert.equal(list.locked, false); assert.equal(list.vault.entries[0].username, 'alice');
  assert.deepEqual([...dav.files.entries()].map(([p,v]) => [p,v.content]), before,
    '验证并合并相同内容不应改写任何远端历史槽');
  const next = await fake.send({ type: 'configBackup:session' }); assert.equal(next.ok, true, next.error); assert.equal(next.key, session.key);
});

test('本地缓存 KDF 落后时，解锁阶段用同一主密码验证远端新 KDF 并直接恢复同步', async t => {
  const { loadBackground } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json';
  const password = 'same-master-password';
  const localKdf = C.createKdf(10000), remoteKdf = C.createKdf(10000);
  const localKey = await C.deriveKey(password, localKdf);
  const remoteKey = await C.deriveKey(password, remoteKdf);
  assert.equal(C.sameKdf(localKdf, remoteKdf), false);

  const localVault = V.upsert(V.empty(), {
    url: 'https://local.example', username: 'alice', password: 'local-secret',
  }).vault;
  const localCipher = await C.encryptText(V.serialize(localVault), localKey, localKdf);
  const remoteSlot = await C.encodeSyncSlot(
    V.serialize(localVault), 1, { encrypted: true, key: remoteKey, kdf: remoteKdf }, [],
  );
  dav.seed('/vault-sync-history-1.json', remoteSlot);
  const remoteBefore = dav.files.get('/vault-sync-history-1.json').content;

  const fake = loadBackground({ store: new Map([
    ['settings', { webdavUrl: url, authType: 'none', createDirs: true, encryptVault: true }],
    ['vaultCache', {
      encrypted: true, kdf: localKdf, cipher: localCipher, dirty: false, rev: 1,
      lastSyncAt: null, notice: '', remoteKeyConflict: false,
    }],
  ]) });
  const unlocked = await fake.send({ type: 'vault:unlock', password });
  assert.equal(unlocked.ok, true, unlocked.error);
  const synced = await fake.send({ type: 'vault:sync' });
  assert.equal(synced.ok, true, synced.error);
  assert.equal(C.sameKdf(fake.store.get('vaultCache').cipher.kdf, remoteKdf), true,
    '解锁时已将本机缓存迁移到远端信封所用的 KDF 代际');
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].username, 'alice');
  assert.equal(dav.files.get('/vault-sync-history-1.json').content, remoteBefore,
    '原有远端历史槽必须保留');
  const latest = dav.latestSlot('/vault.json');
  assert.ok(latest);
  const decoded = await C.decodeSyncSlot(latest.content, remoteKey);
  assert.equal(V.parseStrict(decoded.vault).entries[0].username, 'alice');
});

test('本地密码正确但远端 KDF 属于另一主密码时，首次解锁保留本机并暂停写入', async t => {
  const { loadBackground } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json';
  const localPassword = 'local-master-password', remotePassword = 'remote-master-password';
  const localKdf = C.createKdf(10000), remoteKdf = C.createKdf(10000);
  const localKey = await C.deriveKey(localPassword, localKdf);
  const remoteKey = await C.deriveKey(remotePassword, remoteKdf);
  const localVault = V.upsert(V.empty(), {
    url: 'https://local.example', username: 'local', password: 'keep-local',
  }).vault;
  const remoteVault = V.upsert(V.empty(), {
    url: 'https://remote.example', username: 'remote', password: 'keep-remote',
  }).vault;
  const cipher = await C.encryptText(V.serialize(localVault), localKey, localKdf);
  const slot = await C.encodeSyncSlot(
    V.serialize(remoteVault), 1, { encrypted: true, key: remoteKey, kdf: remoteKdf }, [],
  );
  dav.seed('/vault-sync-history-1.json', slot);
  const remoteBefore = dav.files.get('/vault-sync-history-1.json').content;
  const fake = loadBackground({ store: new Map([
    ['settings', { webdavUrl: url, authType: 'none', createDirs: true, encryptVault: true }],
    ['vaultCache', {
      encrypted: true, kdf: localKdf, cipher, dirty: true, rev: 1,
      lastSyncAt: null, notice: '', remoteKeyConflict: false,
    }],
  ]) });

  const unlocked = await fake.send({ type: 'vault:unlock', password: localPassword });
  assert.equal(unlocked.ok, true, unlocked.error);
  const list = await fake.send({ type: 'vault:list' });
  assert.equal(list.locked, false);
  assert.equal(list.vault.entries[0].password, 'keep-local');
  assert.match(list.notice, /本地已解锁，但远端密码库无法验证/);
  assert.equal(fake.store.get('vaultCache').remoteKeyConflict, true);
  assert.equal(dav.files.get('/vault-sync-history-1.json').content, remoteBefore);
  assert.equal(dav.calls.some(call => call.method === 'PUT'), false,
    '无法用已输入的密码验证新 KDF 时不得同步覆盖远端');
});

test('远端不同密码时在位验证不锁本地、不覆盖文件也不假报成功', async t => {
  const { loadBackground } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json';
  const fake = loadBackground(); fake.store.set('settings', { webdavUrl: url, webdavRotationConsent: url, authType: 'none', createDirs: true });
  assert.equal((await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://site.example', username: 'alice', password: 'secret' } })).ok, true);
  assert.equal((await fake.send({ type: 'vault:sync' })).ok, true);
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'old-password' })).ok, true);
  const plain = (await fake.send({ type: 'vault:export' })).text;
  const kdf = C.createKdf(10000), key = await C.deriveKey('new-password', kdf);
  const slots = [...dav.files.entries()].filter(([p]) => /-sync-history-\d+\.json$/.test(p));
  const seq = Math.max(...slots.map(([, v]) => JSON.parse(v.content).sequence));
  const available = [1,2,3].map(i => '/vault-sync-history-' + i + '.json').find(p => !dav.files.has(p));
  assert.ok(available);
  const remoteText = await C.encodeSyncSlot(plain, seq + 1, { encrypted: true, key, kdf }, [], new Date(Date.now() + 5000).toISOString()); dav.seed(available, remoteText);
  const conflict = await fake.send({ type: 'vault:sync' }); assert.equal(conflict.code, 'bad-key');
  const rejected = await fake.send({ type: 'vault:verifyRemote', password: 'old-password' });
  assert.equal(rejected.ok, false);
  assert.equal(rejected.code, 'remote-verify');
  const local = await fake.send({ type: 'vault:list' });
  assert.equal(local.locked, false); assert.match(local.notice, /本地已解锁，但远端密码库无法验证/);
  assert.equal(local.vault.entries[0].username, 'alice');
  assert.equal(dav.files.get(available).content, remoteText);
});

test('远端改密且本地有未同步内容时保留本地密文，仍可用旧密码离线解锁导出', async t => {
  const { loadBackground } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json', settings = { webdavUrl: url, webdavRotationConsent: url, authType: 'none', createDirs: true };
  const original = loadBackground(); original.store.set('settings', settings);
  assert.equal((await original.send({ type: 'vault:saveEntry', entry: { url: 'https://site.example', username: 'alice', password: 'secret' } })).ok, true);
  assert.equal((await original.send({ type: 'vault:sync' })).ok, true);
  assert.equal((await original.send({ type: 'vault:enableEncryption', password: 'old-password' })).ok, true);
  const plain = (await original.send({ type: 'vault:export' })).text;
  const kdf = C.createKdf(10000), key = await C.deriveKey('new-password', kdf);
  const slots = [...dav.files.entries()].filter(([p]) => /-sync-history-\d+\.json$/.test(p));
  const seq = Math.max(...slots.map(([, v]) => JSON.parse(v.content).sequence));
  const path = [1,2,3].map(i => '/vault-sync-history-' + i + '.json').find(p => !dav.files.has(p));
  dav.seed(path, await C.encodeSyncSlot(plain, seq + 1, { encrypted: true, key, kdf }, [], new Date(Date.now() + 5000).toISOString()));
  await original.send({ type: 'vault:lock' });
  const record = original.store.get('vaultCache'); record.dirty = true; record.remoteKeyConflict = true;
  original.store.set('vaultCache', record);
  const fresh = loadBackground({ store: original.store });
  const before = JSON.stringify(fresh.store.get('vaultCache').cipher);
  const rejected = await fresh.send({ type: 'vault:unlock', password: 'new-password' });
  assert.equal(rejected.code, 'local-unsynced');
  assert.equal(JSON.stringify(fresh.store.get('vaultCache').cipher), before);
  const offline = await fresh.send({ type: 'vault:unlock', password: 'old-password' }); assert.equal(offline.ok, true, offline.error);
  const exported = await fresh.send({ type: 'vault:export' }); assert.equal(exported.ok, true); assert.match(exported.text, /alice/);
  assert.equal(fresh.store.get('vaultCache').dirty, true);
});

test('主同步追加创建新历史文件，不覆盖原有有效版本', async () => {
  const old = global.fetch, dav = server();
  const source = { name: 'main', type: 'webdav', mainSync: true, url: 'https://example.com/vault.json' };
  const paths = P.rotationUrls(source), sync = M.create(source, P, C, V);
  const plain = V.serialize(V.empty());
  for (let i = 0; i < 3; i++) dav.seed(paths.slots[i], await C.encodeSyncSlot(plain, i + 1, { encrypted: false }));
  global.fetch = async (url, options) => {
    const response = await dav.fetch(url, options);
    if (options.method === 'GET' && url === paths.slots[0]) {
      const headers = new Headers(response.headers); headers.set('etag', 'W/"weak"');
      return new Response(await response.text(), { status: response.status, headers });
    }
    return response;
  };
  try {
    const before = await sync.read();
    await sync.write(before.text, plain, { encrypted: false }, null);
    assert.equal((await C.decodeSyncSlot(dav.files.get(paths.slots[0]).text)).sequence, 1);
    assert.equal((await C.decodeSyncSlot(dav.files.get(paths.slots[1]).text)).sequence, 2);
    assert.equal((await C.decodeSyncSlot(dav.files.get(paths.slots[2]).text)).sequence, 3);
    assert.equal((await C.decodeSyncSlot(dav.files.get(paths.slots[3]).text)).sequence, 4);
  } finally { global.fetch = old; }
});

test('空密码库正文不作为有效版本，后续同步追加新文件并保留原槽', async () => {
  const old = global.fetch, dav = server(); global.fetch = dav.fetch;
  const source = { name: 'main', type: 'webdav', mainSync: true, url: 'https://example.com/vault.json' };
  const paths = P.rotationUrls(source), sync = M.create(source, P, C, V);
  const valid = V.serialize(V.put(V.empty(), { url: 'https://example.com', username: 'a', password: 'safe' }).vault);
  dav.seed(paths.slots[0], await C.encodeSyncSlot(valid, 1, { encrypted: false }));
  dav.seed(paths.slots[1], await C.encodeSyncSlot('', 2, { encrypted: false }));
  try {
    const result = await sync.read();
    assert.equal(result.vault.entries[0].password, 'safe');
    assert.equal(result.fallback, true);
    const emptySlotBefore = dav.files.get(paths.slots[1]).text;
    await sync.write(result.text, valid, { encrypted: false }, null);
    assert.equal(dav.files.get(paths.slots[1]).text, emptySlotBefore, '无效历史内容不被覆盖');
    assert.equal((await C.decodeSyncSlot(dav.files.get(paths.slots[2]).text)).sequence, 3);
    assert.equal((await sync.read()).vault.entries[0].password, 'safe');
  } finally { global.fetch = old; }
});

function objectServer() {
  const files = new Map(), calls = []; let version = 0, loseWrite = false, ignoreCreate = false;
  return {files, calls, loseNextWrite() { loseWrite = true; }, ignoreConditions(value) { ignoreCreate = value; },
    seed(url, text, options) {
      const modifiedAt = options && Number.isFinite(options.modifiedAt) ? options.modifiedAt : Date.now();
      files.set(url, {text, etag: '"' + (++version) + '"', modifiedAt});
    },
    async fetch(url, options) {
      calls.push({url, method: options.method, headers: { ...(options.headers || {}) }, body: options.body});
      const file = files.get(url), h = options.headers || {};
      if (options.method === 'GET') return file ? new Response(file.text, {headers: {etag: file.etag, 'last-modified': new Date(file.modifiedAt || Date.now()).toUTCString()}}) : new Response('', {status: 404});
      if (options.method === 'PUT') {
        if (!ignoreCreate && ((h['if-none-match'] === '*' && file) || (h['if-match'] && (!file || file.etag !== h['if-match'])))) return new Response('', {status: 412});
        files.set(url, {text: options.body, etag: '"' + (++version) + '"', modifiedAt: Date.now()});
        if (loseWrite && /pwdmg-history-\d/.test(url)) { loseWrite = false; throw Error('response lost'); }
        return new Response('', {status: 200});
      }
      if (options.method === 'DELETE') {
        if (h['if-match'] && (!file || file.etag !== h['if-match'])) return new Response('', {status: 412});
        files.delete(url); return new Response(null, {status: 204});
      }
      throw Error('unexpected method');
    }};
}
function objectSource(type) { return {name: 'object', type, mainSync: true, sharedSync: true, bucket: 'test-bucket', region: type === 'r2' ? 'auto' : 'us-east-1', accountId: 'a'.repeat(32), accessKeyId: 'access', secretAccessKey: 'secret', prefix: 'test'}; }
function manualIntervals() {
  const originalSetInterval = global.setInterval, originalClearInterval = global.clearInterval, timers = [];
  global.setInterval = (callback, delay) => { const timer = { callback, delay, cleared: false }; timers.push(timer); return timer; };
  global.clearInterval = timer => { if (timer) timer.cleared = true; };
  return { timers, restore() { global.setInterval = originalSetInterval; global.clearInterval = originalClearInterval; } };
}
function fastLockMonitorTimers() {
  const originalSetTimeout = global.setTimeout;
  global.setTimeout = (callback, delay, ...args) => originalSetTimeout(callback, delay === 10_000 ? 0 : delay, ...args);
  return () => { global.setTimeout = originalSetTimeout; };
}
function advancingLockMonitorTimers() {
  const originalSetTimeout = global.setTimeout, originalNow = Date.now;
  let clock = originalNow();
  Date.now = () => clock;
  global.setTimeout = (callback, delay, ...args) => {
    if (delay === 10_000) clock += delay;
    return originalSetTimeout(callback, 0, ...args);
  };
  return { now: () => clock, restore() { global.setTimeout = originalSetTimeout; Date.now = originalNow; } };
}

test('S3/R2 同步追加历史、保留旧对象、损坏回退与写入不明后重读', async () => {
  for (const type of ['s3', 'r2']) {
    const original = global.fetch, object = objectServer(); global.fetch = object.fetch;
    try {
      const source = objectSource(type), sync = M.create(source, P, C, V);
      const host = type === 's3' ? 'https://test-bucket.s3.us-east-1.amazonaws.com/test/' : 'https://' + 'a'.repeat(32) + '.r2.cloudflarestorage.com/test-bucket/test/';
      const legacy = host + 'pwdmg.json', initial = V.serialize(V.upsert(V.empty(), {url: 'https://site.example', username: 'a', password: 'one'}).vault);
      object.seed(legacy, initial);
      let read = await sync.read(null); assert.equal(read.legacy, true);
      for (let i = 0; i < 5; i++) {
        await sync.write(read.etag, initial, {encrypted: false}, null);
        read = await sync.read(null);
      }
      assert.equal(object.files.get(legacy).text, initial);
      assert.equal(read.vault.entries[0].password, 'one');
      const newest = [...object.files.entries()].find(([, file]) => file.text === read.text)[0];
      object.seed(newest, 'damaged');
      const fallback = await sync.read(null); assert.equal(fallback.fallback, true); assert.equal(fallback.vault.entries[0].password, 'one');
      object.loseNextWrite();
      await assert.rejects(sync.write(fallback.etag, initial, {encrypted: false}, null), /response lost/);
      const after = await sync.read(null); assert.equal(after.vault.entries[0].password, 'one');
      assert.equal(object.files.get(newest).text, 'damaged');
      assert.ok(![...object.files.keys()].some(url => url.includes('.lock') || url.includes('.probe-')));
    } finally { global.fetch = original; }
  }
});

test('对象同步条件操作不可靠时拒绝写入且保留所有历史', async () => {
  const original = global.fetch, object = objectServer(); global.fetch = object.fetch; object.ignoreConditions(true);
  try {
    const sync = M.create(objectSource('s3'), P, C, V);
    await assert.rejects(sync.write(null, V.serialize(V.empty()), {encrypted: false}, null), error => error.code === 'unsupported-condition');
    assert.equal([...object.files.keys()].filter(url => /pwdmg-history-\d+\.json/.test(url)).length, 0);
    assert.ok(![...object.files.keys()].some(url => /\.lock$|\.probe-/.test(url)));
  } finally { global.fetch = original; }
});

test('对象同步改密后保留未退役历史，并可安全复用认证的旧密钥槽', async () => {
  const original = global.fetch, object = objectServer(); global.fetch = object.fetch;
  try {
    const sync = M.create(objectSource('s3'), P, C, V);
    const kdf1 = C.createKdf(10000), kdf2 = C.createKdf(10000);
    const key1 = await C.deriveKey('password-one', kdf1), key2 = await C.deriveKey('password-two', kdf2);
    const text = V.serialize(V.upsert(V.empty(), {url: 'https://example.com', username: 'a', password: 'pw'}).vault);
    let remote = await sync.read(key1);
    for (let i = 0; i < 3; i++) { await sync.write(remote.etag, text, {encrypted: true, key: key1, kdf: kdf1}, key1); remote = await sync.read(key1); }
    await sync.write(remote.etag, text, {encrypted: true, key: key2, kdf: kdf2}, key1);
    remote = await sync.read(key2); assert.equal(remote.vault.entries[0].password, 'pw');
    await sync.write(remote.etag, text, {encrypted: true, key: key2, kdf: kdf2}, key2);
    assert.equal((await sync.read(key2)).vault.entries[0].password, 'pw');
    await assert.rejects(sync.read(key1), error => error.code === 'bad-key');
  } finally { global.fetch = original; }
});

test('对象同步真实条件冲突不转为无条件写入', async () => {
  const original = global.fetch, object = objectServer(); let inject = false, slotPuts = 0;
  global.fetch = async (url, options) => {
    if (inject && options.method === 'PUT' && /pwdmg-history-\d/.test(url)) { slotPuts++; return new Response('', {status: 412}); }
    return object.fetch(url, options);
  };
  try {
    const sync = M.create(objectSource('s3'), P, C, V), text = V.serialize(V.empty());
    await sync.write(null, text, {encrypted: false}, null);
    const remote = await sync.read(null); inject = true;
    await assert.rejects(sync.write(remote.etag, text, {encrypted: false}, null), error => error.code === 'conflict');
    assert.equal(slotPuts, 1);
  } finally { global.fetch = original; }
});

test('对象同步锁每 10 秒更新心跳，过期时间固定为首次心跳后 5 分钟', async () => {
  const originalFetch = global.fetch, originalNow = Date.now, intervals = manualIntervals();
  const object = objectServer();
  let clock = Date.now(), triggered = false;
  Date.now = () => clock;
  const lockPuts = [];
  global.fetch = async (url, options) => {
    const textUrl = String(url);
    if (textUrl.endsWith('/pwdmg-sync-history.lock') && options.method === 'PUT') {
      lockPuts.push({ body: JSON.parse(options.body), headers: { ...options.headers } });
    }
    const response = await object.fetch(url, options);
    if (!triggered && options.method === 'GET' && /pwdmg-history-1\.json/.test(textUrl)) {
      triggered = true;
      const timer = intervals.timers[0];
      assert.ok(timer, '同步获取锁后启动心跳计时器');
      assert.equal(timer.delay, 10_000);
      clock += 10_000;
      await timer.callback();
    }
    return response;
  };
  try {
    const sync = M.create(objectSource('s3'), P, C, V);
    await sync.write(null, V.serialize(V.empty()), {encrypted: false}, null);
    assert.equal(triggered, true);
    const initial = lockPuts.find(call => call.headers['if-none-match'] === '*').body;
    const renewal = lockPuts.find(call => call.body.heartbeatAt > initial.heartbeatAt);
    assert.ok(renewal, '执行心跳 PUT');
    assert.equal(renewal.body.heartbeatAt, initial.heartbeatAt + 10_000);
    assert.equal(initial.expiresAt - initial.heartbeatAt, 5 * 60 * 1000);
    assert.equal(renewal.body.expiresAt, initial.expiresAt, '心跳续期不延长首次心跳的固定过期时间');
    assert.ok(renewal.headers['if-match'], '心跳更新仅续期本设备持有的锁');
    assert.equal(intervals.timers[0].cleared, true, '同步结束后停止心跳');
  } finally {
    intervals.restore(); global.fetch = originalFetch; Date.now = originalNow;
  }
});

test('对象新设备连续 5 次未见心跳变化后回收未知锁，并回收历史格式锁', async () => {
  const original = global.fetch, object = objectServer(), restoreFast = fastLockMonitorTimers(); global.fetch = object.fetch;
  try {
    const sync = M.create(objectSource('s3'), P, C, V), text = V.serialize(V.empty());
    const lock = 'https://test-bucket.s3.us-east-1.amazonaws.com/test/pwdmg-sync-history.lock';
    const now = Date.now();
    object.seed(lock, JSON.stringify({format: 'future-lock-v9', token: 'active', heartbeatAt: now, expiresAt: now + 5 * 60 * 1000}));
    const result = await sync.write(null, text, {encrypted: false}, null);
    assert.equal(result.unsafe, undefined);
    assert.equal(object.files.has(lock), false, '心跳连续 5 次未变化后锁被删除');
    const forcedDeleteIndex = object.calls.findIndex(call => call.url === lock && call.method === 'DELETE');
    assert.notEqual(forcedDeleteIndex, -1);
    const checksBeforeDelete = object.calls.slice(0, forcedDeleteIndex).filter(call => call.url === lock && call.method === 'GET').length;
    assert.equal(checksBeforeDelete, 6, '初次读取后连续检查 5 次才回收');
    assert.equal(object.calls[forcedDeleteIndex].headers['if-match'], undefined, '到期回收不依赖 ETag 条件');

    object.seed(lock, 'unknown-lock-format', {modifiedAt: Date.now() - 5 * 60 * 1000 - 2000});
    let current = await sync.read(null);
    await sync.write(current.etag, text, {encrypted: false}, null);
    assert.equal(object.files.has(lock), false, '无格式信息且超过绝对期限的锁也会回收');

    object.seed(lock, JSON.stringify({format: 'pwdmg-object-lock-v1', token: 'legacy', expiresAt: Date.now() + 25 * 60 * 1000}));
    current = await sync.read(null);
    await sync.write(current.etag, text, {encrypted: false}, null);
    assert.equal(object.files.has(lock), false, '旧版 30 分钟租约按首次创建后 5 分钟过期');
  } finally { restoreFast(); global.fetch = original; }
});

test('对象锁监控在心跳变化时重置连续未变化计数', async () => {
  const original = global.fetch, object = objectServer(), restoreFast = fastLockMonitorTimers();
  const lock = 'https://test-bucket.s3.us-east-1.amazonaws.com/test/pwdmg-sync-history.lock';
  const now = Date.now(); let lockGets = 0; const observedEtags = [];
  object.seed(lock, JSON.stringify({format: 'future-lock-v9', token: 'reset-counter', createdAt: now, heartbeatAt: now, expiresAt: now + 5 * 60 * 1000}));
  global.fetch = async (url, options) => {
    if (url === lock && options.method === 'GET') {
      const current = object.files.get(lock);
      if (current && JSON.parse(current.text).token === 'reset-counter') {
        lockGets++;
        observedEtags.push(current.etag);
        if (lockGets === 4) {
          const lease = JSON.parse(current.text);
          object.seed(lock, JSON.stringify({ ...lease, heartbeatAt: lease.heartbeatAt + 10_000 }));
        } else if (lockGets > 4) {
          object.seed(lock, current.text); // change ETag without changing heartbeat
        }
      }
    }
    return object.fetch(url, options);
  };
  try {
    const sync = M.create(objectSource('s3'), P, C, V);
    await sync.write(null, V.serialize(V.empty()), {encrypted: false}, null);
    const forcedDeleteIndex = object.calls.findIndex(call => call.url === lock && call.method === 'DELETE');
    assert.notEqual(forcedDeleteIndex, -1);
    const checksBeforeDelete = object.calls.slice(0, forcedDeleteIndex).filter(call => call.url === lock && call.method === 'GET').length;
    assert.equal(checksBeforeDelete, 9, '心跳变化将前两次未变化观察清零，之后再累计 5 次');
    assert.equal(new Set(observedEtags.slice(4)).size, 5, '心跳不变时 ETag 连续变化也不阻止回收');
    assert.equal(object.calls[forcedDeleteIndex].headers['if-match'], undefined, '回收不依赖锁格式或 ETag');
    assert.equal(object.files.has(lock), false);
  } finally { restoreFast(); global.fetch = original; }
});

test('对象锁心跳持续变化时仍在首次心跳后 5 分钟按固定期限无条件回收', async () => {
  const original = global.fetch, object = objectServer(), timers = advancingLockMonitorTimers();
  const lock = 'https://test-bucket.s3.us-east-1.amazonaws.com/test/pwdmg-sync-history.lock';
  const firstHeartbeat = Date.now(), expiresAt = firstHeartbeat + 5 * 60 * 1000;
  let lockGets = 0; const observedExpiries = [];
  object.seed(lock, JSON.stringify({format: 'future-lock-v9', token: 'moving-heartbeat', createdAt: firstHeartbeat, heartbeatAt: firstHeartbeat, expiresAt}));
  global.fetch = async (url, options) => {
    if (url === lock && options.method === 'GET') {
      const current = object.files.get(lock);
      if (current && JSON.parse(current.text).token === 'moving-heartbeat') {
        const lease = JSON.parse(current.text);
        lockGets++;
        observedExpiries.push(lease.expiresAt);
        object.seed(lock, JSON.stringify({ ...lease, heartbeatAt: lease.heartbeatAt + 10_000 }));
      }
    }
    return object.fetch(url, options);
  };
  try {
    const sync = M.create(objectSource('s3'), P, C, V);
    await sync.write(null, V.serialize(V.empty()), {encrypted: false}, null);
    assert.equal(timers.now(), expiresAt, '监控走到首次心跳后的固定截止时间');
    assert.ok(lockGets >= 30, '监控期间锁持续更新心跳');
    assert.deepEqual([...new Set(observedExpiries)], [expiresAt], '继续心跳不会延长 expiresAt');
    const forcedDeleteIndex = object.calls.findIndex(call => call.url === lock && call.method === 'DELETE');
    assert.notEqual(forcedDeleteIndex, -1);
    const checksBeforeDelete = object.calls.slice(0, forcedDeleteIndex).filter(call => call.url === lock && call.method === 'GET').length;
    assert.equal(checksBeforeDelete, 31, '固定期限在 30 个 10 秒间隔后到达');
    assert.equal(object.calls[forcedDeleteIndex].headers['if-match'], undefined, '截止期限回收不使用 ETag 条件');
  } finally { timers.restore(); global.fetch = original; }
});

test('WebDAV同步锁每 10 秒更新心跳，过期时间固定为首次心跳后 5 分钟', async t => {
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const source = { name: 'main', type: 'webdav', mainSync: true, url: dav.baseUrl + '/vault.json' };
  const paths = P.rotationUrls(source), lockPath = new URL(paths.lock).pathname;
  const originalFetch = global.fetch, originalNow = Date.now, intervals = manualIntervals();
  let clock = Date.now(), triggered = false;
  Date.now = () => clock;
  const lockPuts = [];
  global.fetch = async (input, options) => {
    const url = new URL(String(input));
    if (url.pathname === lockPath && options.method === 'PUT') {
      lockPuts.push({ body: JSON.parse(options.body), headers: { ...options.headers } });
    }
    const response = await originalFetch(input, options);
    if (!triggered && options.method === 'GET' && url.pathname === new URL(paths.slots[0]).pathname) {
      triggered = true;
      const timer = intervals.timers[0];
      assert.ok(timer, '同步获取锁后启动心跳计时器');
      assert.equal(timer.delay, 10_000);
      clock += 10_000;
      await timer.callback();
    }
    return response;
  };
  try {
    const sync = M.create(source, P, C, V);
    await sync.write(null, V.serialize(V.empty()), {encrypted:false}, null);
    assert.equal(triggered, true);
    const initial = lockPuts.find(call => call.headers['If-None-Match'] === '*').body;
    const renewal = lockPuts.find(call => call.body.heartbeatAt > initial.heartbeatAt);
    assert.ok(renewal, '执行心跳 PUT');
    assert.equal(renewal.body.heartbeatAt, initial.heartbeatAt + 10_000);
    assert.equal(initial.expiresAt - initial.heartbeatAt, 5 * 60 * 1000);
    assert.equal(renewal.body.expiresAt, initial.expiresAt, '心跳续期不延长首次心跳的固定过期时间');
    assert.ok(renewal.headers['If-Match'], '续期使用当前锁的 ETag');
    assert.equal(intervals.timers[0].cleared, true, '同步结束后停止心跳');
  } finally {
    intervals.restore(); global.fetch = originalFetch; Date.now = originalNow;
  }
});

test('WebDAV新设备连续 5 次未见心跳变化后无条件回收未知锁', async t => {
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const restoreFast = fastLockMonitorTimers();
  const source = { name: 'main', type: 'webdav', mainSync: true, url: dav.baseUrl + '/vault.json' };
  const paths = P.rotationUrls(source), lockPath = new URL(paths.lock).pathname;
  const sync = M.create(source, P, C, V), text = V.serialize(V.empty());
  const now = Date.now();
  dav.seed(lockPath, JSON.stringify({format: 'unrecognized-v8', token: 'active', createdAt: now, heartbeatAt: now, expiresAt: now + 5 * 60 * 1000}));
  try {
    const result = await sync.write(null, text, {encrypted: false}, null);
    assert.equal(result.unsafe, undefined);
    assert.equal(dav.files.has(lockPath), false, '新设备接管后释放自己的锁');
    const deleteIndex = dav.calls.findIndex(call => call.method === 'DELETE' && call.path === lockPath);
    assert.notEqual(deleteIndex, -1);
    const checksBeforeDelete = dav.calls.slice(0, deleteIndex).filter(call => call.method === 'GET' && call.path === lockPath).length;
    assert.equal(checksBeforeDelete, 6, '初次读取后连续观察 5 次未变化才回收');
    assert.equal(dav.calls[deleteIndex].ifMatch, null, '回收不依赖锁格式、ETag 或版本');
  } finally { restoreFast(); }
});

test('对象同步条件探测失败时不接管现有锁，也不写历史', async () => {
  const original = global.fetch, object = objectServer();
  global.fetch = object.fetch; object.ignoreConditions(true);
  const lock = 'https://test-bucket.s3.us-east-1.amazonaws.com/test/pwdmg-sync-history.lock';
  object.seed(lock, 'other');
  try {
    const sync = M.create(objectSource('s3'), P, C, V);
    await assert.rejects(sync.write(null, V.serialize(V.empty()), {encrypted: false}, null), error => error.code === 'unsupported-condition');
    assert.equal(object.files.get(lock).text, 'other', '无法安全写入时不删除锁或抢占同步');
    assert.equal(object.calls.some(call => call.url === lock && call.method === 'DELETE'), false);
    assert.equal([...object.files.keys()].some(url => /pwdmg-history-\d+\.json/.test(url)), false);
  } finally { global.fetch = original; }
});

test('对象同步锁写入响应丢失时只清理自己的锁，不写历史', async () => {
  const original = global.fetch, object = objectServer(); let once = true;
  global.fetch = async (url, options) => {
    if (once && options.method === 'PUT' && url.endsWith('pwdmg-sync-history.lock')) {
      once = false; await object.fetch(url, options); throw Error('lock response lost');
    }
    return object.fetch(url, options);
  };
  try {
    const sync = M.create(objectSource('s3'), P, C, V);
    await assert.rejects(sync.write(null, V.serialize(V.empty()), {encrypted: false}, null), /lock response lost/);
    assert.ok(![...object.files.keys()].some(url => /\.lock$|pwdmg-history-\d/.test(url)));
  } finally { global.fetch = original; }
});

test('对象同步探测遇到权限、限流或网络错误不降级覆盖', async () => {
  const original = global.fetch;
  try {
    for (const status of [403, 429, 500]) {
      let slotPuts = 0;
      global.fetch = async (url, options) => {
        if (options.method === 'PUT' && /pwdmg-history-\d/.test(url)) slotPuts++;
        return new Response('', {status});
      };
      const sync = M.create(objectSource('s3'), P, C, V);
      await assert.rejects(sync.write(null, V.serialize(V.empty()), {encrypted: false}, null), new RegExp('HTTP ' + status));
      assert.equal(slotPuts, 0);
    }
  } finally { global.fetch = original; }
});

test('对象同步探测缺少强 ETag 时拒绝写入并清理临时探测', async () => {
  const original = global.fetch, object = objectServer();
  global.fetch = async (url, options) => {
    const response = await object.fetch(url, options);
    if (options.method === 'GET' && response.ok) return new Response(await response.text(), {status: response.status});
    return response;
  };
  try {
    const sync = M.create(objectSource('s3'), P, C, V);
    await assert.rejects(sync.write(null, V.serialize(V.empty()), {encrypted: false}, null), error => error.code === 'unsupported-condition');
    assert.equal([...object.files.keys()].some(url => /pwdmg-history-\d+\.json/.test(url)), false);
    assert.ok(![...object.files.keys()].some(url => url.includes('.probe-')));
  } finally { global.fetch = original; }
});

test('对象同步旧历史缺少强 ETag 时仅追加新文件并保留旧版本', async () => {
  const original = global.fetch, object = objectServer(); let stripOldEtags = false;
  global.fetch = async (url, options) => {
    const response = await object.fetch(url, options);
    if (stripOldEtags && options.method === 'GET' && /pwdmg-history-\d+\.json$/.test(url) && response.ok) {
      const headers = new Headers(response.headers); headers.delete('etag');
      return new Response(await response.text(), {status: response.status, headers});
    }
    return response;
  };
  try {
    const sync = M.create(objectSource('s3'), P, C, V), text = V.serialize(V.empty());
    let remote = await sync.read(null);
    for (let i = 0; i < 12; i++) {
      await sync.write(remote.etag, text, {encrypted: false}, null);
      remote = await sync.read(null);
    }
    const before = new Map([...object.files].map(([url, value]) => [url, value.text]));
    stripOldEtags = true;
    const result = await sync.write(remote.etag, text, {encrypted: false}, null);
    assert.match(result.warning, /缺少强 ETag/);
    for (const [url, textBefore] of before) {
      if (/pwdmg-history-\d+\.json$/.test(url)) assert.equal(object.files.get(url).text, textBefore, '历史文件只读保留');
    }
    assert.equal((await C.decodeSyncSlot((await sync.read(null)).text, null)).sequence, 13);
  } finally { global.fetch = original; }
});

test('对象同步读取到并发变化的最新版本时拒绝追加', async () => {
  const original = global.fetch, object = objectServer();
  let slotReads = 0;
  const slot = 'https://test-bucket.s3.us-east-1.amazonaws.com/test/pwdmg-history-1.json';
  const first = await C.encodeSyncSlot(V.serialize(V.empty()), 1, {encrypted: false});
  const second = await C.encodeSyncSlot(V.serialize(V.empty()), 2, {encrypted: false});
  object.seed(slot, first);
  global.fetch = async (url, options) => {
    if (options.method === 'GET' && url === slot && ++slotReads === 1) object.seed(slot, second);
    return object.fetch(url, options);
  };
  try {
    const sync = M.create(objectSource('s3'), P, C, V);
    await assert.rejects(sync.write(first, V.serialize(V.empty()), {encrypted: false}, null), error => error.code === 'conflict');
    assert.equal(object.files.get(slot).text, second);
  } finally { global.fetch = original; }
});

test('对象同步历史遇到非 UTF-8 或超大槽时回退并保留该槽', async () => {
  for (const kind of ['utf8', 'large']) {
    const original = global.fetch, object = objectServer(); let corrupt = false;
    const bad = 'https://test-bucket.s3.us-east-1.amazonaws.com/test/pwdmg-history-3.json';
    global.fetch = async (url, options) => {
      const response = await object.fetch(url, options);
      if (corrupt && url === bad && options.method === 'GET' && response.ok) {
        const headers = new Headers(response.headers);
        if (kind === 'utf8') {
          headers.set('content-length', '2');
          return new Response(Uint8Array.of(0xff, 0xfe), {headers});
        }
        headers.set('content-length', String(11 * 1024 * 1024));
        return new Response('', {headers});
      }
      return response;
    };
    try {
      const sync = M.create(objectSource('s3'), P, C, V), text = V.serialize(V.empty());
      let remote = await sync.read(null);
      for (let i = 0; i < 3; i++) { await sync.write(remote.etag, text, {encrypted: false}, null); remote = await sync.read(null); }
      const saved = object.files.get(bad).text; corrupt = true;
      const fallback = await sync.read(null); assert.equal(fallback.fallback, true);
      assert.equal((await C.decodeSyncSlot(fallback.text, null)).sequence, 2);
      await sync.write(fallback.etag, text, {encrypted: false}, null);
      assert.equal(object.files.get(bad).text, saved);
    } finally { global.fetch = original; }
  }
});
