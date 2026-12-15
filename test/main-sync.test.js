'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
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
      if (options.method === 'GET') return file ? new Response(file.text, { headers: { etag: file.etag } }) : new Response('', { status: 404 });
      if (options.method === 'PUT') {
        if ((headers['If-None-Match'] === '*' && file) || (headers['If-Match'] && (!file || file.etag !== headers['If-Match']))) return new Response('', { status: 412 });
        const broken = interrupt && /-sync-history-\d/.test(url);
        files.set(url, { text: broken ? options.body.slice(0, 12) : options.body, etag: '"' + ++version + '"' });
        if (broken) throw new Error('interrupted');
        return new Response('', { status: 201 });
      }
      if (options.method === 'DELETE') {
        if (headers['If-Match'] && (!file || file.etag !== headers['If-Match'])) return new Response('', { status: 412 });
        files.delete(url); return new Response('', { status: 200 });
      }
      throw new Error('unexpected method');
    },
    seed(url, text) { files.set(url, { text, etag: '"' + ++version + '"' }); },
  };
}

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

test('后台 WebDAV 同步要求升级确认，随后使用历史槽并保留旧文件', async t => {
  const { loadBackground } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json';
  const legacy = V.serialize(V.empty()); dav.seed('/vault.json', legacy);
  const fake = loadBackground();
  fake.store.set('settings', { webdavUrl: url, authType: 'none', createDirs: true });
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.org', username: 'alice', password: 'p123' } });
  const denied = await fake.send({ type: 'vault:sync' });
  assert.equal(denied.ok, false); assert.match(denied.error, /旧版设备/);
  fake.store.set('settings', { webdavUrl: url, webdavRotationConsent: url, authType: 'none', createDirs: true });
  const result = await fake.send({ type: 'vault:sync' });
  assert.equal(result.ok, true, result.error);
  assert.equal(dav.files.get('/vault.json').content, legacy);
  const slot = dav.files.get('/vault-sync-history-1.json'); assert.ok(slot);
  assert.equal(V.parse((await C.decodeSyncSlot(slot.content)).vault).entries[0].username, 'alice');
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

test('强制上传可绕开损坏的旧文件但绝不覆盖它', async t => {
  const { loadBackground } = require('./helpers/background-harness');
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json', damaged = '{"entries":[';
  dav.seed('/vault.json', damaged);
  const fake = loadBackground(); fake.store.set('settings', { webdavUrl: url, webdavRotationConsent: url, authType: 'none', createDirs: true });
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.org', username: 'alice', password: 'p123' } });
  const pushed = await fake.send({ type: 'vault:push' }); assert.equal(pushed.ok, true, pushed.error);
  assert.equal(dav.files.get('/vault.json').content, damaged);
  const source = { name: 'main', type: 'webdav', mainSync: true, url };
  assert.equal((await M.create(source, P, C, V).read()).vault.entries[0].username, 'alice');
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
      assert.match(result.error, stage === 'put' ? /写入历史槽超时/ : /写入后回读历史槽超时/);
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

test('读取历史槽超时明确是读取未确认，不误称远端收到写入', async () => {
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
    assert.equal(result.ok, false); assert.match(result.error, /写入后回读历史槽超时/);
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

test('远端使用同一密码重新派生密钥时，同步失败不锁定本地，重新解锁后可恢复同步', async t => {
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
  const remoteText = await C.encodeSyncSlot(plain, seq + 1, { encrypted: true, key, kdf }, []);
  dav.seed(available, remoteText);
  const before = [...dav.files.entries()].map(([p,v]) => [p,v.content]);
  const failure = await fake.send({ type: 'vault:sync' });
  assert.equal(failure.ok, false); assert.equal(failure.code, 'bad-key');
  assert.match(failure.error, /本地仍保持解锁/);
  let list = await fake.send({ type: 'vault:list' });
  assert.equal(list.locked, false); assert.equal(list.vault.entries[0].username, 'alice');
  assert.deepEqual([...dav.files.entries()].map(([p,v]) => [p,v.content]), before);
  assert.equal((await fake.send({ type: 'vault:lock' })).ok, true);
  const unlocked = await fake.send({ type: 'vault:unlock', password: 'same-password' });
  assert.equal(unlocked.ok, true, unlocked.error);
  await waitFor(async () => (await fake.send({ type: 'vault:sync' })).ok, { timeout: 6000 });
  list = await fake.send({ type: 'vault:list' });
  assert.equal(list.locked, false); assert.equal(list.vault.entries[0].username, 'alice');
  const next = await fake.send({ type: 'configBackup:session' }); assert.equal(next.ok, true, next.error); assert.equal(next.key, session.key);
});

test('远端不同密码时同步不锁本地或覆盖文件，重新解锁不会假报成功', async t => {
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
  const remoteText = await C.encodeSyncSlot(plain, seq + 1, { encrypted: true, key, kdf }, []); dav.seed(available, remoteText);
  const conflict = await fake.send({ type: 'vault:sync' }); assert.equal(conflict.code, 'bad-key');
  assert.equal((await fake.send({ type: 'vault:list' })).locked, false);
  await fake.send({ type: 'vault:lock' });
  const wrong = await fake.send({ type: 'vault:unlock', password: 'old-password' });
  assert.equal(wrong.ok, true);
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
  dav.seed(path, await C.encodeSyncSlot(plain, seq + 1, { encrypted: true, key, kdf }, []));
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

test('主同步优先轮换具有强 ETag 的较旧槽位，不覆盖最新有效版本', async () => {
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
    assert.equal((await C.decodeSyncSlot(dav.files.get(paths.slots[1]).text)).sequence, 4);
    assert.equal((await C.decodeSyncSlot(dav.files.get(paths.slots[2]).text)).sequence, 3);
  } finally { global.fetch = old; }
});

test('认证成功但密码库正文为空的历史槽不作为有效版本', async () => {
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
    await assert.rejects(sync.write(result.text, valid, { encrypted: false }, null), /无法验证/);
  } finally { global.fetch = old; }
});

function objectServer() {
  const files = new Map(), calls = []; let version = 0, loseWrite = false, ignoreCreate = false;
  return {files, calls, loseNextWrite() { loseWrite = true; }, ignoreConditions(value) { ignoreCreate = value; },
    seed(url, text) { files.set(url, {text, etag: '"' + (++version) + '"'}); },
    async fetch(url, options) {
      calls.push({url, method: options.method});
      const file = files.get(url), h = options.headers || {};
      if (options.method === 'GET') return file ? new Response(file.text, {headers: {etag: file.etag}}) : new Response('', {status: 404});
      if (options.method === 'PUT') {
        if (!ignoreCreate && ((h['if-none-match'] === '*' && file) || (h['if-match'] && (!file || file.etag !== h['if-match'])))) return new Response('', {status: 412});
        files.set(url, {text: options.body, etag: '"' + (++version) + '"'});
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

test('对象同步三槽：保留旧文件、轮换、损坏回退、写入不明后重读', async () => {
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

test('对象同步条件操作不可靠时保护锁并警告降级', async () => {
  const original = global.fetch, object = objectServer(); global.fetch = object.fetch; object.ignoreConditions(true);
  try {
    const sync = M.create(objectSource('s3'), P, C, V);
    const result = await sync.write(null, V.serialize(V.empty()), {encrypted: false}, null);
    assert.match(result.warning, /并发可能丢失/);
    assert.equal([...object.files.keys()].filter(url => /pwdmg-history-\d/.test(url)).length, 1);
    assert.ok(![...object.files.keys()].some(url => /\.lock/.test(url)));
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

test('对象同步过期锁自动接管；未知锁和活跃锁保留', async () => {
  const original = global.fetch, object = objectServer(); global.fetch = object.fetch;
  try {
    const sync = M.create(objectSource('s3'), P, C, V), text = V.serialize(V.empty());
    const lock = 'https://test-bucket.s3.us-east-1.amazonaws.com/test/pwdmg-sync-history.lock';
    object.seed(lock, JSON.stringify({format: 'pwdmg-object-lock-v1', token: 'other', expiresAt: Date.now() + 60000}));
    await assert.rejects(sync.write(null, text, {encrypted: false}, null), /锁已存在/);
    assert.ok(object.files.has(lock));
    object.seed(lock, 'unknown');
    await assert.rejects(sync.write(null, text, {encrypted: false}, null), /锁已存在/);
    assert.equal(object.files.get(lock).text, 'unknown');
    object.seed(lock, JSON.stringify({format: 'pwdmg-object-lock-v1', token: 'old', expiresAt: Date.now() - 1000}));
    await sync.write(null, text, {encrypted: false}, null);
    assert.equal(object.files.has(lock), false);
  } finally { global.fetch = original; }
});

test('对象同步降级前发现活跃锁时不覆盖历史', async () => {
  const original = global.fetch, object = objectServer(); global.fetch = object.fetch; object.ignoreConditions(true);
  const lock = 'https://test-bucket.s3.us-east-1.amazonaws.com/test/pwdmg-sync-history.lock'; object.seed(lock, 'other');
  try {
    const sync = M.create(objectSource('s3'), P, C, V);
    await assert.rejects(sync.write(null, V.serialize(V.empty()), {encrypted: false}, null), /检测到对象同步锁/);
    assert.equal(object.files.get(lock).text, 'other');
    assert.ok(![...object.files.keys()].some(url => /pwdmg-history-\d/.test(url)));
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

test('对象同步探测缺少 ETag 时回读降级并清理自己的临时探测', async () => {
  const original = global.fetch, object = objectServer();
  global.fetch = async (url, options) => {
    const response = await object.fetch(url, options);
    if (options.method === 'GET' && response.ok) return new Response(await response.text(), {status: response.status});
    return response;
  };
  try {
    const sync = M.create(objectSource('s3'), P, C, V);
    const result = await sync.write(null, V.serialize(V.empty()), {encrypted: false}, null);
    assert.match(result.warning, /并发可能丢失/);
    assert.ok(![...object.files.keys()].some(url => url.includes('.probe-')));
  } finally { global.fetch = original; }
});

test('对象同步旧槽缺少强 ETag 时回读后降级覆盖最新有效版本', async () => {
  const original = global.fetch, object = objectServer(); let stripOldEtags = false;
  global.fetch = async (url, options) => {
    const response = await object.fetch(url, options);
    if (stripOldEtags && options.method === 'GET' && /pwdmg-history-[12]\.json$/.test(url) && response.ok) return new Response(await response.text(), {status: 200});
    return response;
  };
  try {
    const sync = M.create(objectSource('s3'), P, C, V), text = V.serialize(V.empty());
    let remote = await sync.read(null);
    for (let i = 0; i < 3; i++) { await sync.write(remote.etag, text, {encrypted: false}, null); remote = await sync.read(null); }
    const before = new Map([...object.files].map(([url, value]) => [url, value.text]));
    stripOldEtags = true;
    const result = await sync.write(remote.etag, text, {encrypted: false}, null);
    assert.match(result.warning, /并发可能丢失/);
    assert.equal(object.files.get('https://test-bucket.s3.us-east-1.amazonaws.com/test/pwdmg-history-1.json').text, before.get('https://test-bucket.s3.us-east-1.amazonaws.com/test/pwdmg-history-1.json'));
    assert.equal((await C.decodeSyncSlot((await sync.read(null)).text, null)).sequence, 4);
  } finally { global.fetch = original; }
});

test('对象同步并发写入时第二个设备不会夺取活跃锁或覆盖首个设备', async () => {
  const original = global.fetch, object = objectServer(); let release, entered, first = true;
  const gate = new Promise(resolve => {release = resolve;}), started = new Promise(resolve => {entered = resolve;});
  global.fetch = async (url, options) => {
    if (first && options.method === 'PUT' && /pwdmg-history-\d/.test(url)) { first = false; entered(); await gate; }
    return object.fetch(url, options);
  };
  try {
    const sync = M.create(objectSource('s3'), P, C, V);
    const one = V.serialize(V.upsert(V.empty(), {url: 'https://one.example', username: 'one', password: 'pw'}).vault);
    const two = V.serialize(V.upsert(V.empty(), {url: 'https://two.example', username: 'two', password: 'pw'}).vault);
    const firstWrite = sync.write(null, one, {encrypted: false}, null);
    await started;
    await assert.rejects(sync.write(null, two, {encrypted: false}, null), /锁已存在/);
    release(); await firstWrite;
    assert.deepEqual((await sync.read(null)).vault.entries.map(entry => entry.username), ['one']);
  } finally { release(); global.fetch = original; }
});

test('对象同步降级重新读取时若其他设备改变槽位则拒绝覆盖', async () => {
  const original = global.fetch, object = objectServer(); object.ignoreConditions(true);
  let slotReads = 0;
  const slot = 'https://test-bucket.s3.us-east-1.amazonaws.com/test/pwdmg-history-1.json';
  const first = await C.encodeSyncSlot(V.serialize(V.empty()), 1, {encrypted: false});
  const second = await C.encodeSyncSlot(V.serialize(V.empty()), 2, {encrypted: false});
  object.seed(slot, first);
  global.fetch = async (url, options) => {
    if (options.method === 'GET' && url === slot && ++slotReads === 2) object.seed(slot, second);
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
      if (corrupt && url === bad && options.method === 'GET') return kind === 'utf8'
        ? new Response(Uint8Array.of(0xff, 0xfe))
        : new Response('', {headers: {'content-length': String(11 * 1024 * 1024)}});
      return object.fetch(url, options);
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
