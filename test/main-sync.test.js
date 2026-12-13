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
