'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { loadBackground, waitFor } = require('./helpers/background-harness.js');
const { startWebDavServer } = require('./helpers/webdav-server.js');
const Crypto = require('../src/shared/crypto.js');
const Vault = require('../src/shared/vault.js');
const Webdav = require('../src/shared/webdav.js');
const ConfigBackup = require('../src/shared/config-backup.js');

test('启用加密会迁移旧快照，之后删除产生的快照也不会明文落盘', async () => {
  const fake = loadBackground();
  const entry = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'alice', password: 'private-password' } });
  await fake.send({ type: 'vault:deleteEntry', id: entry.entry.id });
  assert.match(JSON.stringify(fake.store.get('vaultHistory')), /private-password/);
  const enabled = await fake.send({ type: 'vault:enableEncryption', password: 'master-password' });
  assert.equal(enabled.ok, true, enabled.error);
  assert.doesNotMatch(JSON.stringify(fake.store.get('vaultHistory')), /private-password/);
  assert.ok(fake.store.get('vaultHistory').every(h => Crypto.parseEnvelope(h.text)));
  const added = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.org', username: 'bob', password: 'another-secret' } });
  await fake.send({ type: 'vault:deleteEntry', id: added.entry.id });
  assert.doesNotMatch(JSON.stringify(fake.store.get('vaultHistory')), /another-secret|private-password/);
  assert.ok(fake.store.get('vaultHistory').every(h => Crypto.parseEnvelope(h.text)));
});

test('远端不存在或返回无效数据时，远端覆盖本地不能清空本地', async t => {
  const server = await startWebDavServer(); t.after(() => server.close());
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'alice', password: 'local-secret' } });
  fake.store.set('settings', { webdavUrl: server.baseUrl + '/pwdmg/vault.json', authType: 'none' });
  const initialSync = await fake.send({ type: 'vault:sync' }); assert.equal(initialSync.ok, true, initialSync.error);
  server.files.clear();
  const missing = await fake.send({ type: 'vault:pull' });
  assert.equal(missing.ok, false);
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'local-secret');
  server.seed('/pwdmg/vault.json', 'not a vault');
  const invalid = await fake.send({ type: 'vault:pull' });
  assert.equal(invalid.ok, false);
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'local-secret');
});

test('内容脚本不能伪造站点、导出密码库或删除其他站点账号', async () => {
  const fake = loadBackground();
  const entry = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://bank.example', username: 'alice', password: 'bank-secret' } });
  const sender = { url: 'https://evil.example/login', tab: { id: 1 } };
  const state = await fake.send({ type: 'content:getState', url: 'https://bank.example/login' }, sender);
  assert.equal(state.entries.length, 0);
  assert.equal((await fake.send({ type: 'vault:export' }, sender)).ok, false);
  assert.equal((await fake.send({ type: 'credential:delete', id: entry.entry.id }, sender)).ok, false);
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries.length, 1);
});

test('同 ID 同时间戳合并优先保留本地内容', () => {
  const time = '2026-01-01T00:00:00.000Z';
  const entry = { id: '1', host: 'example.com', username: 'a', password: 'remote', createdAt: time, updatedAt: time };
  const merged = Vault.merge({ entries: [entry] }, { entries: [{ ...entry, password: 'local' }] });
  assert.equal(merged.entries[0].password, 'local');
});

test('WebDAV 拒绝自动重定向以及过大响应', async () => {
  const original = global.fetch;
  try {
    global.fetch = async (_url, init) => {
      assert.equal(init.redirect, 'error');
      return new Response('x', { status: 200, headers: { 'content-length': String(33 * 1024 * 1024) } });
    };
    await assert.rejects(Webdav.createClient({ url: 'https://example.com/vault.json' }).read(), /过大/);
  } finally { global.fetch = original; }
});

test('连接配置备份路径不能与密码库 WebDAV 同步文件冲突', async () => {
  const fake = loadBackground();
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const session = await fake.send({ type: 'configBackup:session' });
  assert.equal(session.ok, true, session.error);
  fake.store.set('settings', {
    ...fake.store.get('settings'),
    webdavUrl: 'https://dav.example/folder/vault-config.json', authType: 'none',
  });
  const result = await fake.send({
    type: 'configBackup:saveSources', key: session.key, kdf: session.kdf, revision: session.revision,
    sources: [{ id: 'config', name: 'Config', enabled: true, type: 'webdav', url: 'https://dav.example/folder/vault.json' }],
  });
  assert.equal(result.ok, false);
  assert.match(result.error, /冲突/);
  const unchanged = await fake.send({ type: 'configBackup:session' });
  assert.equal(unchanged.sources.length, 0);
});

test('首次创建使用 If-None-Match，不能覆盖并发出现的远端文件', async t => {
  const server = await startWebDavServer(); t.after(() => server.close());
  server.seed('/vault.json', '{"existing":true}');
  const client = Webdav.createClient({ url: server.baseUrl + '/vault.json' });
  await assert.rejects(client.write('{"new":true}', { createOnly: true }), error => error.code === 'conflict');
  assert.equal(server.calls.find(c => c.method === 'PUT').ifNoneMatch, '*');
  assert.equal(server.files.get('/vault.json').content, '{"existing":true}');
});

test('共享电脑模式保留自动备份密钥与已安排的任务，只清除本机记住密钥', async () => {
  const fake = loadBackground();
  fake.store.set('settings', { sharedMode: true });
  fake.store.set('backupAutoKey', 'local-secret-key');
  fake.store.set('rememberedKey', { key: 'remembered-secret' });
  fake.alarms.set('pwdmg-config-backup', { delayInMinutes: 0.5 });
  for (const listener of fake.listeners.storageChanged) listener({ settings: { newValue: { sharedMode: true } } }, 'local');
  await waitFor(() => !fake.store.has('rememberedKey'));
  assert.equal(fake.store.get('backupAutoKey'), 'local-secret-key');
  assert.equal(fake.alarms.has('pwdmg-config-backup'), true);
  const restarted = loadBackground({ store: fake.store, alarms: fake.alarms });
  await restarted.send({ type: 'vault:status' });
  assert.equal(restarted.store.get('backupAutoKey'), 'local-secret-key');
});

test('强制上传期间本地发生新改动时不会错误地标记为已同步', async t => {
  const server = await startWebDavServer({ putDelayMs: 200 }); t.after(() => server.close());
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://one.example', username: 'one', password: 'pw1' } });
  fake.store.set('settings', { webdavUrl: server.baseUrl + '/vault.json', webdavRotationConsent: server.baseUrl + '/vault.json', authType: 'none', createDirs: true });
  assert.equal((await fake.send({ type: 'vault:push' })).ok, true);
  const before = server.calls.filter(c => c.method === 'PUT').length;
  const pushing = fake.send({ type: 'vault:push' });
  await waitFor(() => server.calls.filter(c => c.method === 'PUT').length > before);
  assert.equal((await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://two.example', username: 'two', password: 'pw2' } })).ok, true);
  const result = await pushing;
  assert.equal(result.ok, true);
  assert.equal(result.pending, true);
  await waitFor(() => {
    const file = server.latestPlain('/vault.json');
    return file && file.content.includes('pw2');
  }, { timeout: 10000 });
});

test('锁定状态不能修改主密码或关闭加密，避免覆盖未解密的本地库', async () => {
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'alice', password: 'saved-password' } });
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  assert.equal((await fake.send({ type: 'vault:lock' })).ok, true);
  const change = await fake.send({ type: 'vault:changeMasterPassword', oldPassword: 'master-password', newPassword: 'new-password' });
  assert.equal(change.ok, false);
  assert.equal(change.code, 'locked');
  assert.equal((await fake.send({ type: 'vault:disableEncryption' })).ok, false);
  assert.equal((await fake.send({ type: 'vault:unlock', password: 'master-password' })).ok, true);
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'saved-password');
});

test('多个页面同时记录时不会互相覆盖本地条目', async () => {
  const fake = loadBackground();
  const urls = ['https://one.example/login', 'https://two.example/login'];
  const results = await Promise.all(urls.map((url, i) => fake.send({ type: 'credential:capture', url, username: 'u' + i, password: 'pw' + i }, { url })));
  assert.ok(results.every(r => r.saved));
  const list = await fake.send({ type: 'vault:list' });
  assert.deepEqual(list.vault.entries.map(e => e.username).sort(), ['u0', 'u1']);
  const restarted = loadBackground({ store: fake.store });
  assert.deepEqual((await restarted.send({ type: 'vault:list' })).vault.entries.map(e => e.username).sort(), ['u0', 'u1']);
});

test('远端修改主密码期间的新账号不会丢失', async t => {
  const server = await startWebDavServer({ putDelayMs: 180 }); t.after(() => server.close());
  const fake = loadBackground();
  fake.store.set('settings', { webdavUrl: server.baseUrl + '/vault.json', webdavRotationConsent: server.baseUrl + '/vault.json', authType: 'none', createDirs: true });
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://one.example', username: 'one', password: 'pw1' } });
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  await fake.send({ type: 'vault:sync' });
  const before = server.calls.filter(c => c.method === 'PUT').length;
  const changing = fake.send({ type: 'vault:changeMasterPassword', oldPassword: 'master-password', newPassword: 'new-master-password' });
  await waitFor(() => server.calls.filter(c => c.method === 'PUT').length > before, { timeout: 3000 });
  const saved = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://two.example', username: 'two', password: 'pw2' } });
  assert.equal(saved.ok, true);
  const changed = await changing;
  assert.equal(changed.ok, true, changed.error);
  assert.deepEqual((await fake.send({ type: 'vault:list' })).vault.entries.map(e => e.username).sort(), ['one', 'two']);
});

test('默认不向子域或公共后缀的其他租户暴露账号，可明确选择旧匹配行为', async () => {
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'alice', password: 'sensitive' } });
  let state = await fake.send({ type: 'content:getState', url: 'https://login.example.com' });
  assert.equal(state.entries.length, 0);
  assert.equal((await fake.send({ type: 'content:getState', url: 'https://www.example.com' })).entries.length, 1);
  fake.store.set('settings', { allowSubdomains: true });
  state = await fake.send({ type: 'content:getState', url: 'https://login.example.com' });
  assert.equal(state.entries.length, 1);
  assert.equal(require('../src/shared/util.js').hostMatches('co.uk', 'attacker.co.uk'), false);
});

test('远端缺少强 ETag 时主同步追加不可变版本且保留旧文件', async t => {
  const server = await startWebDavServer({ omitEtag: true }); t.after(() => server.close());
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://a.example', username: 'a', password: 'secret' } });
  const original = JSON.stringify({ entries: [] });
  server.seed('/vault.json', original);
  fake.store.set('settings', { webdavUrl: server.baseUrl + '/vault.json', webdavRotationConsent: server.baseUrl + '/vault.json', authType: 'none' });
  const result = await fake.send({ type: 'vault:sync' });
  assert.equal(result.ok, true, result.error);
  assert.equal(server.files.get('/vault.json').content, original, '旧根文件仍只读');
  assert.equal(server.immutableVersions('/vault.json').length, 1, '弱/缺失 ETag 不妨碍追加唯一版本');
  assert.equal(server.calls.some(c => /-sync-history-\d+\.json$/.test(c.path) && c.method === 'PUT'), false);
  assert.equal(server.calls.some(c => c.path === '/vault.json' && c.method === 'PUT'), false);
  const decoded = await Crypto.decodeSyncSlot(server.latestImmutableVersion('/vault.json').content);
  assert.equal(Vault.parseStrict(decoded.vault).entries[0].password, 'secret');
});

test('WebDAV 响应体停滞时超时并取消读取', async () => {
  const original = global.fetch;
  let cancelled = false;
  try {
    global.fetch = async () => new Response(new ReadableStream({ start() {}, cancel() { cancelled = true; } }), { status: 200 });
    await assert.rejects(Webdav.createClient({ url: 'https://example.com/vault.json', timeout: 30 }).read(), /超时/);
    assert.equal(cancelled, true);
  } finally { global.fetch = original; }
});

test('改主密码进行中发起锁定：先完成密钥迁移再锁定，可用新密码解锁', async t => {
  const server = await startWebDavServer({ putDelayMs: 160 }); t.after(() => server.close());
  const fake = loadBackground();
  fake.store.set('settings', { webdavUrl: server.baseUrl + '/vault.json', webdavRotationConsent: server.baseUrl + '/vault.json', authType: 'none', createDirs: true });
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://site.example', username: 'u', password: 'saved-secret' } });
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  await fake.send({ type: 'vault:sync' });
  const before = server.calls.filter(c => c.method === 'PUT').length;
  const changing = fake.send({ type: 'vault:changeMasterPassword', oldPassword: 'master-password', newPassword: 'new-master-password' });
  await waitFor(() => server.calls.filter(c => c.method === 'PUT').length > before, { timeout: 3000 });
  const locking = fake.send({ type: 'vault:lock' });
  assert.equal((await changing).ok, true);
  assert.equal((await locking).ok, true);
  assert.equal((await fake.send({ type: 'vault:list' })).locked, true);
  assert.equal((await fake.send({ type: 'vault:unlock', password: 'new-master-password' })).ok, true);
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'saved-secret');
});

test('同步进行时锁定不会被旧同步任务重新解锁', async t => {
  const server = await startWebDavServer({ putDelayMs: 180 }); t.after(() => server.close());
  const fake = loadBackground();
  fake.store.set('settings', { webdavUrl: server.baseUrl + '/vault.json', webdavRotationConsent: server.baseUrl + '/vault.json', authType: 'none', createDirs: true });
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://one.example', username: 'one', password: 'pw1' } });
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  await fake.send({ type: 'vault:sync' });
  const before = server.calls.filter(c => c.method === 'PUT').length;
  assert.equal((await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://two.example', username: 'two', password: 'pw2' } })).ok, true);
  await waitFor(() => server.calls.filter(c => c.method === 'PUT').length > before);
  assert.equal((await fake.send({ type: 'vault:lock' })).ok, true);
  await new Promise(resolve => setTimeout(resolve, 400));
  const locked = await fake.send({ type: 'vault:list' });
  assert.equal(locked.locked, true);
  assert.equal(locked.vault.entries.length, 0);
});

test('拉取超过 40 KiB 的远端文件完整成功，截断 JSON 不改变本地密码库', async t => {
  const server = await startWebDavServer(); t.after(() => server.close());
  const fake = loadBackground();
  const entry = { id: 'remote-large', host: 'large.example', url: 'https://large.example/', username: 'alice', password: 'secret', notes: '数据'.repeat(30000), createdAt: '2026-01-01T00:00:00.000Z', updatedAt: '2026-01-01T00:00:00.000Z' };
  const text = JSON.stringify({ version: 1, updatedAt: '2026-01-01T00:00:00.000Z', entries: [entry], tombstones: {} });
  assert.ok(text.length > 40960);
  server.seed('/pwdmg/vault.json', text);
  fake.store.set('settings', { webdavUrl: server.baseUrl + '/pwdmg/vault.json', authType: 'none' });
  const pulled = await fake.send({ type: 'vault:pull' });
  assert.equal(pulled.ok, true, pulled.error);
  const before = (await fake.send({ type: 'vault:list' })).vault;
  assert.equal(before.entries[0].notes, entry.notes);
  server.seed('/pwdmg/vault.json', text.slice(0, 40960));
  const invalid = await fake.send({ type: 'vault:pull' });
  assert.equal(invalid.ok, false);
  assert.match(invalid.error, /JSON 解析失败/);
  assert.deepEqual((await fake.send({ type: 'vault:list' })).vault, before);
});

test('同步写入中断前保存远端快照，旧文件不被截断', async t => {
  const server = await startWebDavServer(); t.after(() => server.close());
  const fake = loadBackground();
  const remote = Vault.serialize({ version: 1, entries: [{ id: 'remote-1', host: 'remote.example', url: 'https://remote.example', username: 'remote', password: 'old-secret' }], tombstones: {} });
  server.seed('/vault.json', remote);
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://local.example', username: 'local', password: 'local-secret' } });
  // Let the mutation's fire-and-forget sync observe the initial unconfigured
  // state before this test installs its WebDAV settings.
  await new Promise(resolve => setTimeout(resolve, 25));
  fake.store.set('settings', { webdavUrl: server.baseUrl + '/vault.json', webdavRotationConsent: server.baseUrl + '/vault.json', authType: 'none', createDirs: false });
  const oldFetch = global.fetch;
  global.fetch = async (url, init) => {
    if (init.method === 'PUT' && /-sync-history-\d+\.json$/.test(new URL(url).pathname)) {
      assert.ok((fake.store.get('vaultHistory') || []).some(item => item.text === remote));
      await oldFetch(url, { ...init, body: init.body.slice(0, 40) });
      throw new Error('模拟中断');
    }
    return oldFetch(url, init);
  };
  try {
    const result = await fake.send({ type: 'vault:sync' });
    assert.equal(result.ok, false); assert.match(result.error, /模拟中断/);
    assert.ok((fake.store.get('vaultHistory') || []).some(item => item.text === remote));
    assert.equal(fake.store.get('vaultCache').dirty, true);
    assert.equal(server.files.get('/vault.json').content, remote);
    assert.equal(server.files.get('/vault-sync-history-1.json').content.length, 40);
  } finally { global.fetch = oldFetch; }
});

test('过大远端快照无法安全保存时停止覆盖且保留已有快照', async t => {
  const server = await startWebDavServer(); t.after(() => server.close());
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://local.example', username: 'local', password: 'pw' } });
  const previous = { at: '2026-01-01T00:00:00.000Z', kind: 'before-import', bytes: 5, text: 'saved' };
  fake.store.set('vaultHistory', [previous]);
  fake.store.set('settings', { webdavUrl: server.baseUrl + '/vault.json', webdavRotationConsent: server.baseUrl + '/vault.json', authType: 'none', createDirs: false });
  const large = Vault.serialize({ entries: [{ id: 'r', host: 'remote.example', url: 'https://remote.example', username: 'remote', password: 'pw', notes: 'x'.repeat(4 * 1024 * 1024 + 100) }], tombstones: {} });
  server.seed('/vault.json', large);
  const result = await fake.send({ type: 'vault:sync' });
  assert.equal(result.ok, false); assert.match(result.error, /快照/);
  assert.equal(server.calls.filter(c => c.method === 'PUT').length, 0);
  assert.deepEqual(fake.store.get('vaultHistory'), [previous]);
  assert.equal(server.files.get('/vault.json').content, large);
});

test('WebDAV 返回成功但历史槽内容被截断时，不报告同步成功', async t => {
  const server = await startWebDavServer(); t.after(() => server.close());
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://local.example', username: 'local', password: 'local-secret' } });
  await new Promise(resolve => setTimeout(resolve, 25));
  fake.store.set('settings', { webdavUrl: server.baseUrl + '/vault.json', webdavRotationConsent: server.baseUrl + '/vault.json', authType: 'none', createDirs: false });
  const old = Vault.serialize({ entries: [{ id: 'r', host: 'remote.example', url: 'https://remote.example', username: 'remote', password: 'old-secret' }], tombstones: {} });
  server.seed('/vault.json', old);
  const oldFetch = global.fetch;
  global.fetch = (url, init) => oldFetch(url, init.method === 'PUT' && /-sync-history-\d+\.json$/.test(new URL(url).pathname) ? { ...init, body: init.body.slice(0, 60) } : init);
  try {
    const result = await fake.send({ type: 'vault:sync' });
    assert.equal(result.ok, false); assert.match(result.error, /回读不一致/);
    assert.ok((fake.store.get('vaultHistory') || []).some(item => item.text === old));
    assert.equal(fake.store.get('vaultCache').dirty, true);
    assert.equal(server.files.get('/vault.json').content, old);
  } finally { global.fetch = oldFetch; }
});

test('强制写入回读不一致时保留待同步标志和覆盖前快照', async t => {
  const server = await startWebDavServer(); t.after(() => server.close());
  const fake = loadBackground();
  const remote = Vault.serialize({ entries: [{ id: 'r', host: 'example.org', username: 'old', password: 'before' }], tombstones: {} });
  server.seed('/vault.json', remote);
  fake.store.set('settings', { webdavUrl: server.baseUrl + '/vault.json', webdavRotationConsent: server.baseUrl + '/vault.json', authType: 'none', createDirs: false });
  const oldFetch = global.fetch;
  global.fetch = (url, init) => oldFetch(url, init.method === 'PUT' && /-sync-history-\d+\.json$/.test(new URL(url).pathname) ? { ...init, body: init.body.slice(0, 30) } : init);
  try {
    const result = await fake.send({ type: 'vault:push' });
    assert.equal(result.ok, false); assert.match(result.error, /回读不一致/);
    assert.equal(fake.store.get('vaultCache').dirty, true);
    assert.ok(fake.store.get('vaultHistory').some(item => item.text === remote));
    assert.equal(server.files.get('/vault.json').content, remote);
  } finally { global.fetch = oldFetch; }
});

test('锁定进行期间拒绝新账号写入，解锁后已保存的数据不丢失', async () => {
  const fake = loadBackground();
  const saved = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://one.example', username: 'one', password: 'secret' } });
  assert.equal(saved.ok, true);
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const oldSet = fake.api.storage.local.set;
  let release, arrived;
  const paused = new Promise(resolve => { arrived = resolve; });
  const resume = new Promise(resolve => { release = resolve; });
  fake.api.storage.local.set = async items => {
    if (items.vaultCache) { arrived(); await resume; }
    return oldSet(items);
  };
  const locking = fake.send({ type: 'vault:lock' });
  await paused;
  const attempt = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://two.example', username: 'two', password: 'second' } });
  assert.equal(attempt.ok, false); assert.equal(attempt.code, 'locked');
  release(); assert.equal((await locking).ok, true);
  fake.api.storage.local.set = oldSet;
  assert.equal((await fake.send({ type: 'vault:unlock', password: 'master-password' })).ok, true);
  const entries = (await fake.send({ type: 'vault:list' })).vault.entries;
  assert.deepEqual(entries.map(e => e.username), ['one']);
});

test('启用主密码期间不会让账号写入交错到部分迁移状态', async () => {
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://one.example', username: 'one', password: 'secret' } });
  const set = fake.api.storage.session.set;
  let release, arrived;
  const paused = new Promise(resolve => { arrived = resolve; });
  const resume = new Promise(resolve => { release = resolve; });
  fake.api.storage.session.set = async items => {
    if (Object.prototype.hasOwnProperty.call(items, 'vaultKey')) { arrived(); await resume; }
    return set(items);
  };
  try {
    const enabling = fake.send({ type: 'vault:enableEncryption', password: 'master-password' });
    await paused;
    const blocked = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://two.example', username: 'two', password: 'during-transition' } });
    assert.equal(blocked.ok, false); assert.match(blocked.error, /更改加密状态|请先解锁/);
    release();
    const result = await enabling;
    assert.equal(result.ok, true, result.error);
  } finally { release(); fake.api.storage.session.set = set; }
  const list = await fake.send({ type: 'vault:list' });
  assert.deepEqual(list.vault.entries.map(entry => entry.username), ['one']);
});

test('锁定等待进行中的本地提交时立即阻止新提交', async () => {
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://one.example', username: 'one', password: 'secret' } });
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const oldSet = fake.api.storage.local.set;
  let release, arrived;
  const paused = new Promise(resolve => { arrived = resolve; });
  const resume = new Promise(resolve => { release = resolve; });
  let pauseNextCacheWrite = true;
  fake.api.storage.local.set = async items => {
    if (pauseNextCacheWrite && Object.prototype.hasOwnProperty.call(items, 'vaultCache')) {
      pauseNextCacheWrite = false; arrived(); await resume;
    }
    return oldSet(items);
  };
  try {
    const first = fake.send({ type: 'vault:saveEntry', entry: { url: 'https://two.example', username: 'two', password: 'second' } });
    await paused;
    const locking = fake.send({ type: 'vault:lock' });
    const status = await waitFor(async () => {
      const current = await fake.send({ type: 'vault:status' });
      return current.locked ? current : false;
    }, { timeout: 1000, label: '锁定在等待旧提交时立即生效' });
    assert.equal(status.locked, true);
    const rejected = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://three.example', username: 'three', password: 'third' } });
    assert.equal(rejected.ok, false); assert.equal(rejected.code, 'locked');
    release();
    assert.equal((await first).ok, true);
    assert.equal((await locking).ok, true);
  } finally {
    release(); fake.api.storage.local.set = oldSet;
  }
  assert.equal((await fake.send({ type: 'vault:unlock', password: 'master-password' })).ok, true);
  assert.deepEqual((await fake.send({ type: 'vault:list' })).vault.entries.map(entry => entry.username).sort(), ['one', 'two']);
});

test('删除等待快照期间锁定时，不在锁定后修改密码库', async () => {
  const fake = loadBackground();
  const saved = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://one.example', username: 'one', password: 'secret' } });
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const oldSet = fake.api.storage.local.set;
  let release, arrived;
  const paused = new Promise(resolve => { arrived = resolve; });
  const resume = new Promise(resolve => { release = resolve; });
  fake.api.storage.local.set = async items => {
    if (items.vaultHistory) { arrived(); await resume; }
    return oldSet(items);
  };
  const deleting = fake.send({ type: 'vault:deleteEntry', id: saved.entry.id });
  await paused;
  assert.equal((await fake.send({ type: 'vault:lock' })).ok, true);
  release(); assert.equal((await deleting).ok, false);
  fake.api.storage.local.set = oldSet;
  assert.equal((await fake.send({ type: 'vault:unlock', password: 'master-password' })).ok, true);
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'secret');
});

test('HTTP 页面不能获取同主机保存为 HTTPS 的密码', async () => {
  const fake = loadBackground();
  const result = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'alice', password: 'sensitive' } });
  assert.equal(result.ok, true);
  const http = await fake.send({ type: 'content:getState', url: 'https://example.com' }, { url: 'http://example.com/login' });
  assert.deepEqual(http.entries, []);
  assert.equal((await fake.send({ type: 'credential:used', id: result.entry.id }, { url: 'http://example.com/login' })).ok, false);
  const https = await fake.send({ type: 'content:getState' }, { url: 'https://example.com/login' });
  assert.equal(https.entries[0].password, 'sensitive');
  const httpEntry = await fake.send({ type: 'vault:saveEntry', entry: { url: 'http://other.example', username: 'bob', password: 'other' } });
  assert.equal(httpEntry.ok, true);
  const upgrade = await fake.send({ type: 'content:getState' }, { url: 'https://other.example/login' });
  assert.equal(upgrade.entries[0].password, 'other');
});

test('HTTP 页面无法读取或确认 HTTPS 站点的待确认密码', async () => {
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'alice', password: 'old' } });
  const sender = { url: 'https://example.com/login' };
  const capture = await fake.send({ type: 'credential:capture', username: 'alice', password: 'new' }, sender);
  assert.equal(capture.reason, 'password-changed');
  const insecure = { url: 'http://example.com/login' };
  assert.equal((await fake.send({ type: 'credential:pending' }, insecure)).pending, null);
  assert.equal((await fake.send({ type: 'credential:resolvePending', accept: true }, insecure)).reason, 'wrong-host');
  assert.equal((await fake.send({ type: 'credential:pending' }, sender)).pending.password, 'new');
});

test('失效会话密钥不会使后台初始化失败，可用正确密码重新解锁', async () => {
  const first = loadBackground();
  await first.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'alice', password: 'saved' } });
  assert.equal((await first.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const other = await Crypto.deriveKey('wrong-password', Crypto.createKdf(10000));
  const raw = await Crypto.exportKey(other);
  const restarted = loadBackground({ store: first.store, session: new Map([['vaultKey', raw]]) });
  const status = await restarted.send({ type: 'vault:status' });
  assert.equal(status.ok, true, status.error); assert.equal(status.locked, true);
  assert.equal(restarted.session.has('vaultKey'), false);
  const unlock = await restarted.send({ type: 'vault:unlock', password: 'master-password' });
  assert.equal(unlock.ok, true, unlock.error);
  assert.equal((await restarted.send({ type: 'vault:list' })).vault.entries[0].password, 'saved');
});

test('不能清除会话密钥时锁定必须报错，不能假称已锁定', async () => {
  const fake = loadBackground();
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  fake.api.storage.session.remove = async () => { throw new Error('session unavailable'); };
  const result = await fake.send({ type: 'vault:lock' });
  assert.equal(result.ok, false); assert.match(result.error, /无法清除会话密钥/);
  assert.equal((await fake.send({ type: 'vault:status' })).locked, false);
});

test('不能清除本机记住密钥时锁定必须报错', async () => {
  const fake = loadBackground();
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  assert.equal((await fake.send({ type: 'vault:rememberDevice', remember: true, days: 1 })).ok, true);
  const remove = fake.api.storage.local.remove;
  fake.api.storage.local.remove = async keys => {
    if (keys === 'rememberedKey') throw new Error('storage unavailable');
    return remove(keys);
  };
  const result = await fake.send({ type: 'vault:lock' });
  assert.equal(result.ok, false); assert.match(result.error, /无法清除本机记住/);
  assert.ok(fake.store.get('rememberedKey').key);
});

test('自动配置备份在密码库锁定时可运行且不会读取密码库', async () => {
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'alice', password: 'saved' } });
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const session = await fake.send({ type: 'configBackup:session' });
  assert.equal(session.ok, true, session.error);
  const source = { id: 'tg', name: 'Telegram config', type: 'telegram', enabled: true, botToken: '12345:' + 'x'.repeat(22), chatId: '42' };
  const saved = await fake.send({ type: 'configBackup:saveSources', sources: [source], key: session.key, kdf: session.kdf, revision: session.revision });
  assert.equal(saved.ok, true, saved.error);
  assert.equal((await fake.send({ type: 'configBackup:setAuto', enabled: true, key: session.key })).ok, true);
  assert.equal((await fake.send({ type: 'vault:lock' })).ok, true);

  const originalGet = fake.api.storage.local.get, originalFetch = global.fetch;
  let uploaded = null;
  fake.api.storage.local.get = async keys => {
    if (keys === 'vaultCache' || (Array.isArray(keys) && keys.includes('vaultCache'))) throw new Error('connection backup must not read vaultCache');
    return originalGet(keys);
  };
  global.fetch = async (_url, options) => {
    uploaded = options.body.get('document');
    return Response.json({ ok: true, result: { message_id: 7, chat: { id: 42 }, document: { file_id: 'config-file' } } });
  };
  try {
    const result = await fake.send({ type: 'configBackup:run' });
    assert.equal(result.ok, true, result.report || result.error);
    assert.ok(uploaded);
    assert.equal(uploaded.name, 'pwdmg-config.json');
    const envelope = Crypto.parseEnvelope(await uploaded.text());
    const text = await Crypto.decryptText(envelope, await Crypto.importKey(session.key));
    const config = ConfigBackup.parseStrict(text);
    assert.equal(config.connections.sources[0].name, source.name);
    assert.doesNotMatch(text, /saved|\"entries\"|\"tombstones\"/);
    assert.ok(fake.store.get('configBackupLastStatus'));
  } finally { fake.api.storage.local.get = originalGet; global.fetch = originalFetch; }
  assert.equal((await fake.send({ type: 'vault:list' })).locked, true);
});

test('读取本地历史失败或历史格式损坏时，不覆盖旧快照或删除账号', async () => {
  for (const kind of ['read-error', 'invalid-history']) {
    const fake = loadBackground();
    const saved = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'alice', password: 'saved' } });
    const history = kind === 'invalid-history' ? [{ broken: true }] : [{ at: 'old', text: 'original' }];
    fake.store.set('vaultHistory', history);
    const get = fake.api.storage.local.get;
    if (kind === 'read-error') fake.api.storage.local.get = async keys => { if (keys === 'vaultHistory') throw new Error('unavailable'); return get(keys); };
    const result = await fake.send({ type: 'vault:deleteEntry', id: saved.entry.id });
    assert.equal(result.ok, false); assert.match(result.error, /历史快照/);
    assert.deepEqual(fake.store.get('vaultHistory'), history);
    assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'saved');
  }
});

test('密码库过大无法保存操作前快照时，删除和导入不会破坏本地数据', async () => {
  const fake = loadBackground();
  const vault = Vault.put(Vault.empty(), { url: 'https://example.com', username: 'alice', password: 'saved', notes: 'x'.repeat(4 * 1024 * 1024) });
  fake.store.set('vaultCache', { encrypted: false, vault: vault.vault });
  const removed = await fake.send({ type: 'vault:deleteEntry', id: vault.entry.id });
  assert.equal(removed.ok, false); assert.match(removed.error, /快照/);
  const imported = Vault.serialize(Vault.put(Vault.empty(), { url: 'https://other.example', username: 'bob', password: 'imported' }).vault);
  const result = await fake.send({ type: 'vault:import', text: imported });
  assert.equal(result.ok, false); assert.match(result.error, /快照/);
  const list = await fake.send({ type: 'vault:list' });
  assert.equal(list.vault.entries.length, 1);
  assert.equal(list.vault.entries[0].password, 'saved');
  assert.equal(list.vault.entries[0].notes.length, 4 * 1024 * 1024);
});

test('关闭加密清理密钥失败时保留加密状态及本地密文', async () => {
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'alice', password: 'saved' } });
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  fake.api.storage.session.remove = async () => { throw new Error('unavailable'); };
  const result = await fake.send({ type: 'vault:disableEncryption' });
  assert.equal(result.ok, false); assert.match(result.error, /无法清除会话密钥/);
  const list = await fake.send({ type: 'vault:list' });
  assert.equal(list.encrypted, true); assert.equal(list.vault.entries[0].password, 'saved');
  assert.equal(fake.store.get('vaultCache').encrypted, true);
  assert.doesNotMatch(JSON.stringify(fake.store.get('vaultCache')), /saved/);
});

test('历史快照时间相同时按稳定 ID 恢复，旧快照歧义时停止', async () => {
  const fake = loadBackground(), at = '2026-01-01T00:00:00.000Z';
  const a = Vault.put(Vault.empty(), { url: 'https://a.example', username: 'a', password: 'aaa' }).vault;
  const b = Vault.put(Vault.empty(), { url: 'https://b.example', username: 'b', password: 'bbb' }).vault;
  fake.store.set('vaultHistory', [{ id: 'one', at, text: Vault.serialize(a) }, { id: 'two', at, text: Vault.serialize(b) }]);
  const ambiguous = await fake.send({ type: 'vault:restoreHistory', at });
  assert.equal(ambiguous.ok, false); assert.match(ambiguous.error, /不唯一/);
  const selected = await fake.send({ type: 'vault:restoreHistory', id: 'two', at });
  assert.equal(selected.ok, true, selected.error);
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'bbb');
});

test('删除等待快照期间账号改到其他站点时，原站点不能继续删除', async () => {
  const fake = loadBackground();
  const saved = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://one.example', username: 'alice', password: 'pw' } });
  let release, arrived;
  const paused = new Promise(resolve => { arrived = resolve; }), resume = new Promise(resolve => { release = resolve; });
  const set = fake.api.storage.local.set;
  fake.api.storage.local.set = async items => { if (items.vaultHistory) { arrived(); await resume; } return set(items); };
  const deleting = fake.send({ type: 'credential:delete', id: saved.entry.id }, { url: 'https://one.example' });
  await paused;
  const edit = await fake.send({ type: 'vault:saveEntry', entry: { id: saved.entry.id, url: 'https://two.example', host: 'two.example', username: 'alice', password: 'pw' } });
  assert.equal(edit.ok, true);
  release();
  const result = await deleting;
  assert.equal(result.ok, false); assert.match(result.error, /不匹配/);
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].host, 'two.example');
});

test('行为设置通过后台队列合并，不能修改同步凭据，旧多槽标记不再参与判断', async () => {
  const fake = loadBackground();
  const url = 'https://dav.example/vault.json';
  fake.store.set('settings', { webdavUrl: url, webdavRotationConsent: url, username: 'original' });
  const results = await Promise.all([
    fake.send({ type: 'settings:saveBehavior', patch: { autoPrompt: false, username: 'attacker' } }),
    fake.send({ type: 'settings:saveBehavior', patch: { autoFillSingle: false } }),
  ]);
  assert.ok(results.every(r => r.ok));
  assert.equal(fake.store.get('settings').username, 'original');
  assert.equal(fake.store.get('settings').autoPrompt, false);
  assert.equal(fake.store.get('settings').autoFillSingle, false);
  assert.equal(Object.prototype.hasOwnProperty.call(fake.store.get('settings'), 'webdavRotationConsent'), false);
  const stale = await fake.send({ type: 'settings:saveBehavior', patch: { webdavRotationConsent: 'https://other.example/vault.json' } });
  assert.equal(stale.ok, true);
  assert.equal(Object.prototype.hasOwnProperty.call(fake.store.get('settings'), 'webdavRotationConsent'), false);
});

test('共享模式无法清除本机记住密钥时拒绝假报开启', async () => {
  const fake = loadBackground();
  fake.store.set('settings', { sharedMode: false, rememberDevice: true });
  fake.store.set('rememberedKey', { key: 'secret' });
  const remove = fake.api.storage.local.remove;
  fake.api.storage.local.remove = async key => { if (key === 'rememberedKey') throw new Error('denied'); return remove(key); };
  const result = await fake.send({ type: 'settings:saveBehavior', patch: { sharedMode: true } });
  assert.equal(result.ok, false); assert.match(result.error, /无法清除本机记住/);
  assert.equal(fake.store.get('settings').sharedMode, false);
  assert.equal(fake.store.get('rememberedKey').key, 'secret');
});

test('读取待确认密码期间锁定不会向页面返回密码', async () => {
  const fake = loadBackground();
  const sender = { url: 'https://example.com/login' };
  await fake.send({ type: 'vault:saveEntry', entry: { url: sender.url, username: 'alice', password: 'old' } });
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  assert.equal((await fake.send({ type: 'credential:capture', username: 'alice', password: 'new' }, sender)).reason, 'password-changed');
  const get = fake.api.storage.local.get;
  let resume, arrived;
  const paused = new Promise(resolve => { arrived = resolve; });
  const gate = new Promise(resolve => { resume = resolve; });
  let intercepted = false;
  fake.api.storage.local.get = async keys => { if (keys === 'settings' && !intercepted) { intercepted = true; arrived(); await gate; } return get(keys); };
  try {
    const reading = fake.send({ type: 'credential:pending' }, sender);
    await paused;
    assert.equal((await fake.send({ type: 'vault:lock' })).ok, true);
    resume();
    assert.equal((await reading).pending, null);
    assert.equal((await fake.send({ type: 'credential:pending' }, sender)).pending, null);
  } finally { resume(); fake.api.storage.local.get = get; }
});

test('待确认密码写入期间锁定不会在锁定后留下新密码', async () => {
  const fake = loadBackground();
  const sender = { url: 'https://example.com/login' };
  await fake.send({ type: 'vault:saveEntry', entry: { url: sender.url, username: 'alice', password: 'old' } });
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const set = fake.api.storage.session.set;
  let resume, arrived;
  const paused = new Promise(resolve => { arrived = resolve; });
  const gate = new Promise(resolve => { resume = resolve; });
  fake.api.storage.session.set = async items => { if (items.pendingChange) { arrived(); await gate; } return set(items); };
  try {
    const capture = fake.send({ type: 'credential:capture', username: 'alice', password: 'new' }, sender);
    await paused;
    assert.equal((await fake.send({ type: 'vault:lock' })).ok, true);
    resume();
    assert.equal((await capture).reason, 'locked');
    assert.equal(fake.session.has('pendingChange'), false);
  } finally { resume(); fake.api.storage.session.set = set; }
});

test('清除待确认密码失败不会静默报告锁定成功', async () => {
  const fake = loadBackground();
  const sender = { url: 'https://example.com/login' };
  await fake.send({ type: 'vault:saveEntry', entry: { url: sender.url, username: 'alice', password: 'old' } });
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  assert.equal((await fake.send({ type: 'credential:capture', username: 'alice', password: 'new' }, sender)).reason, 'password-changed');
  const remove = fake.api.storage.session.remove;
  fake.api.storage.session.remove = async key => { if (key === 'pendingChange') throw new Error('denied'); return remove(key); };
  try {
    const result = await fake.send({ type: 'vault:lock' });
    assert.equal(result.ok, false); assert.match(result.error, /无法清除待确认密码/);
    assert.equal((await fake.send({ type: 'credential:pending' }, sender)).pending, null);
  } finally { fake.api.storage.session.remove = remove; }
});

test('待确认密码清除已提交但响应丢失后，解锁不会从内存回退复活', async () => {
  const fake = loadBackground();
  const sender = { url: 'https://example.com/login' };
  await fake.send({ type: 'vault:saveEntry', entry: { url: sender.url, username: 'alice', password: 'old' } });
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const captured = await fake.send({ type: 'credential:capture', username: 'alice', password: 'new' }, sender);
  assert.equal(captured.reason, 'password-changed');
  assert.equal((await fake.send({ type: 'credential:pending' }, sender)).pending.password, 'new');
  const remove = fake.api.storage.session.remove;
  fake.api.storage.session.remove = async key => {
    await remove(key);
    if (key === 'pendingChange') throw new Error('response lost after commit');
  };
  try {
    const locked = await fake.send({ type: 'vault:lock' });
    assert.equal(locked.ok, true, '回读确认删除已提交后可以安全完成锁定');
    assert.equal(locked.locked, true);
    assert.equal(fake.session.has('pendingChange'), false);
  } finally { fake.api.storage.session.remove = remove; }
  assert.equal((await fake.send({ type: 'vault:unlock', password: 'master-password' })).ok, true);
  assert.equal((await fake.send({ type: 'credential:pending' }, sender)).pending, null);
});

test('自动保存后的撤销不会删除已经编辑过的账号', async () => {
  const fake = loadBackground();
  const sender = { url: 'https://example.com/login' };
  const saved = await fake.send({ type: 'credential:capture', username: 'alice', password: 'first' }, sender);
  assert.equal(saved.action, 'created'); assert.ok(saved.entry.updatedAt);
  const edited = await fake.send({ type: 'vault:saveEntry', entry: { id: saved.entry.id, password: 'changed' } });
  assert.equal(edited.ok, true);
  const undo = await fake.send({ type: 'credential:delete', id: saved.entry.id, expectedUpdatedAt: saved.entry.updatedAt }, sender);
  assert.equal(undo.ok, false); assert.match(undo.error, /账号已发生变化/);
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'changed');
});

test('撤销保存等待快照期间账号被编辑不会删除新版本', async () => {
  const fake = loadBackground();
  const sender = { url: 'https://example.com/login' };
  const saved = await fake.send({ type: 'credential:capture', username: 'alice', password: 'first' }, sender);
  let release, arrived;
  const paused = new Promise(resolve => { arrived = resolve; }), gate = new Promise(resolve => { release = resolve; });
  const set = fake.api.storage.local.set;
  fake.api.storage.local.set = async items => { if (items.vaultHistory) { arrived(); await gate; } return set(items); };
  try {
    const undo = fake.send({ type: 'credential:delete', id: saved.entry.id, expectedUpdatedAt: saved.entry.updatedAt }, sender);
    await paused;
    assert.equal((await fake.send({ type: 'vault:saveEntry', entry: { id: saved.entry.id, password: 'changed' } })).ok, true);
    release();
    assert.equal((await undo).ok, false);
    assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'changed');
  } finally { release(); fake.api.storage.local.set = set; }
});

test('其他页面更换待确认密码后，旧确认不能更新或拒绝新密码', async () => {
  const fake = loadBackground(), sender = { url: 'https://example.com/login' };
  await fake.send({ type: 'vault:saveEntry', entry: { url: sender.url, username: 'alice', password: 'old' } });
  const first = await fake.send({ type: 'credential:capture', username: 'alice', password: 'first' }, sender);
  const second = await fake.send({ type: 'credential:capture', username: 'alice', password: 'second' }, sender);
  assert.ok(first.pendingToken); assert.notEqual(first.pendingToken, second.pendingToken);
  for (const accept of [false, true]) {
    const stale = await fake.send({ type: 'credential:resolvePending', accept, pendingToken: first.pendingToken }, sender);
    assert.equal(stale.ok, false); assert.equal(stale.reason, 'pending-changed');
  }
  assert.equal((await fake.send({ type: 'credential:pending' }, sender)).pending.password, 'second');
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'old');
  assert.equal((await fake.send({ type: 'credential:resolvePending', accept: true, pendingToken: second.pendingToken }, sender)).saved, true);
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'second');
});

test('待确认密码不能覆盖期间变化的账号，也不能重建已删除账号', async () => {
  const sender = { url: 'https://example.com/login' };
  const changed = loadBackground();
  const original = await changed.send({ type: 'vault:saveEntry', entry: { url: sender.url, username: 'alice', password: 'old' } });
  const pending = await changed.send({ type: 'credential:capture', username: 'alice', password: 'candidate' }, sender);
  assert.equal(pending.reason, 'password-changed');
  assert.equal((await changed.send({ type: 'vault:saveEntry', entry: { id: original.entry.id, password: 'newer-from-another-page' } })).ok, true);
  const stale = await changed.send({ type: 'credential:resolvePending', accept: true, pendingToken: pending.pendingToken }, sender);
  assert.equal(stale.ok, false); assert.equal(stale.reason, 'stale-pending');
  assert.equal((await changed.send({ type: 'credential:pending' }, sender)).pending, null);
  assert.equal((await changed.send({ type: 'vault:list' })).vault.entries[0].password, 'newer-from-another-page');

  const removed = loadBackground();
  const created = await removed.send({ type: 'vault:saveEntry', entry: { url: sender.url, username: 'alice', password: 'old' } });
  const secondPending = await removed.send({ type: 'credential:capture', username: 'alice', password: 'candidate' }, sender);
  assert.equal((await removed.send({ type: 'vault:deleteEntry', id: created.entry.id })).ok, true);
  const staleDelete = await removed.send({ type: 'credential:resolvePending', accept: true, pendingToken: secondPending.pendingToken }, sender);
  assert.equal(staleDelete.ok, false); assert.equal(staleDelete.reason, 'stale-pending');
  assert.equal((await removed.send({ type: 'credential:pending' }, sender)).pending, null);
  assert.equal((await removed.send({ type: 'vault:list' })).vault.entries.length, 0);
});

test('旧的编辑或删除请求不能覆盖其他页面的新账号内容', async () => {
  const fake = loadBackground();
  const saved = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'alice', password: 'old' } });
  const edited = await fake.send({ type: 'vault:saveEntry', entry: { id: saved.entry.id, password: 'new' }, expectedUpdatedAt: saved.entry.updatedAt });
  assert.equal(edited.ok, true);
  const stale = await fake.send({ type: 'vault:saveEntry', entry: { ...saved.entry, username: 'stale' }, expectedUpdatedAt: saved.entry.updatedAt });
  assert.equal(stale.ok, false); assert.match(stale.error, /其他页面或设备更改/);
  const removed = await fake.send({ type: 'vault:deleteEntry', id: saved.entry.id, expectedUpdatedAt: saved.entry.updatedAt });
  assert.equal(removed.ok, false); assert.match(removed.error, /其他页面或设备更改/);
  const entry = (await fake.send({ type: 'vault:list' })).vault.entries[0];
  assert.equal(entry.password, 'new'); assert.equal(entry.username, 'alice');
});

test('空导入和空本地历史不能替换或改变密码库', async () => {
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'alice', password: 'saved' } });
  const emptyImport = await fake.send({ type: 'vault:import', text: '' });
  assert.equal(emptyImport.ok, false); assert.match(emptyImport.error, /为空/);
  fake.store.set('vaultHistory', [{ id: 'empty', at: new Date().toISOString(), text: '' }]);
  const history = await fake.send({ type: 'vault:restoreHistory', id: 'empty' });
  assert.equal(history.ok, false); assert.match(history.error, /为空/);
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'saved');
});

test('损坏账号或未知版本的密码库 JSON 导入不会静默丢行', async () => {
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'alice', password: 'saved' } });
  for (const text of ['{"entries":[{"username":"broken","password":"pw"}]}', '{"version":2,"entries":[]}']) {
    const imported = await fake.send({ type: 'vault:import', text });
    assert.equal(imported.ok, false); assert.match(imported.error, /无效账号|版本不受支持/);
    assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'saved');
  }
});

test('开启共享模式与本机记住密钥并发时不会留下本机密钥', async () => {
  const fake = loadBackground();
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const set = fake.api.storage.local.set;
  let release, arrived;
  const paused = new Promise(resolve => { arrived = resolve; }), gate = new Promise(resolve => { release = resolve; });
  fake.api.storage.local.set = async items => { if (items.rememberedKey) { arrived(); await gate; } return set(items); };
  try {
    const remember = fake.send({ type: 'vault:rememberDevice', remember: true, days: 7 });
    await paused;
    const shared = fake.send({ type: 'settings:saveBehavior', patch: { sharedMode: true } });
    release();
    assert.equal((await remember).ok, true);
    assert.equal((await shared).ok, true);
    assert.equal(fake.store.has('rememberedKey'), false);
    assert.equal(fake.store.get('settings').sharedMode, true);
    assert.equal(fake.store.get('settings').rememberDevice, false);
  } finally { release(); fake.api.storage.local.set = set; }
});

test('旧多槽确认标记不会阻止行为设置保存', async () => {
  const fake = loadBackground();
  fake.store.set('settings', { sharedMode: false, webdavUrl: 'https://new.example/vault.json', rememberDevice: true });
  fake.store.set('rememberedKey', { key: 'remembered-secret' });
  const result = await fake.send({ type: 'settings:saveBehavior', patch: { sharedMode: true, webdavRotationConsent: 'https://old.example/vault.json' } });
  assert.equal(result.ok, true, result.error);
  assert.equal(fake.store.get('rememberedKey'), undefined);
  assert.equal(fake.store.get('settings').sharedMode, true);
});

test('自动备份准备阶段发生临时存储错误仍会排队重试', async () => {
  const fake = loadBackground();
  fake.store.set('backupAutoKey', 'present');
  const get = fake.api.storage.local.get;
  let failed = false;
  fake.api.storage.local.get = async keys => {
    if (Array.isArray(keys) && keys.includes('encryptedBackupSources') && !failed) { failed = true; throw new Error('temporary storage error'); }
    return get(keys);
  };
  try {
    for (const handler of fake.listeners.alarm) handler({ name: 'pwdmg-config-backup' });
    await waitFor(() => fake.alarms.has('pwdmg-config-backup'));
    assert.equal(fake.alarms.get('pwdmg-config-backup').delayInMinutes, 5);
    assert.match(fake.store.get('configBackupLastStatus').text, /temporary storage error/);
  } finally { fake.api.storage.local.get = get; }
});

test('本地改密已提交但历史迁移失败时提示新密码已生效', async () => {
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'a', password: 'secret' } });
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'old-password' })).ok, true);
  const get = fake.api.storage.local.get;
  fake.api.storage.local.get = async key => { if (key === 'vaultHistory') throw new Error('temporary history failure'); return get(key); };
  let result;
  try { result = await fake.send({ type: 'vault:changeMasterPassword', oldPassword: 'old-password', newPassword: 'new-password' }); }
  finally { fake.api.storage.local.get = get; }
  assert.equal(result.ok, false); assert.match(result.error, /本地主密码已修改为新密码/);
  assert.match(result.error, /保留新旧主密码/);
  assert.equal((await fake.send({ type: 'vault:lock' })).ok, true);
  assert.equal((await fake.send({ type: 'vault:unlock', password: 'new-password' })).ok, true);
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'secret');
});

test('远端改密已写入后本地快照迁移失败时明确警告保留新旧主密码', async t => {
  const server = await startWebDavServer(); t.after(() => server.close());
  const fake = loadBackground();
  fake.store.set('settings', { webdavUrl: server.baseUrl + '/vault.json', webdavRotationConsent: server.baseUrl + '/vault.json', authType: 'none' });
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'a', password: 'secret' } });
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'old-password' })).ok, true);
  await fake.send({ type: 'vault:sync' });
  const originalSalt = fake.store.get('vaultCache').kdf.salt, set = fake.api.storage.local.set;
  let failed = false;
  fake.api.storage.local.set = async data => {
    if (!failed && data.vaultHistory && data.vaultHistory.some(item => { const env = Crypto.parseEnvelope(item.text); return env && env.kdf.salt !== originalSalt; })) { failed = true; throw new Error('history write failed'); }
    return set(data);
  };
  let result;
  try { result = await fake.send({ type: 'vault:changeMasterPassword', oldPassword: 'old-password', newPassword: 'new-password' }); }
  finally { fake.api.storage.local.set = set; }
  assert.equal(failed, true); assert.equal(result.ok, false);
  assert.match(result.error, /远端已使用新主密码/); assert.match(result.error, /保留新旧主密码/);
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'secret');
});

test('修改主密码前同步源发生变化时不再向旧同步源改密', async t => {
  const server = await startWebDavServer(); t.after(() => server.close());
  const fake = loadBackground();
  const originalSettings = { webdavUrl: server.baseUrl + '/old.json', webdavRotationConsent: server.baseUrl + '/old.json', authType: 'none' };
  fake.store.set('settings', originalSettings);
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'a', password: 'secret' } });
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'old-password' })).ok, true);
  await fake.send({ type: 'vault:sync' });
  const get = fake.api.storage.local.get; let settingsReads = 0, changed = false;
  fake.api.storage.local.get = async keys => {
    const value = await get(keys);
    if (keys === 'settings' && ++settingsReads === 2) {
      fake.store.set('settings', { ...originalSettings, webdavUrl: server.baseUrl + '/new.json', webdavRotationConsent: server.baseUrl + '/new.json' });
      changed = true;
    }
    return value;
  };
  let result;
  try { result = await fake.send({ type: 'vault:changeMasterPassword', oldPassword: 'old-password', newPassword: 'new-password' }); }
  finally { fake.api.storage.local.get = get; }
  assert.equal(changed, true); assert.equal(result.ok, false); assert.match(result.error, /同步源或连接设置已变化/);
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'secret');
});

test('没有同步源时关闭加密是本地成功而不是上传失败', async () => {
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'a', password: 'secret' } });
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const result = await fake.send({ type: 'vault:disableEncryption' });
  assert.equal(result.ok, true, result.error); assert.equal(result.localOnly, true);
  const state = await fake.send({ type: 'vault:list' });
  assert.equal(state.encrypted, false); assert.equal(state.vault.entries[0].password, 'secret');
  assert.ok(fake.store.get('vaultCache').vault);
});

test('关闭加密过程中本地设置写入失败时提示状态不确定并保留原密文', async () => {
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'a', password: 'secret' } });
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const before = JSON.stringify(fake.store.get('vaultCache'));
  const set = fake.api.storage.local.set;
  fake.api.storage.local.set = async data => { if (data.settings) throw new Error('settings unavailable'); return set(data); };
  let result;
  try { result = await fake.send({ type: 'vault:disableEncryption' }); }
  finally { fake.api.storage.local.set = set; }
  assert.equal(result.ok, false); assert.match(result.error, /结果未确认/); assert.match(result.error, /保留该密码/);
  assert.equal(JSON.stringify(fake.store.get('vaultCache')), before);
  const restarted = loadBackground({ store: fake.store });
  assert.equal((await restarted.send({ type: 'vault:unlock', password: 'master-password' })).ok, true);
  assert.equal((await restarted.send({ type: 'vault:list' })).vault.entries[0].password, 'secret');
});

test('本地改密前新增同步源时停止而不造成远端与本机密码不一致', async () => {
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'a', password: 'secret' } });
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'old-password' })).ok, true);
  const get = fake.api.storage.local.get; let reads = 0, changed = false;
  fake.api.storage.local.get = async keys => {
    const value = await get(keys);
    if (keys === 'settings' && ++reads === 1) {
      fake.store.set('settings', { ...value.settings, webdavUrl: 'https://example.com/vault.json' });
      changed = true;
    }
    return value;
  };
  let result;
  try { result = await fake.send({ type: 'vault:changeMasterPassword', oldPassword: 'old-password', newPassword: 'new-password' }); }
  finally { fake.api.storage.local.get = get; }
  assert.equal(changed, true); assert.equal(result.ok, false); assert.match(result.error, /同步源或连接设置已变化/);
  assert.equal((await fake.send({ type: 'vault:lock' })).ok, true);
  assert.equal((await fake.send({ type: 'vault:unlock', password: 'old-password' })).ok, true);
});

test('启用加密时历史读取失败明确提示本地可能仍有明文', async () => {
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'a', password: 'secret' } });
  const get = fake.api.storage.local.get;
  fake.api.storage.local.get = async keys => { if (keys === 'vaultHistory') throw new Error('history unavailable'); return get(keys); };
  let result;
  try { result = await fake.send({ type: 'vault:enableEncryption', password: 'master-password' }); }
  finally { fake.api.storage.local.get = get; }
  assert.equal(result.ok, false); assert.match(result.error, /加密结果未确认/); assert.match(result.error, /仍有明文/);
  assert.equal(fake.store.get('vaultCache').vault.entries[0].password, 'secret');
});

test('拉取加密远端迁移历史期间的新账号不能被远端覆盖', async t => {
  const server = await startWebDavServer(); t.after(() => server.close());
  const fake = loadBackground();
  fake.store.set('settings', { webdavUrl: server.baseUrl + '/vault.json', webdavRotationConsent: server.baseUrl + '/vault.json', authType: 'none' });
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://one.example', username: 'one', password: 'p1' } });
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  await fake.send({ type: 'vault:sync' });
  const get = fake.api.storage.local.get; let reads = 0, release, arrived;
  const blocked = new Promise(resolve => { arrived = resolve; });
  const gate = new Promise(resolve => { release = resolve; });
  fake.api.storage.local.get = async keys => {
    if (keys === 'vaultHistory' && ++reads === 2) { arrived(); await gate; }
    return get(keys);
  };
  const pulling = fake.send({ type: 'vault:pull' });
  try {
    await Promise.race([blocked, new Promise((_, reject) => setTimeout(() => reject(new Error('历史迁移未开始')), 5000))]);
    const saved = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://two.example', username: 'two', password: 'p2' } });
    assert.equal(saved.ok, true);
  } finally { release(); }
  const result = await pulling;
  fake.api.storage.local.get = get;
  assert.equal(result.ok, false); assert.match(result.error, /本地数据已变化/);
  assert.deepEqual((await fake.send({ type: 'vault:list' })).vault.entries.map(e => e.username).sort(), ['one', 'two']);
});

test('本地明文有未同步账号时遇到加密远端，不丢本地记录并可解锁合并', async t => {
  const server = await startWebDavServer(); t.after(() => server.close());
  const settings = { webdavUrl: server.baseUrl + '/vault.json', webdavRotationConsent: server.baseUrl + '/vault.json', authType: 'none' };
  const remote = loadBackground(); remote.store.set('settings', settings);
  await remote.send({ type: 'vault:saveEntry', entry: { url: 'https://remote.example', username: 'remote', password: 'remote-secret' } });
  assert.equal((await remote.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const local = loadBackground();
  await local.send({ type: 'vault:saveEntry', entry: { url: 'https://local.example', username: 'local', password: 'local-secret' } });
  local.store.set('settings', settings);
  const sync = await local.send({ type: 'vault:sync' });
  assert.equal(sync.ok, false); assert.equal(sync.locked, true, JSON.stringify(sync));
  assert.equal(local.store.get('vaultCache').vault.entries[0].password, 'local-secret');
  const unlock = await local.send({ type: 'vault:unlock', password: 'master-password' });
  assert.equal(unlock.ok, true, unlock.error);
  assert.deepEqual((await local.send({ type: 'vault:list' })).vault.entries.map(e => e.username).sort(), ['local', 'remote']);
});

test('缺少或不可信的框架地址不能被视为扩展页面执行特权操作', async () => {
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://bank.example', username: 'alice', password: 'secret' } });
  for (const sender of [
    { tab: { id: 1, url: 'https://bank.example' } },
    { url: 'about:blank', tab: { id: 1, url: 'https://bank.example' } },
    { url: 'blob:https://bank.example/abc', tab: { id: 1, url: 'https://bank.example' } },
    { url: 'chrome-extension://other-extension/options.html', tab: { id: 1 } },
    {},
    { url: 'about:blank' },
    { url: 'chrome-extension://other-extension/options.html' },
    { id: 'other-extension' },
  ]) {
    assert.equal((await fake.send({ type: 'vault:export' }, sender)).ok, false);
    assert.equal((await fake.send({ type: 'credential:delete', id: 'missing' }, sender)).ok, false);
  }
  assert.equal((await fake.send({ type: 'vault:export' }, { url: 'https://bank.example' })).ok, false);
  const trusted = await fake.send({ type: 'vault:export' }, { url: 'chrome-extension://pwdmg-test-extension/src/options/options.html', tab: { id: 2 } });
  assert.equal(trusted.ok, true); assert.match(trusted.text, /secret/);
  const trustedWithoutUrl = await fake.send({ type: 'vault:export' }, { id: 'pwdmg-test-extension' });
  assert.equal(trustedWithoutUrl.ok, true); assert.match(trustedWithoutUrl.text, /secret/);
});

test('WebDAV 流读取拒绝无效 UTF-8；无流回退不分配不受限的 arrayBuffer', async () => {
  const original = global.fetch;
  const bytes = Uint8Array.from([123, 34, 112, 34, 58, 34, 0xff, 34, 125]);
  try {
    global.fetch = async () => new Response(bytes);
    await assert.rejects(Webdav.createClient({ url: 'https://example.com/vault.json' }).read(), /有效 UTF-8/);
    let arrayBufferCalls = 0;
    for (const headers of [new Headers(), new Headers({ 'content-length': '2' })]) {
      global.fetch = async () => ({ ok: true, status: 200, body: null, headers, arrayBuffer: async () => { arrayBufferCalls++; return bytes.buffer; } });
      await assert.rejects(Webdav.createClient({ url: 'https://example.com/vault.json' }).read(), error => error.code === 'unsafe-size');
    }
    assert.equal(arrayBufferCalls, 0, '缺失或不可信 Content-Length 不得放行完整响应分配');
  } finally { global.fetch = original; }
});

test('HTTP 页面自动记录不能降级覆盖已有 HTTPS 账号，即使请求强制更新', async () => {
  const fake = loadBackground();
  const saved = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com/login', username: 'alice', password: 'https-secret' } });
  assert.equal(saved.ok, true);
  const capture = await fake.send({ type: 'credential:capture', username: 'alice', password: 'http-password', force: true }, { url: 'http://example.com/login', tab: { id: 1 } });
  assert.equal(capture.saved, false); assert.equal(capture.reason, 'insecure-existing');
  const list = await fake.send({ type: 'vault:list' });
  assert.equal(list.vault.entries.length, 1); assert.equal(list.vault.entries[0].password, 'https-secret');
  assert.equal((await fake.send({ type: 'content:getState' }, { url: 'http://example.com/login', tab: { id: 1 } })).entries.length, 0);
});

test('旧页面的强制更新标志不能绕过后台当前的密码变更确认设置', async () => {
  const fake = loadBackground();
  const sender = { url: 'https://example.com/login', tab: { id: 1 } };
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'alice', password: 'old' } });
  const result = await fake.send({ type: 'credential:capture', username: 'alice', password: 'new', force: true }, sender);
  assert.equal(result.saved, false); assert.equal(result.reason, 'password-changed');
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'old');
  const confirmed = await fake.send({ type: 'credential:resolvePending', accept: true, pendingToken: result.pendingToken }, sender);
  assert.equal(confirmed.saved, true); assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'new');
  fake.store.set('settings', { confirmPasswordChange: false });
  const automatic = await fake.send({ type: 'credential:capture', username: 'alice', password: 'newer' }, sender);
  assert.equal(automatic.saved, true); assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'newer');
});

test('自动记录等待期间开启密码变更确认后不得直接覆盖', async () => {
  const fake = loadBackground(); const sender = { url: 'https://example.com/login', tab: { id: 1 } };
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'alice', password: 'old' } });
  fake.store.set('settings', { confirmPasswordChange: false });
  const get = fake.api.storage.session.get; let arrived, release;
  const blocked = new Promise(resolve => { arrived = resolve; }); const gate = new Promise(resolve => { release = resolve; });
  fake.api.storage.session.get = async keys => { if (keys === 'pendingChange') { arrived(); await gate; } return get(keys); };
  const capture = fake.send({ type: 'credential:capture', username: 'alice', password: 'new', force: true }, sender);
  try { await blocked; fake.store.set('settings', { confirmPasswordChange: true }); }
  finally { release(); }
  const result = await capture; fake.api.storage.session.get = get;
  assert.equal(result.reason, 'password-changed'); assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'old');
});

test('普通密码库变更落盘失败时回滚内存并保留已确认的本地版本', async () => {
  for (const operation of ['save', 'delete', 'used']) {
    let fake = loadBackground();
    const saved = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://persist.example', username: 'alice', password: 'initial' } });
    assert.equal(saved.ok, true, saved.error);
    const durableBefore = JSON.parse(JSON.stringify(fake.store.get('vaultCache')));
    const set = fake.api.storage.local.set;
    fake.api.storage.local.set = async items => {
      if (Object.prototype.hasOwnProperty.call(items, 'vaultCache')) throw Error('disk write failed');
      return set(items);
    };
    let result;
    if (operation === 'save') result = await fake.send({ type: 'vault:saveEntry', entry: { ...saved.entry, password: 'updated' }, expectedUpdatedAt: saved.entry.updatedAt });
    if (operation === 'delete') result = await fake.send({ type: 'vault:deleteEntry', id: saved.entry.id });
    if (operation === 'used') result = await fake.send({ type: 'credential:used', id: saved.entry.id });
    assert.equal(result.ok, false); assert.match(result.error, /disk write failed/);
    assert.match(result.error, /已撤销/);
    assert.deepEqual(fake.store.get('vaultCache'), durableBefore, '模拟存储拒绝时旧磁盘记录保持不变');
    const inMemory = (await fake.send({ type: 'vault:list' })).vault;
    assert.equal(inMemory.entries.length, 1);
    assert.equal(inMemory.entries[0].password, 'initial');
    assert.equal(inMemory.entries[0].useCount, 0);
    fake = loadBackground({ store: fake.store });
    const afterRestart = (await fake.send({ type: 'vault:list' })).vault;
    assert.equal(afterRestart.entries.length, 1);
    assert.equal(afterRestart.entries[0].password, 'initial');
    assert.equal(afterRestart.entries[0].useCount, 0);
  }
});

test('并发手动新增在写入队列中合并到同一个密码库', async () => {
  const fake = loadBackground();
  const results = await Promise.all([
    fake.send({ type: 'vault:saveEntry', entry: { url: 'https://one.persist.example', username: 'one', password: 'one-secret' } }),
    fake.send({ type: 'vault:saveEntry', entry: { url: 'https://two.persist.example', username: 'two', password: 'two-secret' } }),
  ]);
  assert.ok(results.every(result => result && result.ok));
  const entries = (await fake.send({ type: 'vault:list' })).vault.entries;
  assert.deepEqual(entries.map(entry => entry.username).sort(), ['one', 'two']);
  assert.deepEqual(fake.store.get('vaultCache').vault.entries.map(entry => entry.username).sort(), ['one', 'two']);
});

test('storage.local.set 已提交但响应失败时，回读确认后按成功处理', async () => {
  const fake = loadBackground();
  const saved = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://persist.example', username: 'alice', password: 'initial' } });
  assert.equal(saved.ok, true, saved.error);
  const set = fake.api.storage.local.set;
  fake.api.storage.local.set = async items => {
    await set(items);
    if (Object.prototype.hasOwnProperty.call(items, 'vaultCache')) throw new Error('response lost after commit');
  };
  const updated = await fake.send({ type: 'vault:saveEntry', entry: { ...saved.entry, password: 'committed' }, expectedUpdatedAt: saved.entry.updatedAt });
  assert.equal(updated.ok, true, updated.error);
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'committed');
  assert.equal(fake.store.get('vaultCache').vault.entries[0].password, 'committed');
});

test('加密库条目写入失败会保留原密文与解锁后的旧内容', async () => {
  const fake = loadBackground();
  const saved = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://persist.example', username: 'alice', password: 'initial' } });
  assert.equal(saved.ok, true, saved.error);
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const durableBefore = JSON.parse(JSON.stringify(fake.store.get('vaultCache')));
  const set = fake.api.storage.local.set;
  fake.api.storage.local.set = async items => {
    if (Object.prototype.hasOwnProperty.call(items, 'vaultCache')) throw new Error('cipher write failed');
    return set(items);
  };
  const result = await fake.send({ type: 'vault:saveEntry', entry: { ...saved.entry, password: 'replacement' }, expectedUpdatedAt: saved.entry.updatedAt });
  assert.equal(result.ok, false);
  assert.match(result.error, /已撤销/);
  assert.deepEqual(fake.store.get('vaultCache'), durableBefore);
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'initial');
  const restarted = loadBackground({ store: fake.store, session: fake.session });
  assert.equal((await restarted.send({ type: 'vault:list' })).vault.entries[0].password, 'initial');
});

test('本地提交结果无法核验时暂停后续同步和备份', async t => {
  const server = await startWebDavServer(); t.after(() => server.close());
  const fake = loadBackground();
  const saved = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://persist.example', username: 'alice', password: 'initial' } });
  assert.equal(saved.ok, true, saved.error);
  fake.store.set('settings', { webdavUrl: server.baseUrl + '/vault.json', webdavRotationConsent: server.baseUrl + '/vault.json', authType: 'none' });
  const set = fake.api.storage.local.set;
  const get = fake.api.storage.local.get;
  fake.api.storage.local.set = async items => {
    if (Object.prototype.hasOwnProperty.call(items, 'vaultCache')) throw new Error('storage response lost');
    return set(items);
  };
  fake.api.storage.local.get = async keys => {
    if (keys === 'vaultCache' || (Array.isArray(keys) && keys.includes('vaultCache'))) throw new Error('read-back unavailable');
    return get(keys);
  };
  const updated = await fake.send({ type: 'vault:saveEntry', entry: { ...saved.entry, password: 'uncertain' }, expectedUpdatedAt: saved.entry.updatedAt });
  assert.equal(updated.ok, false);
  assert.match(updated.error, /无法确认/);
  const listed = await fake.send({ type: 'vault:list' });
  assert.match(listed.notice, /无法确认/);
  const sync = await fake.send({ type: 'vault:sync' });
  assert.equal(sync.ok, false);
  assert.match(sync.error, /暂停/);
  assert.equal(server.calls.length, 0, '不确定的本地密码库不得上传');
  assert.equal(fake.store.get('vaultCache').vault.entries[0].password, 'initial');
});

test('批量导入的缓存写入失败会回滚内存状态', async () => {
  const operations = ['entries', 'import'];
  for (const operation of operations) {
    const fake = loadBackground();
    const saved = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://local.example', username: 'alice', password: 'local-secret' } });
    assert.equal(saved.ok, true, saved.error);
    const durableBefore = JSON.parse(JSON.stringify(fake.store.get('vaultCache')));
    const set = fake.api.storage.local.set;
    fake.api.storage.local.set = async items => {
      if (Object.prototype.hasOwnProperty.call(items, 'vaultCache')) throw new Error('disk full');
      return set(items);
    };
    const imported = Vault.serialize(Vault.upsert(Vault.empty(), { url: 'https://import.example', username: 'bob', password: 'import-secret' }).vault);
    let result;
    if (operation === 'entries') result = await fake.send({ type: 'vault:importEntries', entries: [{ url: 'https://import.example', username: 'bob', password: 'import-secret' }] });
    if (operation === 'import') result = await fake.send({ type: 'vault:import', text: imported });
    assert.equal(result.ok, false, operation);
    assert.match(result.error, /disk full/);
    assert.match(result.error, /已撤销/);
    assert.deepEqual(fake.store.get('vaultCache'), durableBefore);
    const inMemory = (await fake.send({ type: 'vault:list' })).vault;
    assert.deepEqual(inMemory.entries.map(entry => entry.password), ['local-secret']);
  }
});

test('远端拉取的本地提交失败会回滚替换并保留已确认缓存', async t => {
  const server = await startWebDavServer(); t.after(() => server.close());
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://local.example', username: 'alice', password: 'local-secret' } });
  await new Promise(resolve => setTimeout(resolve, 25));
  fake.store.set('settings', { webdavUrl: server.baseUrl + '/vault.json', authType: 'none' });
  server.seed('/vault.json', Vault.serialize(Vault.upsert(Vault.empty(), { url: 'https://remote.example', username: 'remote', password: 'remote-secret' }).vault));
  const durableBefore = JSON.parse(JSON.stringify(fake.store.get('vaultCache')));
  const set = fake.api.storage.local.set;
  fake.api.storage.local.set = async items => {
    if (Object.prototype.hasOwnProperty.call(items, 'vaultCache')) throw new Error('disk full');
    return set(items);
  };
  const result = await fake.send({ type: 'vault:pull' });
  assert.equal(result.ok, false); assert.match(result.error, /disk full/); assert.match(result.error, /已撤销/);
  assert.deepEqual(fake.store.get('vaultCache'), durableBefore);
  assert.deepEqual((await fake.send({ type: 'vault:list' })).vault.entries.map(entry => entry.password), ['local-secret']);
});

test('本地条目提交期间并发同步被暂停且不发出远端请求', async t => {
  const server = await startWebDavServer(); t.after(() => server.close());
  const fake = loadBackground();
  const saved = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://local.example', username: 'alice', password: 'local-secret' } });
  fake.store.set('settings', { webdavUrl: server.baseUrl + '/vault.json', webdavRotationConsent: server.baseUrl + '/vault.json', authType: 'none' });
  const initialSync = await fake.send({ type: 'vault:sync' });
  assert.equal(initialSync.ok, true, initialSync.error);
  await new Promise(resolve => setTimeout(resolve, 25));
  server.calls.length = 0;
  let writeStarted = false, enterWrite, releaseWrite;
  const writeEntered = new Promise(resolve => { enterWrite = resolve; });
  const writeGate = new Promise(resolve => { releaseWrite = resolve; });
  const set = fake.api.storage.local.set;
  fake.api.storage.local.set = async items => {
    if (Object.prototype.hasOwnProperty.call(items, 'vaultCache')) { writeStarted = true; enterWrite(); await writeGate; throw new Error('disk full'); }
    return set(items);
  };
  let mutationTask;
  try {
    mutationTask = fake.send({ type: 'vault:saveEntry', entry: { ...saved.entry, password: 'uncommitted-secret' } });
    await waitFor(() => writeStarted, { timeout: 5000, label: '本地提交已进入存储写入' });
    await writeEntered;
    const sync = await fake.send({ type: 'vault:sync' });
    assert.equal(sync.ok, false); assert.equal(sync.code, 'vault-commit-in-progress');
    assert.equal(server.calls.length, 0, '未确认的变更不得触发远端读写');
    releaseWrite();
    const mutation = await mutationTask;
    assert.equal(mutation.ok, false); assert.match(mutation.error, /已撤销/);
  } finally {
    releaseWrite(); fake.api.storage.local.set = set;
  }
  assert.equal(fake.store.get('vaultCache').vault.entries[0].password, 'local-secret');
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].password, 'local-secret');
});

test('强制上传在远端读取期间遇到不确定本地写入不会上传候选状态', async t => {
  const server = await startWebDavServer(); t.after(() => server.close());
  const fake = loadBackground();
  const saved = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://force.example', username: 'alice', password: 'confirmed-secret' } });
  fake.store.set('settings', { webdavUrl: server.baseUrl + '/vault.json', webdavRotationConsent: server.baseUrl + '/vault.json', authType: 'none' });
  const initial = await fake.send({ type: 'vault:sync' });
  assert.equal(initial.ok, true, initial.error);
  await new Promise(resolve => setTimeout(resolve, 25));
  server.calls.length = 0;
  const originalFetch = global.fetch;
  let entered, release, blocked = false;
  const remoteReadStarted = new Promise(resolve => { entered = resolve; });
  const readGate = new Promise(resolve => { release = resolve; });
  global.fetch = async (url, options) => {
    if (!blocked && options && options.method === 'GET') { blocked = true; entered(); await readGate; }
    return originalFetch(url, options);
  };
  const set = fake.api.storage.local.set, get = fake.api.storage.local.get;
  try {
    const push = fake.send({ type: 'vault:push' });
    await remoteReadStarted;
    fake.api.storage.local.set = async items => {
      if (Object.prototype.hasOwnProperty.call(items, 'vaultCache')) throw new Error('disk full');
      return set(items);
    };
    fake.api.storage.local.get = async keys => {
      if (keys === 'vaultCache' || (Array.isArray(keys) && keys.includes('vaultCache'))) throw new Error('read-back unavailable');
      return get(keys);
    };
    const mutation = await fake.send({ type: 'vault:saveEntry', entry: { ...saved.entry, password: 'unconfirmed-force-secret' } });
    assert.equal(mutation.ok, false); assert.match(mutation.error, /无法核实/);
    release();
    const result = await push;
    assert.equal(result.ok, false);
    assert.match(result.error, /无法核实|无法确认/);
    assert.equal(server.calls.some(call => call.method === 'PUT'), false, '强制上传不得写入未确认的内存候选');
  } finally {
    release(); global.fetch = originalFetch; fake.api.storage.local.set = set; fake.api.storage.local.get = get;
  }
  assert.equal(fake.store.get('vaultCache').vault.entries[0].password, 'confirmed-secret');
});

test('实际同步槽 PUT 前再次检查不确定的本地提交', async t => {
  const server = await startWebDavServer(); t.after(() => server.close());
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://sync-race.example', username: 'alice', password: 'confirmed-secret' } });
  await new Promise(resolve => setTimeout(resolve, 25));
  fake.store.set('settings', { webdavUrl: server.baseUrl + '/vault.json', webdavRotationConsent: server.baseUrl + '/vault.json', authType: 'none' });
  const originalFetch = global.fetch;
  let slotReads = 0, paused = false, releasePause;
  const resume = new Promise(resolve => { releasePause = resolve; });
  global.fetch = async (url, options) => {
    const path = new URL(url).pathname;
    if (options && options.method === 'GET' && path.endsWith('/vault-sync-history-1.json')) {
      slotReads++;
      if (!paused && slotReads === 2) { paused = true; await resume; }
    }
    return originalFetch(url, options);
  };
  const set = fake.api.storage.local.set, get = fake.api.storage.local.get;
  let failedSets = 0, failedReadbacks = 0;
  try {
    const syncing = fake.send({ type: 'vault:sync' });
    await waitFor(() => paused, { timeout: 5000, label: '同步已进入写入前的远端槽扫描' });
    fake.api.storage.local.set = async items => {
      if (Object.prototype.hasOwnProperty.call(items, 'vaultCache') && failedSets < 2) { failedSets++; throw new Error('disk full'); }
      return set(items);
    };
    fake.api.storage.local.get = async keys => {
      if ((keys === 'vaultCache' || (Array.isArray(keys) && keys.length === 1 && keys[0] === 'vaultCache')) && failedReadbacks < 2) {
        failedReadbacks++; throw new Error('read-back unavailable');
      }
      return get(keys);
    };
    const mutation = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://sync-race.example', username: 'alice', password: 'unconfirmed-secret' } });
    assert.equal(mutation.ok, false); assert.match(mutation.error, /无法确认/);
    releasePause();
    const result = await syncing;
    assert.equal(result.ok, false);
    assert.equal(server.calls.some(call => call.method === 'PUT' && /-sync-history-\d+\.json$/.test(call.path)), false,
      '本地提交结果变为不确定后，不应在旋转协议扫描期间继续写入同步槽');
    assert.equal(server.latestSlot('/vault.json'), null);
  } finally {
    releasePause(); global.fetch = originalFetch; fake.api.storage.local.set = set; fake.api.storage.local.get = get;
  }
});

test('写入结果不确定时导出等待提交并明确标注恢复副本', async () => {
  const fake = loadBackground();
  const saved = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://persist.example', username: 'alice', password: 'initial' } });
  const beforeSettings = (await fake.send({ type: 'vault:list' })).settings;
  const set = fake.api.storage.local.set, get = fake.api.storage.local.get;
  let release, arrived, exportSettled = false;
  const paused = new Promise(resolve => { arrived = resolve; });
  const resume = new Promise(resolve => { release = resolve; });
  fake.api.storage.local.set = async items => {
    if (Object.prototype.hasOwnProperty.call(items, 'vaultCache')) { arrived(); await resume; throw new Error('storage response lost'); }
    return set(items);
  };
  fake.api.storage.local.get = async keys => {
    if (keys === 'vaultCache' || (Array.isArray(keys) && keys.includes('vaultCache'))) throw new Error('read-back unavailable');
    return get(keys);
  };
  try {
    const updateTask = fake.send({ type: 'vault:saveEntry', entry: { ...saved.entry, password: 'recovery-copy-secret' }, expectedUpdatedAt: saved.entry.updatedAt });
    await paused;
    const exportTask = fake.send({ type: 'vault:export' }).then(value => { exportSettled = true; return value; });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(exportSettled, false, '导出不得越过尚未结束的密码库提交');
    release();
    const updated = await updateTask;
    assert.equal(updated.ok, false); assert.match(updated.error, /无法确认/);
    const exported = await exportTask;
    assert.equal(exported.ok, true);
    assert.match(exported.warning, /无法确认/);
    assert.match(exported.text, /recovery-copy-secret/);
    assert.equal(fake.store.get('vaultCache').vault.entries[0].password, 'initial');
    const afterSettings = (await fake.send({ type: 'vault:list' })).settings;
    assert.equal(afterSettings.lastExportAt, beforeSettings.lastExportAt, '恢复副本不得被记录成已保存的正常导出');
  } finally {
    release(); fake.api.storage.local.set = set; fake.api.storage.local.get = get;
  }
});

test('待确认密码会话写入失败不会假称成功或将旧提示当作新密码', async () => {
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'alice', password: 'old' } });
  const sender = { url: 'https://example.com/login', tab: { id: 1 } };
  const first = await fake.send({ type: 'credential:capture', username: 'alice', password: 'one' }, sender);
  assert.equal(first.reason, 'password-changed');
  const set = fake.api.storage.session.set;
  fake.api.storage.session.set = async data => { if (data.pendingChange) throw new Error('session unavailable'); return set(data); };
  let failed;
  try { failed = await fake.send({ type: 'credential:capture', username: 'alice', password: 'two' }, sender); }
  finally { fake.api.storage.session.set = set; }
  assert.equal(failed.ok, false); assert.match(failed.error, /无法保存待确认密码/);
  const current = await fake.send({ type: 'credential:pending' }, sender);
  assert.equal(current.pending.password, 'one'); assert.equal(current.pendingToken, first.pendingToken);
});

test('启用加密时会话密钥写入失败仍保留已提交密文，可用新主密码恢复', async () => {
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'alice', password: 'saved' } });
  const set = fake.api.storage.session.set;
  fake.api.storage.session.set = async data => { if (data.vaultKey) throw new Error('session unavailable'); return set(data); };
  let result;
  try { result = await fake.send({ type: 'vault:enableEncryption', password: 'master-password' }); }
  finally { fake.api.storage.session.set = set; }
  assert.equal(result.ok, false); assert.match(result.error, /无法保存会话密钥/);
  assert.match(result.error, /本地密码库已加密/);
  const record = fake.store.get('vaultCache');
  assert.ok(record.cipher);
  assert.equal(record.vault, undefined);
  assert.doesNotMatch(JSON.stringify(record), /saved/);
  const key = await Crypto.deriveKey('master-password', record.cipher.kdf);
  assert.equal(JSON.parse(await Crypto.decryptText(record.cipher, key)).entries[0].password, 'saved');

  const restarted = loadBackground({ store: fake.store, session: fake.session });
  const unlocked = await restarted.send({ type: 'vault:unlock', password: 'master-password' });
  assert.equal(unlocked.ok, true, unlocked.error);
  assert.equal((await restarted.send({ type: 'vault:list' })).vault.entries[0].password, 'saved');
});

test('并发学习不同站点的识别线索不会互相覆盖，读取失败不会清空旧记录', async () => {
  const fake = loadBackground();
  const get = fake.api.storage.local.get; let arrived, release, blockedOnce = false;
  const blocked = new Promise(resolve => { arrived = resolve; }); const gate = new Promise(resolve => { release = resolve; });
  fake.api.storage.local.get = async keys => {
    const data = await get(keys);
    if (keys === 'siteMemory' && !blockedOnce) { blockedOnce = true; arrived(); await gate; }
    return data;
  };
  const first = fake.send({ type: 'site:learn', memory: { user: '#first' } }, { url: 'https://one.example' });
  await blocked;
  const second = fake.send({ type: 'site:learn', memory: { user: '#second' } }, { url: 'https://two.example' });
  release();
  assert.equal((await first).ok, true); assert.equal((await second).ok, true);
  fake.api.storage.local.get = get;
  const before = JSON.stringify(fake.store.get('siteMemory'));
  assert.equal(fake.store.get('siteMemory')['one.example'].user, '#first');
  assert.equal(fake.store.get('siteMemory')['two.example'].user, '#second');
  fake.api.storage.local.get = async keys => { if (keys === 'siteMemory') throw new Error('unavailable'); return get(keys); };
  let result;
  try { result = await fake.send({ type: 'site:learn', memory: { user: '#new' } }, { url: 'https://three.example' }); }
  finally { fake.api.storage.local.get = get; }
  assert.equal(result.ok, false); assert.match(result.error, /无法读取站点识别记录/);
  assert.equal(JSON.stringify(fake.store.get('siteMemory')), before);
});

test('同步准备阶段存储读取失败时返回失败并由后台重试闹钟兜底', async () => {
  const fake = loadBackground();
  fake.store.set('settings', { webdavUrl: 'https://example.com/vault.json', authType: 'none' });
  const get = fake.api.storage.local.get;
  fake.api.storage.local.get = async keys => { if (keys === 'settings') throw new Error('settings unavailable'); return get(keys); };
  try {
    const manual = await fake.send({ type: 'vault:sync' });
    assert.equal(manual.ok, false); assert.equal(manual.configured, true); assert.match(manual.error, /settings unavailable/);
    fake.listeners.alarm.forEach(fn => fn({ name: 'pwdmg-sync' }));
    await waitFor(() => fake.alarms.has('pwdmg-retry'));
  } finally { fake.api.storage.local.get = get; }
});

test('连接设置变更时本机读取自动备份开关暂时失败仍安排稍后检查', async () => {
  const fake = loadBackground();
  fake.store.set('backupAutoKey', 'enabled');
  const get = fake.api.storage.local.get;
  fake.api.storage.local.get = async keys => { if (keys === 'backupAutoKey') throw new Error('temporary failure'); return get(keys); };
  try {
    const changed = await fake.send({ type: 'settings:saveBehavior', patch: { noIfMatch: true } });
    assert.equal(changed.ok, true, changed.error);
    await waitFor(() => fake.alarms.has('pwdmg-config-backup'));
    assert.equal(fake.alarms.get('pwdmg-config-backup').delayInMinutes, 5);
  } finally { fake.api.storage.local.get = get; }
});

test('关闭自动备份后的过期闹钟不初始化备份配置也不上传', async () => {
  const fake = loadBackground();
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  fake.listeners.alarm.forEach(fn => fn({ name: 'pwdmg-config-backup' }));
  await new Promise(resolve => setTimeout(resolve, 40));
  assert.equal(fake.store.has('encryptedBackupSources'), false);
  assert.equal(fake.store.has('backupMasterWrap'), false);
  assert.equal(fake.store.has('configBackupLastStatus'), false);
});

test('锁定后即使待确认密码清理失败也通知已打开的扩展页面清空密码', async () => {
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com', username: 'alice', password: 'saved' } });
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const events = [], remove = fake.api.storage.session.remove;
  fake.session.set('pendingChange', { at: Date.now(), host: 'example.com', username: 'alice', password: 'pending-secret' });
  fake.api.runtime.sendMessage = async message => { events.push(message); };
  fake.api.storage.session.remove = async key => { if (key === 'pendingChange') throw new Error('unavailable'); return remove(key); };
  const result = await fake.send({ type: 'vault:lock' });
  assert.equal(result.ok, false); assert.match(result.error, /待确认密码/);
  assert.ok(events.some(event => event.type === 'vault:locked'));
  await waitFor(() => fake.tabsSent.some(event => event.type === 'content:rescan'));
  assert.equal((await fake.send({ type: 'vault:list' })).locked, true);
});

test('WebDAV 设置保存只允许 HTTPS 或指定 loopback HTTP', async () => {
  const fake = loadBackground();
  const store = globalThis.PwdmgStore;
  await assert.rejects(store.saveSettings({ webdavUrl: 'http://dav.example/vault.json' }), /HTTPS/);
  await assert.rejects(store.saveSettings({ webdavUrl: 'http://10.0.0.2/vault.json' }), /HTTPS/);
  assert.equal(fake.store.has('settings'), false, '被拒绝的地址不能写入设置');
  await store.saveSettings({ webdavUrl: 'https://dav.example/vault.json' });
  await store.saveSettings({ webdavUrl: 'http://127.0.0.1:8080/vault.json' });
  assert.equal(fake.store.get('settings').webdavUrl, 'http://127.0.0.1:8080/vault.json');
  await store.restoreSettings({ webdavUrl: 'http://legacy.example/vault.json' });
  assert.equal(fake.store.get('settings').webdavUrl, 'http://legacy.example/vault.json', 'transaction recovery may restore a previously stored legacy value');
  await assert.rejects(store.saveSettings({ webdavUrl: 'http://attacker.example/vault.json' }), /HTTPS/);
  assert.equal(fake.store.get('settings').webdavUrl, 'http://legacy.example/vault.json', 'normal settings writes still reject remote HTTP');
});

test('后台保存存储源时拒绝远端 HTTP WebDAV，只保留显式本机开发例外', async () => {
  const fake = loadBackground();
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'main-password-123' })).ok, true);
  const session = await fake.send({ type: 'configBackup:session' });
  assert.equal(session.ok, true, session.error);
  const denied = await fake.send({
    type: 'configBackup:saveSources', key: session.key, kdf: session.kdf, revision: session.revision,
    sources: [{ id: 'remote-http', name: 'Remote DAV', type: 'webdav', url: 'http://dav.example/backup.json', enabled: true }],
  });
  assert.equal(denied.ok, false);
  assert.match(denied.error, /HTTPS/);
  const unchanged = await fake.send({ type: 'configBackup:session' });
  assert.equal(unchanged.sources.length, 0);
  const local = await fake.send({
    type: 'configBackup:saveSources', key: unchanged.key, kdf: unchanged.kdf, revision: unchanged.revision,
    sources: [{ id: 'local-http', name: 'Local DAV', type: 'webdav', url: 'http://localhost/backup.json', enabled: true }],
  });
  assert.equal(local.ok, true, local.error);
  assert.equal(local.sources[0].url, 'http://localhost/backup.json');
});

test('release workflow 第三方 Actions 使用完整 SHA 且仅 Release job 拥有写权限', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const workflow = fs.readFileSync(path.resolve(__dirname, '../.github/workflows/release.yml'), 'utf8');
  const actionLines = workflow.split('\n').filter(line => /^\s*uses:/.test(line));
  const actions = new Map();
  for (const line of actionLines) {
    const match = line.match(/^\s*uses:\s*([^@\s]+)@([a-f0-9]{40})\s+#\s+(v\d+\.\d+\.\d+)\s*$/);
    assert.ok(match, 'Action 必须固定完整 40 位 SHA 并标注核验版本：' + line.trim());
    actions.set(match[1], match[3]);
  }
  assert.deepEqual([...actions.keys()].sort(), [
    'actions/checkout', 'actions/download-artifact', 'actions/setup-node',
    'actions/upload-artifact', 'softprops/action-gh-release',
  ].sort());
  for (const [action, version] of actions) assert.match(version, /^v\d+\.\d+\.\d+$/, action);

  assert.match(workflow, /^permissions:\s*\{\}\s*$/m, 'workflow 默认权限必须为空');
  assert.equal((workflow.match(/^\s*contents:\s*write\s*$/gm) || []).length, 1, '只允许 release job 声明 contents: write');
  const [buildText, releaseText] = workflow.split(/^  release:\s*$/m);
  assert.match(buildText, /^    permissions:\n      contents: read\s*$/m);
  assert.doesNotMatch(buildText, /^\s*contents:\s*write\s*$/m);
  assert.match(releaseText, /^    permissions:\n      contents: write\s*$/m);
  assert.match(releaseText, /^    if: github\.event_name == 'push' && startsWith\(github\.ref, 'refs\/tags\/'\)\s*$/m);
  assert.match(buildText, /^          persist-credentials: false\s*$/m);
  assert.match(buildText, /^          RELEASE_REF_NAME: \$\{\{ github\.ref_name \}\}\s*$/m, 'ref name must enter the shell through an environment variable');
  assert.doesNotMatch(buildText, /^\s*(?:echo|printf).*\$\{\{[^\n]*github\.ref_name/m, 'untrusted ref context must not be interpolated into shell code');
});
