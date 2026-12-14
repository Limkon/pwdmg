'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { loadBackground, waitFor } = require('./helpers/background-harness.js');
const { startWebDavServer } = require('./helpers/webdav-server.js');
const Crypto = require('../src/shared/crypto.js');
const Vault = require('../src/shared/vault.js');
const Webdav = require('../src/shared/webdav.js');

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

test('备份源不能指向目录形式配置的主密码库', async () => {
  const fake = loadBackground();
  const kdf = Crypto.createKdf(10000), key = await Crypto.deriveKey('backup-password-123', kdf), raw = await Crypto.exportKey(key);
  fake.store.set('settings', { webdavUrl: 'https://dav.example/folder', authType: 'none' });
  fake.store.set('encryptedBackupSources', await Crypto.encryptText(JSON.stringify([{ id: 'a', name: 'same', enabled: true, type: 'webdav', url: 'https://dav.example/folder/vault.json' }]), key, kdf));
  const result = await fake.send({ type: 'backup:run', key: raw });
  assert.equal(result.ok, false);
  assert.equal(result.failures, 1);
  assert.match(result.report, /冲突/);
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
  fake.alarms.set('pwdmg-backup', { delayInMinutes: 0.5 });
  for (const listener of fake.listeners.storageChanged) listener({ settings: { newValue: { sharedMode: true } } }, 'local');
  await waitFor(() => !fake.store.has('rememberedKey'));
  assert.equal(fake.store.get('backupAutoKey'), 'local-secret-key');
  assert.equal(fake.alarms.has('pwdmg-backup'), true);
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

test('远端缺少 ETag 时停止安全同步，兼容模式也不能绕过', async t => {
  const server = await startWebDavServer({ omitEtag: true }); t.after(() => server.close());
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://a.example', username: 'a', password: 'secret' } });
  server.seed('/vault.json', JSON.stringify({ entries: [] }));
  fake.store.set('settings', { webdavUrl: server.baseUrl + '/vault.json', webdavRotationConsent: server.baseUrl + '/vault.json', authType: 'none' });
  const result = await fake.send({ type: 'vault:sync' });
  assert.equal(result.ok, false);
  assert.match(result.error, /ETag/);
  assert.equal(server.calls.filter(c => /-sync-history-\d+\.json$/.test(c.path) && c.method === 'PUT').length, 0);
  fake.store.set('settings', { webdavUrl: server.baseUrl + '/vault.json', webdavRotationConsent: server.baseUrl + '/vault.json', authType: 'none', noIfMatch: true });
  assert.equal((await fake.send({ type: 'vault:sync' })).ok, false);
  assert.equal(server.files.get('/vault.json').content, JSON.stringify({ entries: [] }));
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
