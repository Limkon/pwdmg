'use strict';

/**
 * ETag 兼容性：覆盖底层 WebDAV 客户端行为，并确保主同步历史在条件写入不可用时 fail closed。
 */

const test = require('node:test');
const assert = require('node:assert/strict');

const ROOT = require('node:path').resolve(__dirname, '..');
const { startWebDavServer } = require('./helpers/webdav-server.js');
const { loadBackground } = require('./helpers/background-harness.js');
const D = require(ROOT + '/src/shared/webdav.js');
const C = require(ROOT + '/src/shared/crypto.js');
const V = require(ROOT + '/src/shared/vault.js');
const P = require(ROOT + '/src/shared/backup-providers.js');
const M = require(ROOT + '/src/shared/main-sync.js');

function settingsFor(server, extra) {
  return Object.assign(
    {
      webdavUrl: server.baseUrl + '/pwdmg/vault.json',
      webdavRotationConsent: server.baseUrl + '/pwdmg/vault.json',
      authType: 'basic',
      username: 'me',
      password: 'secret',
      createDirs: true,
      autoSave: true,
      autoPrompt: true,
      autoOpenPanel: true,
      autoFillSingle: true,
      confirmPasswordChange: true,
      syncIntervalMin: 15,
    },
    extra || {}
  );
}

const capture = async (fake, username, password, host) => {
  const url = 'https://' + deviceHost(host) + '/login';
  const sender = { url };
  const result = await fake.send({ type: 'credential:capture', url, username, password }, sender);
  return result.reason === 'password-changed'
    ? fake.send({ type: 'credential:resolvePending', accept: true, pendingToken: result.pendingToken }, sender)
    : result;
};

function deviceHost(host) {
  return host || 'example.com';
}

const entriesOf = (server) => JSON.parse(server.latestPlain().content).entries;

/* ------------------------------------------------------------------ *
 * 客户端层
 * ------------------------------------------------------------------ */

test('strongTag：弱校验符会被转成强校验符', () => {
  assert.equal(D.strongTag('W/"abc"'), '"abc"');
  assert.equal(D.strongTag('w/"abc"'), '"abc"');
  assert.equal(D.strongTag('"abc"'), '"abc"');
  assert.equal(D.strongTag('  W/"a b"  '), '"a b"');
  assert.equal(D.strongTag(null), '');
  assert.equal(D.isWeakTag('W/"abc"'), true);
  assert.equal(D.isWeakTag('"abc"'), false);
  assert.equal(D.isWeakTag(null), false);
});

test('write：conditional:false 时不发送 If-Match', async (t) => {
  const server = await startWebDavServer();
  t.after(() => server.close());

  const client = D.createClient({ url: server.baseUrl + '/vault.json' });
  const first = await client.write('{"a":1}', {});
  await client.write('{"a":2}', { etag: first.etag, conditional: false });

  const puts = server.calls.filter((c) => c.method === 'PUT');
  assert.equal(puts.length, 2);
  assert.equal(puts[1].ifMatch, null, '兼容模式下不能带 If-Match');
});

test('write：弱 ETag 用强形式发送，能写入', async (t) => {
  const server = await startWebDavServer({ weakEtag: true });
  t.after(() => server.close());

  const client = D.createClient({ url: server.baseUrl + '/vault.json' });
  const first = await client.write('{"a":1}', {});
  assert.match(first.etag, /^W\//, '假服务器返回弱 ETag');
  const again = await client.write('{"a":2}', { etag: first.etag });
  assert.ok(again.etag);
  assert.equal((await client.read()).text, '{"a":2}');
});

/* ------------------------------------------------------------------ *
 * 同步层
 * ------------------------------------------------------------------ */

test('服务器返回弱 ETag 时改用不可变版本追加且保留旧槽', async t => {
  const server = await startWebDavServer({ weakEtag: true }); t.after(() => server.close());
  const fake = loadBackground(); fake.store.set('settings', settingsFor(server));
  await capture(fake, 'alice', 'pw-1');
  const sync = await fake.send({ type: 'vault:sync' });
  assert.equal(sync.ok, true, sync.error);
  assert.equal(server.immutableVersions().length, 1, '弱 ETag 不阻止追加唯一版本');
  assert.equal([...server.files.keys()].some(path => /-sync-history-\d+\.json$/.test(path)), false);
});

test('ETag 不稳定时兼容模式也不能绕过安全保护', async t => {
  const server = await startWebDavServer({ rotatingEtag: true }); t.after(() => server.close());
  const fake = loadBackground(); fake.store.set('settings', settingsFor(server, { noIfMatch: true }));
  await capture(fake, 'alice', 'pw-1');
  const result = await fake.send({ type: 'vault:sync' });
  assert.equal(result.ok, false); assert.equal(server.latestSlot(), null);
  assert.equal((await fake.send({ type: 'vault:list' })).dirty, true);
});

test('服务器拒绝有效 If-Match 时使用唯一版本协议而不覆盖共享槽', async t => {
  const server = await startWebDavServer({ rejectIfMatch: true }); t.after(() => server.close());
  const fake = loadBackground(); fake.store.set('settings', settingsFor(server));
  await capture(fake, 'alice', 'pw-1');
  const result = await fake.send({ type: 'vault:sync' });
  assert.equal(result.ok, true, result.error);
  assert.equal(server.immutableVersions().length, 1);
  assert.equal(server.latestSlot(), null, '不写入固定共享槽');
});

test('服务器拒绝 If-None-Match 时唯一版本 PUT 不携带该条件头', async t => {
  const server = await startWebDavServer({ rejectIfNoneMatch: true }); t.after(() => server.close());
  const fake = loadBackground(); fake.store.set('settings', settingsFor(server));
  await capture(fake, 'alice', 'pw-1');
  const result = await fake.send({ type: 'vault:sync' });
  assert.equal(result.ok, true, result.error);
  assert.equal(server.immutableVersions().length, 1);
  const versionPath = server.immutableVersions()[0].path;
  const put = server.calls.find(call => call.method === 'PUT' && call.path === versionPath);
  assert.ok(put, '唯一文件确实写入');
  assert.equal(put.ifNoneMatch, null, '随机、预检的不可变路径不依赖不支持的条件头');
  assert.equal(server.calls.some(call => call.method === 'PUT' && /-sync-history-\\d+\\.json$/.test(call.path)), false);
});

test('勾选兼容模式仍要探测并使用条件请求', async t => {
  const server = await startWebDavServer(); t.after(() => server.close());
  const fake = loadBackground(); fake.store.set('settings', settingsFor(server, { noIfMatch: true }));
  await capture(fake, 'alice', 'pw-1');
  const result = await fake.send({ type: 'vault:sync' }); assert.equal(result.ok, true, result.error);
  assert.ok(server.calls.some(c => c.method === 'PUT' && c.ifMatch));
  const slots = server.calls.filter(c => c.method === 'PUT' && /-sync-history-\d+\.json$/.test(c.path));
  assert.ok(slots.length); assert.ok(slots.every(c => c.ifNoneMatch || c.ifMatch));
  assert.equal(entriesOf(server).length, 1);
});

test('条件操作不可用时手动本地推送追加唯一版本并保留旧文件', async t => {
  const server = await startWebDavServer({ rejectIfMatch: true }); t.after(() => server.close());
  const original = JSON.stringify({ version: 1, entries: [], tombstones: {} });
  server.seed('/pwdmg/vault.json', original);
  const fake = loadBackground(); fake.store.set('settings', settingsFor(server, { noIfMatch: true }));
  await capture(fake, 'alice', 'pw-1');
  const result = await fake.send({ type: 'vault:push' });
  assert.equal(result.ok, true, result.error);
  assert.equal(server.files.get('/pwdmg/vault.json').content, original, '原始文件保持不变');
  assert.ok(server.immutableVersions().length >= 1, '替换版本追加为新的不可变文件');
  assert.equal(server.latestSlot(), null, '不复用共享固定槽');
  const status = await fake.send({ type: 'vault:list' });
  assert.equal(status.dirty, false);
  const source = {name: 'main', type: 'webdav', mainSync: true, authType: 'basic', username: 'me', secret: 'secret', url: server.baseUrl + '/pwdmg/vault.json'};
  const remote = await M.create(source, P, C, V).read();
  assert.equal(remote.vault.entries.some(entry => entry.username === 'alice'), true, '唯一版本包含本地替换内容');
});

test('弱 ETag 的设备可拉取旧文件并用不可变版本同步，原文件保持只读', async t => {
  const server = await startWebDavServer({ weakEtag: true }); t.after(() => server.close());
  const original = JSON.stringify({ version: 1, entries: [], tombstones: {} }); server.seed('/pwdmg/vault.json', original);
  const fake = loadBackground(); fake.store.set('settings', settingsFor(server, { noIfMatch: true }));
  assert.equal((await fake.send({ type: 'vault:pull' })).ok, true);
  await capture(fake, 'alice', 'pw-1');
  const synced = await fake.send({ type: 'vault:sync' });
  assert.equal(synced.ok, true, synced.error);
  assert.equal(server.files.get('/pwdmg/vault.json').content, original, '旧单文件保持只读');
  assert.equal(server.immutableVersions().length, 1);
  assert.equal(server.latestSlot(), null);
  assert.equal(server.calls.some(call => call.method === 'PUT' && /-sync-history-\d+\.json$/.test(call.path)), false);
});

test('可靠条件服务器上加密最新槽不包含明文且可由另一设备解锁', async t => {
  const server = await startWebDavServer(); t.after(() => server.close());
  const fake = loadBackground(); fake.store.set('settings', settingsFor(server, { noIfMatch: true }));
  const enabled = await fake.send({ type: 'vault:enableEncryption', password: 'master-pass-123' }); assert.equal(enabled.ok, true, enabled.error);
  await capture(fake, 'alice', 'pw-1');
  const sync = await fake.send({ type: 'vault:sync' }); assert.equal(sync.ok, true, sync.error);
  const text = server.latestSlot().content;
  assert.equal(JSON.parse(text).encrypted, true); assert.equal(text.includes('pw-1'), false);
  const other = loadBackground(); other.store.set('settings', settingsFor(server, { noIfMatch: true }));
  const unlock = await other.send({ type: 'vault:unlock', password: 'master-pass-123' }); assert.equal(unlock.ok, true, unlock.error);
  assert.equal((await other.send({ type: 'vault:list' })).vault.entries.some(e => e.username === 'alice'), true);
});
