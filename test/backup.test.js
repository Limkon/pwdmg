'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { loadBackground, waitFor } = require('./helpers/background-harness.js');
const P = require('../src/shared/backup-providers.js');
const C = require('../src/shared/crypto.js');
const V = require('../src/shared/vault.js');

function s3(overrides) {
  return Object.assign({ name: 'objects', type: 's3', bucket: 'test-bucket', region: 'us-east-1', accessKeyId: 'access', secretAccessKey: 'secret', prefix: 'backups/one' }, overrides);
}

test('S3 与 R2 验证配置，并对对象请求签名', async () => {
  assert.throws(() => P.validate(s3({ endpoint: 'http://example.com' })), /HTTPS/);
  assert.throws(() => P.validate(s3({ prefix: '../escape' })), /前缀/);
  const original = global.fetch, calls = [];
  global.fetch = async (url, options) => { calls.push({ url, options }); return new Response('', { status: 200 }); };
  try {
    await P.transfer(s3(), 'backup', '{"encrypted":true}');
    assert.equal(calls[0].url, 'https://test-bucket.s3.us-east-1.amazonaws.com/backups/one/pwdmg-backup.json');
    assert.match(calls[0].options.headers.authorization, /^AWS4-HMAC-SHA256 Credential=access\/\d{8}\/us-east-1\/s3\/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=[a-f0-9]{64}$/);
    assert.equal(calls[0].options.body, '{"encrypted":true}');
    await P.transfer(s3({ type: 'r2', accountId: 'a'.repeat(32), region: 'auto', prefix: '含空格 a' }), 'test');
    assert.equal(calls[1].url, 'https://' + 'a'.repeat(32) + '.r2.cloudflarestorage.com/test-bucket/%E5%90%AB%E7%A9%BA%E6%A0%BC%20a/pwdmg-backup.json');
    assert.equal(calls[1].options.method, 'HEAD');
  } finally { global.fetch = original; }
});

test('Telegram 上传、覆盖及从文件引用恢复', async () => {
  const source = { type: 'telegram', name: 'tg', botToken: '12345:' + 'x'.repeat(22), chatId: '42' };
  const original = global.fetch, urls = [];
  global.fetch = async (url) => {
    urls.push(url);
    if (url.includes('/sendDocument')) return Response.json({ ok: true, result: { message_id: 12, chat: { id: 42 }, document: { file_id: 'f1' } } });
    if (url.includes('/editMessageMedia')) return Response.json({ ok: true, result: { document: { file_id: 'f2' } } });
    if (url.includes('/getFile')) return Response.json({ ok: true, result: { file_path: 'documents/file.json' } });
    if (url.includes('/file/bot')) return new Response('{"encrypted":true}');
    throw new Error('unexpected request');
  };
  try {
    const first = await P.transfer(source, 'backup', '{}');
    assert.deepEqual(first.remoteRef, { fileId: 'f1', messageId: 12, chatId: '42' });
    source.remoteRef = first.remoteRef;
    const second = await P.transfer(source, 'backup', '{}');
    assert.equal(second.remoteRef.fileId, 'f2');
    source.remoteRef = second.remoteRef;
    assert.equal((await P.transfer(source, 'restore')).text, '{"encrypted":true}');
    assert.equal(urls.length, 4);
  } finally { global.fetch = original; }
});

test('自动备份在账号变更后加密上传，失败可见且重试', async () => {
  const fake = loadBackground();
  const kdf = C.createKdf(10000), key = await C.deriveKey('backup-passphrase-123', kdf);
  const keyText = await C.exportKey(key);
  const source = { id: 'a', name: 'dav', type: 'webdav', url: 'https://dav.example/backup.json', username: 'user', secret: 'pw', enabled: true };
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify([source]), key, kdf));
  fake.store.set('backupAutoKey', keyText);
  const original = global.fetch; let sent = '';
  global.fetch = async (url, opts) => { sent = opts.body; return new Response('', { status: 200 }); };
  try {
    const saved = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://site.example', username: 'alice', password: 'password123' } });
    assert.equal(saved.ok, true);
    await waitFor(() => fake.alarms.has('pwdmg-backup'));
    fake.listeners.alarm.forEach(fn => fn({ name: 'pwdmg-backup' }));
    await waitFor(() => fake.store.get('backupLastStatus'));
    assert.doesNotMatch(sent, /password123|alice/);
    const plain = await C.decryptText(JSON.parse(sent), key);
    assert.equal(V.parse(plain).entries[0].password, 'password123');
    assert.match(fake.store.get('backupLastStatus').text, /成功/);
    fake.store.delete('backupLastStatus');
    global.fetch = async () => new Response('', { status: 500 });
    fake.listeners.alarm.forEach(fn => fn({ name: 'pwdmg-backup' }));
    await waitFor(() => fake.store.get('backupLastStatus'));
    assert.match(fake.store.get('backupLastStatus').text, /失败/);
    await waitFor(() => fake.alarms.get('pwdmg-backup').delayInMinutes === 5);
  } finally { global.fetch = original; }
});

test('存储源变更保留后台更新的 Telegram 文件引用', async () => {
  const fake = loadBackground();
  const kdf = C.createKdf(10000), key = await C.deriveKey('backup-passphrase-123', kdf);
  const keyText = await C.exportKey(key);
  const source = { id: 'tg', name: 'old', type: 'telegram', botToken: '12345:' + 'x'.repeat(22), chatId: '42', enabled: true, remoteRef: { fileId: 'latest', messageId: 1, chatId: '42' } };
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify([source]), key, kdf));
  const stale = { ...source, name: 'new', remoteRef: { fileId: 'old' } };
  const result = await fake.send({ type: 'backup:saveSources', sources: [stale], key: keyText, kdf });
  assert.equal(result.ok, true);
  assert.equal(result.sources[0].remoteRef.fileId, 'latest');
  assert.equal(JSON.parse(await C.decryptText(fake.store.get('encryptedBackupSources'), key))[0].name, 'new');
});

test('备份设置页可配置 S3 并明确启用自动备份', async () => {
  const { JSDOM } = require('jsdom');
  const fs = require('node:fs');
  const html = fs.readFileSync(require.resolve('../src/options/options.html'), 'utf8');
  const dom = new JSDOM(html, { runScripts: 'outside-only', url: 'https://extension.test/options.html' });
  const w = dom.window, values = {}, messages = [];
  w.confirm = () => true;
  w.PwdmgCrypto = { createKdf: () => ({ salt: 'salt' }), deriveKey: async () => ({}), exportKey: async () => 'derived-key' };
  w.PwdmgBackupProviders = P;
  w.PwdmgWebdav = require('../src/shared/webdav.js');
  w.PwdmgVault = V;
  w.PwdmgStore = { getSettings: async () => ({}) };
  w.PwdmgApi = {
    api: { storage: { local: { get: async () => ({ ...values }), set: async data => Object.assign(values, data), remove: async key => delete values[key] } }, permissions: { request: async () => true } },
    sendMessage: async message => { messages.push(message); return { ok: true, sources: message.sources }; },
  };
  w.eval(fs.readFileSync(require.resolve('../src/options/backup.js'), 'utf8'));
  w.document.getElementById('backup-password').value = 'backup-passphrase-123';
  w.document.getElementById('backup-unlock').click();
  await waitFor(() => w.document.getElementById('backup-status').textContent.includes('已解锁'));
  w.document.getElementById('backup-add').click();
  w.document.getElementById('backup-type').value = 's3';
  w.document.getElementById('backup-type').dispatchEvent(new w.Event('change'));
  assert.equal(w.document.querySelector('[data-backup-type="webdav"]').hidden, true);
  for (const [id, value] of Object.entries({ name: 'Cloud', bucket: 'test-bucket', region: 'us-east-1', access: 'key', 'access-secret': 'secret' })) w.document.getElementById('backup-' + id).value = value;
  w.document.getElementById('backup-save-source').click();
  await waitFor(() => w.document.getElementById('backup-status').textContent.includes('已加密保存'));
  assert.equal(messages[0].sources[0].type, 's3');
  assert.equal(messages[0].sources[0].sharedSync, true);
  const activate = [...w.document.querySelectorAll('#backup-sources button')].find(button => button.textContent === '设为同步源');
  assert.ok(activate);
  activate.click();
  await waitFor(() => messages.some(message => message.type === 'sync:activateSource'));
  assert.equal(messages.find(message => message.type === 'sync:activateSource').source.type, 's3');
  assert.equal(w.document.getElementById('backup-access-secret').value, '');
  w.document.getElementById('backup-auto').click();
  await waitFor(() => values.backupAutoKey === 'derived-key');
  assert.match(w.document.getElementById('backup-status').textContent, /自动备份已开启/);
  w.document.getElementById('backup-auto').click();
  await waitFor(() => !values.backupAutoKey);

  w.document.getElementById('backup-add').click();
  for (const [id, value] of Object.entries({ name: 'Private', url: 'https://private.example/path/vault.json', user: 'private-user', secret: 'private-secret' })) w.document.getElementById('backup-' + id).value = value;
  w.document.getElementById('backup-save-source').click();
  await waitFor(() => w.document.querySelectorAll('#backup-sources tr').length === 2);
  const table = w.document.getElementById('backup-sources');
  assert.match(table.textContent, /Private/);
  assert.doesNotMatch(table.textContent, /private\.example|private-user|private-secret/);
  assert.doesNotMatch(table.innerHTML, /private\.example|private-user|private-secret/);
  const edit = [...table.querySelectorAll('tr')][1].querySelectorAll('button')[1];
  assert.equal(edit.textContent, '编辑');
  edit.click();
  await waitFor(() => !w.document.getElementById('backup-editor').hidden);
  assert.equal(w.document.getElementById('backup-url').value, 'https://private.example/path/vault.json');
  assert.equal(w.document.getElementById('backup-user').value, 'private-user');
  dom.window.close();
});

test('替换恢复前留存快照，合并导入保留已有账户', async () => {
  const fake = loadBackground();
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://old.example', username: 'old', password: 'old-password' } });
  const incoming = V.put(V.empty(), { url: 'https://new.example', username: 'new', password: 'new-password' }).vault;
  const merged = await fake.send({ type: 'vault:import', text: V.serialize(incoming) });
  assert.equal(merged.ok, true);
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries.length, 2);
  const result = await fake.send({ type: 'vault:restoreBackup', text: V.serialize(incoming) });
  assert.equal(result.ok, true);
  assert.equal(result.entries, 1);
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries[0].username, 'new');
  const history = await fake.send({ type: 'vault:history' });
  assert.ok(history.items.some(item => item.kind === 'before-restore'));
});

test('共享源分离同步文件与 -bak 备份，并保留旧备份位置', async () => {
  assert.equal(P.backupUrl('https://example.com/dir/vault.json'), 'https://example.com/dir/vault-bak.json');
  assert.throws(() => P.backupUrl('https://example.com/dir/vault'), /带扩展名/);
  assert.throws(() => P.backupUrl('https://example.com/dir/'), /文件地址/);
  const calls = [], old = global.fetch;
  global.fetch = async (url, options) => { calls.push({ url, options }); return new Response('', { status: 200, headers: { etag: '"v1"' } }); };
  try {
    await P.transfer({ name: 'old', type: 'webdav', url: 'https://example.com/vault.json' }, 'backup', '{}');
    await P.transfer({ name: 'shared', type: 'webdav', url: 'https://example.com/vault.json', sharedSync: true }, 'backup', '{}');
    await P.transfer(s3({ sharedSync: true }), 'backup', '{}');
    const client = P.createSyncClient(s3({ sharedSync: true }));
    await client.write('{}', { conditional: true, createOnly: true });
    await client.write('{}', { conditional: true, etag: '"v1"' });
    assert.equal(calls[0].url, 'https://example.com/vault.json');
    assert.equal(calls[1].url, 'https://example.com/vault-bak.json');
    assert.match(calls[2].url, /pwdmg-bak\.json$/);
    assert.match(calls[3].url, /pwdmg\.json$/);
    assert.equal(calls[3].options.headers['if-none-match'], '*');
    assert.equal(calls[4].options.headers['if-match'], '"v1"');
    assert.throws(() => client.write('{}', { etag: 'W/"weak"' }), /弱 ETag/);
  } finally { global.fetch = old; }
});

test('S3 同步冲突不静默降级为无条件覆盖', async () => {
  const old = global.fetch, calls = [];
  global.fetch = async (url, options) => { calls.push(options); return new Response('', { status: 412 }); };
  try {
    const client = P.createSyncClient(s3({ sharedSync: true }));
    await assert.rejects(client.write('{}', { etag: '"old"' }), err => err.code === 'conflict');
    assert.equal(calls.length, 1);
    assert.equal(calls[0].headers['if-match'], '"old"');
  } finally { global.fetch = old; }
});

test('S3 共享源通过后台实际同步，使用条件创建与后续条件更新', async () => {
  const fake = loadBackground();
  fake.store.set('settings', { syncSource: s3({ sharedSync: true }) });
  const old = global.fetch, calls = []; let body = null, version = 0;
  global.fetch = async (url, options) => {
    calls.push({ url, method: options.method, headers: options.headers });
    if (options.method === 'GET') return body === null ? new Response('', { status: 404 }) : new Response(body, { status: 200, headers: { etag: '"v' + version + '"' } });
    if (options.method === 'PUT') {
      if (options.headers['if-none-match'] === '*' && body !== null) return new Response('', { status: 412 });
      if (options.headers['if-match'] && options.headers['if-match'] !== '"v' + version + '"') return new Response('', { status: 412 });
      body = options.body; version++; return new Response('', { status: 200, headers: { etag: '"v' + version + '"' } });
    }
    throw new Error('unexpected request ' + options.method);
  };
  try {
    assert.equal((await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.org', username: 'user', password: 'secret' } })).ok, true);
    await waitFor(() => body !== null);
    assert.equal(V.parse(body).entries[0].username, 'user');
    assert.equal(calls.find(c => c.method === 'PUT').headers['if-none-match'], '*');
    assert.ok(calls.every(c => c.url.endsWith('/pwdmg.json')));
    assert.equal((await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://second.example', username: 'user2', password: 'secret2' } })).ok, true);
    await waitFor(() => version >= 2);
    assert.ok(calls.some(c => c.method === 'PUT' && c.headers['if-match'] === '"v1"'));
    assert.equal(V.parse(body).entries.length, 2);
  } finally { global.fetch = old; }
});

test('编辑或删除共享存储源会更新或移除后台同步凭据', async () => {
  const fake = loadBackground();
  const kdf = C.createKdf(10000), key = await C.deriveKey('backup-passphrase-123', kdf), keyText = await C.exportKey(key);
  const source = s3({ id: 'shared-1', sharedSync: true, enabled: true });
  fake.store.set('settings', { syncSource: source, syncSourceId: source.id });
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify([source]), key, kdf));
  const edited = { ...source, secretAccessKey: 'new-secret' };
  assert.equal((await fake.send({ type: 'backup:saveSources', sources: [edited], key: keyText, kdf })).ok, true);
  assert.equal(fake.store.get('settings').syncSource.secretAccessKey, 'new-secret');
  assert.equal((await fake.send({ type: 'backup:saveSources', sources: [], key: keyText, kdf })).ok, true);
  assert.equal(fake.store.get('settings').syncSource, null);
  assert.equal(fake.store.get('settings').syncSourceId, '');
});

test('启用新共享同步源时会合并并上传已有的本地数据', async () => {
  const fake = loadBackground();
  const kdf = C.createKdf(10000), key = await C.deriveKey('backup-passphrase-123', kdf), keyText = await C.exportKey(key);
  const source = s3({ id: 'shared-1', sharedSync: true, enabled: true });
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify([source]), key, kdf));
  const old = global.fetch; let body = V.serialize(V.empty()), version = 1;
  global.fetch = async (url, options) => {
    if (options.method === 'GET') return new Response(body, { headers: { etag: '"v' + version + '"' } });
    if (options.method === 'PUT') {
      assert.equal(options.headers['if-match'], '"v' + version + '"');
      body = options.body; version++; return new Response('', { headers: { etag: '"v' + version + '"' } });
    }
    throw new Error('unexpected request');
  };
  try {
    assert.equal((await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://site.example', username: 'local', password: 'pw' } })).ok, true);
    assert.equal((await fake.send({ type: 'sync:activateSource', source: { id: source.id }, key: keyText })).ok, true);
    await waitFor(() => version === 2);
    assert.equal(V.parse(body).entries[0].username, 'local');
    assert.equal(fake.store.get('settings').syncSourceId, source.id);
  } finally { global.fetch = old; }
});
