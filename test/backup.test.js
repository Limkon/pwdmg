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

function fakeDav() {
  const files = new Map(), calls = []; let version = 0, failSlot = false, ignoreConditions = false;
  const fetch = async (url, options) => {
    calls.push({ url, ...options }); const current = files.get(url);
    if (options.method === 'GET') return current ? new Response(current.text, { headers: { etag: current.etag } }) : new Response('', { status: 404 });
    if (options.method === 'PUT') {
      const h = options.headers || {};
      if (!ignoreConditions && ((h['If-None-Match'] === '*' && current) || (h['If-Match'] && (!current || h['If-Match'] !== current.etag)))) return new Response('', { status: 412 });
      version++; files.set(url, { text: failSlot && url.includes('-history-') ? options.body.slice(0, 10) : options.body, etag: '"' + version + '"' });
      if (failSlot && url.includes('-history-')) throw new Error('network interrupted');
      return new Response('', { status: 201 });
    }
    if (options.method === 'DELETE') {
      if (options.headers['If-Match'] && current && options.headers['If-Match'] !== current.etag) return new Response('', { status: 412 });
      files.delete(url); return new Response('', { status: 200 });
    }
    throw new Error('unexpected request: ' + options.method);
  };
  return { files, calls, fetch, setFailSlot(value) { failSlot = value; }, setIgnoreConditions(value) { ignoreConditions = value; }, seed(url, text) { files.set(url, { text, etag: '"' + (++version) + '"' }); } };
}

test('S3 与 R2 验证配置，并对对象请求签名', async () => {
  assert.throws(() => P.validate(s3({ endpoint: 'http://example.com' })), /HTTPS/);
  assert.throws(() => P.validate(s3({ prefix: '../escape' })), /前缀/);
  const original = global.fetch, calls = [];
  let body = null;
  global.fetch = async (url, options) => { calls.push({ url, options }); if (options.method === 'GET') return body === null ? new Response('', { status: 404 }) : new Response(body); if (options.method === 'PUT') body = options.body; return new Response('', { status: 200 }); };
  try {
    await P.writeObjectBackup(s3(), '{"encrypted":true}', async text => JSON.parse(text));
    const put = calls.find(call => call.options.method === 'PUT');
    assert.equal(put.url, 'https://test-bucket.s3.us-east-1.amazonaws.com/backups/one/pwdmg-backup.json');
    assert.match(put.options.headers.authorization, /^AWS4-HMAC-SHA256 Credential=access\/\d{8}\/us-east-1\/s3\/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=[a-f0-9]{64}$/);
    assert.equal(put.options.body, '{"encrypted":true}');
    await P.transfer(s3({ type: 'r2', accountId: 'a'.repeat(32), region: 'auto', prefix: '含空格 a' }), 'test');
    assert.equal(calls.at(-1).url, 'https://' + 'a'.repeat(32) + '.r2.cloudflarestorage.com/test-bucket/%E5%90%AB%E7%A9%BA%E6%A0%BC%20a/pwdmg-backup.json');
    assert.equal(calls.at(-1).options.method, 'HEAD');
  } finally { global.fetch = original; }
});

test('Telegram 上传新消息、保留旧消息及从文件引用恢复', async () => {
  const source = { type: 'telegram', name: 'tg', botToken: '12345:' + 'x'.repeat(22), chatId: '42' };
  const original = global.fetch, urls = [];
  global.fetch = async (url) => {
    urls.push(url);
    if (url.includes('/sendDocument')) { const n = urls.filter(item => item.includes('/sendDocument')).length; return Response.json({ ok: true, result: { message_id: 11 + n, chat: { id: 42 }, document: { file_id: 'f' + n } } }); }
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
  const original = global.fetch, dav = fakeDav();
  global.fetch = dav.fetch;
  try {
    const saved = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://site.example', username: 'alice', password: 'password123' } });
    assert.equal(saved.ok, true);
    await waitFor(() => fake.alarms.has('pwdmg-backup'));
    fake.listeners.alarm.forEach(fn => fn({ name: 'pwdmg-backup' }));
    await waitFor(() => fake.store.get('backupLastStatus'));
    const sent = dav.files.get(P.rotationUrls(source).slots[0]).text;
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
  w.PwdmgStore = { getSettings: async () => ({ sharedMode: true }) };
  w.PwdmgApi = {
    api: { storage: { local: { get: async () => ({ ...values }), set: async data => Object.assign(values, data), remove: async key => delete values[key] } }, permissions: { request: async () => true } },
    sendMessage: async message => {
      messages.push(message);
      if (message.type === 'backup:session') return { ok: true, key: 'derived-key', kdf: { salt: 'salt' }, sources: values.savedSources || [] };
      if (message.type === 'backup:saveSources') values.savedSources = message.sources;
      if (message.type === 'backup:setAuto') { if (message.enabled) values.backupAutoKey = message.key; else delete values.backupAutoKey; }
      return { ok: true, sources: message.sources };
    },
  };
  w.eval(fs.readFileSync(require.resolve('../src/options/backup.js'), 'utf8'));
  w.document.getElementById('backup-unlock').click();
  await waitFor(() => w.document.getElementById('backup-status').textContent.includes('主密码解锁'));
  w.TextDecoder = TextDecoder;
  const fileInput = w.document.getElementById('backup-file');
  Object.defineProperty(fileInput, 'files', { value: [{ size: 1, arrayBuffer: async () => Uint8Array.of(0xff).buffer }], configurable: true });
  fileInput.dispatchEvent(new w.Event('change'));
  await waitFor(() => /有效 UTF-8/.test(w.document.getElementById('backup-status').textContent));
  assert.equal(messages.some(message => message.type === 'backup:decode'), false);
  w.document.getElementById('backup-add').click();
  w.document.getElementById('backup-type').value = 's3';
  w.document.getElementById('backup-type').dispatchEvent(new w.Event('change'));
  assert.equal(w.document.querySelector('[data-backup-type="webdav"]').hidden, true);
  for (const [id, value] of Object.entries({ name: 'Cloud', bucket: 'test-bucket', region: 'us-east-1', access: 'key', 'access-secret': 'secret' })) w.document.getElementById('backup-' + id).value = value;
  w.document.getElementById('backup-save-source').click();
  await waitFor(() => w.document.getElementById('backup-status').textContent.includes('已加密保存'));
  assert.equal(messages.find(m => m.type === 'backup:saveSources').sources[0].type, 's3');
  assert.equal(messages.find(m => m.type === 'backup:saveSources').sources[0].sharedSync, true);
  const activate = [...w.document.querySelectorAll('#backup-sources button')].find(button => button.textContent === '设为同步源');
  assert.ok(activate);
  activate.click();
  await waitFor(() => messages.some(message => message.type === 'sync:activateSource'));
  assert.equal(messages.find(message => message.type === 'sync:activateSource').source.type, 's3');
  assert.equal(w.document.getElementById('backup-access-secret').value, '');
  w.document.getElementById('backup-auto').click();
  await waitFor(() => values.backupAutoKey === 'derived-key');
  await waitFor(() => /自动备份已开启/.test(w.document.getElementById('backup-status').textContent));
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
  let release, arrived;
  const paused = new Promise(resolve => { arrived = resolve; }), gate = new Promise(resolve => { release = resolve; });
  w.PwdmgApi.api.permissions.request = async () => { arrived(); await gate; return true; };
  const before = messages.filter(message => message.type === 'backup:saveSources').length;
  w.document.getElementById('backup-name').value = 'Changed';
  w.document.getElementById('backup-save-source').click();
  await paused;
  w.document.getElementById('backup-cancel').click();
  release();
  await waitFor(() => w.document.getElementById('backup-status').textContent.includes('编辑已关闭'));
  assert.equal(messages.filter(message => message.type === 'backup:saveSources').length, before);
  assert.equal(values.savedSources[1].name, 'Private');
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

test('共享 WebDAV 源固定历史路径与旧备份文件分离', () => {
  const source = { name: 'shared', type: 'webdav', url: 'https://example.com/dir/vault.json', sharedSync: true };
  const paths = P.rotationUrls(source);
  assert.equal(paths.base, 'https://example.com/dir/vault-bak.json');
  assert.deepEqual(paths.slots, [1, 2, 3].map(n => `https://example.com/dir/vault-bak-history-${n}.json`));
  assert.throws(() => P.backupUrl('https://example.com/dir/vault'), /带扩展名/);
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
  assert.equal(fake.store.get('settings').syncSourceName, edited.name);
  assert.equal((await fake.send({ type: 'backup:saveSources', sources: [], key: keyText, kdf })).ok, true);
  assert.equal(fake.store.get('settings').syncSource, null);
  assert.equal(fake.store.get('settings').syncSourceId, '');
  assert.equal(fake.store.get('settings').syncSourceName, '');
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
    assert.equal(fake.store.get('settings').syncSourceName, source.name);
  } finally { global.fetch = old; }
});

test('固定槽位轮换、中断恢复、旧备份兼容与并发保护', async () => {
  const old = global.fetch, dav = fakeDav(); global.fetch = dav.fetch;
  const source = { name: 'dav', type: 'webdav', url: 'https://dav.example/vault.json', sharedSync: true };
  const paths = P.rotationUrls(source);
  const verify = async text => { const o = JSON.parse(text); if (!o.valid) throw new Error('bad password or corrupt'); return { sequence: o.sequence }; };
  const make = async sequence => JSON.stringify({ valid: true, sequence });
  dav.seed(paths.base, JSON.stringify({ valid: true, sequence: 0 }));
  try {
    assert.equal((await P.readRotated(source, verify)).legacy, true);
    await P.writeRotated(source, verify, make);
    assert.equal((await verify((await P.readRotated(source, verify)).text)).sequence, 1);
    dav.setFailSlot(true);
    await assert.rejects(P.writeRotated(source, verify, make, { expectedText: dav.files.get(paths.slots[0]).text }), /network interrupted/);
    dav.setFailSlot(false);
    assert.equal((await verify((await P.readRotated(source, verify)).text)).sequence, 1);
    assert.equal(dav.files.get(paths.base).text, JSON.stringify({ valid: true, sequence: 0 }));
    await P.writeRotated(source, verify, make);
    assert.equal((await verify((await P.readRotated(source, verify)).text)).sequence, 2);
    dav.seed(paths.lock, 'other-device');
    await assert.rejects(P.writeRotated(source, verify, make), /正在备份/);
    assert.equal((await verify((await P.readRotated(source, verify)).text)).sequence, 2);
    dav.files.delete(paths.lock);
    dav.setIgnoreConditions(true);
    await assert.rejects(P.writeRotated(source, verify, make), /条件创建/);
    assert.equal((await verify((await P.readRotated(source, verify)).text)).sequence, 2);
    assert.ok(dav.calls.every(call => call.method !== 'MOVE'));
  } finally { global.fetch = old; }
});

test('后台 WebDAV 加密备份轮换三份，损坏最新槽位时可回退且不删除', async () => {
  const fake = loadBackground(), original = global.fetch, dav = fakeDav(); global.fetch = dav.fetch;
  const kdf = C.createKdf(10000), key = await C.deriveKey('backup-passphrase-123', kdf), raw = await C.exportKey(key);
  const source = { id: 'x', name: 'dav', type: 'webdav', url: 'https://dav.example/vault.json', sharedSync: true, enabled: true };
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify([source]), key, kdf));
  const paths = P.rotationUrls(source);
  const verify = async text => { const envelope = C.parseEnvelope(text); if (!envelope) throw Error('bad'); const plain = await C.decryptText(envelope, key); V.parse(plain); return { sequence: JSON.parse(plain)._pwdmgBackup?.sequence || 0 }; };
  try {
    assert.equal((await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://site.example', username: 'alice', password: 'pw' } })).ok, true);
    for (let i = 1; i <= 4; i++) {
      const result = await fake.send({ type: 'backup:run', key: raw });
      assert.equal(result.ok, true, result.error); assert.equal(result.failures, 0, result.report);
      const current = await P.readRotated(source, verify);
      assert.equal((await verify(current.text)).sequence, i);
    }
    assert.equal(dav.files.has(paths.base), false);
    const newest = await P.readRotated(source, verify);
    const newestSlot = paths.slots.find(url => dav.files.get(url)?.text === newest.text);
    dav.seed(newestSlot, '{"truncated":');
    const fallback = await P.readRotated(source, verify);
    assert.equal(fallback.fallback, true);
    assert.equal((await verify(fallback.text)).sequence, 3);
    assert.equal(dav.files.get(newestSlot).text, '{"truncated":');
    assert.ok(dav.calls.every(call => call.method !== 'MOVE' && call.method !== 'PROPFIND'));
  } finally { global.fetch = original; }
});

test('仅剩一份有效备份时，不覆盖未知或损坏槽位', async () => {
  const old = global.fetch, dav = fakeDav(); global.fetch = dav.fetch;
  const source = { name: 'dav', type: 'webdav', url: 'https://dav.example/vault.json', sharedSync: true };
  const paths = P.rotationUrls(source), verify = async text => { const v = JSON.parse(text); if (!v.valid) throw Error('unknown'); return { sequence: v.sequence }; };
  dav.seed(paths.slots[0], '{"valid":true,"sequence":5}');
  dav.seed(paths.slots[1], 'truncated'); dav.seed(paths.slots[2], '{"valid":false}');
  try {
    await assert.rejects(P.writeRotated(source, verify, async n => JSON.stringify({ valid: true, sequence: n })), /没有可安全覆盖/);
    assert.equal(dav.files.get(paths.slots[0]).text, '{"valid":true,"sequence":5}');
    assert.equal(dav.files.get(paths.slots[1]).text, 'truncated');
    assert.equal(dav.files.get(paths.slots[2]).text, '{"valid":false}');
  } finally { global.fetch = old; }
});

test('同序号不同历史版本冲突时不自动覆盖或恢复', async () => {
  const old = global.fetch, dav = fakeDav(); global.fetch = dav.fetch;
  const source = { name: 'dav', type: 'webdav', url: 'https://dav.example/vault.json', sharedSync: true };
  const paths = P.rotationUrls(source), verify = async text => ({ sequence: JSON.parse(text).sequence });
  dav.seed(paths.slots[0], '{"sequence":1,"data":"a"}'); dav.seed(paths.slots[1], '{"sequence":1,"data":"b"}');
  try {
    await assert.rejects(P.readRotated(source, verify), /序号冲突/);
    await assert.rejects(P.writeRotated(source, verify, async () => '{}'), /序号冲突/);
    assert.equal(dav.files.get(paths.slots[0]).text, '{"sequence":1,"data":"a"}');
  } finally { global.fetch = old; }
});

test('未知密码或全部损坏的历史不会触发新的序号或覆盖', async () => {
  const old = global.fetch, dav = fakeDav(); global.fetch = dav.fetch;
  const source = { name: 'dav', type: 'webdav', url: 'https://dav.example/vault.json', sharedSync: true };
  const paths = P.rotationUrls(source); dav.seed(paths.slots[0], 'unknown-encrypted-history');
  try {
    const verify = async () => { throw new Error('bad password'); };
    await assert.rejects(P.writeRotated(source, verify, async () => '{}'), /历史文件均无法验证/);
    assert.equal(dav.files.get(paths.slots[0]).text, 'unknown-encrypted-history');
    assert.equal(dav.files.has(paths.slots[1]), false);
    assert.equal(dav.files.has(paths.slots[2]), false);
  } finally { global.fetch = old; }
});

test('多个设备同时备份时，后到者不会覆盖正在写入的槽位', async () => {
  const old = global.fetch, dav = fakeDav(); let started, release;
  const writing = new Promise(resolve => { started = resolve; });
  const gate = new Promise(resolve => { release = resolve; });
  global.fetch = async (url, options) => {
    if (options.method === 'PUT' && url.includes('-history-1.json')) { started(); await gate; }
    return dav.fetch(url, options);
  };
  const source = { name: 'dav', type: 'webdav', url: 'https://dav.example/vault.json', sharedSync: true };
  const verify = async text => ({ sequence: JSON.parse(text).sequence });
  try {
    const first = P.writeRotated(source, verify, async sequence => JSON.stringify({ sequence }));
    await writing;
    await assert.rejects(P.writeRotated(source, verify, async sequence => JSON.stringify({ sequence })), /正在备份/);
    release(); await first;
    assert.equal((await verify((await P.readRotated(source, verify)).text)).sequence, 1);
  } finally { if (release) release(); global.fetch = old; }
});

test('服务器忽略条件创建时不会触碰已有共享锁或历史文件', async () => {
  const old = global.fetch, dav = fakeDav(); global.fetch = dav.fetch;
  const source = { name: 'dav', type: 'webdav', url: 'https://dav.example/vault.json', sharedSync: true };
  const paths = P.rotationUrls(source); dav.seed(paths.lock, 'other-device-lock'); dav.seed(paths.slots[0], 'existing-history'); dav.setIgnoreConditions(true);
  try {
    await assert.rejects(P.writeRotated(source, async () => ({ sequence: 1 }), async () => '{}'), /条件创建/);
    assert.equal(dav.files.get(paths.lock).text, 'other-device-lock');
    assert.equal(dav.files.get(paths.slots[0]).text, 'existing-history');
    assert.equal(dav.calls.some(call => call.url === paths.lock), false);
  } finally { global.fetch = old; }
});

test('读取历史时网络错误不会被当作损坏而自动回退', async () => {
  const old = global.fetch, dav = fakeDav();
  const source = { name: 'dav', type: 'webdav', url: 'https://dav.example/vault.json', sharedSync: true };
  const paths = P.rotationUrls(source); dav.seed(paths.slots[0], '{"sequence":1}');
  global.fetch = async (url, options) => url === paths.slots[1] ? new Response('', { status: 503 }) : dav.fetch(url, options);
  try {
    await assert.rejects(P.readRotated(source, async text => ({ sequence: JSON.parse(text).sequence })), /HTTP 503/);
    assert.equal(dav.files.get(paths.slots[0]).text, '{"sequence":1}');
  } finally { global.fetch = old; }
});

test('历史文件损坏为无效 UTF-8 时可回退且保留文件', async () => {
  const old = global.fetch, dav = fakeDav();
  const source = { name: 'dav', type: 'webdav', url: 'https://dav.example/vault.json', sharedSync: true };
  const paths = P.rotationUrls(source); dav.seed(paths.slots[0], '{"sequence":1}');
  global.fetch = async (url, options) => url === paths.slots[1] && options.method === 'GET' ? new Response(new Uint8Array([0xc3]), { status: 200 }) : dav.fetch(url, options);
  try {
    const result = await P.readRotated(source, async text => ({ sequence: JSON.parse(text).sequence }));
    assert.equal(result.fallback, true); assert.equal(JSON.parse(result.text).sequence, 1);
    assert.ok(!dav.calls.some(call => call.method === 'DELETE'));
  } finally { global.fetch = old; }
});

test('主同步预留独立槽位，与旧同步文件和加密备份槽位互不重叠', async () => {
  const oldFetch = global.fetch, dav = fakeDav(); global.fetch = dav.fetch;
  const source = { name: 'main', type: 'webdav', url: 'https://dav.example/vault.json', mainSync: true };
  const paths = P.rotationUrls(source);
  const backupPaths = P.rotationUrls({ ...source, mainSync: false, sharedSync: true });
  const verify = async text => { const o = JSON.parse(text); return { sequence: o.sequence }; };
  const make = async sequence => JSON.stringify({ sequence });
  dav.seed(paths.base, JSON.stringify({ sequence: 0, data: 'legacy' }));
  try {
    assert.deepEqual(paths.slots, [1, 2, 3].map(n => `https://dav.example/vault-sync-history-${n}.json`));
    assert.equal(new Set([...paths.slots, paths.lock, ...backupPaths.slots, backupPaths.lock, paths.base, backupPaths.base]).size, 10);
    assert.equal((await P.readRotated(source, verify)).legacy, true);
    await P.writeRotated(source, verify, make, { expectedText: dav.files.get(paths.base).text });
    assert.equal(JSON.parse((await P.readRotated(source, verify)).text).sequence, 1);
    assert.equal(JSON.parse(dav.files.get(paths.base).text).data, 'legacy');
    dav.setFailSlot(true);
    await assert.rejects(P.writeRotated(source, verify, make, { expectedText: dav.files.get(paths.slots[0]).text }), /network interrupted/);
    dav.setFailSlot(false);
    assert.equal(JSON.parse((await P.readRotated(source, verify)).text).sequence, 1);
    assert.equal(JSON.parse(dav.files.get(paths.base).text).data, 'legacy');
  } finally { global.fetch = oldFetch; }
});


test('主同步轮换锁内比较合并版本，拒绝过时写入及全部损坏历史', async () => {
  const oldFetch = global.fetch, dav = fakeDav(); global.fetch = dav.fetch;
  const source = { name: 'main', type: 'webdav', url: 'https://dav.example/vault.json', mainSync: true };
  const paths = P.rotationUrls(source);
  const verify = async text => ({ sequence: JSON.parse(text).sequence });
  const make = async sequence => JSON.stringify({ sequence });
  try {
    await assert.rejects(P.writeRotated(source, verify, make), /比较条件/);
    await P.writeRotated(source, verify, make, { expectedText: null });
    await assert.rejects(P.writeRotated(source, verify, make, { expectedText: null }), err => err.code === 'conflict');
    assert.equal(JSON.parse(dav.files.get(paths.slots[0]).text).sequence, 1);
    dav.seed(paths.slots[0], '{broken');
    await assert.rejects(P.writeRotated(source, verify, make, { expectedText: null }), /无法验证/);
    assert.equal(dav.files.has(paths.slots[1]), false);
  } finally { global.fetch = oldFetch; }
});

test('主同步轮换支持用旧密钥校验现有槽、用新密钥验证写后回读', async () => {
  const oldFetch = global.fetch, dav = fakeDav(); global.fetch = dav.fetch;
  const source = { name: 'main', type: 'webdav', url: 'https://dav.example/vault.json', mainSync: true };
  const paths = P.rotationUrls(source);
  const oldKdf = C.createKdf(10000), newKdf = C.createKdf(10000);
  const oldKey = await C.deriveKey('old password', oldKdf), newKey = await C.deriveKey('new password', newKdf);
  const verifyOld = text => C.decodeSyncSlot(text, oldKey);
  const verifyNew = text => C.decodeSyncSlot(text, newKey);
  try {
    const first = await C.encodeSyncSlot('{"entries":[]}', 1, { encrypted: true, key: oldKey, kdf: oldKdf });
    dav.seed(paths.slots[0], first);
    await P.writeRotated(source, verifyOld, seq => C.encodeSyncSlot('{"entries":[]}', seq, { encrypted: true, key: newKey, kdf: newKdf }), { expectedText: first, verifyNew });
    assert.equal((await verifyNew(dav.files.get(paths.slots[1]).text)).sequence, 2);
    assert.equal(dav.files.get(paths.slots[0]).text, first);
    await assert.rejects(verifyOld(dav.files.get(paths.slots[1]).text), /主密码不正确/);
  } finally { global.fetch = oldFetch; }
});

test('备份失败时返回失败状态及具体阶段、HTTP 状态和原因', async () => {
  const fake = loadBackground();
  const kdf = C.createKdf(10000), key = await C.deriveKey('backup-passphrase-123', kdf);
  const source = { id: 'a', name: '测试源', type: 'webdav', url: 'https://dav.example/backup.json', username: 'user', secret: 'secret-password', enabled: true };
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify([source]), key, kdf));
  const raw = await C.exportKey(key), old = global.fetch, dav = fakeDav();
  global.fetch = async (url, options) => {
    if (options.method === 'PUT' && /-history-\d+\.json$/.test(url)) return new Response('', { status: 507 });
    return dav.fetch(url, options);
  };
  try {
    const result = await fake.send({ type: 'backup:run', key: raw });
    assert.equal(result.ok, false); assert.equal(result.failures, 1);
    assert.match(result.report, /测试源：失败/);
    assert.match(result.report, /写入历史槽.*HTTP 507.*空间可能不足/);
    assert.doesNotMatch(result.report, /secret-password/);
    assert.equal(fake.store.get('backupLastStatus').text, result.report);
  } finally { global.fetch = old; }
});

test('WebDAV 网络失败说明所在阶段且不泄露凭据', async () => {
  const source = { name: 'x', type: 'webdav', url: 'https://dav.example/vault.json', username: 'alice', secret: 'password-secret', mainSync: true };
  const old = global.fetch;
  global.fetch = async () => { throw new TypeError('Failed to fetch'); };
  try {
    await assert.rejects(P.readSyncRows(source), err => {
      assert.match(err.message, /读取历史槽.*网络请求失败/);
      assert.doesNotMatch(err.message, /alice|password-secret|dav\.example/);
      assert.equal(err.code, 'network'); return true;
    });
  } finally { global.fetch = old; }
});

test('条件请求探测遇到服务端错误时显示实际 HTTP 状态', async () => {
  const source = { name: 'x', type: 'webdav', url: 'https://dav.example/backup.json' };
  const old = global.fetch, dav = fakeDav(); let probePuts = 0;
  global.fetch = (url, options) => {
    if (url.includes('.probe-') && options.method === 'PUT' && ++probePuts === 2) return Promise.resolve(new Response('', { status: 503 }));
    return dav.fetch(url, options);
  };
  try {
    await assert.rejects(P.writeRotated(source, async () => ({ sequence: 0 }), async () => '{}'), /条件创建探测返回 HTTP 503，预期 412/);
    assert.equal([...dav.files.keys()].some(url => url.includes('-history-1')), false);
  } finally { global.fetch = old; }
});

test('统一密码迁移保留旧设置及旧备份，主密码修改后仍可解锁', async () => {
  const fake = loadBackground();
  const legacyKdf = C.createKdf(10000), legacyKey = await C.deriveKey('old-backup-pass', legacyKdf);
  const sources = [{ id: 'legacy', name: '旧源', type: 'webdav', url: 'https://dav.example/backup.json', enabled: true }];
  const legacyConfig = await C.encryptText(JSON.stringify(sources), legacyKey, legacyKdf);
  fake.store.set('encryptedBackupSources', legacyConfig);
  const legacyFile = JSON.stringify(await C.encryptText(V.serialize(V.empty()), legacyKey, legacyKdf));
  const enabled = await fake.send({ type: 'vault:enableEncryption', password: 'main-password-123' }); assert.equal(enabled.ok, true, enabled.error);
  const pending = await fake.send({ type: 'backup:session' }); assert.equal(pending.code, 'backup-migration');
  const wrong = await fake.send({ type: 'backup:unify', legacyPassword: 'wrong-pass' }); assert.equal(wrong.ok, false);
  assert.deepEqual(fake.store.get('encryptedBackupSources'), legacyConfig);
  const unified = await fake.send({ type: 'backup:unify', legacyPassword: 'old-backup-pass' });
  assert.equal(unified.ok, true, unified.error); assert.deepEqual(unified.sources, [{ ...sources[0], backupGeneration: 'master' }]);
  assert.deepEqual(fake.store.get('backupLegacyConfig'), legacyConfig);
  assert.equal(JSON.parse(await C.decryptText(fake.store.get('encryptedBackupSources'), legacyKey))[0].backupGeneration, 'master');
  assert.equal((await fake.send({ type: 'backup:decode', text: legacyFile })).ok, true);
  const changed = await fake.send({ type: 'vault:changeMasterPassword', oldPassword: 'main-password-123', newPassword: 'new-main-password' }); assert.equal(changed.ok, true, changed.error);
  const after = await fake.send({ type: 'backup:session' }); assert.equal(after.ok, true, after.error);
  assert.equal(after.key, unified.key);
  assert.equal((await fake.send({ type: 'backup:decode', text: legacyFile })).ok, true);
  await fake.send({ type: 'vault:lock' });
  assert.equal((await fake.send({ type: 'backup:session' })).ok, false);
  assert.equal((await fake.send({ type: 'vault:unlock', password: 'new-main-password' })).ok, true);
  assert.equal((await fake.send({ type: 'backup:session' })).ok, true);
});

test('统一密码新备份带密钥封装，新设备可用主密码解密，旧备份仍可用旧密码', async () => {
  const first = loadBackground();
  assert.equal((await first.send({ type: 'vault:enableEncryption', password: 'main-password-123' })).ok, true);
  const session = await first.send({ type: 'backup:session' }); assert.equal(session.ok, true, session.error);
  const plain = V.serialize(V.empty());
  const encoded = await first.send({ type: 'backup:encode', text: plain }); assert.equal(encoded.ok, true, encoded.error);
  assert.ok(JSON.parse(encoded.text).pwdmgKeyWrap);
  const record = first.store.get('vaultCache'), settings = first.store.get('settings');
  const second = loadBackground(); second.store.set('vaultCache', record); second.store.set('settings', settings);
  const unlocked = await second.send({ type: 'vault:unlock', password: 'main-password-123' }); assert.equal(unlocked.ok, true, unlocked.error);
  const freshSession = await second.send({ type: 'backup:session' }); assert.equal(freshSession.ok, true, freshSession.error);
  assert.notEqual(session.key, freshSession.key);
  const restored = await second.send({ type: 'backup:decode', text: encoded.text }); assert.equal(restored.ok, true, restored.error);
  assert.deepEqual(V.parse(restored.text).entries, []);
  const legacyKdf = C.createKdf(10000), legacyKey = await C.deriveKey('old-backup-pass', legacyKdf);
  const legacy = JSON.stringify(await C.encryptText(plain, legacyKey, legacyKdf));
  assert.equal((await second.send({ type: 'backup:decode', text: legacy })).ok, false);
  assert.equal((await second.send({ type: 'backup:decode', text: legacy, legacyPassword: 'old-backup-pass' })).ok, true);
});

test('统一密码使用隔离的备份历史路径，保留旧路径与同步路径', () => {
  const source = { type: 'webdav', url: 'https://dav.example/vault.json', sharedSync: true };
  const oldPaths = P.rotationUrls(source);
  const newPaths = P.rotationUrls({ ...source, backupGeneration: 'master' });
  assert.match(newPaths.slots[0], /vault-bak-master-history-1\.json$/);
  assert.match(oldPaths.slots[0], /vault-bak-history-1\.json$/);
  assert.notEqual(oldPaths.lock, newPaths.lock);
});

test('主密码修改中断后可使用 pending 封装恢复，旧文件仍保留', async () => {
  const fake = loadBackground();
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'main-password-123' })).ok, true);
  const session = await fake.send({ type: 'backup:session' }); assert.equal(session.ok, true);
  const currentWrap = fake.store.get('backupMasterWrap');
  const pendingKdf = C.createKdf(10000), pendingKey = await C.deriveKey('next-main-password', pendingKdf);
  fake.store.set('backupMasterPending', await C.encryptText(session.key, pendingKey, pendingKdf));
  assert.equal((await fake.send({ type: 'backup:session' })).key, session.key);
  assert.deepEqual(fake.store.get('backupMasterWrap'), currentWrap);
  const file = await fake.send({ type: 'backup:encode', text: V.serialize(V.empty()) });
  assert.equal(file.ok, true);
  assert.equal((await fake.send({ type: 'vault:changeMasterPassword', oldPassword: 'main-password-123', newPassword: 'changed-password-123' })).ok, true);
  assert.equal((await fake.send({ type: 'backup:decode', text: file.text })).ok, true);
});

test('旧设置仅在点击打开时安全询问密码，取消不迁移数据', async () => {
  const { JSDOM } = require('jsdom'), fs = require('node:fs');
  const html = fs.readFileSync(require.resolve('../src/options/options.html'), 'utf8');
  const dom = new JSDOM(html, { runScripts: 'outside-only', url: 'https://extension.test/options.html' });
  const w = dom.window, messages = [];
  w.HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  w.HTMLDialogElement.prototype.close = function () { this.open = false; this.dispatchEvent(new w.Event('close')); };
  w.PwdmgCrypto = {}; w.PwdmgBackupProviders = P; w.PwdmgVault = V;
  w.PwdmgApi = { api: { storage: { local: { get: async () => ({}) } } }, sendMessage: async message => {
    messages.push(message);
    if (message.type === 'backup:session') return { ok: false, code: 'backup-migration' };
    if (message.type === 'backup:unify') return { ok: true, key: 'key', kdf: {}, sources: [] };
    return { ok: true };
  } };
  w.eval(fs.readFileSync(require.resolve('../src/options/backup.js'), 'utf8'));
  w.dispatchEvent(new w.CustomEvent('pwdmg-master-state-changed', { detail: { encrypted: true, locked: false } }));
  await waitFor(() => w.document.getElementById('backup-status').textContent.includes('点击'));
  assert.equal(w.document.querySelector('dialog'), null);
  w.document.getElementById('backup-unlock').click();
  await waitFor(() => w.document.querySelector('dialog'));
  assert.equal(w.document.querySelector('dialog input').type, 'password');
  w.document.querySelector('dialog button[type="button"]').click();
  await waitFor(() => w.document.querySelector('dialog') === null);
  assert.equal(messages.some(m => m.type === 'backup:unify'), false);
  w.document.getElementById('backup-unlock').click();
  await waitFor(() => w.document.querySelector('dialog'));
  w.document.querySelector('dialog input').value = 'old-secret';
  w.document.querySelector('dialog form').dispatchEvent(new w.Event('submit', { bubbles: true, cancelable: true }));
  await waitFor(() => w.document.getElementById('backup-status').textContent.includes('主密码解锁'));
  assert.equal(messages.find(m => m.type === 'backup:unify').legacyPassword, 'old-secret');
  assert.equal(w.document.querySelector('dialog'), null);
  dom.window.close();
});

test('新备份不会回退到旧单文件，损坏的新槽也不会被覆盖', async () => {
  const old = global.fetch, dav = fakeDav(); global.fetch = dav.fetch;
  const source = { name: 'dav', type: 'webdav', url: 'https://dav.example/vault.json', sharedSync: true, backupGeneration: 'master' };
  const paths = P.rotationUrls(source), legacy = JSON.stringify({ sequence: 17 });
  dav.seed(paths.base, legacy);
  const verify = async text => JSON.parse(text);
  try {
    await assert.rejects(P.readRotated(source, verify), /没有找到备份文件/);
    assert.equal(dav.calls.some(c => c.url === paths.base && c.method === 'GET'), false);
    dav.seed(paths.slots[0], '损坏的备份');
    await assert.rejects(P.readRotated(source, verify), /无可验证/);
    await assert.rejects(P.writeRotated(source, verify, async sequence => JSON.stringify({ sequence })), /历史文件均无法验证/);
    assert.equal(dav.files.get(paths.base).text, legacy);
    assert.equal(dav.files.get(paths.slots[0]).text, '损坏的备份');
    assert.equal(dav.files.has(paths.slots[1]), false);
  } finally { global.fetch = old; }
});

test('S3 同步密钥参数变化时保留本地解锁，同一主密码可重新验证同步', async () => {
  const fake = loadBackground();
  assert.equal((await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://site.example', username: 'alice', password: 'secret' } })).ok, true);
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'same-password' })).ok, true);
  const plain = (await fake.send({ type: 'vault:export' })).text;
  const kdf = C.createKdf(10000), key = await C.deriveKey('same-password', kdf);
  let body = JSON.stringify(await C.encryptText(plain, key, kdf)), version = 1;
  const old = global.fetch;
  global.fetch = async (url, options) => {
    if (options.method === 'GET') return new Response(body, { headers: { etag: '"v' + version + '"' } });
    if (options.method === 'PUT') {
      if (options.headers['if-match'] !== '"v' + version + '"') return new Response('', { status: 412 });
      body = options.body; version++; return new Response('', { headers: { etag: '"v' + version + '"' } });
    }
    throw new Error('unexpected request');
  };
  try {
    fake.store.set('settings', { syncSource: s3({ sharedSync: true }) });
    const failure = await fake.send({ type: 'vault:sync' });
    assert.equal(failure.code, 'bad-key');
    assert.equal((await fake.send({ type: 'vault:list' })).locked, false);
    assert.equal((await fake.send({ type: 'vault:lock' })).ok, true);
    const unlocked = await fake.send({ type: 'vault:unlock', password: 'same-password' });
    assert.equal(unlocked.ok, true, unlocked.error);
    const synced = await fake.send({ type: 'vault:sync' }); assert.equal(synced.ok, true, synced.error);
    const decoded = await C.decryptText(JSON.parse(body), key);
    assert.equal(V.parse(decoded).entries[0].username, 'alice');
    assert.equal((await fake.send({ type: 'vault:list' })).locked, false);
  } finally { global.fetch = old; }
});

test('共享电脑模式允许自动备份，锁定时暂停且保留备份密钥', async () => {
  const fake = loadBackground(), oldFetch = global.fetch, dav = fakeDav(); global.fetch = dav.fetch;
  const kdf = C.createKdf(10000), key = await C.deriveKey('backup-passphrase-123', kdf), raw = await C.exportKey(key);
  const source = { id: 'x', name: 'shared', type: 'webdav', url: 'https://dav.example/vault.json', sharedSync: true, enabled: true };
  fake.store.set('settings', { sharedMode: true });
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify([source]), key, kdf));
  fake.store.set('backupAutoKey', raw);
  try {
    assert.equal((await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://site.example', username: 'alice', password: 'pw' } })).ok, true);
    for (const fn of fake.listeners.alarm) fn({ name: 'pwdmg-backup' });
    await waitFor(() => fake.store.get('backupLastStatus')?.text.includes('成功'));
    assert.equal(fake.store.get('backupAutoKey'), raw);
    assert.ok(P.rotationUrls(source).slots.some(slot => dav.files.has(slot)));
    assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
    assert.equal((await fake.send({ type: 'vault:lock' })).ok, true);
    for (const fn of fake.listeners.alarm) fn({ name: 'pwdmg-backup' });
    await waitFor(() => fake.store.get('backupLastStatus')?.text.includes('已锁定'));
    assert.equal(fake.store.get('backupAutoKey'), raw);
    assert.ok(fake.alarms.has('pwdmg-backup'));
  } finally { global.fetch = oldFetch; }
});

test('轮换时跳过缺少或使用弱 ETag 的最旧槽，优先选择可安全条件写入的历史', async () => {
  const old = global.fetch, dav = fakeDav();
  const source = { name: 'dav', type: 'webdav', url: 'https://dav.example/vault.json', sharedSync: true, backupGeneration: 'master' };
  const paths = P.rotationUrls(source);
  for (let i = 0; i < 3; i++) dav.seed(paths.slots[i], JSON.stringify({ sequence: i + 1 }));
  global.fetch = async (url, options) => {
    const response = await dav.fetch(url, options);
    if (options.method === 'GET' && url === paths.slots[0]) {
      const headers = new Headers(response.headers); headers.delete('etag');
      return new Response(await response.text(), { status: response.status, headers });
    }
    return response;
  };
  try {
    const verify = async text => JSON.parse(text);
    await P.writeRotated(source, verify, async sequence => JSON.stringify({ sequence }));
    assert.equal(JSON.parse(dav.files.get(paths.slots[0]).text).sequence, 1);
    assert.equal(JSON.parse(dav.files.get(paths.slots[1]).text).sequence, 4);
    assert.equal(JSON.parse(dav.files.get(paths.slots[2]).text).sequence, 3);
    const puts = dav.calls.filter(c => c.method === 'PUT' && paths.slots.includes(c.url));
    assert.equal(puts.length, 1); assert.ok(puts[0].headers['If-Match']);
    assert.equal(puts[0].url, paths.slots[1]);
  } finally { global.fetch = old; }
});

test('仅最新槽有强 ETag 时不覆盖最新版本或无强 ETag 的历史', async () => {
  const old = global.fetch, dav = fakeDav();
  const source = { name: 'dav', type: 'webdav', url: 'https://dav.example/vault.json', sharedSync: true, backupGeneration: 'master' };
  const paths = P.rotationUrls(source);
  for (let i = 0; i < 3; i++) dav.seed(paths.slots[i], JSON.stringify({ sequence: i + 1 }));
  const before = paths.slots.map(url => dav.files.get(url).text);
  global.fetch = async (url, options) => {
    const response = await dav.fetch(url, options);
    if (options.method === 'GET' && [paths.slots[0], paths.slots[1]].includes(url)) {
      const headers = new Headers(response.headers);
      if (url === paths.slots[0]) headers.set('etag', 'W/"weak"'); else headers.delete('etag');
      return new Response(await response.text(), { status: response.status, headers });
    }
    return response;
  };
  try {
    await assert.rejects(P.writeRotated(source, async text => JSON.parse(text), async sequence => JSON.stringify({ sequence })), /未返回有效的强 ETag/);
    assert.deepEqual(paths.slots.map(url => dav.files.get(url).text), before);
    assert.equal(dav.calls.filter(c => c.method === 'PUT' && paths.slots.includes(c.url)).length, 0);
  } finally { global.fetch = old; }
});

test('替代槽在写入前被其他客户端修改时条件写入失败，不覆盖任何版本', async () => {
  const old = global.fetch, dav = fakeDav();
  const source = { name: 'dav', type: 'webdav', url: 'https://dav.example/vault.json', sharedSync: true, backupGeneration: 'master' };
  const paths = P.rotationUrls(source);
  for (let i = 0; i < 3; i++) dav.seed(paths.slots[i], JSON.stringify({ sequence: i + 1 }));
  let raced = false;
  global.fetch = async (url, options) => {
    if (url === paths.slots[1] && options.method === 'PUT' && !raced) {
      raced = true; dav.seed(url, JSON.stringify({ sequence: 20, changed: true }));
    }
    const response = await dav.fetch(url, options);
    if (options.method === 'GET' && url === paths.slots[0]) {
      const headers = new Headers(response.headers); headers.delete('etag');
      return new Response(await response.text(), { status: response.status, headers });
    }
    return response;
  };
  try {
    await assert.rejects(P.writeRotated(source, async text => JSON.parse(text), async sequence => JSON.stringify({ sequence }), { allowUnsafeFallback: true }), /412/);
    assert.equal(JSON.parse(dav.files.get(paths.slots[0]).text).sequence, 1);
    assert.equal(JSON.parse(dav.files.get(paths.slots[1]).text).sequence, 20);
    assert.equal(JSON.parse(dav.files.get(paths.slots[2]).text).sequence, 3);
  } finally { global.fetch = old; }
});

test('条件创建被忽略时降级只覆盖最新有效备份并警告', async () => {
  const original = global.fetch, dav = fakeDav(); global.fetch = dav.fetch;
  const source = { type: 'webdav', name: 'dav', url: 'https://dav.example/backup.json', username: 'u', secret: 'p', backupGeneration: 'master' };
  const paths = P.rotationUrls(source), verify = async text => JSON.parse(text);
  try {
    dav.seed(paths.slots[0], JSON.stringify({ sequence: 1 }));
    dav.seed(paths.slots[1], JSON.stringify({ sequence: 2 }));
    dav.seed(paths.slots[2], 'invalid');
    const before = paths.slots.map(url => dav.files.get(url).text);
    dav.setIgnoreConditions(true);
    const result = await P.writeRotated(source, verify, async sequence => JSON.stringify({ sequence }), { allowUnsafeFallback: true });
    assert.match(result.warning, /并发可能丢失/);
    assert.equal(dav.files.get(paths.slots[0]).text, before[0]);
    assert.equal(JSON.parse(dav.files.get(paths.slots[1]).text).sequence, 3);
    assert.equal(dav.files.get(paths.slots[2]).text, before[2]);
    assert.equal(dav.calls.filter(c => c.url === paths.slots[1] && c.method === 'PUT')[0].headers['If-Match'], undefined);
  } finally { global.fetch = original; }
});

test('降级前若锁存在或历史无法验证，保留所有历史', async () => {
  const original = global.fetch, dav = fakeDav(); global.fetch = dav.fetch;
  const source = { type: 'webdav', name: 'dav', url: 'https://dav.example/backup.json', username: 'u', secret: 'p', backupGeneration: 'master' };
  const paths = P.rotationUrls(source), verify = async text => JSON.parse(text);
  try {
    dav.setIgnoreConditions(true);
    dav.seed(paths.lock, 'another writer'); dav.seed(paths.slots[0], 'corrupt');
    await assert.rejects(P.writeRotated(source, verify, async () => '{}', { allowUnsafeFallback: true }), /锁/);
    dav.files.delete(paths.lock);
    await assert.rejects(P.writeRotated(source, verify, async () => '{}', { allowUnsafeFallback: true }), /无法验证/);
    assert.equal(dav.files.get(paths.slots[0]).text, 'corrupt');
    assert.equal(dav.calls.filter(c => paths.slots.includes(c.url) && c.method === 'PUT').length, 0);
  } finally { global.fetch = original; }
});

test('条件探测出现 429 或 503 时不降级写入', async () => {
  for (const status of [429, 503]) {
    const original = global.fetch, dav = fakeDav();
    const source = { type: 'webdav', name: 'dav', url: 'https://dav.example/backup.json', username: 'u', secret: 'p' };
    const paths = P.rotationUrls(source);
    let probes = 0;
    global.fetch = async (url, options) => {
      if (url.includes('.probe-') && options.method === 'PUT' && ++probes === 2) return new Response('', { status });
      return dav.fetch(url, options);
    };
    try {
      await assert.rejects(P.writeRotated(source, async text => JSON.parse(text), async sequence => JSON.stringify({ sequence }), { allowUnsafeFallback: true }), new RegExp(String(status)));
      assert.equal(dav.calls.filter(c => paths.slots.includes(c.url) && c.method === 'PUT').length, 0);
    } finally { global.fetch = original; }
  }
});

test('较旧槽均无强 ETag 时降级覆盖最新槽而不改旧槽', async () => {
  const old = global.fetch, dav = fakeDav();
  const source = { name: 'dav', type: 'webdav', url: 'https://dav.example/vault.json', sharedSync: true, backupGeneration: 'master' };
  const paths = P.rotationUrls(source);
  for (let i = 0; i < 3; i++) dav.seed(paths.slots[i], JSON.stringify({ sequence: i + 1 }));
  const before = paths.slots.map(url => dav.files.get(url).text);
  global.fetch = async (url, options) => {
    const response = await dav.fetch(url, options);
    if (options.method === 'GET' && [paths.slots[0], paths.slots[1]].includes(url)) {
      const headers = new Headers(response.headers); headers.delete('etag');
      return new Response(await response.text(), { status: response.status, headers });
    }
    return response;
  };
  try {
    const result = await P.writeRotated(source, async text => JSON.parse(text), async sequence => JSON.stringify({ sequence }), { allowUnsafeFallback: true });
    assert.match(result.warning, /中断可能损坏/);
    assert.equal(dav.files.get(paths.slots[0]).text, before[0]);
    assert.equal(dav.files.get(paths.slots[1]).text, before[1]);
    assert.equal(JSON.parse(dav.files.get(paths.slots[2]).text).sequence, 4);
    assert.equal(dav.files.has(paths.lock), false);
  } finally { global.fetch = old; }
});

test('没有 AbortSignal.timeout 的受支持浏览器仍可使用备份', async () => {
  const originalFetch = global.fetch, originalTimeout = AbortSignal.timeout;
  const dav = fakeDav(); global.fetch = dav.fetch; AbortSignal.timeout = undefined;
  try {
    const source = { name: 'dav', type: 'webdav', url: 'https://dav.example/backup.json', username: 'u', secret: 'p' };
    await P.writeRotated(source, async text => JSON.parse(text), async sequence => JSON.stringify({ sequence }));
    assert.ok(dav.files.has(P.rotationUrls(source).slots[0]));
  } finally { global.fetch = originalFetch; AbortSignal.timeout = originalTimeout; }
});

test('刷新后备份源顺序变化时，恢复仍使用用户选择的源 ID', async () => {
  const { JSDOM } = require('jsdom'), fs = require('node:fs');
  const dom = new JSDOM(fs.readFileSync(require.resolve('../src/options/options.html'), 'utf8'), { runScripts: 'outside-only', url: 'https://extension.test/options.html' });
  const w = dom.window, a = { id: 'a', name: 'A', type: 's3' }, b = { id: 'b', name: 'B', type: 's3' };
  let calls = 0, selected = '';
  w.confirm = () => false;
  w.PwdmgCrypto = C;
  w.PwdmgVault = V;
  w.PwdmgStore = { getSettings: async () => ({}) };
  w.PwdmgBackupProviders = { transfer: async source => { selected = source.id; return { text: '{}' }; } };
  w.PwdmgApi = {
    api: { storage: { local: { get: async () => ({}) } } },
    sendMessage: async message => {
      if (message.type === 'backup:session') return { ok: true, key: 'key', kdf: {}, sources: ++calls === 1 ? [a, b] : [b, a] };
      if (message.type === 'backup:decode') return { ok: true, text: '{"entries":[]}' };
      throw new Error('unexpected message ' + message.type);
    },
  };
  try {
    w.eval(fs.readFileSync(require.resolve('../src/options/backup.js'), 'utf8'));
    w.document.getElementById('backup-unlock').click();
    await waitFor(() => w.document.getElementById('backup-source').options.length === 3);
    w.document.getElementById('backup-source').value = '0';
    w.document.getElementById('backup-restore').click();
    await waitFor(() => !!selected);
    assert.equal(selected, 'a');
  } finally { w.close(); }
});

test('打开存储源的异步请求返回前关闭，不会重新显示来源', async () => {
  const { JSDOM } = require('jsdom'), fs = require('node:fs');
  const dom = new JSDOM(fs.readFileSync(require.resolve('../src/options/options.html'), 'utf8'), { runScripts: 'outside-only', url: 'https://extension.test/options.html' });
  const w = dom.window; let release, entered;
  const paused = new Promise(resolve => { entered = resolve; });
  const resume = new Promise(resolve => { release = resolve; });
  w.PwdmgCrypto = C; w.PwdmgVault = V; w.PwdmgBackupProviders = P;
  w.PwdmgApi = {
    api: { storage: { local: { get: async keys => { if (Array.isArray(keys)) { entered(); await resume; } return {}; } } } },
    sendMessage: async () => ({ ok: true, key: 'secret', kdf: {}, sources: [{ id: 'a', name: 'secret-source', type: 's3' }] }),
  };
  try {
    w.eval(fs.readFileSync(require.resolve('../src/options/backup.js'), 'utf8'));
    w.document.getElementById('backup-unlock').click(); await paused;
    w.document.getElementById('backup-lock').click();
    release();
    await new Promise(resolve => setTimeout(resolve, 20));
    assert.doesNotMatch(w.document.getElementById('backup-sources').textContent, /secret-source/);
    assert.match(w.document.getElementById('backup-sources').textContent, /解锁后查看/);
  } finally { release(); w.close(); }
});

test('超过读取上限的对象和备份禁止上传，避免写入不可恢复的数据', async () => {
  const original = global.fetch; let requests = 0;
  global.fetch = async () => { requests++; return new Response('', { status: 200 }); };
  const body = 'x'.repeat(10 * 1024 * 1024 + 1);
  try {
    await assert.rejects(P.createSyncClient(s3({ sharedSync: true })).write(body, {}), /超过 10 MB/);
    await assert.rejects(P.transfer(s3(), 'backup', body), /超过 10 MB/);
    await assert.rejects(P.transfer({ type: 'telegram', name: 'tg', botToken: '12345:' + 'x'.repeat(22), chatId: '42' }, 'backup', body), /超过 10 MB/);
    assert.equal(requests, 0);
  } finally { global.fetch = original; }
});

test('S3 兼容模式无条件写入必须回读并提示并发风险', async () => {
  const fake = loadBackground();
  fake.store.set('settings', { syncSource: s3({ sharedSync: true }), noIfMatch: true });
  const original = global.fetch; let body = null, reads = 0;
  global.fetch = async (_url, options) => {
    if (options.method === 'GET') { reads++; return body === null ? new Response('', { status: 404 }) : new Response(body, { headers: { etag: '"v1"' } }); }
    if (options.method === 'PUT') { assert.equal(options.headers['if-match'], undefined); assert.equal(options.headers['if-none-match'], undefined); body = options.body; return new Response('', { status: 200 }); }
    throw new Error('unexpected');
  };
  try {
    const saved = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.org', username: 'user', password: 'pw' } });
    assert.equal(saved.ok, true);
    await waitFor(() => body !== null && reads >= 2);
    const list = await fake.send({ type: 'vault:list' });
    assert.match(list.notice, /无条件写入/);
  } finally { global.fetch = original; }
});

test('多个设置页同时编辑存储源时拒绝过期版本，不覆盖已保存的配置', async () => {
  const fake = loadBackground();
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'main-password-123' })).ok, true);
  const first = await fake.send({ type: 'backup:session' });
  assert.ok(first.revision);
  const input = { id: 'a', name: 'source', type: 's3', enabled: true, bucket: 'test-bucket', region: 'us-east-1', accessKeyId: 'a', secretAccessKey: 'b' };
  const saved = await fake.send({ type: 'backup:saveSources', sources: [input], key: first.key, kdf: first.kdf, revision: first.revision });
  assert.equal(saved.ok, true, saved.error); assert.notEqual(saved.revision, first.revision);
  const stale = await fake.send({ type: 'backup:saveSources', sources: [], key: first.key, kdf: first.kdf, revision: first.revision });
  assert.equal(stale.ok, false); assert.match(stale.error, /其他页面修改/);
  const current = await fake.send({ type: 'backup:session' });
  assert.equal(current.sources[0].id, 'a'); assert.equal(current.revision, saved.revision);
});

test('Telegram 备份自动更新文件引用不会造成设置版本冲突', async () => {
  const fake = loadBackground();
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'main-password-123' })).ok, true);
  const session = await fake.send({ type: 'backup:session' });
  const source = { id: 'tg', name: 'telegram', type: 'telegram', botToken: '12345:' + 'x'.repeat(22), chatId: '42', enabled: true };
  const saved = await fake.send({ type: 'backup:saveSources', sources: [source], key: session.key, kdf: session.kdf, revision: session.revision });
  const original = global.fetch;
  global.fetch = async () => Response.json({ ok: true, result: { message_id: 1, chat: { id: 42 }, document: { file_id: 'new-ref' } } });
  try {
    const backup = await fake.send({ type: 'backup:run', key: session.key }); assert.equal(backup.ok, true, backup.error);
    const edit = await fake.send({ type: 'backup:saveSources', sources: [{ ...source, name: 'renamed' }], key: session.key, kdf: session.kdf, revision: saved.revision });
    assert.equal(edit.ok, true, edit.error); assert.equal(edit.sources[0].remoteRef.fileId, 'new-ref');
  } finally { global.fetch = original; }
});

test('首次并发打开存储源与备份时只初始化一个可用备份密钥', async () => {
  const fake = loadBackground();
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'main-password-123' })).ok, true);
  const [session, backup] = await Promise.all([
    fake.send({ type: 'backup:session' }),
    fake.send({ type: 'backup:run' }),
  ]);
  assert.equal(session.ok, true, session.error);
  assert.equal(backup.ok, false); // no configured/active sources yet
  const again = await fake.send({ type: 'backup:session' });
  assert.equal(again.ok, true, again.error);
  assert.equal(again.key, session.key);
});

test('Telegram 已有消息时直接发送新备份，不编辑或删除无法验证的消息', async () => {
  const source = { type: 'telegram', name: 'tg', botToken: '12345:' + 'x'.repeat(22), chatId: '42', remoteRef: { fileId: 'old', messageId: 1, chatId: '42' } };
  const original = global.fetch, calls = [];
  global.fetch = async url => {
    calls.push(url);
    if (url.includes('sendDocument')) return Response.json({ ok: true, result: { message_id: 2, chat: { id: 42 }, document: { file_id: 'new' } } });
    throw new Error('unexpected');
  };
  try {
    const result = await P.transfer(source, 'backup', '{}');
    assert.equal(result.remoteRef.fileId, 'new'); assert.match(result.warning, /旧 Telegram 备份消息已保留/);
    assert.equal(calls.length, 1); assert.ok(calls.every(url => !/editMessageMedia|deleteMessage/.test(url)));
  } finally { global.fetch = original; }
});

test('Telegram 发送遇到限流或服务故障时不重试或删除消息', async () => {
  const source = { type: 'telegram', name: 'tg', botToken: '12345:' + 'x'.repeat(22), chatId: '42', remoteRef: { fileId: 'old', messageId: 1, chatId: '42' } };
  const original = global.fetch;
  try {
    for (const status of [400, 429, 503]) {
      let calls = 0;
      global.fetch = async () => { calls++; return Response.json({ ok: false, description: 'unknown error' }, { status }); };
      await assert.rejects(P.transfer(source, 'backup', '{}'), new RegExp('HTTP ' + status));
      assert.equal(calls, 1);
    }
  } finally { global.fetch = original; }
});

test('Telegram 手动修改文件 ID 后拒绝其他页面的过期编辑', async () => {
  const fake = loadBackground();
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'main-password-123' })).ok, true);
  const session = await fake.send({ type: 'backup:session' });
  const source = { id: 'tg', name: 'telegram', type: 'telegram', botToken: '12345:' + 'x'.repeat(22), chatId: '42', enabled: true };
  const saved = await fake.send({ type: 'backup:saveSources', sources: [source], key: session.key, kdf: session.kdf, revision: session.revision });
  const changed = await fake.send({ type: 'backup:saveSources', sources: [{ ...source, remoteRef: { fileId: 'manual' }, resetRef: true }], key: session.key, kdf: session.kdf, revision: saved.revision });
  assert.equal(changed.ok, true, changed.error); assert.notEqual(changed.revision, saved.revision);
  const stale = await fake.send({ type: 'backup:saveSources', sources: [{ ...source, remoteRef: { fileId: 'old' }, resetRef: true }], key: session.key, kdf: session.kdf, revision: saved.revision });
  assert.equal(stale.ok, false); assert.match(stale.error, /其他页面修改/);
  assert.equal((await fake.send({ type: 'backup:session' })).sources[0].remoteRef.fileId, 'manual');
});

test('快速开启再关闭自动备份时，关闭不会被较慢的开启操作覆盖', async () => {
  const fake = loadBackground();
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const session = await fake.send({ type: 'backup:session' });
  const set = fake.api.storage.local.set;
  let resume, arrived;
  const paused = new Promise(resolve => { arrived = resolve; }), gate = new Promise(resolve => { resume = resolve; });
  fake.api.storage.local.set = async items => { if (items.backupAutoKey) { arrived(); await gate; } return set(items); };
  try {
    const enable = fake.send({ type: 'backup:setAuto', enabled: true, key: session.key });
    await paused;
    const disable = fake.send({ type: 'backup:setAuto', enabled: false });
    resume();
    assert.equal((await enable).ok, true); assert.equal((await disable).ok, true);
    assert.equal(fake.store.has('backupAutoKey'), false);
  } finally { resume(); fake.api.storage.local.set = set; }
});

test('独立探测对正确 ETag 的条件删除也返回 412 时降级覆盖最新有效备份', async () => {
  const original = global.fetch, dav = fakeDav();
  const source = { type: 'webdav', name: 'dav', url: 'https://dav.example/backup.json', backupGeneration: 'master' };
  const paths = P.rotationUrls(source);
  dav.seed(paths.slots[0], JSON.stringify({ sequence: 1 }));
  dav.seed(paths.slots[1], JSON.stringify({ sequence: 2 }));
  global.fetch = async (url, options) => {
    if (url.includes('.probe-') && options.method === 'DELETE' && options.headers['If-Match'] && !options.headers['If-Match'].includes('pwdmg-invalid')) return new Response('', { status: 412 });
    return dav.fetch(url, options);
  };
  try {
    const result = await P.writeRotated(source, async text => JSON.parse(text), async sequence => JSON.stringify({ sequence }), { allowUnsafeFallback: true });
    assert.equal(result.unsafe, true); assert.match(result.warning, /并发可能丢失/);
    assert.equal(JSON.parse(dav.files.get(paths.slots[0]).text).sequence, 1);
    assert.equal(JSON.parse(dav.files.get(paths.slots[1]).text).sequence, 3);
  } finally { global.fetch = original; }
});

test('S3 备份验证旧对象，使用强 ETag 条件覆盖并回读', async () => {
  const original = global.fetch; let body = '{"valid":true,"version":1}', version = 1; const calls = [];
  global.fetch = async (_url, options) => {
    calls.push(options);
    if (options.method === 'GET') return new Response(body, { headers: { etag: '"v' + version + '"' } });
    assert.equal(options.headers['if-match'], '"v1"');
    body = options.body; version++; return new Response('', { status: 200 });
  };
  try {
    const result = await P.writeObjectBackup(s3(), '{"valid":true,"version":2}', async text => { const value = JSON.parse(text); if (!value.valid) throw new Error('invalid'); });
    assert.equal(result.warning, ''); assert.equal(calls.map(call => call.method).join(','), 'GET,PUT,GET');
    assert.equal(JSON.parse(body).version, 2);
  } finally { global.fetch = original; }
});

test('S3 无法验证旧备份时不覆盖；真实条件冲突或限流不降级', async () => {
  const original = global.fetch;
  try {
    let puts = 0;
    global.fetch = async (_url, options) => { if (options.method === 'PUT') puts++; return new Response('unreadable', { headers: { etag: '"old"' } }); };
    await assert.rejects(P.writeObjectBackup(s3(), '{}', async text => JSON.parse(text)), /无法验证/);
    assert.equal(puts, 0);
    for (const status of [412, 429, 503]) {
      puts = 0;
      global.fetch = async (_url, options) => {
        if (options.method === 'GET') return new Response('{"valid":true}', { headers: { etag: '"old"' } });
        puts++; return new Response('', { status });
      };
      await assert.rejects(P.writeObjectBackup(s3(), '{}', async text => JSON.parse(text)));
      assert.equal(puts, 1);
    }
  } finally { global.fetch = original; }
});

test('S3 无强 ETag 仅覆盖可验证的旧备份并回读和警告', async () => {
  const original = global.fetch; let body = '{"old":true}', writes = 0;
  global.fetch = async (_url, options) => {
    if (options.method === 'GET') return new Response(body, { headers: { etag: 'W/"weak"' } });
    assert.equal(options.headers['if-match'], undefined); writes++; body = options.body;
    return new Response('', { status: 200 });
  };
  try {
    const result = await P.writeObjectBackup(s3(), '{"new":true}', async text => JSON.parse(text));
    assert.equal(writes, 1); assert.match(result.warning, /并发可能丢失/);
    assert.deepEqual(JSON.parse(body), { new: true });
  } finally { global.fetch = original; }
});

test('生成的新备份无法验证时不写入 S3 或 WebDAV 历史槽', async () => {
  const original = global.fetch, dav = fakeDav();
  const source = { type: 'webdav', name: 'dav', url: 'https://dav.example/backup.json', backupGeneration: 'master' };
  const paths = P.rotationUrls(source); dav.seed(paths.slots[0], '{"sequence":1}');
  try {
    let requests = 0;
    global.fetch = async () => { requests++; return new Response('', { status: 500 }); };
    await assert.rejects(P.writeObjectBackup(s3(), 'invalid', async text => JSON.parse(text)), /新对象备份无法验证/);
    assert.equal(requests, 0);
    global.fetch = dav.fetch;
    await assert.rejects(P.writeRotated(source, async text => JSON.parse(text), async () => '{"sequence":999}', { allowUnsafeFallback: true }), /写入前校验失败/);
    assert.equal(dav.calls.filter(call => paths.slots.includes(call.url) && call.method === 'PUT').length, 0);
    assert.equal(dav.files.get(paths.slots[0]).text, '{"sequence":1}');
  } finally { global.fetch = original; }
});

test('后台 S3 自动备份遇到无法解密的既有对象时保留该文件', async () => {
  const fake = loadBackground(), oldFetch = global.fetch;
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const session = await fake.send({ type: 'backup:session' });
  const source = s3({ id: 'object', enabled: true, backupGeneration: 'master' });
  assert.equal((await fake.send({ type: 'backup:saveSources', key: session.key, kdf: session.kdf, revision: session.revision, sources: [source] })).ok, true);
  let body = null, puts = 0;
  global.fetch = async (_url, options) => {
    if (options.method === 'GET') return body === null ? new Response('', { status: 404 }) : new Response(body, { headers: { etag: '"version"' } });
    if (options.method === 'PUT') { puts++; body = options.body; return new Response('', { status: 200 }); }
    throw new Error('unexpected request');
  };
  try {
    const first = await fake.send({ type: 'backup:run', key: session.key });
    assert.equal(first.ok, true, first.error || first.report); assert.equal(puts, 1);
    body = '{"unexpected":"existing-file"}';
    const second = await fake.send({ type: 'backup:run', key: session.key });
    assert.equal(second.ok, false); assert.match(second.report, /已有对象备份无法验证/);
    assert.equal(puts, 1); assert.equal(body, '{"unexpected":"existing-file"}');
  } finally { global.fetch = oldFetch; }
});

test('锁定发生在来源验证之后、写入之前时不会修改来源或同步设置', async () => {
  for (const action of ['backup:saveSources', 'sync:activateSource']) {
    const fake = loadBackground();
    assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
    const session = await fake.send({ type: 'backup:session' });
    const source = s3({ id: 'object', enabled: true, sharedSync: true, backupGeneration: 'master' });
    assert.equal((await fake.send({ type: 'backup:saveSources', key: session.key, kdf: session.kdf, revision: session.revision, sources: [source] })).ok, true);
    const before = JSON.stringify(fake.store.get('encryptedBackupSources'));
    const envelopeData = fake.store.get('encryptedBackupSources').data;
    const currentCrypto = globalThis.PwdmgCrypto;
    const decrypt = currentCrypto.decryptText; let calls = 0, release, arrived;
    const paused = new Promise(resolve => { arrived = resolve; }), gate = new Promise(resolve => { release = resolve; });
    currentCrypto.decryptText = async (envelope, key) => {
      if (envelope && envelope.data === envelopeData && ++calls === 2) { arrived(); await gate; }
      return decrypt(envelope, key);
    };
    try {
      const message = action === 'backup:saveSources'
        ? { type: action, key: session.key, kdf: session.kdf, sources: [{ ...source, name: 'changed' }] }
        : { type: action, key: session.key, source: { id: source.id } };
      const task = fake.send(message);
      await paused;
      assert.equal((await fake.send({ type: 'vault:lock' })).ok, true);
      release();
      const result = await task;
      assert.equal(result.ok, false); assert.match(result.error, /已锁定|主密码已变化/);
      assert.equal(JSON.stringify(fake.store.get('encryptedBackupSources')), before);
      assert.ok(!fake.store.get('settings').syncSourceId);
    } finally { release(); currentCrypto.decryptText = decrypt; }
  }
});

test('同步源设置写入失败时不会单独提交加密来源修改', async () => {
  const fake = loadBackground();
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const session = await fake.send({ type: 'backup:session' });
  const source = s3({ id: 'object', enabled: true, sharedSync: true, backupGeneration: 'master' });
  const initial = await fake.send({ type: 'backup:saveSources', key: session.key, kdf: session.kdf, revision: session.revision, sources: [source] });
  assert.equal(initial.ok, true);
  fake.store.set('settings', { syncSourceId: 'object', syncSource: source, syncSourceName: source.name });
  const oldConfig = JSON.stringify(fake.store.get('encryptedBackupSources'));
  const oldSettings = JSON.stringify(fake.store.get('settings'));
  const set = fake.api.storage.local.set;
  fake.api.storage.local.set = async data => { if (data.settings) throw new Error('storage denied'); return set(data); };
  try {
    const result = await fake.send({ type: 'backup:saveSources', key: session.key, kdf: session.kdf, revision: initial.revision, sources: [{ ...source, name: 'edited' }] });
    assert.equal(result.ok, false); assert.match(result.error, /storage denied/);
    assert.equal(JSON.stringify(fake.store.get('encryptedBackupSources')), oldConfig);
    assert.equal(JSON.stringify(fake.store.get('settings')), oldSettings);
  } finally { fake.api.storage.local.set = set; }
});

test('对象备份无流读取回退拒绝无效 UTF-8', async () => {
  const original = global.fetch;
  const bytes = Uint8Array.from([123, 34, 112, 34, 58, 34, 0xff, 34, 125]);
  global.fetch = async () => ({ ok: true, status: 200, body: null, headers: new Headers(), arrayBuffer: async () => bytes.buffer });
  try { await assert.rejects(P.transfer(s3(), 'restore'), /有效 UTF-8/); }
  finally { global.fetch = original; }
});

test('租约锁过期后条件接管，未过期和旧锁不自动删除', async () => {
  const old = global.fetch, dav = fakeDav(); global.fetch = dav.fetch;
  const source = { name: 'dav', type: 'webdav', url: 'https://dav.example/vault.json', sharedSync: true };
  const paths = P.rotationUrls(source), verify = async text => JSON.parse(text), make = async sequence => JSON.stringify({ sequence });
  try {
    dav.seed(paths.lock, JSON.stringify({ format: 'pwdmg-lock-v1', token: 'other', expiresAt: Date.now() + 60000 }));
    await assert.rejects(P.writeRotated(source, verify, make), /锁已存在/);
    assert.ok(dav.files.has(paths.lock));
    dav.seed(paths.lock, JSON.stringify({ token: 'old' }));
    await assert.rejects(P.writeRotated(source, verify, make), /锁已存在/);
    assert.ok(dav.files.has(paths.lock));
    dav.seed(paths.lock, JSON.stringify({ format: 'pwdmg-lock-v1', token: 'old', expiresAt: Date.now() - 1 }));
    await P.writeRotated(source, verify, make);
    assert.equal(dav.files.has(paths.lock), false);
    assert.equal((await verify((await P.readRotated(source, verify)).text)).sequence, 1);
  } finally { global.fetch = old; }
});

test('锁创建后验证失败或响应丢失时，仅清理自己的锁', async () => {
  const old = global.fetch, dav = fakeDav();
  const source = { name: 'dav', type: 'webdav', url: 'https://dav.example/vault.json', sharedSync: true };
  const paths = P.rotationUrls(source), verify = async text => JSON.parse(text), make = async sequence => JSON.stringify({ sequence });
  try {
    let mode = 'probe', lockPuts = 0;
    global.fetch = async (url, options) => {
      if (url === paths.lock && options.method === 'PUT') {
        lockPuts++;
        if (mode === 'probe' && lockPuts === 2) return new Response('', { status: 500 });
        if (mode === 'lost' && lockPuts === 1) { await dav.fetch(url, options); throw new Error('response lost'); }
      }
      return dav.fetch(url, options);
    };
    await assert.rejects(P.writeRotated(source, verify, make), /条件创建/);
    assert.equal(dav.files.has(paths.lock), false);
    mode = 'lost'; lockPuts = 0;
    await assert.rejects(P.writeRotated(source, verify, make), /response lost/);
    assert.equal(dav.files.has(paths.lock), false);
  } finally { global.fetch = old; }
});

test('过期锁条件删除发生竞争时不删除新锁', async () => {
  const old = global.fetch, dav = fakeDav();
  const source = { name: 'dav', type: 'webdav', url: 'https://dav.example/vault.json', sharedSync: true };
  const paths = P.rotationUrls(source), verify = async text => JSON.parse(text), make = async sequence => JSON.stringify({ sequence });
  const newLock = JSON.stringify({ format: 'pwdmg-lock-v1', token: 'new', expiresAt: Date.now() + 60000 });
  dav.seed(paths.lock, JSON.stringify({ format: 'pwdmg-lock-v1', token: 'old', expiresAt: Date.now() - 1 }));
  let raced = false;
  global.fetch = async (url, options) => {
    if (!raced && url === paths.lock && options.method === 'DELETE') { raced = true; dav.seed(paths.lock, newLock); }
    return dav.fetch(url, options);
  };
  try {
    await assert.rejects(P.writeRotated(source, verify, make), /锁已存在/);
    assert.equal(dav.files.get(paths.lock).text, newLock);
    assert.equal(paths.slots.some(url => dav.files.has(url)), false);
  } finally { global.fetch = old; }
});
