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

async function sourceRevision(sources) {
  return C.syncChecksum(JSON.stringify(sources.map(source => {
    const copy = Object.assign({}, source);
    delete copy.remoteRef;
    return copy;
  })));
}

function fakeS3Objects() {
  const files = new Map(), calls = []; let version = 0, ignoreConditions = false, loseSlotResponse = false;
  const fetch = async (url, options) => {
    const key = String(url), current = files.get(key), headers = options.headers || {};
    calls.push({ url: key, method: options.method, headers, body: options.body });
    const conflicts = !ignoreConditions && ((headers['if-none-match'] === '*' && current) ||
      (headers['if-match'] && (!current || headers['if-match'] !== current.etag)));
    if (options.method === 'GET') return current ? new Response(current.text, { headers: { etag: current.etag } }) : new Response('', { status: 404 });
    if (options.method === 'PUT') {
      if (conflicts) return new Response('', { status: 412 });
      const etag = '"v' + (++version) + '"';
      files.set(key, { text: options.body, etag });
      if (loseSlotResponse && /pwdmg-history-[1-3]\.json$/.test(new URL(key).pathname)) { loseSlotResponse = false; throw new TypeError('response lost after commit'); }
      return new Response('', { status: 200, headers: { etag } });
    }
    if (options.method === 'DELETE') {
      if (conflicts) return new Response('', { status: 412 });
      files.delete(key); return new Response(null, { status: 204 });
    }
    throw new Error('unexpected object request: ' + options.method);
  };
  return { files, calls, fetch, seed(url, text) { files.set(url, { text, etag: '"v' + (++version) + '"' }); },
    setIgnoreConditions(value) { ignoreConditions = value; }, loseNextSlotResponse() { loseSlotResponse = true; } };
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

test('备份 WebDAV、主同步 WebDAV 与实际备份请求共用 HTTPS/loopback 策略', async () => {
  const source = { name: 'dav', type: 'webdav', url: 'https://dav.example/backup.json' };
  assert.doesNotThrow(() => P.validate(source));
  assert.doesNotThrow(() => P.validate({ ...source, mainSync: true }));
  assert.doesNotThrow(() => P.validate({ ...source, url: 'http://localhost/backup.json' }));
  assert.doesNotThrow(() => P.validate({ ...source, mainSync: true, url: 'http://127.0.0.1:8080/vault.json' }));
  for (const url of ['http://dav.example/backup.json', 'http://192.168.1.10/backup.json']) {
    assert.throws(() => P.validate({ ...source, url }), /HTTPS/);
    assert.throws(() => P.validate({ ...source, mainSync: true, url }), /HTTPS/);
  }
  // The loopback exception must also hold for the derived backup/rotation
  // URLs, otherwise a localhost source validates but cannot be saved or used.
  assert.equal(P.backupUrl('http://127.0.0.1:8080/dav/vault.json'), 'http://127.0.0.1:8080/dav/vault-bak.json');
  assert.equal(P.rotationUrls({ ...source, sharedSync: true, backupGeneration: 'master', url: 'http://localhost:8080/dav/vault.json' }).slots[0],
    'http://localhost:8080/dav/vault-bak-master-history-1.json');
  assert.equal(P.rotationUrls({ ...source, url: 'http://127.0.0.1:8080/dav/backup.json' }).lock,
    'http://127.0.0.1:8080/dav/backup-history.lock');
  assert.throws(() => P.backupUrl('http://192.168.1.10/dav/vault.json'), /HTTPS/);
  assert.throws(() => P.rotationUrls({ ...source, url: 'http://dav.example/backup.json' }), /HTTPS/);

  const original = global.fetch, calls = [];
  global.fetch = async (url, options) => { calls.push({ url: String(url), options }); return new Response('', { status: 200 }); };
  try {
    await assert.rejects(P.transfer({ ...source, url: 'http://dav.example/backup.json' }, 'test'), /HTTPS/);
    assert.equal(calls.length, 0, '非安全 WebDAV 配置不得到达 fetch');
    const local = await P.transfer({ ...source, url: 'http://localhost/backup.json' }, 'test');
    assert.deepEqual(local, {});
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, 'http://localhost/backup.json');
    assert.equal(calls[0].options.redirect, 'error');
  } finally { global.fetch = original; }
});

test('Telegram 上传新消息、保留旧消息及从文件引用恢复', async () => {
  const source = { type: 'telegram', name: 'tg', botToken: '12345:' + 'x'.repeat(22), chatId: '42' };
  const original = global.fetch, urls = []; let checkedBeforeWrite = 0;
  global.fetch = async (url) => {
    urls.push(url);
    if (url.includes('/sendDocument')) {
      const n = urls.filter(item => item.includes('/sendDocument')).length;
      assert.equal(checkedBeforeWrite, n, 'Telegram 上传前应调用状态检查');
      return Response.json({ ok: true, result: { message_id: 11 + n, chat: { id: 42 }, document: { file_id: 'f' + n } } });
    }
    if (url.includes('/getFile')) return Response.json({ ok: true, result: { file_path: 'documents/file.json' } });
    if (url.includes('/file/bot')) return new Response('{"encrypted":true}');
    throw new Error('unexpected request');
  };
  try {
    const beforeWrite = () => { checkedBeforeWrite++; };
    const first = await P.transfer(source, 'backup', '{}', { beforeWrite });
    assert.deepEqual(first.remoteRef, { fileId: 'f1', messageId: 12, chatId: '42' });
    source.remoteRef = first.remoteRef;
    const second = await P.transfer(source, 'backup', '{}', { beforeWrite });
    assert.equal(second.remoteRef.fileId, 'f2');
    source.remoteRef = second.remoteRef;
    assert.equal((await P.transfer(source, 'restore')).text, '{"encrypted":true}');
    assert.equal(urls.length, 4);
  } finally { global.fetch = original; }
});

test('Telegram API JSON 在没有 Content-Length 时也限制读取并取消超限响应', async () => {
  const source = { type: 'telegram', name: 'tg', botToken: '12345:' + 'x'.repeat(22), chatId: '42' };
  const original = global.fetch; let chunks = 0, cancelled = false;
  global.fetch = async () => new Response(new ReadableStream({
    pull(controller) {
      chunks++;
      controller.enqueue(new Uint8Array(64 * 1024));
    },
    cancel() { cancelled = true; },
  }, { highWaterMark: 0 }));
  try {
    await assert.rejects(P.transfer(source, 'test'), error => {
      assert.equal(error.code, 'too-large');
      assert.match(error.message, /Telegram API JSON 响应过大/);
      return true;
    });
    assert.ok(chunks > 0);
    assert.equal(cancelled, true, '超过上限后应停止继续读取网络响应');
  } finally { global.fetch = original; }
});

test('Telegram API JSON 声明超大 Content-Length 时会在读取前取消响应', async () => {
  const source = { type: 'telegram', name: 'tg', botToken: '12345:' + 'x'.repeat(22), chatId: '42' };
  const original = global.fetch; let chunks = 0, cancelled = false;
  global.fetch = async () => new Response(new ReadableStream({
    pull(controller) {
      chunks++;
      controller.enqueue(new Uint8Array(1));
    },
    cancel() { cancelled = true; },
  }, { highWaterMark: 0 }), { headers: { 'content-length': String(1024 * 1024) } });
  try {
    await assert.rejects(P.transfer(source, 'test'), error => error.code === 'too-large');
    assert.equal(chunks, 0, 'Content-Length 超限应在读取数据前拒绝');
    assert.equal(cancelled, true);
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
  const revision = await sourceRevision([source]);
  const result = await fake.send({ type: 'backup:saveSources', sources: [stale], key: keyText, kdf, revision });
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
      if (message.type === 'sync:setMember') {
        values.savedSources = values.savedSources.map(source => source.id === message.id ? { ...source, syncMember: message.enabled } : source);
        return { ok: true, sources: values.savedSources, revision: 'new-revision' };
      }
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
  const group = [...w.document.querySelectorAll('#backup-sources button')].find(button => button.textContent === '加入同步组');
  group.click();
  await waitFor(() => messages.some(message => message.type === 'sync:setMember'));
  assert.equal(messages.find(message => message.type === 'sync:setMember').enabled, true);
  await waitFor(() => [...w.document.querySelectorAll('#backup-sources button')].some(button => button.textContent === '移出同步组'));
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
  const edit = [...table.querySelectorAll('tr')][1].querySelectorAll('button')[2];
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
  w.HTMLDialogElement.prototype.showModal = function () { this.setAttribute('open', ''); };
  w.HTMLDialogElement.prototype.close = function () { this.dispatchEvent(new w.Event('close')); };
  const keyButton = [...table.querySelectorAll('button')].find(button => button.textContent === '验证同步密码');
  assert.ok(keyButton); keyButton.click();
  const dialog = w.document.querySelector('dialog'); assert.ok(dialog);
  dialog.querySelector('input').value = 'sensitive-password';
  w.dispatchEvent(new w.CustomEvent('pwdmg-master-state-changed', { detail: { encrypted: true, locked: true } }));
  assert.equal(w.document.querySelector('dialog'), null);
  assert.equal(messages.some(message => message.type === 'sync:authorizeMember'), false);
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

test('S3 共享源通过后台使用已确认的三槽历史同步', async () => {
  const fake = loadBackground(), objects = fakeS3Objects();
  fake.store.set('settings', { syncSource: s3({ sharedSync: true, syncConsent: true }) });
  const old = global.fetch; global.fetch = objects.fetch;
  try {
    assert.equal((await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.org', username: 'user', password: 'secret' } })).ok, true);
    await waitFor(() => [...objects.files.keys()].some(url => /pwdmg-history-\d\.json$/.test(new URL(url).pathname)));
    let rows = [...objects.files.entries()].filter(([url]) => /pwdmg-history-\d\.json$/.test(new URL(url).pathname));
    let newest = rows.map(([, value]) => C.inspectSyncSlot(value.text)).sort((a, b) => b.sequence - a.sequence)[0];
    assert.equal(V.parseStrict((await C.decodeSyncSlot(rows.find(([, value]) => C.inspectSyncSlot(value.text).sequence === newest.sequence)[1].text, null)).vault).entries[0].username, 'user');
    assert.ok(objects.calls.some(call => call.method === 'PUT' && /pwdmg-history-1\.json$/.test(new URL(call.url).pathname) && call.headers['if-none-match'] === '*'));
    assert.ok(![...objects.files.keys()].some(url => new URL(url).pathname.endsWith('/pwdmg.json')));
    assert.equal((await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://second.example', username: 'user2', password: 'secret2' } })).ok, true);
    await waitFor(async () => {
      const readable = await Promise.all([...objects.files.entries()].filter(([url]) => /pwdmg-history-\d\.json$/.test(new URL(url).pathname)).map(([, item]) => C.inspectSyncSlot(item.text).sequence));
      return readable.includes(2);
    });
    rows = [...objects.files.entries()].filter(([url]) => /pwdmg-history-\d\.json$/.test(new URL(url).pathname));
    newest = rows.map(([, value]) => C.inspectSyncSlot(value.text)).sort((a, b) => b.sequence - a.sequence)[0];
    const current = rows.find(([, value]) => C.inspectSyncSlot(value.text).sequence === newest.sequence)[1];
    assert.deepEqual(V.parseStrict((await C.decodeSyncSlot(current.text, null)).vault).entries.map(entry => entry.username).sort(), ['user', 'user2']);
  } finally { global.fetch = old; }
});

test('编辑或删除共享存储源会更新或移除后台同步凭据', async () => {
  const fake = loadBackground();
  const kdf = C.createKdf(10000), key = await C.deriveKey('backup-passphrase-123', kdf), keyText = await C.exportKey(key);
  const source = s3({ id: 'shared-1', sharedSync: true, enabled: true });
  fake.store.set('settings', { syncSource: source, syncSourceId: source.id });
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify([source]), key, kdf));
  const edited = { ...source, secretAccessKey: 'new-secret' };
  const first = await fake.send({ type: 'backup:saveSources', sources: [edited], key: keyText, kdf, revision: await sourceRevision([source]) });
  assert.equal(first.ok, true, first.error);
  assert.equal(fake.store.get('settings').syncSource.secretAccessKey, 'new-secret');
  assert.equal(fake.store.get('settings').syncSourceName, edited.name);
  const removed = await fake.send({ type: 'backup:saveSources', sources: [], key: keyText, kdf, revision: first.revision });
  assert.equal(removed.ok, true, removed.error);
  assert.equal(fake.store.get('settings').syncSource, null);
  assert.equal(fake.store.get('settings').syncSourceId, '');
  assert.equal(fake.store.get('settings').syncSourceName, '');
});

test('启用新共享同步源须确认旧设备，并合并上传本地数据到对象历史', async () => {
  const fake = loadBackground(), objects = fakeS3Objects();
  const kdf = C.createKdf(10000), key = await C.deriveKey('backup-passphrase-123', kdf), keyText = await C.exportKey(key);
  const source = s3({ id: 'shared-1', sharedSync: true, enabled: true });
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify([source]), key, kdf));
  const old = global.fetch; global.fetch = objects.fetch;
  try {
    assert.equal((await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://site.example', username: 'local', password: 'pw' } })).ok, true);
    const activated = await fake.send({ type: 'sync:activateSource', source: { id: source.id }, key: keyText, revision: await sourceRevision([source]), rotationConsent: true });
    assert.equal(activated.ok, true, activated.error);
    await waitFor(() => [...objects.files.keys()].some(url => /pwdmg-history-\d\.json$/.test(new URL(url).pathname)));
    const history = [...objects.files.entries()].filter(([url]) => /pwdmg-history-\d\.json$/.test(new URL(url).pathname));
    const latest = history.map(([, item]) => C.inspectSyncSlot(item.text)).sort((a, b) => b.sequence - a.sequence)[0];
    const latestText = history.find(([, item]) => C.inspectSyncSlot(item.text).sequence === latest.sequence)[1].text;
    assert.equal(V.parseStrict((await C.decodeSyncSlot(latestText, null)).vault).entries[0].username, 'local');
    assert.ok(![...objects.files.keys()].some(url => new URL(url).pathname.endsWith('/pwdmg.json')));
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

test('备份下载与智能合并拒绝不确定的本地导出状态', async () => {
  const { JSDOM } = require('jsdom'), fs = require('node:fs');
  const dom = new JSDOM(fs.readFileSync(require.resolve('../src/options/options.html'), 'utf8'), { runScripts: 'outside-only', url: 'https://extension.test/options.html' });
  const w = dom.window, messages = [], sourceReads = { count: 0 }, downloads = { count: 0 };
  const source = { id: 'remote', name: 'Remote', type: 's3', enabled: true };
  w.URL.createObjectURL = () => { downloads.count++; return 'blob:test'; };
  w.PwdmgCrypto = C; w.PwdmgVault = V;
  w.PwdmgBackupProviders = { readObjectRotated: async () => { sourceReads.count++; return { text: '{"entries":[]}' }; } };
  w.PwdmgApi = {
    api: { storage: { local: { get: async () => ({}) } } },
    sendMessage: async message => {
      messages.push(message);
      if (message.type === 'backup:session') return { ok: true, key: 'backup-key', kdf: {}, sources: [source] };
      if (message.type === 'vault:export') return { ok: true, text: '{"entries":[]}', warning: '本地密码库写入结果无法确认' };
      return { ok: true };
    },
  };
  try {
    w.eval(fs.readFileSync(require.resolve('../src/options/backup.js'), 'utf8'));
    w.dispatchEvent(new w.CustomEvent('pwdmg-master-state-changed', { detail: { encrypted: true, locked: false } }));
    await waitFor(() => w.document.getElementById('backup-status').textContent.includes('已通过主密码解锁'));
    w.document.getElementById('backup-download').click();
    await waitFor(() => w.document.getElementById('backup-status').textContent.includes('已停止加密备份'));
    assert.equal(messages.some(message => message.type === 'backup:encode'), false);
    assert.equal(downloads.count, 0);
    w.document.getElementById('backup-merge').click();
    await waitFor(() => w.document.getElementById('backup-status').textContent.includes('已停止智能合并'));
    assert.equal(sourceReads.count, 0);
    assert.equal(messages.filter(message => message.type === 'vault:export').length, 2);
  } finally { w.close(); }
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

test('S3 同步密钥参数变化时保留本地解锁，同一主密码可验证并迁移旧对象', async () => {
  const fake = loadBackground(), objects = fakeS3Objects();
  assert.equal((await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://site.example', username: 'alice', password: 'secret' } })).ok, true);
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'same-password' })).ok, true);
  const plain = (await fake.send({ type: 'vault:export' })).text;
  const kdf = C.createKdf(10000), key = await C.deriveKey('same-password', kdf);
  const body = JSON.stringify(await C.encryptText(plain, key, kdf));
  const legacyUrl = 'https://test-bucket.s3.us-east-1.amazonaws.com/backups/one/pwdmg.json';
  objects.seed(legacyUrl, body);
  const old = global.fetch; global.fetch = objects.fetch;
  try {
    fake.store.set('settings', { syncSource: s3({ sharedSync: true, syncConsent: true }) });
    const failure = await fake.send({ type: 'vault:sync' });
    assert.equal(failure.code, 'bad-key');
    assert.equal((await fake.send({ type: 'vault:list' })).locked, false);
    assert.equal((await fake.send({ type: 'vault:lock' })).ok, true);
    const unlocked = await fake.send({ type: 'vault:unlock', password: 'same-password' });
    assert.equal(unlocked.ok, true, unlocked.error);
    const synced = await fake.send({ type: 'vault:sync' }); assert.equal(synced.ok, true, synced.error);
    const slots = [...objects.files.entries()].filter(([url]) => /pwdmg-history-\d\.json$/.test(new URL(url).pathname));
    const newest = slots.map(([, item]) => C.inspectSyncSlot(item.text)).sort((a, b) => b.sequence - a.sequence)[0];
    const latestText = slots.find(([, item]) => C.inspectSyncSlot(item.text).sequence === newest.sequence)[1].text;
    assert.deepEqual(V.parseStrict((await C.decodeSyncSlot(latestText, key)).vault).entries.map(entry => entry.username), ['alice']);
    assert.equal(objects.files.get(legacyUrl).text, body);
    assert.equal((await fake.send({ type: 'vault:list' })).locked, false);
  } finally { global.fetch = old; }
});

test('统一密码迁移会补齐并持久化旧存储源的稳定 ID', async () => {
  let fake = loadBackground();
  const legacyKdf = C.createKdf(10000), legacyKey = await C.deriveKey('old-backup-pass', legacyKdf);
  const legacy = [
    { name: 'old dav', type: 'webdav', url: 'https://dav.example/backup.json', enabled: true },
    { name: 'old telegram', type: 'telegram', botToken: '12345:' + 'x'.repeat(22), chatId: '42', enabled: true },
  ];
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify(legacy), legacyKey, legacyKdf));
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const migrated = await fake.send({ type: 'backup:unify', legacyPassword: 'old-backup-pass' });
  assert.equal(migrated.ok, true, migrated.error);
  assert.ok(migrated.sources.every(source => typeof source.id === 'string' && source.id));
  assert.notEqual(migrated.sources[0].id, migrated.sources[1].id);
  const persisted = JSON.parse(await C.decryptText(fake.store.get('encryptedBackupSources'), legacyKey));
  assert.deepEqual(persisted.map(source => source.id), migrated.sources.map(source => source.id));
  fake = loadBackground({ store: fake.store });
  assert.equal((await fake.send({ type: 'vault:unlock', password: 'master-password' })).ok, true);
  const reopened = await fake.send({ type: 'backup:session' });
  assert.deepEqual(reopened.sources.map(source => source.id), migrated.sources.map(source => source.id));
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
  w.PwdmgBackupProviders = { readObjectRotated: async source => { selected = source.id; return { text: '{}' }; } };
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

test('远端备份读取期间锁定后不再解密、预览或恢复读取结果', async () => {
  const { JSDOM } = require('jsdom'), fs = require('node:fs');
  const dom = new JSDOM(fs.readFileSync(require.resolve('../src/options/options.html'), 'utf8'), { runScripts: 'outside-only', url: 'https://extension.test/options.html' });
  const w = dom.window, messages = [], source = { id: 'remote', name: 'Remote', type: 's3' };
  let release, entered;
  const gate = new Promise(resolve => { release = resolve; }), started = new Promise(resolve => { entered = resolve; });
  w.confirm = () => true; w.PwdmgCrypto = C; w.PwdmgVault = V;
  w.PwdmgBackupProviders = { readObjectRotated: async (_source, verify) => { entered(); await gate; await verify('{"encrypted":"candidate"}'); return { text: '{"encrypted":"candidate"}' }; } };
  w.PwdmgApi = {
    api: { storage: { local: { get: async () => ({}) } } },
    sendMessage: async message => {
      messages.push(message);
      if (message.type === 'backup:session') return { ok: true, key: 'backup-key', kdf: {}, sources: [source], revision: 'rev-1' };
      if (message.type === 'backup:decode') return { ok: true, text: '{"entries":[]}' };
      if (message.type === 'vault:restoreBackup') return { ok: true, entries: 0 };
      return { ok: true };
    },
  };
  try {
    w.eval(fs.readFileSync(require.resolve('../src/options/backup.js'), 'utf8'));
    w.dispatchEvent(new w.CustomEvent('pwdmg-master-state-changed', { detail: { encrypted: true, locked: false } }));
    await waitFor(() => w.document.getElementById('backup-status').textContent.includes('已通过主密码解锁'));
    w.document.getElementById('backup-source').value = '0';
    w.document.getElementById('backup-restore').click();
    await started;
    w.dispatchEvent(new w.CustomEvent('pwdmg-master-state-changed', { detail: { encrypted: true, locked: true } }));
    release();
    await waitFor(() => /已关闭或密码库已锁定/.test(w.document.getElementById('backup-status').textContent));
    assert.equal(messages.some(message => message.type === 'backup:decode'), false);
    assert.equal(messages.some(message => message.type === 'vault:restoreBackup'), false);
  } finally { release(); w.close(); }
});

test('本地备份解密期间主密码锁定时取消预览和恢复', async () => {
  const { JSDOM } = require('jsdom'), fs = require('node:fs');
  const dom = new JSDOM(fs.readFileSync(require.resolve('../src/options/options.html'), 'utf8'), { runScripts: 'outside-only', url: 'https://extension.test/options.html' });
  const w = dom.window, messages = [];
  let release, entered, confirms = 0;
  const gate = new Promise(resolve => { release = resolve; }), started = new Promise(resolve => { entered = resolve; });
  const plain = V.serialize(V.empty());
  w.TextEncoder = TextEncoder; w.TextDecoder = TextDecoder;
  w.confirm = () => { confirms++; return true; };
  w.PwdmgCrypto = C; w.PwdmgVault = V; w.PwdmgBackupProviders = P;
  w.PwdmgApi = {
    api: { storage: { local: { get: async () => ({}) } } },
    sendMessage: async message => {
      messages.push(message);
      if (message.type === 'backup:session') return { ok: true, key: 'backup-key', kdf: {}, sources: [], revision: 'rev-1' };
      if (message.type === 'backup:decode') { entered(); await gate; return { ok: true, text: plain }; }
      if (message.type === 'vault:restoreBackup') return { ok: true, entries: 0 };
      return { ok: true };
    },
  };
  try {
    w.eval(fs.readFileSync(require.resolve('../src/options/backup.js'), 'utf8'));
    w.dispatchEvent(new w.CustomEvent('pwdmg-master-state-changed', { detail: { encrypted: true, locked: false } }));
    await waitFor(() => w.document.getElementById('backup-status').textContent.includes('已通过主密码解锁'));
    const fileInput = w.document.getElementById('backup-file');
    Object.defineProperty(fileInput, 'files', { value: [{ size: 6, arrayBuffer: async () => new TextEncoder().encode('sealed').buffer }], configurable: true });
    fileInput.dispatchEvent(new w.Event('change'));
    await started;
    w.dispatchEvent(new w.CustomEvent('pwdmg-master-state-changed', { detail: { encrypted: true, locked: true } }));
    release();
    await waitFor(() => /主密码状态已变化/.test(w.document.getElementById('backup-status').textContent));
    assert.equal(confirms, 0);
    assert.equal(messages.some(message => message.type === 'vault:restoreBackup'), false);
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

test('S3 兼容服务忽略条件时回读历史槽并提示并发风险', async () => {
  const fake = loadBackground(), objects = fakeS3Objects();
  objects.setIgnoreConditions(true);
  fake.store.set('settings', { syncSource: s3({ sharedSync: true, syncConsent: true }), noIfMatch: true });
  const original = global.fetch; global.fetch = objects.fetch;
  try {
    const saved = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.org', username: 'user', password: 'pw' } });
    assert.equal(saved.ok, true);
    await waitFor(() => [...objects.files.keys()].some(url => /pwdmg-history-\d\.json$/.test(new URL(url).pathname)));
    const slotCall = objects.calls.find(call => call.method === 'PUT' && /pwdmg-history-1\.json$/.test(new URL(call.url).pathname));
    assert.ok(slotCall);
    assert.equal(slotCall.headers['if-match'], undefined);
    assert.equal(slotCall.headers['if-none-match'], undefined);
    const slot = [...objects.files.entries()].find(([url]) => /pwdmg-history-\d\.json$/.test(new URL(url).pathname))[1];
    assert.equal(V.parseStrict((await C.decodeSyncSlot(slot.text, null)).vault).entries[0].username, 'user');
    assert.ok(![...objects.files.keys()].some(url => new URL(url).pathname.endsWith('/pwdmg.json')));
    await waitFor(async () => /并发可能丢失/.test((await fake.send({ type: 'vault:list' })).notice), {label: '保存并发风险提示'});
    const list = await fake.send({ type: 'vault:list' });
    assert.match(list.notice, /并发可能丢失/);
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
  const missing = await fake.send({ type: 'backup:saveSources', sources: [], key: first.key, kdf: first.kdf });
  assert.equal(missing.ok, false); assert.match(missing.error, /版本缺失/);
  const stale = await fake.send({ type: 'backup:saveSources', sources: [], key: first.key, kdf: first.kdf, revision: first.revision });
  assert.equal(stale.ok, false); assert.match(stale.error, /其他页面修改/);
  const current = await fake.send({ type: 'backup:session' });
  assert.equal(current.sources[0].id, 'a'); assert.equal(current.revision, saved.revision);
});

test('旧存储源缺少 ID 时在解锁会话中稳定补齐并持久化', async () => {
  let fake = loadBackground();
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const initial = await fake.send({ type: 'backup:session' }); assert.equal(initial.ok, true, initial.error);
  const key = await C.importKey(initial.key);
  const legacy = [
    { name: 'old dav', type: 'webdav', url: 'https://dav.example/backup.json', enabled: true },
    { name: 'old telegram', type: 'telegram', botToken: '12345:' + 'x'.repeat(22), chatId: '42', enabled: true },
  ];
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify(legacy), key, initial.kdf));
  const opened = await fake.send({ type: 'backup:session' });
  assert.equal(opened.ok, true, opened.error);
  assert.equal(opened.sources.length, 2);
  assert.ok(opened.sources.every(source => typeof source.id === 'string' && source.id));
  assert.notEqual(opened.sources[0].id, opened.sources[1].id);
  const persisted = JSON.parse(await C.decryptText(fake.store.get('encryptedBackupSources'), key));
  assert.deepEqual(persisted.map(source => source.id), opened.sources.map(source => source.id));
  const restart = loadBackground({ store: fake.store });
  assert.equal((await restart.send({ type: 'vault:unlock', password: 'master-password' })).ok, true);
  const reopened = await restart.send({ type: 'backup:session' });
  assert.deepEqual(reopened.sources.map(source => source.id), opened.sources.map(source => source.id));
});

test('重复存储源 ID 会阻止会话加载且不会改写配置', async () => {
  const fake = loadBackground();
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const session = await fake.send({ type: 'backup:session' });
  const key = await C.importKey(session.key);
  const duplicate = [
    { id: 'duplicate', name: 'one', type: 'webdav', url: 'https://one.example/backup.json' },
    { id: 'duplicate', name: 'two', type: 'webdav', url: 'https://two.example/backup.json' },
  ];
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify(duplicate), key, session.kdf));
  const before = JSON.stringify(fake.store.get('encryptedBackupSources'));
  const opened = await fake.send({ type: 'backup:session' });
  assert.equal(opened.ok, false); assert.match(opened.error, /重复/);
  assert.equal(JSON.stringify(fake.store.get('encryptedBackupSources')), before);
});

test('编辑现有来源时禁止更改存储类型以免丢失专属设置', async () => {
  const fake = loadBackground();
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const session = await fake.send({ type: 'backup:session' });
  const source = { id: 'fixed', name: 'source', type: 'webdav', url: 'https://dav.example/backup.json', enabled: true };
  const saved = await fake.send({ type: 'backup:saveSources', key: session.key, kdf: session.kdf, revision: session.revision, sources: [source] });
  assert.equal(saved.ok, true, saved.error);
  const before = JSON.stringify(fake.store.get('encryptedBackupSources'));
  const changed = await fake.send({
    type: 'backup:saveSources', key: session.key, kdf: session.kdf, revision: saved.revision,
    sources: [{ id: source.id, name: 'source', type: 'telegram', botToken: '12345:' + 'x'.repeat(22), chatId: '42', enabled: true }],
  });
  assert.equal(changed.ok, false); assert.match(changed.error, /类型不能/);
  assert.equal(JSON.stringify(fake.store.get('encryptedBackupSources')), before);
});

test('来源保存忽略伪造的 KDF 参数并沿用已存配置 KDF', async () => {
  const fake = loadBackground();
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const session = await fake.send({ type: 'backup:session' });
  const source = { id: 'stable', name: 'source', type: 'webdav', url: 'https://dav.example/backup.json', enabled: true };
  const before = JSON.stringify(fake.store.get('encryptedBackupSources'));
  const noId = await fake.send({ type: 'backup:saveSources', key: session.key, revision: session.revision, sources: [{ ...source, id: '' }] });
  assert.equal(noId.ok, false); assert.match(noId.error, /标识/);
  assert.equal(JSON.stringify(fake.store.get('encryptedBackupSources')), before);
  const result = await fake.send({
    type: 'backup:saveSources', key: session.key, revision: session.revision,
    kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations: 1, salt: 'not-a-real-salt' }, sources: [source],
  });
  assert.equal(result.ok, true, result.error);
  assert.deepEqual(fake.store.get('encryptedBackupSources').kdf, session.kdf);
  const reopened = await fake.send({ type: 'backup:session' });
  assert.equal(reopened.ok, true, reopened.error);
  assert.equal(reopened.sources[0].id, source.id);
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
  const source = s3({ id: 'object', enabled: true, backupGeneration: 'master', backupHistoryConsent: true });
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
    assert.equal(second.ok, false); assert.match(second.report, /历史备份均无法验证/);
    assert.equal(puts, 1); assert.equal(body, '{"unexpected":"existing-file"}');
  } finally { global.fetch = oldFetch; }
});

test('锁定发生在来源验证之后、写入之前时不会修改来源或同步设置', async () => {
  for (const action of ['backup:saveSources', 'sync:activateSource']) {
    const fake = loadBackground();
    assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
    const session = await fake.send({ type: 'backup:session' });
    const source = s3({ id: 'object', enabled: true, sharedSync: true, backupGeneration: 'master' });
    const stored = await fake.send({ type: 'backup:saveSources', key: session.key, kdf: session.kdf, revision: session.revision, sources: [source] });
    assert.equal(stored.ok, true, stored.error);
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
        ? { type: action, key: session.key, kdf: session.kdf, revision: stored.revision, sources: [{ ...source, name: 'changed' }] }
        : { type: action, key: session.key, revision: stored.revision, source: { id: source.id }, rotationConsent: true };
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

test('同步源与活动设置事务：写前拒绝、两种部分提交均回滚，提交后响应丢失由精确回读确认', async () => {
  for (const commitMode of ['before', 'partial-settings', 'partial-config', 'after']) {
    const afterCommit = commitMode === 'after';
    const fake = loadBackground();
    assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
    const session = await fake.send({ type: 'backup:session' });
    const source = s3({ id: 'object', enabled: true, sharedSync: true, backupGeneration: 'master' });
    const initial = await fake.send({ type: 'backup:saveSources', key: session.key, kdf: session.kdf, revision: session.revision, sources: [source] });
    assert.equal(initial.ok, true);
    fake.store.set('settings', { syncSourceId: 'object', syncSource: source, syncSourceName: source.name, encryptVault: true });
    const current = await fake.send({ type: 'backup:session' });
    const oldConfig = JSON.stringify(fake.store.get('encryptedBackupSources'));
    const oldSettings = JSON.stringify(globalThis.PwdmgStore.normalizeSettings(fake.store.get('settings')));
    const set = fake.api.storage.local.set; let injected = false;
    fake.api.storage.local.set = async data => {
      if (data.settings && Object.prototype.hasOwnProperty.call(data, 'encryptedBackupSources') && !injected) {
        injected = true;
        if (commitMode === 'after') { await set(data); throw new Error('storage response lost after commit'); }
        if (commitMode === 'partial-settings') { await set({ settings: data.settings }); throw new Error('partial settings commit'); }
        if (commitMode === 'partial-config') { await set({ encryptedBackupSources: data.encryptedBackupSources }); throw new Error('partial source-config commit'); }
        throw new Error('storage denied before commit');
      }
      return set(data);
    };
    try {
      const result = await fake.send({ type: 'backup:saveSources', key: session.key, kdf: session.kdf, revision: current.revision, sources: [{ ...source, name: 'edited' }] });
      assert.equal(injected, true);
      assert.equal(result.ok, afterCommit, result.error);
      if (!afterCommit) {
        assert.match(result.error, /写入失败/);
        assert.equal(JSON.stringify(fake.store.get('encryptedBackupSources')), oldConfig);
        assert.equal(JSON.stringify(globalThis.PwdmgStore.normalizeSettings(fake.store.get('settings'))), oldSettings, commitMode + ' must restore only the source fields without losing other settings');
        assert.equal(fake.store.has('backupSourcesJournal'), false, 'a confirmed rollback clears the undo journal');
      } else {
        assert.equal(fake.store.get('settings').syncSourceName, 'edited');
        const config = JSON.parse(await C.decryptText(fake.store.get('encryptedBackupSources'), await C.importKey(session.key)));
        assert.equal(config[0].name, 'edited');
      }
    } finally { fake.api.storage.local.set = set; }
  }
});

test('没有活动同步源时，来源配置单项写入失败会通过事务日志回滚', async () => {
  const fake = loadBackground();
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const session = await fake.send({ type: 'backup:session' });
  const source = s3({ id: 'source', enabled: true, sharedSync: true });
  const initial = await fake.send({ type: 'backup:saveSources', key: session.key, kdf: session.kdf, revision: session.revision, sources: [source] });
  assert.equal(initial.ok, true, initial.error);
  const oldConfig = JSON.stringify(fake.store.get('encryptedBackupSources'));
  const originalSet = fake.api.storage.local.set; let injected = false;
  fake.api.storage.local.set = async items => {
    if (Object.prototype.hasOwnProperty.call(items, 'encryptedBackupSources') && !Object.prototype.hasOwnProperty.call(items, 'settings') && !injected) {
      injected = true;
      await originalSet({ encryptedBackupSources: { damaged: true } });
      throw new Error('partial source-config-only commit');
    }
    return originalSet(items);
  };
  try {
    const result = await fake.send({ type: 'backup:saveSources', key: session.key, kdf: session.kdf, revision: initial.revision, sources: [{ ...source, name: 'Edited' }] });
    assert.equal(result.ok, false);
    assert.match(result.error, /写入失败/);
    assert.equal(injected, true);
    assert.equal(JSON.stringify(fake.store.get('encryptedBackupSources')), oldConfig);
    assert.equal(fake.store.has('backupSourcesJournal'), false);
  } finally { fake.api.storage.local.set = originalSet; }
});

test('存储源事务回滚日志保留到重启后恢复，并在恢复前暂停同步', async () => {
  const fake = loadBackground();
  assert.equal((await fake.send({ type: 'vault:enableEncryption', password: 'master-password' })).ok, true);
  const session = await fake.send({ type: 'backup:session' });
  assert.equal(session.ok, true, session.error);
  const source = {
    id: 'dav', name: 'Original', type: 'webdav', url: 'https://dav.example/vault.json',
    enabled: true, sharedSync: true, syncConsent: true, username: '', secret: '',
  };
  const initial = await fake.send({ type: 'backup:saveSources', key: session.key, kdf: session.kdf, revision: session.revision, sources: [source] });
  assert.equal(initial.ok, true, initial.error);
  fake.store.set('settings', {
    syncSourceId: source.id, syncSourceName: source.name, syncGroupEnabled: false,
    webdavUrl: source.url, webdavRotationConsent: '', authType: 'none', encryptVault: true,
  });
  const oldConfig = JSON.stringify(fake.store.get('encryptedBackupSources'));
  const oldSettings = JSON.stringify(globalThis.PwdmgStore.normalizeSettings(fake.store.get('settings')));
  const originalSet = fake.api.storage.local.set;
  let commitAttempt = 0;
  fake.api.storage.local.set = async items => {
    if (items.settings && Object.prototype.hasOwnProperty.call(items, 'encryptedBackupSources')) {
      commitAttempt++;
      if (commitAttempt === 1) {
        await originalSet({ settings: items.settings });
        throw new Error('partial source-settings commit');
      }
      if (commitAttempt === 2) throw new Error('rollback storage unavailable');
    }
    return originalSet(items);
  };
  const oldFetch = global.fetch; let remoteCalls = 0;
  global.fetch = async () => { remoteCalls++; throw new Error('remote I/O must remain blocked while the journal is unresolved'); };
  try {
    const attempted = await fake.send({ type: 'backup:saveSources', key: session.key, kdf: session.kdf, revision: initial.revision, sources: [{ ...source, name: 'Edited' }] });
    assert.equal(attempted.ok, false);
    assert.match(attempted.error, /回滚结果未确认/);
    assert.equal(commitAttempt, 2);
    assert.ok(fake.store.get('backupSourcesJournal'));
    assert.notEqual(JSON.stringify(globalThis.PwdmgStore.normalizeSettings(fake.store.get('settings'))), oldSettings);
    assert.equal(JSON.stringify(fake.store.get('encryptedBackupSources')), oldConfig);
    const paused = await fake.send({ type: 'vault:sync' });
    assert.equal(paused.ok, false);
    assert.equal(paused.pending, true);
    assert.equal(remoteCalls, 0, 'sync cannot contact a remote while active settings and encrypted sources may disagree');
  } finally {
    fake.api.storage.local.set = originalSet;
    global.fetch = oldFetch;
  }

  const restarted = loadBackground({ store: fake.store, session: fake.session, alarms: fake.alarms });
  const recovered = await restarted.send({ type: 'backup:session' });
  assert.equal(recovered.ok, true, recovered.error);
  assert.equal(restarted.store.has('backupSourcesJournal'), false);
  assert.equal(JSON.stringify(restarted.store.get('encryptedBackupSources')), oldConfig);
  assert.equal(JSON.stringify(globalThis.PwdmgStore.normalizeSettings(restarted.store.get('settings'))), oldSettings);
  assert.equal(recovered.sources[0].name, 'Original');
});

test('对象备份无流读取即使声明长度也拒绝 arrayBuffer 分配', async () => {
  const original = global.fetch; let arrayBufferCalls = 0;
  const bytes = Uint8Array.from([123, 34, 112, 34, 58, 34, 0xff, 34, 125]);
  global.fetch = async () => ({ ok: true, status: 200, body: null, headers: new Headers({ 'content-length': String(bytes.byteLength) }), arrayBuffer: async () => { arrayBufferCalls++; return bytes.buffer; } });
  try {
    await assert.rejects(P.transfer(s3(), 'restore'), error => error.code === 'unsafe-size');
    assert.equal(arrayBufferCalls, 0, 'Content-Length 不能替代实际流式字节上限');
  } finally { global.fetch = original; }
});

test('无流备份响应缺少或低报 Content-Length 时拒绝 arrayBuffer 读取', async () => {
  const original = global.fetch; let arrayBufferCalls = 0;
  try {
    for (const headers of [new Headers(), new Headers({ 'content-length': '2' })]) {
      global.fetch = async () => ({ ok: true, status: 200, body: null, headers, arrayBuffer: async () => { arrayBufferCalls++; return new TextEncoder().encode('{"encrypted":true}').buffer; } });
      await assert.rejects(P.transfer(s3(), 'restore'), error => error.code === 'unsafe-size');
    }
    assert.equal(arrayBufferCalls, 0, '缺失或不可信长度时不能先分配完整响应体');
  } finally { global.fetch = original; }
});

test('无流备份响应 Content-Length 超限时先取消并拒绝，不读取或更新远端引用', async () => {
  const original = global.fetch; let arrayBufferCalls = 0, cancelled = false;
  global.fetch = async () => ({
    ok: true, status: 200,
    body: { cancel: async () => { cancelled = true; } },
    headers: new Headers({ 'content-length': String(10 * 1024 * 1024 + 1) }),
    arrayBuffer: async () => { arrayBufferCalls++; return new ArrayBuffer(0); },
  });
  const source = s3({ remoteRef: { object: 'old' } });
  try {
    await assert.rejects(P.transfer(source, 'restore'), error => error.code === 'too-large');
    assert.equal(cancelled, true);
    assert.equal(arrayBufferCalls, 0);
    assert.deepEqual(source.remoteRef, { object: 'old' });
  } finally { global.fetch = original; }
});

test('无流备份响应低报 Content-Length 时 fail closed 且不分配完整响应体', async () => {
  const original = global.fetch; let arrayBufferCalls = 0;
  const oversized = new Uint8Array(10 * 1024 * 1024 + 1);
  global.fetch = async () => ({
    ok: true, status: 200, body: null,
    headers: new Headers({ 'content-length': '2' }),
    arrayBuffer: async () => { arrayBufferCalls++; return oversized.buffer; },
  });
  try {
    await assert.rejects(P.transfer(s3(), 'restore'), error => error.code === 'unsafe-size');
    assert.equal(arrayBufferCalls, 0, '检测大小前不得申请完整且可能过大的响应体');
  } finally { global.fetch = original; }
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

test('锁被其他正常操作短暂占用时自动等待并重试', async () => {
  const old = global.fetch, dav = fakeDav(); global.fetch = dav.fetch;
  const source = { name: 'dav', type: 'webdav', url: 'https://dav.example/vault.json', sharedSync: true };
  const paths = P.rotationUrls(source), verify = async text => JSON.parse(text);
  dav.seed(paths.lock, JSON.stringify({ format: 'pwdmg-lock-v1', token: 'other', expiresAt: Date.now() + 60000 }));
  const timer = setTimeout(() => dav.files.delete(paths.lock), 40);
  try {
    await P.writeRotated(source, verify, async sequence => JSON.stringify({ sequence }));
    assert.equal(dav.files.has(paths.lock), false);
    assert.equal((await verify((await P.readRotated(source, verify)).text)).sequence, 1);
  } finally { clearTimeout(timer); global.fetch = old; }
});

function fakeObjectHistory() {
  const files = new Map(), calls = []; let version = 0, lost = false;
  async function fetch(url, options) {
    calls.push({ url, method: options.method });
    const current = files.get(url), h = options.headers || {};
    if (options.method === 'GET') return current ? new Response(current.text, {headers: current.etag ? {etag: current.etag} : {}}) : new Response('', {status: 404});
    if (options.method === 'PUT') {
      if ((h['if-none-match'] === '*' && current) || (h['if-match'] && (!current || current.etag !== h['if-match']))) return new Response('', {status: 412});
      files.set(url, {text: options.body, etag: '"' + (++version) + '"'});
      if (lost) { lost = false; throw Error('response lost'); }
      return new Response('', {status: 200});
    }
    throw Error('unexpected method');
  }
  return {files, calls, fetch, seed(url, text, etag) { files.set(url, {text, etag: etag === undefined ? '"' + (++version) + '"' : etag}); }, loseNext() { lost = true; }};
}
const verifyObjectHistory = async text => { const value = JSON.parse(text); if (!value.valid) throw Error('invalid'); return {sequence: value.sequence}; };
const makeObjectHistory = async sequence => JSON.stringify({valid: true, sequence});

test('S3 和 R2 三槽滚动，旧对象保留，损坏最新槽时回退', async () => {
  for (const source of [s3({sharedSync: true, backupGeneration: 'master'}), s3({type: 'r2', accountId: 'a'.repeat(32), region: 'auto', sharedSync: true, backupGeneration: 'master'})]) {
    const old = global.fetch, fake = fakeObjectHistory(); global.fetch = fake.fetch;
    try {
      await P.writeObjectBackup(source, JSON.stringify({valid: true, sequence: 0}), verifyObjectHistory);
      const legacy = [...fake.files.keys()][0], before = fake.files.get(legacy).text;
      for (let i = 0; i < 5; i++) await P.writeObjectRotated(source, verifyObjectHistory, makeObjectHistory, {legacyConsent: true});
      assert.equal(fake.files.get(legacy).text, before);
      assert.equal(fake.files.size, 4);
      const selected = await P.readObjectRotated(source, verifyObjectHistory);
      assert.equal((await verifyObjectHistory(selected.text)).sequence, 5);
      const newest = [...fake.files.entries()].find(([, item]) => item.text === selected.text)[0];
      fake.seed(newest, 'damaged');
      const fallback = await P.readObjectRotated(source, verifyObjectHistory);
      assert.equal(fallback.fallback, true); assert.equal((await verifyObjectHistory(fallback.text)).sequence, 4);
      await P.writeObjectRotated(source, verifyObjectHistory, makeObjectHistory);
      assert.equal(fake.files.get(newest).text, 'damaged');
      assert.equal(fake.files.get(legacy).text, before);
    } finally { global.fetch = old; }
  }
});

test('对象历史写入响应丢失后先重读，不覆盖不可验证历史', async () => {
  const old = global.fetch, fake = fakeObjectHistory(); global.fetch = fake.fetch;
  try {
    const source = s3({backupGeneration: 'master'});
    fake.loseNext(); await assert.rejects(P.writeObjectRotated(source, verifyObjectHistory, makeObjectHistory), /response lost/);
    assert.equal((await verifyObjectHistory((await P.readObjectRotated(source, verifyObjectHistory)).text)).sequence, 1);
    await P.writeObjectRotated(source, verifyObjectHistory, makeObjectHistory);
    assert.equal((await verifyObjectHistory((await P.readObjectRotated(source, verifyObjectHistory)).text)).sequence, 2);
    const slot = [...fake.files.keys()].find(key => key.includes('-history-1.json'));
    fake.seed(slot, 'invalid');
    await P.writeObjectRotated(source, verifyObjectHistory, makeObjectHistory);
    assert.equal(fake.files.get(slot).text, 'invalid');
  } finally { global.fetch = old; }
});

test('对象历史并发创建冲突不覆盖成功者，旧文件无法解密不写入', async () => {
  const old = global.fetch, fake = fakeObjectHistory(); let release, started;
  const gate = new Promise(resolve => {release = resolve;}), entered = new Promise(resolve => {started = resolve;});
  let first = true;
  global.fetch = async (url, options) => {
    if (options.method === 'PUT' && first) { first = false; started(); await gate; }
    return fake.fetch(url, options);
  };
  try {
    const source = s3({backupGeneration: 'master'});
    const delayed = P.writeObjectRotated(source, verifyObjectHistory, makeObjectHistory);
    await entered; await P.writeObjectRotated(source, verifyObjectHistory, makeObjectHistory);
    release(); await assert.rejects(delayed, error => error.code === 'conflict');
    assert.equal((await verifyObjectHistory((await P.readObjectRotated(source, verifyObjectHistory)).text)).sequence, 1);
    fake.files.clear();
    const base = 'https://test-bucket.s3.us-east-1.amazonaws.com/backups/one/pwdmg-backup-master.json';
    fake.seed(base, 'wrong-key');
    await assert.rejects(P.writeObjectRotated(source, verifyObjectHistory, makeObjectHistory), /已有对象备份无法验证/);
    assert.equal(fake.files.size, 1); assert.equal(fake.files.get(base).text, 'wrong-key');
  } finally { release(); global.fetch = old; }
});

test('对象历史仅剩一份有强 ETag 的有效版本时拒绝覆盖损坏槽和最后有效版本', async () => {
  const old = global.fetch, fake = fakeObjectHistory(); global.fetch = fake.fetch;
  const base = 'https://test-bucket.s3.us-east-1.amazonaws.com/backups/one/pwdmg-backup-master-history-';
  fake.seed(base + '1.json', await makeObjectHistory(5)); fake.seed(base + '2.json', 'invalid'); fake.seed(base + '3.json', 'damaged');
  try {
    await assert.rejects(P.writeObjectRotated(s3({backupGeneration: 'master'}), verifyObjectHistory, makeObjectHistory), /没有可安全使用/);
    assert.equal(fake.files.get(base + '1.json').text, await makeObjectHistory(5));
    assert.equal(fake.files.get(base + '2.json').text, 'invalid');
  } finally { global.fetch = old; }
});

test('对象历史缺少强 ETag 时重读并警告后才覆盖最新有效槽', async () => {
  const old = global.fetch, fake = fakeObjectHistory(); global.fetch = fake.fetch;
  const base = 'https://test-bucket.s3.us-east-1.amazonaws.com/backups/one/pwdmg-backup-master-history-';
  for (let i = 1; i <= 3; i++) fake.seed(base + i + '.json', await makeObjectHistory(i), null);
  try {
    const result = await P.writeObjectRotated(s3({backupGeneration: 'master'}), verifyObjectHistory, makeObjectHistory);
    assert.match(result.warning, /并发可能丢失/);
    assert.equal((await verifyObjectHistory(fake.files.get(base + '3.json').text)).sequence, 4);
    assert.equal((await verifyObjectHistory(fake.files.get(base + '2.json').text)).sequence, 2);
    assert.ok(fake.calls.filter(item => item.method === 'GET').length >= 7);
  } finally { global.fetch = old; }
});

test('对象历史读取遇到权限、限流或网络错误时不进行写入', async () => {
  const old = global.fetch;
  for (const status of [403, 429, 500]) {
    let writes = 0;
    global.fetch = async (_url, options) => { if (options.method === 'PUT') writes++; return new Response('', {status}); };
    await assert.rejects(P.writeObjectRotated(s3({backupGeneration: 'master'}), verifyObjectHistory, makeObjectHistory), new RegExp('HTTP ' + status));
    assert.equal(writes, 0);
  }
  global.fetch = old;
});

test('后台真实加密对象备份使用三槽，最新损坏时解密回退且保留旧对象', async () => {
  const fake = loadBackground(), original = global.fetch, remote = fakeObjectHistory(); global.fetch = remote.fetch;
  try {
    assert.equal((await fake.send({type: 'vault:enableEncryption', password: 'master-password'})).ok, true);
    const session = await fake.send({type: 'backup:session'});
    const source = s3({id: 'object', enabled: true, sharedSync: true, backupGeneration: 'master', backupHistoryConsent: true});
    const saved = await fake.send({type: 'backup:saveSources', key: session.key, kdf: session.kdf, revision: session.revision, sources: [source]});
    assert.equal(saved.ok, true, saved.error);
    const path = 'https://test-bucket.s3.us-east-1.amazonaws.com/backups/one/pwdmg-bak-master.json';
    const vault = JSON.stringify({version: 1, entries: [], tombstones: {}});
    const env = await fake.send({type: 'backup:encode', text: vault}); assert.equal(env.ok, true, env.error);
    remote.seed(path, env.text);
    for (let i = 0; i < 4; i++) {
      const put = await fake.send({type: 'vault:saveEntry', entry: {url: 'https://site' + i + '.example', username: 'user' + i, password: 'pw'}});
      assert.equal(put.ok, true, put.error);
      const result = await fake.send({type: 'backup:run', key: session.key}); assert.equal(result.ok, true, result.report || result.error);
    }
    assert.equal(remote.files.get(path).text, env.text); assert.equal(remote.files.size, 4);
    async function inspect(text) {
      const decoded = await fake.send({type: 'backup:decode', text});
      if (!decoded.ok) throw Error(decoded.error);
      const data = JSON.parse(decoded.text); return {sequence: data._pwdmgBackup ? data._pwdmgBackup.sequence : 0};
    }
    const latest = await P.readObjectRotated(source, inspect); assert.equal((await inspect(latest.text)).sequence, 4);
    const bad = [...remote.files.entries()].find(([, value]) => value.text === latest.text)[0]; remote.seed(bad, 'damaged');
    const recovered = await P.readObjectRotated(source, inspect);
    assert.equal(recovered.fallback, true); assert.equal((await inspect(recovered.text)).sequence, 3);
    const decoded = await fake.send({type: 'backup:decode', text: recovered.text});
    assert.deepEqual(V.parseStrict(decoded.text).entries.map(entry => entry.username).sort(), ['user0', 'user1', 'user2']);
    assert.equal(remote.files.get(path).text, env.text);
  } finally { global.fetch = original; }
});

test('对象历史条件写入遇到真实 412 不降级为无条件覆盖', async () => {
  const old = global.fetch, fake = fakeObjectHistory(); let puts = 0;
  const base = 'https://test-bucket.s3.us-east-1.amazonaws.com/backups/one/pwdmg-backup-master-history-';
  for (let i = 1; i <= 3; i++) fake.seed(base + i + '.json', await makeObjectHistory(i));
  const before = new Map([...fake.files].map(([url, value]) => [url, value.text]));
  global.fetch = async (url, options) => {
    if (options.method === 'PUT') { puts++; assert.ok(options.headers['if-match']); return new Response('', {status: 412}); }
    return fake.fetch(url, options);
  };
  try {
    await assert.rejects(P.writeObjectRotated(s3({backupGeneration: 'master'}), verifyObjectHistory, makeObjectHistory), error => error.code === 'conflict');
    assert.equal(puts, 1); assert.deepEqual(new Map([...fake.files].map(([url, value]) => [url, value.text])), before);
  } finally { global.fetch = old; }
});

test('对象历史无法验证时可回退已验证旧对象并警告，不修改任何文件', async () => {
  const old = global.fetch, fake = fakeObjectHistory(); global.fetch = fake.fetch;
  const base = 'https://test-bucket.s3.us-east-1.amazonaws.com/backups/one/pwdmg-backup-master';
  fake.seed(base + '.json', await makeObjectHistory(0)); fake.seed(base + '-history-1.json', 'bad-data');
  try {
    const result = await P.readObjectRotated(s3({backupGeneration: 'master'}), verifyObjectHistory);
    assert.equal(result.legacy, true); assert.equal(result.fallback, true);
    assert.equal((await verifyObjectHistory(result.text)).sequence, 0);
    await assert.rejects(P.writeObjectRotated(s3({backupGeneration: 'master'}), verifyObjectHistory, makeObjectHistory), /均无法验证/);
    assert.equal(fake.files.get(base + '-history-1.json').text, 'bad-data');
  } finally { global.fetch = old; }
});

test('对象历史同序号不同内容时停止读写，保留所有槽', async () => {
  const old = global.fetch, fake = fakeObjectHistory(); global.fetch = fake.fetch;
  const base = 'https://test-bucket.s3.us-east-1.amazonaws.com/backups/one/pwdmg-backup-master-history-';
  fake.seed(base + '1.json', '{"valid":true,"sequence":7,"data":"one"}');
  fake.seed(base + '2.json', '{"valid":true,"sequence":7,"data":"two"}');
  try {
    const source = s3({backupGeneration: 'master'});
    await assert.rejects(P.readObjectRotated(source, verifyObjectHistory), /序号冲突/);
    await assert.rejects(P.writeObjectRotated(source, verifyObjectHistory, makeObjectHistory), /序号冲突/);
    assert.equal(fake.calls.filter(item => item.method === 'PUT').length, 0);
  } finally { global.fetch = old; }
});

test('对象历史无条件覆盖前发现其他设备变更则停止', async () => {
  const old = global.fetch, fake = fakeObjectHistory(); let reads = 0, puts = 0;
  const base = 'https://test-bucket.s3.us-east-1.amazonaws.com/backups/one/pwdmg-backup-master-history-';
  for (let i = 1; i <= 3; i++) fake.seed(base + i + '.json', await makeObjectHistory(i), null);
  global.fetch = async (url, options) => {
    if (options.method === 'GET' && ++reads === 4) fake.seed(base + '2.json', await makeObjectHistory(10), null);
    if (options.method === 'PUT') puts++;
    return fake.fetch(url, options);
  };
  try {
    await assert.rejects(P.writeObjectRotated(s3({backupGeneration: 'master'}), verifyObjectHistory, makeObjectHistory), error => error.code === 'conflict');
    assert.equal(puts, 0); assert.equal((await verifyObjectHistory(fake.files.get(base + '2.json').text)).sequence, 10);
  } finally { global.fetch = old; }
});

test('备份准备完成前密码库变化时，不上传过期快照', async () => {
  const fake = loadBackground(), oldFetch = global.fetch, dav = fakeDav(); global.fetch = dav.fetch;
  let release, entered; const gate = new Promise(resolve => {release = resolve;}), blocked = new Promise(resolve => {entered = resolve;});
  try {
    assert.equal((await fake.send({type: 'vault:enableEncryption', password: 'master-password'})).ok, true);
    const session = await fake.send({type: 'backup:session'});
    const source = {id: 'a', name: 'dav', type: 'webdav', enabled: true, url: 'https://dav.example/backup.json'};
    const saved = await fake.send({type: 'backup:saveSources', key: session.key, kdf: session.kdf, revision: session.revision, sources: [source]});
    assert.equal(saved.ok, true, saved.error);
    const get = fake.api.storage.local.get; let intercept = true;
    fake.api.storage.local.get = async keys => {
      if (keys === 'settings' && intercept) { intercept = false; entered(); await gate; }
      return get(keys);
    };
    const backup = fake.send({type: 'backup:run', key: session.key});
    await blocked;
    const changed = await fake.send({type: 'vault:saveEntry', entry: {url: 'https://new.example', username: 'alice', password: 'pw'}});
    assert.equal(changed.ok, true, changed.error);
    release();
    const result = await backup;
    assert.equal(result.ok, false); assert.match(result.report, /密码库已变化/);
    assert.equal(dav.calls.filter(call => call.method === 'PUT').length, 0);
    fake.api.storage.local.get = get;
    const retried = await fake.send({type: 'backup:run', key: session.key});
    assert.equal(retried.ok, true, retried.report || retried.error);
  } finally { release(); global.fetch = oldFetch; }
});

test('WebDAV 备份扫描期间编辑、锁定或改密，实际数据槽 PUT 前重新校验状态', async () => {
  const fake = loadBackground(), oldFetch = global.fetch, dav = fakeDav();
  const source = {id: 'a', name: 'dav', type: 'webdav', enabled: true, backupGeneration: 'master', url: 'https://dav.example/backup.json'};
  let activePause = null;
  try {
    assert.equal((await fake.send({type: 'vault:saveEntry', entry: {url: 'https://base.example', username: 'alice', password: 'initial'}})).ok, true);
    assert.equal((await fake.send({type: 'vault:enableEncryption', password: 'master-password'})).ok, true);
    const session = await fake.send({type: 'backup:session'});
    const saved = await fake.send({type: 'backup:saveSources', key: session.key, kdf: session.kdf, revision: session.revision, sources: [source]});
    assert.equal(saved.ok, true, saved.error);
    const slot = P.rotationUrls(source).slots[0];
    global.fetch = async (url, options) => {
      if (activePause && !activePause.paused && options.method === 'GET' && url === slot) {
        activePause.paused = true; activePause.arrive(); await activePause.gate;
      }
      return dav.fetch(url, options);
    };
    const transitions = [
      {name: '编辑', run: () => fake.send({type: 'vault:saveEntry', entry: {url: 'https://edit.example', username: 'alice', password: 'edited'}}), expected: /密码库已变化/},
      {name: '锁定', run: () => fake.send({type: 'vault:lock'}), expected: /已锁定/},
      {name: '改密', run: () => fake.send({type: 'vault:changeMasterPassword', oldPassword: 'master-password', newPassword: 'new-master-password'}), expected: /密码库已变化/},
    ];
    for (const transition of transitions) {
      let release, arrive;
      const gate = new Promise(resolve => {release = resolve;}), arrived = new Promise(resolve => {arrive = resolve;});
      activePause = {gate, release, arrive, paused: false};
      const backup = fake.send({type: 'backup:run', key: session.key});
      await arrived;
      const changed = await transition.run();
      assert.equal(changed.ok, true, transition.name + ': ' + changed.error);
      activePause.release();
      const result = await backup;
      assert.equal(result.ok, false, transition.name + ' must stop the stale backup');
      assert.match(result.report, transition.expected, transition.name + ': ' + result.report);
      assert.equal(dav.calls.filter(call => call.method === 'PUT' && call.url === slot).length, 0, transition.name + ' must not PUT a history slot');
      if (transition.name === '锁定') {
        const unlocked = await fake.send({type: 'vault:unlock', password: 'master-password'});
        assert.equal(unlocked.ok, true, unlocked.error);
      }
      if (transition.name === '改密') assert.equal((await fake.send({type: 'vault:status'})).locked, false);
    }
  } finally {
    if (activePause) activePause.release();
    global.fetch = oldFetch;
  }
});

test('S3 与 R2 历史槽扫描期间本地编辑时，不上传旧备份快照', async () => {
  const oldFetch = global.fetch;
  try {
    for (const type of ['s3', 'r2']) {
      const fake = loadBackground(), objects = fakeObjectHistory();
      const source = s3({id: type, name: type, type, accountId: type === 'r2' ? 'a'.repeat(32) : undefined,
        enabled: true, backupGeneration: 'master', backupHistoryConsent: true});
      let release, arrive, paused = false;
      const gate = new Promise(resolve => {release = resolve;}), arrived = new Promise(resolve => {arrive = resolve;});
      global.fetch = async (url, options) => {
        if (!paused && options.method === 'GET' && /pwdmg-backup-master-history-1\.json$/.test(new URL(url).pathname)) {
          paused = true; arrive(); await gate;
        }
        return objects.fetch(url, options);
      };
      try {
        assert.equal((await fake.send({type: 'vault:saveEntry', entry: {url: 'https://base.example', username: 'alice', password: 'initial'}})).ok, true);
        assert.equal((await fake.send({type: 'vault:enableEncryption', password: 'master-password'})).ok, true);
        const session = await fake.send({type: 'backup:session'});
        const saved = await fake.send({type: 'backup:saveSources', key: session.key, kdf: session.kdf, revision: session.revision, sources: [source]});
        assert.equal(saved.ok, true, type + ': ' + saved.error);
        const backup = fake.send({type: 'backup:run', key: session.key});
        await arrived;
        const changed = await fake.send({type: 'vault:saveEntry', entry: {url: 'https://edit.example', username: 'alice', password: 'edited'}});
        assert.equal(changed.ok, true, type + ': ' + changed.error);
        release();
        const result = await backup;
        assert.equal(result.ok, false, type + ': stale snapshot should be rejected');
        assert.match(result.report, /密码库已变化/);
        assert.equal(objects.calls.filter(call => call.method === 'PUT' && /pwdmg-backup-master-history-[1-3]\.json$/.test(new URL(call.url).pathname)).length, 0);
      } finally { release(); }
    }
  } finally { global.fetch = oldFetch; }
});

test('对象最新历史包含无效 UTF-8 时回退其他有效槽且不覆盖损坏槽', async () => {
  const original = global.fetch, fake = fakeObjectHistory();
  const base = 'https://test-bucket.s3.us-east-1.amazonaws.com/backups/one/pwdmg-backup-master-history-';
  fake.seed(base + '1.json', await makeObjectHistory(1)); fake.seed(base + '2.json', await makeObjectHistory(2)); fake.seed(base + '3.json', 'original');
  global.fetch = async (url, options) => {
    if (url === base + '3.json' && options.method === 'GET') return new Response(Uint8Array.of(0xff, 0xfe));
    return fake.fetch(url, options);
  };
  try {
    const source = s3({backupGeneration: 'master'});
    const result = await P.readObjectRotated(source, verifyObjectHistory);
    assert.equal(result.fallback, true); assert.equal((await verifyObjectHistory(result.text)).sequence, 2);
    await P.writeObjectRotated(source, verifyObjectHistory, makeObjectHistory);
    assert.equal(fake.files.get(base + '3.json').text, 'original');
  } finally { global.fetch = original; }
});

test('对象历史槽过大时跳过并警告，不覆盖不可验证对象', async () => {
  const original = global.fetch, fake = fakeObjectHistory();
  const base = 'https://test-bucket.s3.us-east-1.amazonaws.com/backups/one/pwdmg-backup-master-history-';
  fake.seed(base + '1.json', await makeObjectHistory(1)); fake.seed(base + '2.json', await makeObjectHistory(2)); fake.seed(base + '3.json', 'large-unknown');
  global.fetch = async (url, options) => {
    if (url === base + '3.json' && options.method === 'GET') return new Response('', {headers: {'content-length': String(11 * 1024 * 1024)}});
    return fake.fetch(url, options);
  };
  try {
    const source = s3({backupGeneration: 'master'}), result = await P.readObjectRotated(source, verifyObjectHistory);
    assert.equal(result.fallback, true); assert.equal((await verifyObjectHistory(result.text)).sequence, 2);
    await P.writeObjectRotated(source, verifyObjectHistory, makeObjectHistory);
    assert.equal(fake.files.get(base + '3.json').text, 'large-unknown');
  } finally { global.fetch = original; }
});

test('已有 S3 单对象备份在旧设备确认前不迁移，确认后保留原对象并启用历史', async () => {
  const fake = loadBackground(), original = global.fetch, remote = fakeObjectHistory(); global.fetch = remote.fetch;
  try {
    assert.equal((await fake.send({type: 'vault:enableEncryption', password: 'master-password'})).ok, true);
    const session = await fake.send({type: 'backup:session'});
    const source = s3({id: 'object', enabled: true, sharedSync: true, backupGeneration: 'master'});
    const saved = await fake.send({type: 'backup:saveSources', key: session.key, kdf: session.kdf, revision: session.revision, sources: [source]});
    assert.equal(saved.ok, true, saved.error);
    const encoded = await fake.send({type: 'backup:encode', text: V.serialize(V.empty())}); assert.equal(encoded.ok, true, encoded.error);
    const path = 'https://test-bucket.s3.us-east-1.amazonaws.com/backups/one/pwdmg-bak-master.json'; remote.seed(path, encoded.text);
    const blocked = await fake.send({type: 'backup:run', key: session.key});
    assert.equal(blocked.ok, false); assert.match(blocked.report, /确认旧版设备已停止/); assert.equal(remote.files.size, 1);
    const noConsent = await fake.send({type: 'backup:approveObjectHistory', id: source.id, key: session.key, revision: saved.revision});
    assert.equal(noConsent.ok, false);
    const missingRevision = await fake.send({type: 'backup:approveObjectHistory', id: source.id, key: session.key, consent: true});
    assert.equal(missingRevision.ok, false); assert.match(missingRevision.error, /版本缺失/);
    const stale = await fake.send({type: 'backup:approveObjectHistory', id: source.id, key: session.key, consent: true, revision: 'stale'});
    assert.equal(stale.ok, false); assert.match(stale.error, /其他页面修改/);
    const approved = await fake.send({type: 'backup:approveObjectHistory', id: source.id, key: session.key, consent: true, revision: saved.revision});
    assert.equal(approved.ok, true, approved.error); assert.equal(approved.sources[0].backupHistoryConsent, true);
    const migrated = await fake.send({type: 'backup:run', key: session.key}); assert.equal(migrated.ok, true, migrated.report || migrated.error);
    assert.equal(remote.files.get(path).text, encoded.text); assert.equal(remote.files.size, 2);
    const oldEditor = {...approved.sources[0]}; delete oldEditor.backupHistoryConsent;
    const edited = await fake.send({type: 'backup:saveSources', key: session.key, kdf: session.kdf, revision: approved.revision, sources: [oldEditor]});
    assert.equal(edited.ok, true, edited.error); assert.equal(edited.sources[0].backupHistoryConsent, true);
    const moved = await fake.send({type: 'backup:saveSources', key: session.key, kdf: session.kdf, revision: edited.revision, sources: [{...edited.sources[0], prefix: 'elsewhere'}]});
    assert.equal(moved.ok, true, moved.error); assert.equal(moved.sources[0].backupHistoryConsent, false);
  } finally { global.fetch = original; }
});

test('旧对象暂不存在也须先确认旧版设备已停止，切换备份路径后重新确认', async () => {
  const fake = loadBackground(), original = global.fetch, remote = fakeObjectHistory(); global.fetch = remote.fetch;
  try {
    assert.equal((await fake.send({type: 'vault:enableEncryption', password: 'master-password'})).ok, true);
    const session = await fake.send({type: 'backup:session'});
    const source = s3({id: 'object', enabled: true, sharedSync: true, backupGeneration: 'master'});
    const saved = await fake.send({type: 'backup:saveSources', key: session.key, kdf: session.kdf, revision: session.revision, sources: [source]});
    const blocked = await fake.send({type: 'backup:run', key: session.key});
    assert.equal(blocked.ok, false); assert.match(blocked.report, /旧版设备已停止/); assert.equal(remote.files.size, 0);
    const approved = await fake.send({type: 'backup:approveObjectHistory', id: source.id, key: session.key, revision: saved.revision, consent: true});
    assert.equal(approved.ok, true, approved.error);
    const changed = {...approved.sources[0], sharedSync: false};
    const updated = await fake.send({type: 'backup:saveSources', key: session.key, kdf: session.kdf, revision: approved.revision, sources: [changed]});
    assert.equal(updated.ok, true, updated.error); assert.equal(updated.sources[0].backupHistoryConsent, false);
  } finally { global.fetch = original; }
});
