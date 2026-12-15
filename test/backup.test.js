'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { loadBackground, waitFor } = require('./helpers/background-harness.js');
const P = require('../src/shared/backup-providers.js');
const C = require('../src/shared/crypto.js');
const V = require('../src/shared/vault.js');
const ConfigBackup = require('../src/shared/config-backup.js');

const MASTER = 'connection-master-password';
const VAULT_SECRET = 'vault-entry-secret-must-not-be-exported';

function configSource(overrides) {
  return Object.assign({
    id: 'dav-config', name: 'Config WebDAV', type: 'webdav', enabled: true,
    url: 'https://dav.example/dir/vault.json', username: 'dav-user', secret: 'dav-secret',
  }, overrides || {});
}

async function openConfigSession(fake) {
  const enabled = await fake.send({ type: 'vault:enableEncryption', password: MASTER });
  assert.equal(enabled.ok, true, enabled.error);
  const session = await fake.send({ type: 'configBackup:session' });
  assert.equal(session.ok, true, session.error);
  return session;
}

async function saveConfigSources(fake, session, sources) {
  return fake.send({
    type: 'configBackup:saveSources', sources, key: session.key, kdf: session.kdf, revision: session.revision,
  });
}

test('连接配置格式仅保存来源、同步连接与自动备份选项，不含密码库条目或派生同步密钥', () => {
  const config = ConfigBackup.create({
    sources: [configSource({ syncReadKey: 'vault-derived-key', remoteRef: undefined })],
    sync: {
      syncSourceId: 'dav-config', syncSourceName: 'Main', syncGroupEnabled: false, syncSource: null,
      webdavUrl: 'https://dav.example/dir/vault.json', webdavRotationConsent: '',
      authType: 'basic', username: 'sync-user', password: 'sync-secret', token: '', createDirs: true, noIfMatch: false,
    },
    automaticBackupEnabled: true,
    sequence: 7,
    createdAt: '2026-10-01T12:00:00.000Z',
  });
  const text = JSON.stringify(config);
  assert.equal(config.format, ConfigBackup.FORMAT);
  assert.equal(config.version, ConfigBackup.VERSION);
  assert.equal(config.connections.sources[0].secret, 'dav-secret');
  assert.equal(config.connections.sources[0].syncReadKey, undefined);
  assert.equal(config.connections.sync.password, 'sync-secret');
  assert.equal(config.automation.automaticBackupEnabled, true);
  assert.doesNotMatch(text, /vault-entry-secret-must-not-be-exported|"entries"|"tombstones"|vault-derived-key/);
  assert.deepEqual(ConfigBackup.parseStrict(text), config);
  assert.equal(ConfigBackup.withSequence(config, 8).sequence, 8);
});

test('配置备份解析拒绝密码库 JSON、错误版本和未知顶层字段', () => {
  assert.throws(() => ConfigBackup.parseStrict({ version: 1, entries: [] }), /格式|结构|支持/);
  const valid = ConfigBackup.create({ sources: [], sync: {}, automaticBackupEnabled: false });
  assert.throws(() => ConfigBackup.parseStrict({ ...valid, version: ConfigBackup.VERSION + 1 }), /受支持/);
  assert.throws(() => ConfigBackup.parseStrict({ ...valid, vault: { entries: [] } }), /结构无效/);
  assert.throws(() => ConfigBackup.parseStrict({ ...valid, sequence: -1 }), /序号/);
});

test('Telegram 连接配置只接受明确标记为配置备份的文件引用', () => {
  const base = { sources: [{ id: 'tg', name: 'Telegram', type: 'telegram', enabled: true, botToken: '12345:' + 'x'.repeat(22), chatId: '42' }], sync: {} };
  assert.throws(() => ConfigBackup.create({ ...base, sources: [{ ...base.sources[0], remoteRef: { fileId: 'old-vault-file' } }] }), /不是连接配置备份/);
  const config = ConfigBackup.create({ ...base, sources: [{ ...base.sources[0], remoteRef: { purpose: ConfigBackup.ENCRYPTED_FORMAT, fileId: 'config-file' } }] });
  assert.equal(config.connections.sources[0].remoteRef.purpose, ConfigBackup.ENCRYPTED_FORMAT);
});

test('WebDAV 配置备份与密码库同步使用不同文件、历史槽和锁', () => {
  const source = configSource();
  const configPaths = P.rotationUrls(source);
  const syncPaths = P.rotationUrls({ mainSync: true, url: source.url });
  assert.equal(P.configUrl(source.url), 'https://dav.example/dir/vault-config.json');
  assert.equal(configPaths.base, 'https://dav.example/dir/vault-config.json');
  assert.deepEqual(configPaths.slots, [1, 2, 3].map(n => `https://dav.example/dir/vault-config-history-${n}.json`));
  assert.equal(configPaths.lock, 'https://dav.example/dir/vault-config-history.lock');
  assert.equal(syncPaths.base, source.url);
  assert.deepEqual(syncPaths.slots, [1, 2, 3].map(n => `https://dav.example/dir/vault-sync-history-${n}.json`));
  assert.notEqual(configPaths.lock, syncPaths.lock);
  assert.throws(() => P.configUrl('http://192.168.1.2/vault.json'), /HTTPS/);
  assert.equal(P.configUrl('http://127.0.0.1:8080/vault.json'), 'http://127.0.0.1:8080/vault-config.json');
});

test('S3/R2 配置备份与同步分别使用 pwdmg-config.json 和 pwdmg.json', async () => {
  const oldFetch = global.fetch, requests = [];
  global.fetch = async (url, options) => {
    requests.push({ url: String(url), options });
    return options.method === 'GET' ? new Response('', { status: 404 }) : new Response('', { status: 200 });
  };
  try {
    const source = { id: 's3', ...configSource({ type: 's3', name: 'Objects', url: undefined, bucket: 'test-bucket', region: 'us-east-1', accessKeyId: 'access', secretAccessKey: 'secret', prefix: 'backup/path' }) };
    await P.transfer(source, 'test');
    const sync = P.createSyncClient({ ...source, sharedSync: true });
    await sync.read();
    const urls = requests.map(item => new URL(item.url));
    assert.ok(urls.some(url => url.hostname === 'test-bucket.s3.us-east-1.amazonaws.com' && url.pathname.endsWith('/backup/path/pwdmg-config.json')));
    assert.ok(urls.some(url => url.hostname === 'test-bucket.s3.us-east-1.amazonaws.com' && url.pathname.endsWith('/backup/path/pwdmg.json')));
    assert.notEqual(urls.find(url => url.pathname.endsWith('pwdmg-config.json')).pathname, urls.find(url => url.pathname.endsWith('pwdmg.json')).pathname);
    assert.match(requests[0].options.headers.authorization, /^AWS4-HMAC-SHA256 /);
  } finally { global.fetch = oldFetch; }
});

test('WebDAV 配置读取不回退到旧单文件；只扫描独立配置历史槽', async () => {
  const oldFetch = global.fetch, paths = [];
  global.fetch = async (url, options) => {
    paths.push(String(url));
    if (options.method === 'GET') return new Response('', { status: 404 });
    return new Response('', { status: 200, headers: { etag: '"strong"' } });
  };
  try {
    await assert.rejects(P.readRotated(configSource(), async () => ({ sequence: 1 })), /没有找到配置备份文件/);
    assert.equal(paths.length, 3);
    assert.ok(paths.every(url => url.includes('vault-config-history-')));
    assert.ok(!paths.some(url => url.endsWith('/vault.json') || url.endsWith('/vault-config.json')));
  } finally { global.fetch = oldFetch; }
});

test('Telegram 配置上传使用独立文件名和配置用途引用', async () => {
  const source = { type: 'telegram', name: 'tg', botToken: '12345:' + 'x'.repeat(22), chatId: '42' };
  const oldFetch = global.fetch;
  global.fetch = async (_url, options) => {
    const document = options.body.get('document');
    assert.equal(document.name, 'pwdmg-config.json');
    return Response.json({ ok: true, result: { message_id: 12, chat: { id: 42 }, document: { file_id: 'file-config-1' } } });
  };
  try {
    const result = await P.transfer(source, 'backup', '{"format":"pwdmg-config-backup"}', { beforeWrite: async () => undefined });
    assert.deepEqual(result.remoteRef, {
      purpose: ConfigBackup.ENCRYPTED_FORMAT, fileId: 'file-config-1', messageId: 12, chatId: '42',
    });
  } finally { global.fetch = oldFetch; }
});

test('配置导出生成独立加密信封，永不调用密码库导出流程', async () => {
  const fake = loadBackground();
  const session = await openConfigSession(fake);
  const source = configSource({ sharedSync: true, syncReadKey: 'do-not-export-vault-key' });
  const saved = await saveConfigSources(fake, session, [source]);
  assert.equal(saved.ok, true, saved.error);
  fake.store.set('settings', {
    ...fake.store.get('settings'), syncSourceId: source.id, syncSourceName: source.name,
    webdavUrl: source.url, authType: 'basic', username: source.username, password: source.secret,
  });
  assert.equal((await fake.send({ type: 'configBackup:setAuto', enabled: true, key: session.key })).ok, true);
  const exported = await fake.send({ type: 'configBackup:export' });
  assert.equal(exported.ok, true, exported.error);
  const envelope = C.parseEnvelope(exported.text);
  assert.equal(envelope.format, ConfigBackup.ENCRYPTED_FORMAT);
  assert.equal(envelope.version, ConfigBackup.VERSION);
  assert.ok(C.parseEnvelope(JSON.stringify(envelope.pwdmgKeyWrap)));
  const plain = await C.decryptText(envelope, await C.importKey(session.key));
  const config = ConfigBackup.parseStrict(plain);
  assert.equal(config.connections.sources[0].secret, 'dav-secret');
  assert.equal(config.connections.sources[0].syncReadKey, undefined);
  assert.equal(config.connections.sync.password, 'dav-secret');
  assert.equal(config.automation.automaticBackupEnabled, true);
  assert.doesNotMatch(plain, /"entries"|"tombstones"|do-not-export-vault-key|vault-entry-secret/);
  assert.equal((await fake.send({ type: 'configBackup:decode', text: JSON.stringify({ encrypted: true }) })).ok, false);
});

test('配置恢复只替换连接和自动备份设置，不读取或修改密码库', async (t) => {
  const oldFetch = global.fetch;
  global.fetch = async () => new Response('', { status: 404 });
  t.after(() => { global.fetch = oldFetch; });
  const fake = loadBackground();
  const session = await openConfigSession(fake);
  const original = configSource({ sharedSync: true, syncReadKey: 'vault-derived-key' });
  assert.equal((await saveConfigSources(fake, session, [original])).ok, true);
  // Seed a vault item before configuring an active sync endpoint so this test
  // exercises backup separation without starting an unrelated remote sync.
  const savedVaultEntry = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://vault.example', username: 'account-user', password: VAULT_SECRET } });
  assert.equal(savedVaultEntry.ok, true);
  fake.store.set('settings', {
    ...fake.store.get('settings'), syncSourceId: original.id, syncSourceName: 'Original',
    webdavUrl: original.url, authType: 'basic', username: original.username, password: original.secret,
    noIfMatch: true,
  });
  assert.equal((await fake.send({ type: 'configBackup:setAuto', enabled: true, key: session.key })).ok, true);

  const exported = await fake.send({ type: 'configBackup:export' });
  assert.equal(exported.ok, true, exported.error);
  // Restore the no-endpoint test state before editing the source, avoiding an
  // unrelated sync against the deliberately fake WebDAV URL.
  fake.store.set('settings', { ...fake.store.get('settings'), syncSourceId: '', syncSourceName: '', webdavUrl: '', username: '', password: '', noIfMatch: false });
  const changed = configSource({ ...original, name: 'Changed', url: 'https://other.example/other.json', secret: 'changed-secret' });
  const session2 = await fake.send({ type: 'configBackup:session' });
  const changedSaved = await saveConfigSources(fake, session2, [changed]);
  assert.equal(changedSaved.ok, true, changedSaved.error);
  assert.equal((await fake.send({ type: 'configBackup:setAuto', enabled: false })).ok, true);
  fake.store.set('settings', { ...fake.store.get('settings'), syncSourceId: '', syncSourceName: '', webdavUrl: '', username: '', password: '', noIfMatch: false });

  const vaultCacheBefore = JSON.stringify(fake.store.get('vaultCache'));
  const restoredFake = loadBackground({ store: fake.store, session: fake.session, alarms: fake.alarms });
  const originalGet = restoredFake.api.storage.local.get;
  restoredFake.api.storage.local.get = async keys => {
    if (keys === 'vaultCache' || (Array.isArray(keys) && keys.includes('vaultCache'))) {
      throw new Error('configuration restore must not read vaultCache');
    }
    return originalGet(keys);
  };
  const restored = await restoredFake.send({ type: 'configBackup:restore', text: exported.text });
  assert.equal(restored.ok, true, restored.error);
  assert.equal(restored.sourceCount, 1);
  assert.equal(restored.automaticBackupEnabled, true);
  assert.equal(restoredFake.store.get('backupAutoKey'), session.key);
  assert.equal(JSON.stringify(restoredFake.store.get('vaultCache')), vaultCacheBefore);
  restoredFake.api.storage.local.get = originalGet;
  const sourceState = await restoredFake.send({ type: 'configBackup:session' });
  assert.equal(sourceState.ok, true, sourceState.error);
  assert.equal(sourceState.sources[0].name, 'Config WebDAV');
  assert.equal(sourceState.sources[0].url, original.url);
  const settings = restoredFake.store.get('settings');
  assert.equal(settings.webdavUrl, original.url);
  assert.equal(settings.syncSourceId, original.id);
  assert.equal(settings.password, original.secret);
  assert.equal(settings.noIfMatch, true);
  const vault = await restoredFake.send({ type: 'vault:list' });
  assert.equal(vault.vault.entries.length, 1);
  assert.equal(vault.vault.entries[0].password, VAULT_SECRET);
  assert.equal(vault.vault.entries[0].username, 'account-user');
});

test('未启用主密码或会话已锁定时，配置解码与恢复都会拒绝且不改动数据', async () => {
  const fake = loadBackground();
  const session = await openConfigSession(fake);
  const source = configSource();
  assert.equal((await saveConfigSources(fake, session, [source])).ok, true);
  const exported = await fake.send({ type: 'configBackup:export' });
  assert.equal(exported.ok, true, exported.error);

  // Even a stale session key must not bypass the explicit encryption setting.
  const encryptedSettings = fake.store.get('settings');
  fake.store.set('settings', { ...encryptedSettings, encryptVault: false });
  const unencryptedBefore = {
    settings: JSON.stringify(fake.store.get('settings')),
    sources: JSON.stringify(fake.store.get('encryptedBackupSources')),
    vault: JSON.stringify(fake.store.get('vaultCache')),
  };
  for (const type of ['configBackup:decode', 'configBackup:restore']) {
    const result = await fake.send({ type, text: exported.text, masterPassword: MASTER });
    assert.equal(result.ok, false);
    assert.match(result.error, /请先解锁主密码后恢复连接配置/);
  }
  assert.equal(JSON.stringify(fake.store.get('settings')), unencryptedBefore.settings);
  assert.equal(JSON.stringify(fake.store.get('encryptedBackupSources')), unencryptedBefore.sources);
  assert.equal(JSON.stringify(fake.store.get('vaultCache')), unencryptedBefore.vault);

  // With encryption enabled, a missing session key (locked state) is also denied,
  // even if the caller supplies a password that can decrypt the file.
  fake.store.set('settings', encryptedSettings);
  const locked = await fake.send({ type: 'vault:lock' });
  assert.equal(locked.ok, true, locked.error);
  const lockedBefore = {
    settings: JSON.stringify(fake.store.get('settings')),
    sources: JSON.stringify(fake.store.get('encryptedBackupSources')),
    vault: JSON.stringify(fake.store.get('vaultCache')),
  };
  for (const type of ['configBackup:decode', 'configBackup:restore']) {
    const result = await fake.send({ type, text: exported.text, masterPassword: MASTER });
    assert.equal(result.ok, false);
    assert.match(result.error, /请先解锁主密码后恢复连接配置/);
  }
  assert.equal(JSON.stringify(fake.store.get('settings')), lockedBefore.settings);
  assert.equal(JSON.stringify(fake.store.get('encryptedBackupSources')), lockedBefore.sources);
  assert.equal(JSON.stringify(fake.store.get('vaultCache')), lockedBefore.vault);
});

test('导入配置不会接受旧密码库备份或部分配置，也不会更改本机设置', async () => {
  const fake = loadBackground();
  const session = await openConfigSession(fake);
  const source = configSource();
  assert.equal((await saveConfigSources(fake, session, [source])).ok, true);
  const before = JSON.stringify(fake.store.get('encryptedBackupSources'));
  const settingsBefore = JSON.stringify(fake.store.get('settings'));
  const vaultText = V.serialize(V.put(V.empty(), { url: 'https://example.test', username: 'alice', password: 'password' }).vault);
  const key = await C.importKey(session.key);
  const oldVaultEnvelope = await C.encryptText(vaultText, key, session.kdf);
  oldVaultEnvelope.format = 'pwdmg-backup';
  const result = await fake.send({ type: 'configBackup:restore', text: JSON.stringify(oldVaultEnvelope) });
  assert.equal(result.ok, false);
  assert.match(result.error, /不是有效的加密连接配置备份/);
  assert.equal(JSON.stringify(fake.store.get('encryptedBackupSources')), before);
  assert.equal(JSON.stringify(fake.store.get('settings')), settingsBefore);
  assert.equal((await fake.send({ type: 'vault:list' })).vault.entries.length, 0);
});

test('密码库变更不排程配置备份；来源和连接设置变更会排程', async () => {
  const fake = loadBackground();
  const session = await openConfigSession(fake);
  const source = configSource();
  assert.equal((await saveConfigSources(fake, session, [source])).ok, true);
  assert.equal((await fake.send({ type: 'configBackup:setAuto', enabled: true, key: session.key })).ok, true);
  const alarm = 'pwdmg-config-backup';
  fake.alarms.clear(); fake.alarmCalls.length = 0;
  assert.equal((await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://account.example', username: 'alice', password: VAULT_SECRET } })).ok, true);
  await new Promise(resolve => setTimeout(resolve, 30));
  assert.equal(fake.alarmCalls.some(call => call.name === alarm), false);

  const current = await fake.send({ type: 'configBackup:session' });
  const edited = { ...current.sources[0], name: 'Renamed' };
  const saved = await saveConfigSources(fake, current, [edited]);
  assert.equal(saved.ok, true, saved.error);
  await waitFor(() => fake.alarms.has(alarm));
  fake.alarms.clear(); fake.alarmCalls.length = 0;
  const settings = await fake.send({ type: 'settings:saveBehavior', patch: { noIfMatch: true } });
  assert.equal(settings.ok, true, settings.error);
  await waitFor(() => fake.alarms.has(alarm));
});

test('自动配置备份上传仅发送配置 JSON，不读取密码库', async () => {
  const fake = loadBackground();
  const session = await openConfigSession(fake);
  const source = configSource();
  assert.equal((await saveConfigSources(fake, session, [source])).ok, true);
  await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://account.example', username: 'alice', password: VAULT_SECRET } });

  const providers = globalThis.PwdmgBackupProviders;
  const originalWrite = providers.writeRotated;
  let uploaded = '';
  providers.writeRotated = async (_source, verify, makeText, options) => {
    await options.beforeWrite();
    uploaded = await makeText(1);
    const verified = await verify(uploaded);
    assert.equal(verified.sequence, 1);
    return { warning: '' };
  };
  try {
    const result = await fake.send({ type: 'configBackup:run', key: session.key });
    assert.equal(result.ok, true, result.report || result.error);
    const env = C.parseEnvelope(uploaded);
    assert.equal(env.format, ConfigBackup.ENCRYPTED_FORMAT);
    const plain = await C.decryptText(env, await C.importKey(session.key));
    assert.doesNotMatch(plain, /vault-entry-secret-must-not-be-exported|"entries"|"tombstones"/);
    assert.match(result.report, /成功/);
    assert.ok(fake.store.get('configBackupLastStatus'));
  } finally { providers.writeRotated = originalWrite; }
});

test('WebDAV 配置历史读取错误不被当成损坏槽，也不触碰密码库同步文件', async () => {
  const oldFetch = global.fetch, calls = [];
  global.fetch = async (url, options) => {
    calls.push({ url: String(url), method: options.method });
    if (options.method === 'GET' && String(url).includes('history-2')) throw new TypeError('network down');
    return new Response('', { status: 404 });
  };
  try {
    await assert.rejects(P.readRotated(configSource(), async () => ({ sequence: 0 })), /网络请求失败/);
    assert.ok(calls.every(call => call.url.includes('vault-config-history-')));
  } finally { global.fetch = oldFetch; }
});
