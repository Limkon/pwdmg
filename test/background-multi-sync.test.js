'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { loadBackground, waitFor } = require('./helpers/background-harness');
const { startWebDavServer } = require('./helpers/webdav-server');
const C = require('../src/shared/crypto');
const V = require('../src/shared/vault');
const P = require('../src/shared/backup-providers');
const M = require('../src/shared/main-sync');

async function installHistorySnapshot(fake, text, id) {
  const key = await C.importKey(fake.session.get('vaultKey'));
  const kdf = fake.store.get('vaultCache').kdf;
  const sealed = C.serializeEnvelope(await C.encryptText(text, key, kdf));
  fake.store.set('vaultHistory', [{ id, at: new Date().toISOString(), kind: 'test-restore', bytes: sealed.length, text: sealed }]);
}

async function within(promise, timeoutMs, label) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('等待超时：' + label)), timeoutMs); }),
    ]);
  } finally { clearTimeout(timer); }
}

test('后台内部多源：主源离线时其他源同步，恢复后合并；配置保持加密', async t => {
  const servers = await Promise.all([startWebDavServer(), startWebDavServer()]);
  t.after(async () => { await Promise.all(servers.map(s => s.close())); });
  const original = global.fetch; let offline = true;
  global.fetch = (url, init) => {
    const parsed = new URL(url); const index = parsed.hostname === 'first.example' ? 0 : parsed.hostname === 'second.example' ? 1 : -1;
    if (index < 0) throw Error('unexpected host');
    if (index === 0 && offline) throw Error('source offline');
    return original(servers[index].baseUrl + parsed.pathname + parsed.search, init);
  };
  t.after(() => { global.fetch = original; });
  let fake = loadBackground();
  const enable = await fake.send({type: 'vault:enableEncryption', password: 'master-password'}); assert.equal(enable.ok, true, enable.error);
  const saved = await fake.send({type: 'vault:saveEntry', entry: {url: 'https://local.example', username: 'local', password: 'pw'}}); assert.equal(saved.ok, true);
  const session = await fake.send({type: 'configBackup:session'}); assert.equal(session.ok, true, session.error);
  const sources = [0, 1].map((n) => ({id: String(n), name: 'source' + n, type: 'webdav', sharedSync: true, syncMember: true, url: 'https://' + (n ? 'second' : 'first') + '.example/vault.json', username: 'secret-user', secret: 'secret-pass'}));
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify(sources), await C.importKey(session.key), session.kdf));
  fake.store.set('settings', {syncSourceId: '0', syncSourceName: 'source0', webdavUrl: sources[0].url, syncGroupEnabled: true, createDirs: true, encryptVault: true});
  let result = await fake.send({type: 'vault:sync'});
  assert.equal(result.ok, true, result.error); assert.equal(result.pending, true);
  assert.equal(result.sources.find(s => s.id === '0').ok, false);
  assert.deepEqual(result.syncReport, { total: 2, succeeded: 1, failed: 1, unknown: 0 });
  assert.match(result.error, /多源同步结果（共 2 个来源）：成功 1，失败 1，状态未确认 0/);
  assert.match(result.error, /WebDAV「source0」.*first\.example.*读取失败/);
  assert.match(result.error, /WebDAV「source1」.*second\.example.*：成功/);
  assert.ok(servers[1].latestSlot('/vault.json'));
  assert.equal(fake.alarms.has('pwdmg-retry'), true);
  assert.doesNotMatch(JSON.stringify(fake.store.get('encryptedBackupSources')), /secret-pass/);
  assert.doesNotMatch(JSON.stringify(fake.store.get('settings')), /secret-pass/);
  const changing = await fake.send({type: 'vault:changeMasterPassword', oldPassword: 'master-password', newPassword: 'new-master-password'});
  assert.equal(changing.ok, false); assert.equal(changing.pending, true);
  assert.ok(fake.store.get('syncGroupRekey'));
  assert.doesNotMatch(JSON.stringify(fake.store.get('syncGroupRekey')), /master-password/);
  fake = loadBackground({store: fake.store, alarms: fake.alarms});
  assert.equal((await fake.send({type: 'vault:list'})).locked, true);
  const unlocked = await fake.send({type: 'vault:unlock', password: 'master-password'});
  assert.equal(unlocked.ok, true, unlocked.error);
  await fake.send({type: 'vault:sync'}); // drain the automatically queued retry
  offline = false;
  const mode = { encrypted: true, key: await C.importKey(fake.session.get('vaultKey')), kdf: fake.store.get('vaultCache').kdf };
  const extra = V.upsert(V.empty(), {url: 'https://other.example', username: 'other', password: 'pw'}).vault;
  const primary = M.create({name: 'first', type: 'webdav', mainSync: true, url: sources[0].url}, P, C, V);
  await primary.write(null, V.serialize(extra), mode, null);
  const originalSet = fake.api.storage.local.set; let injected = false;
  fake.api.storage.local.set = async items => {
    if (!injected && items.vaultCache && items.vaultCache.cipher && items.vaultCache.cipher.kdf.salt !== mode.kdf.salt) {
      injected = true; throw Error('simulated disk failure');
    }
    return originalSet(items);
  };
  result = await fake.send({type: 'vault:sync'});
  assert.equal(result.ok, false); assert.match(result.error, /disk failure/); assert.ok(fake.store.get('syncGroupRekey'));
  assert.equal((await fake.send({type: 'configBackup:session'})).ok, true);
  fake.api.storage.local.set = originalSet;
  result = await fake.send({type: 'vault:sync'});
  assert.equal(result.ok, true, result.error); assert.equal(result.pending, false); assert.equal(result.rekeyCompleted, true);
  assert.equal(fake.store.has('syncGroupRekey'), false);
  const newKey = await C.importKey(fake.session.get('vaultKey'));
  assert.notEqual(await C.exportKey(newKey), await C.exportKey(mode.key));
  for (const source of sources) {
    const client = M.create({name: source.name, type: 'webdav', mainSync: true, url: source.url}, P, C, V);
    assert.deepEqual((await client.read(newKey)).vault.entries.map(e => e.username).sort(), ['local', 'other']);
  }
});

test('多源同步报告全部失败时指出参与来源并明确计数', async t => {
  const original = global.fetch;
  global.fetch = async () => { throw new TypeError('network unavailable'); };
  t.after(() => { global.fetch = original; });
  const fake = loadBackground();
  assert.equal((await fake.send({type: 'vault:enableEncryption', password: 'master-password'})).ok, true);
  const session = await fake.send({type: 'configBackup:session'});
  const sources = [
    {id: 'dav-home', name: '家用 DAV', type: 'webdav', sharedSync: true, syncMember: true, syncConsent: true, url: 'https://home.example/vault.json'},
    {id: 'dav-office', name: '办公 DAV', type: 'webdav', sharedSync: true, syncMember: true, syncConsent: true, url: 'https://office.example/vault.json'},
  ];
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify(sources), await C.importKey(session.key), session.kdf));
  fake.store.set('settings', {syncSourceId: 'dav-home', syncSourceName: '家用 DAV', webdavUrl: sources[0].url,
    webdavRotationConsent: sources[0].url, syncGroupEnabled: true, encryptVault: true});

  const result = await fake.send({type: 'vault:sync'});
  assert.equal(result.ok, false);
  assert.equal(result.pending, true);
  assert.deepEqual(result.syncReport, { total: 2, succeeded: 0, failed: 2, unknown: 0 });
  assert.match(result.error, /多源同步结果（共 2 个来源）：成功 0，失败 2，状态未确认 0/);
  assert.match(result.error, /WebDAV「家用 DAV」.*读取失败/);
  assert.match(result.error, /WebDAV「办公 DAV」.*读取失败/);
  assert.equal(result.sources.filter(source => source.ok).length, 0);
  assert.equal((await fake.send({type: 'vault:list'})).lastError, result.error);
});

test('单源同步超时明确指出仅尝试的主同步源', async t => {
  const original = global.fetch;
  global.fetch = async (url, options) => {
    if (options.method === 'GET') throw new DOMException('signal timed out', 'TimeoutError');
    return new Response('', {status: 404});
  };
  t.after(() => { global.fetch = original; });
  const fake = loadBackground();
  const url = 'https://primary.example/vault.json';
  fake.store.set('settings', {webdavUrl: url, syncSourceName: '主库 DAV', webdavRotationConsent: url, authType: 'none'});
  const result = await fake.send({type: 'vault:sync'});
  assert.equal(result.ok, false);
  assert.match(result.error, /本轮仅尝试 1 个主同步源/);
  assert.match(result.error, /WebDAV「主库 DAV」.*primary\.example/);
  assert.match(result.error, /读取远端阶段未完成/);
  assert.doesNotMatch(result.error, /远端可能已收到写入/);
});

test('Koofr 式忽略 If-None-Match 时，空远端启用加密仅创建首个密文版本', async t => {
  const dav = await startWebDavServer({ignoreIfNoneMatch: true, return201OnOverwrite: true});
  t.after(() => dav.close());
  const original = global.fetch, putBodies = [];
  global.fetch = (url, init = {}) => {
    const parsed = new URL(String(url));
    if (init.method === 'PUT' && /-sync-history-\d+\.json$/.test(parsed.pathname)) putBodies.push(String(init.body));
    return original(url, init);
  };
  t.after(() => { global.fetch = original; });

  const fake = loadBackground();
  const saved = await fake.send({type: 'vault:saveEntry', entry: {
    url: 'https://local.example', username: 'local-user', password: 'secret-password',
  }});
  assert.equal(saved.ok, true, saved.error);
  fake.store.set('settings', {webdavUrl: dav.baseUrl + '/vault.json', authType: 'none', createDirs: true});

  const enabled = await fake.send({type: 'vault:enableEncryption', password: 'master-password'});
  assert.equal(enabled.ok, true, enabled.error);
  assert.equal(enabled.encrypted, true);
  assert.equal(fake.store.get('vaultCache').encrypted, true);

  const slotPaths = P.rotationUrls({name: 'main', type: 'webdav', mainSync: true, url: dav.baseUrl + '/vault.json'})
    .slots.map(value => new URL(value).pathname).filter(path => dav.files.has(path));
  assert.equal(slotPaths.length, 1, '加密前的只读预同步不会先上传明文快照');
  assert.equal(putBodies.length, 1, '空远端只收到一次实际历史槽 PUT');
  assert.equal(JSON.parse(putBodies[0]).encrypted, true, '首个同步版本从一开始就是密文');
  assert.doesNotMatch(putBodies[0], /secret-password|local-user/);
  assert.equal(dav.files.has('/vault.json'), false, '没有向旧版根路径写入明文');
  assert.equal([...dav.files.keys()].some(path => path.includes('-probe-')), false, '临时条件探测文件已清理');
  assert.ok(dav.calls.filter(call => call.method === 'PUT' && call.path.includes('-probe-') && call.ifNoneMatch === '*').length >= 2,
    '兼容路径之前仍完成条件能力探测，探测临时文件随后清理');

  const key = await C.importKey(fake.session.get('vaultKey'));
  const remote = await M.create({name: 'main', type: 'webdav', mainSync: true, url: dav.baseUrl + '/vault.json'}, P, C, V).read(key);
  assert.equal(remote.encrypted, true);
  assert.equal(remote.vault.entries[0].password, 'secret-password');
  const status = await fake.send({type: 'vault:list'});
  assert.match(status.notice, /远端主同步文件与历史槽均为空/);
  assert.match(status.notice, /没有跨设备写入锁/);
});

test('同步组启用加密时也先合并而不上传明文中间版本', async t => {
  const dav = await startWebDavServer({ignoreIfNoneMatch: true, return201OnOverwrite: true});
  t.after(() => dav.close());
  const fake = loadBackground();
  assert.equal((await fake.send({type: 'vault:enableEncryption', password: 'master-password'})).ok, true);
  const backupSession = await fake.send({type: 'configBackup:session'});
  assert.equal(backupSession.ok, true, backupSession.error);
  assert.equal((await fake.send({type: 'vault:disableEncryption'})).ok, true);

  const url = dav.baseUrl + '/vault.json';
  const source = {id: 'koofr', name: 'Koofr', type: 'webdav', sharedSync: true, syncMember: true, syncConsent: true, url};
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify([source]), await C.importKey(backupSession.key), backupSession.kdf));
  fake.store.set('syncGroupPlainSources', [source]);
  fake.store.set('settings', {syncSourceId: source.id, syncSourceName: source.name, webdavUrl: url, syncGroupEnabled: true, createDirs: false});
  const saved = await fake.send({type: 'vault:saveEntry', entry: {
    url: 'https://group-local.example', username: 'group-user', password: 'group-secret',
  }});
  assert.equal(saved.ok, true, saved.error);

  const enabled = await fake.send({type: 'vault:enableEncryption', password: 'master-password'});
  assert.equal(enabled.ok, true, enabled.error);
  assert.equal(enabled.encrypted, true);
  const slots = [...dav.files.keys()].filter(path => /-sync-history-\d+\.json$/.test(path));
  assert.equal(slots.length, 1, '同步组预同步没有先落盘明文槽');
  assert.equal(JSON.parse(dav.latestSlot('/vault.json').content).encrypted, true);
  const key = await C.importKey(fake.session.get('vaultKey'));
  const remote = await M.create({name: source.name, type: 'webdav', mainSync: true, authType: 'none', url}, P, C, V).read(key);
  assert.equal(remote.vault.entries[0].password, 'group-secret');
});

test('多源逐来源写入：单个槽 PUT 失败时其他来源可提交，本地合并保留并在重试补齐', async t => {
  const servers = await Promise.all([startWebDavServer(), startWebDavServer()]);
  t.after(async () => { await Promise.all(servers.map(server => server.close())); });
  const original = global.fetch; let failFirstSlot = true;
  global.fetch = (url, init = {}) => {
    const parsed = new URL(url), index = parsed.hostname === 'first.example' ? 0 : parsed.hostname === 'second.example' ? 1 : -1;
    if (index < 0) throw Error('unexpected host');
    if (index === 0 && init.method === 'PUT' && /-history-\d+\.json$/.test(parsed.pathname) && failFirstSlot) throw new TypeError('first source slot write failed');
    return original(servers[index].baseUrl + parsed.pathname + parsed.search, init);
  };
  t.after(() => { global.fetch = original; });
  const fake = loadBackground();
  assert.equal((await fake.send({type: 'vault:enableEncryption', password: 'master-password'})).ok, true);
  assert.equal((await fake.send({type: 'vault:saveEntry', entry: {url: 'https://local.example', username: 'local', password: 'pw'}})).ok, true);
  const session = await fake.send({type: 'configBackup:session'});
  const sources = [0, 1].map(index => ({
    id: String(index), name: 'source-' + index, type: 'webdav', enabled: true,
    sharedSync: true, syncMember: true, syncConsent: true,
    url: 'https://' + (index ? 'second' : 'first') + '.example/group/vault.json',
  }));
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify(sources), await C.importKey(session.key), session.kdf));
  fake.store.set('settings', { syncSourceId: '0', syncSourceName: 'source-0', webdavUrl: sources[0].url,
    webdavRotationConsent: sources[0].url, syncGroupEnabled: true, encryptVault: true, createDirs: true });

  let result = await fake.send({type: 'vault:sync'});
  assert.equal(result.ok, true, result.error);
  assert.equal(result.pending, true, 'one confirmed successful source does not erase another source failure');
  assert.equal(result.sources.find(source => source.id === '0').ok, false);
  assert.equal(result.sources.find(source => source.id === '1').ok, true);
  assert.ok(servers[1].latestSlot('/group/vault.json'), 'the healthy source commits its merged slot');
  assert.equal(servers[0].latestSlot('/group/vault.json'), null, 'the failed source does not claim a successful write');
  assert.deepEqual((await fake.send({type: 'vault:list'})).vault.entries.map(entry => entry.username), ['local']);

  failFirstSlot = false;
  result = await fake.send({type: 'vault:sync'});
  assert.equal(result.ok, true, result.error);
  assert.equal(result.pending, false);
  for (const source of sources) {
    const remote = await M.create({...source, mainSync: true}, P, C, V).read(await C.importKey(fake.session.get('vaultKey')));
    assert.deepEqual(remote.vault.entries.map(entry => entry.username), ['local']);
  }
});

test('后台内部多源：WebDAV 不可用时使用 S3 历史槽，保留失败来源并标记重试', async t => {
  const old = global.fetch, objects = new Map(); let version = 0, slotPuts = 0, loseResponse = true;
  global.fetch = async (url, options) => {
    const target = new URL(url);
    if (target.hostname === 'offline.example') throw new TypeError('network unavailable');
    assert.equal(target.hostname, 's3.example');
    assert.match(target.pathname, /^\/test-bucket\/group\//);
    assert.match(options.headers.authorization, /^AWS4-HMAC-SHA256 /);
    const current = objects.get(target.href), headers = options.headers || {};
    if (options.method === 'GET') return current ? new Response(current.text, {headers: {etag: current.etag}}) : new Response('', {status: 404});
    if (options.method === 'PUT') {
      if ((headers['if-none-match'] === '*' && current) || (headers['if-match'] && (!current || headers['if-match'] !== current.etag))) return new Response('', {status: 412});
      const object = {text: options.body, etag: '"' + (++version) + '"'};
      objects.set(target.href, object);
      if (/pwdmg-history-\d\.json$/.test(target.pathname)) {
        slotPuts++;
        if (loseResponse) { loseResponse = false; throw new TypeError('response lost after commit'); }
      }
      return new Response('', {status: 200, headers: {etag: object.etag}});
    }
    if (options.method === 'DELETE') {
      if (headers['if-match'] && (!current || headers['if-match'] !== current.etag)) return new Response('', {status: 412});
      objects.delete(target.href); return new Response(null, {status: 204});
    }
    throw Error('unexpected method');
  };
  t.after(() => { global.fetch = old; });
  const fake = loadBackground();
  assert.equal((await fake.send({type: 'vault:enableEncryption', password: 'master-password'})).ok, true);
  assert.equal((await fake.send({type: 'vault:saveEntry', entry: {url: 'https://local.example', username: 'alice', password: 'secret'}})).ok, true);
  const session = await fake.send({type: 'configBackup:session'});
  const sources = [
    {id: 'dav', name: 'dav', type: 'webdav', sharedSync: true, syncMember: true, url: 'https://offline.example/vault.json'},
    {id: 's3', name: 's3', type: 's3', sharedSync: true, syncMember: true, syncConsent: true, endpoint: 'https://s3.example', bucket: 'test-bucket', region: 'us-east-1', prefix: 'group', accessKeyId: 'access', secretAccessKey: 'private'},
  ];
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify(sources), await C.importKey(session.key), session.kdf));
  fake.store.set('settings', {syncSourceId: 'dav', webdavUrl: sources[0].url, webdavRotationConsent: sources[0].url, syncGroupEnabled: true, encryptVault: true});
  let result = await fake.send({type: 'vault:sync'});
  assert.equal(result.ok, false); assert.equal(result.pending, true); assert.equal(slotPuts, 1);
  result = await fake.send({type: 'vault:sync'});
  assert.equal(result.ok, true, result.error); assert.equal(result.pending, true); assert.equal(slotPuts, 1);
  assert.equal(result.sources.find(s => s.id === 'dav').ok, false);
  const key = await C.importKey(fake.session.get('vaultKey'));
  const history = [...objects.entries()].filter(([url]) => /pwdmg-history-\d\.json$/.test(new URL(url).pathname));
  const newest = history.map(([, item]) => C.inspectSyncSlot(item.text)).sort((a, b) => b.sequence - a.sequence)[0];
  const slot = history.find(([, item]) => C.inspectSyncSlot(item.text).sequence === newest.sequence)[1];
  assert.equal(V.parseStrict((await C.decodeSyncSlot(slot.text, key)).vault).entries[0].username, 'alice');
  assert.doesNotMatch(slot.text, /secret|alice/);
});

test('后台内部多源：配置缺失时关闭加密安全失败', async () => {
  const fake = loadBackground();
  assert.equal((await fake.send({type: 'vault:enableEncryption', password: 'master-password'})).ok, true);
  fake.store.set('settings', {syncGroupEnabled: true, webdavUrl: 'https://example.com/vault.json', syncSourceId: 'source', encryptVault: true});
  const disable = await fake.send({type: 'vault:disableEncryption'});
  assert.equal(disable.ok, false); assert.match(disable.error, /配置备份|存储源设置/); assert.equal(fake.store.has('syncGroupDisable'), false);
  assert.equal((await fake.send({type: 'vault:list'})).encrypted, true);
});

test('WebDAV 成员无需旧设备确认；同步组操作仍防止过期编辑与误移除主源', async t => {
  const oldFetch = global.fetch;
  global.fetch = async () => { throw new TypeError('offline'); };
  t.after(() => { global.fetch = oldFetch; });
  const fake = loadBackground();
  assert.equal((await fake.send({type: 'vault:enableEncryption', password: 'master-password'})).ok, true);
  const session = await fake.send({type: 'configBackup:session'});
  const sources = [
    {id: 'a', name: 'first', type: 'webdav', sharedSync: true, url: 'https://first.example/vault.json', secret: 'private-a'},
    {id: 'b', name: 'second', type: 'webdav', sharedSync: true, url: 'https://second.example/vault.json', secret: 'private-b'},
    {id: 'c', name: 'telegram', type: 'telegram', botToken: '123:abcdefghijklmnopqrstuv', chatId: '1'},
  ];
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify(sources), await C.importKey(session.key), session.kdf));
  fake.store.set('settings', {syncSourceId: 'a', webdavUrl: sources[0].url, webdavRotationConsent: sources[0].url, encryptVault: true});
  const refreshed = await fake.send({type: 'configBackup:session'});
  const missingRevision = await fake.send({type: 'sync:setMember', id: 'b', enabled: true, consent: true, key: session.key});
  assert.equal(missingRevision.ok, false); assert.match(missingRevision.error, /版本缺失/);
  const joined = await fake.send({type: 'sync:setMember', id: 'b', enabled: true, key: session.key, revision: refreshed.revision});
  assert.equal(joined.ok, true, joined.error); assert.equal(fake.store.get('settings').syncGroupEnabled, true);
  assert.deepEqual(joined.sources.filter(s => s.syncMember).map(s => s.id), ['a', 'b']);
  assert.doesNotMatch(JSON.stringify(fake.store.get('encryptedBackupSources')), /private-a|private-b/);
  const stale = await fake.send({type: 'sync:setMember', id: 'b', enabled: false, key: session.key, revision: refreshed.revision});
  assert.equal(stale.ok, false); assert.match(stale.error, /其他页面修改/);
  const primary = await fake.send({type: 'sync:setMember', id: 'a', enabled: false, key: session.key, revision: joined.revision});
  assert.equal(primary.ok, false); assert.match(primary.error, /主同步源/);
  const tg = await fake.send({type: 'sync:setMember', id: 'c', enabled: true, key: session.key, revision: joined.revision});
  assert.equal(tg.ok, false); assert.match(tg.error, /不支持/);
  const removed = await fake.send({type: 'sync:setMember', id: 'b', enabled: false, key: session.key, revision: joined.revision});
  assert.equal(removed.ok, true, removed.error); assert.equal(fake.store.get('settings').syncGroupEnabled, false);
});

test('添加备份来源和加入同步组不等待慢同步；idle 恢复 active 后不迟到锁库', async t => {
  const servers = await Promise.all([startWebDavServer(), startWebDavServer()]);
  let releaseRemote;
  const remoteGate = new Promise(resolve => { releaseRemote = resolve; });
  let markFetchStarted;
  const fetchStarted = new Promise(resolve => { markFetchStarted = resolve; });
  let heldFirstGet = false, syncPromise;
  const original = global.fetch;
  global.fetch = async (url, init = {}) => {
    const parsed = new URL(url);
    const index = parsed.hostname === 'first.example' ? 0 : parsed.hostname === 'second.example' ? 1 : -1;
    if (index < 0) throw new Error('unexpected host: ' + parsed.hostname);
    const method = String(init.method || 'GET').toUpperCase();
    if (!heldFirstGet && index === 0 && method === 'GET') {
      heldFirstGet = true;
      markFetchStarted();
      await remoteGate;
    }
    return original(servers[index].baseUrl + parsed.pathname + parsed.search, init);
  };
  const fake = loadBackground();
  t.after(async () => {
    releaseRemote();
    if (syncPromise) {
      await syncPromise.catch(() => undefined);
      await fake.send({type: 'vault:sync'}).catch(() => undefined);
    }
    global.fetch = original;
    await Promise.all(servers.map(server => server.close()));
  });

  assert.equal((await fake.send({type: 'vault:enableEncryption', password: 'master-password'})).ok, true);
  const session = await fake.send({type: 'configBackup:session'});
  const first = {
    id: 'first', name: 'first', type: 'webdav', enabled: true,
    sharedSync: true, syncMember: false, syncConsent: true,
    url: 'https://first.example/group/vault.json', username: '', secret: '',
  };
  const initial = await fake.send({type: 'configBackup:saveSources', sources: [first], key: session.key,
    kdf: session.kdf, revision: session.revision});
  assert.equal(initial.ok, true, initial.error);
  fake.store.set('settings', {
    syncSourceId: first.id, syncSourceName: first.name, webdavUrl: first.url,
    webdavRotationConsent: first.url, authType: 'none', createDirs: true,
    encryptVault: true, syncGroupEnabled: false, sharedMode: true, autoLockMinutes: 1,
  });

  syncPromise = fake.send({type: 'vault:sync'});
  let syncSettled = false;
  syncPromise.then(() => { syncSettled = true; }, () => { syncSettled = true; });
  await within(fetchStarted, 2000, '慢同步开始读取远端');
  fake.triggerIdle('idle');
  await new Promise(resolve => setTimeout(resolve, 40));
  fake.triggerIdle('active');

  const second = {
    id: 'second', name: 'second', type: 'webdav', enabled: true,
    sharedSync: true, syncMember: false,
    url: 'https://second.example/group/vault.json', username: '', secret: '',
  };
  const saved = await within(fake.send({type: 'configBackup:saveSources', sources: [...initial.sources, second],
    key: session.key, kdf: session.kdf, revision: initial.revision}), 1500, '保存第二个配置备份来源');
  assert.equal(saved.ok, true, saved.error);

  const joined = await within(fake.send({type: 'sync:setMember', id: second.id, enabled: true,
    key: session.key, revision: saved.revision}), 1500, '把第二个来源加入同步组');
  assert.equal(joined.ok, true, joined.error);
  assert.equal(fake.store.get('settings').syncGroupEnabled, true);
  assert.equal(fake.store.get('vaultCache').dirty, true, '加入成员后应持久化待同步状态');
  assert.equal(syncSettled, false, '当前远端同步仍保持在途，成员操作不应等待它');

  releaseRemote();
  await syncPromise;
  // Drain the follow-up group sync requested by the membership update.
  const grouped = await within(fake.send({type: 'vault:sync'}), 5000, '新增成员的后续同步');
  assert.equal(grouped.ok, true, grouped.error);
  assert.equal(grouped.configured, true);
  assert.equal(grouped.pending, false, grouped.error);
  assert.equal(grouped.sources.find(source => source.id === second.id).ok, true);
  assert.equal((await fake.send({type: 'vault:status'})).locked, false,
    'active 事件后不应由排队中的旧 idle 事件迟到锁库');
});

test('通过存储源设置启用同步组后可同步所有成员', async t => {
  const servers = await Promise.all([startWebDavServer(), startWebDavServer()]);
  t.after(async () => { await Promise.all(servers.map(server => server.close())); });
  const original = global.fetch;
  global.fetch = (url, options) => {
    const parsed = new URL(url), index = parsed.hostname === 'first.example' ? 0 : parsed.hostname === 'second.example' ? 1 : -1;
    if (index < 0) throw Error('unexpected host');
    return original(servers[index].baseUrl + parsed.pathname + parsed.search, options);
  };
  t.after(() => { global.fetch = original; });
  const fake = loadBackground();
  const enabled = await fake.send({type: 'vault:enableEncryption', password: 'master-password'});
  assert.equal(enabled.ok, true, enabled.error);
  const entry = await fake.send({type: 'vault:saveEntry', entry: {url: 'https://site.example', username: 'alice', password: 'pw'}});
  assert.equal(entry.ok, true);
  const session = await fake.send({type: 'configBackup:session'});
  const sources = [0, 1].map(n => ({id: String(n), name: 'dav' + n, type: 'webdav', sharedSync: true, url: 'https://' + (n ? 'second' : 'first') + '.example/vault.json'}));
  const saved = await fake.send({type: 'configBackup:saveSources', sources, key: session.key, kdf: session.kdf, revision: session.revision});
  assert.equal(saved.ok, true, saved.error);
  const missingRevision = await fake.send({type: 'sync:activateSource', source: sources[0], key: session.key});
  assert.equal(missingRevision.ok, false); assert.match(missingRevision.error, /版本缺失/);
  const activated = await fake.send({type: 'sync:activateSource', source: sources[0], key: session.key, revision: saved.revision});
  assert.equal(activated.ok, true, activated.error);
  assert.equal(Object.prototype.hasOwnProperty.call(fake.store.get('settings'), 'webdavRotationConsent'), false);
  assert.equal(activated.sources[0].syncConsent, undefined);
  const initialSync = await fake.send({type: 'vault:sync'});
  assert.equal(initialSync.ok, true, initialSync.error);
  const otherKdf = C.createKdf(10000), otherKey = await C.deriveKey('master-password', otherKdf);
  const secondary = M.create({...sources[1], mainSync: true}, P, C, V);
  const older = V.upsert(V.empty(), {url: 'https://remote.example', username: 'remote', password: 'pw'}).vault;
  await secondary.write(null, V.serialize(older), {encrypted: true, key: otherKey, kdf: otherKdf}, null);
  const joined = await fake.send({type: 'sync:setMember', id: '1', enabled: true, key: session.key, revision: activated.revision});
  assert.equal(joined.ok, true, joined.error);
  let result = await fake.send({type: 'vault:sync'});
  assert.equal(result.pending, true); assert.match(result.error, /验证密码库密码/);
  const missingAuthRevision = await fake.send({type: 'sync:authorizeMember', id: '1', password: 'master-password', key: session.key});
  assert.equal(missingAuthRevision.ok, false); assert.match(missingAuthRevision.error, /版本缺失/);
  const wrong = await fake.send({type: 'sync:authorizeMember', id: '1', password: 'incorrect', key: session.key, revision: joined.revision});
  assert.equal(wrong.ok, false);
  const verified = await fake.send({type: 'sync:authorizeMember', id: '1', password: 'master-password', key: session.key, revision: joined.revision});
  assert.equal(verified.ok, true, verified.error);
  assert.doesNotMatch(JSON.stringify(fake.store.get('encryptedBackupSources')), /master-password/);
  result = await fake.send({type: 'vault:sync'});
  assert.equal(result.ok, true, result.error); assert.equal(result.pending, false);
  assert.equal(fake.store.get('settings').syncGroupEnabled, true);
  const key = await C.importKey(fake.session.get('vaultKey'));
  for (const source of sources) {
    const client = M.create({...source, mainSync: true}, P, C, V);
    assert.deepEqual((await client.read(key)).vault.entries.map(e => e.username).sort(), ['alice', 'remote']);
  }
});

test('验证来源主密码时区分缺失文件、明文库与密码不匹配', async t => {
  const dav = await startWebDavServer();
  t.after(() => dav.close());
  const originalFetch = global.fetch;
  global.fetch = (url, options) => {
    const parsed = new URL(String(url));
    if (parsed.hostname !== 'auth-source.example') throw new Error('unexpected host');
    return originalFetch(dav.baseUrl + parsed.pathname + parsed.search, options);
  };
  t.after(() => { global.fetch = originalFetch; });

  const fake = loadBackground();
  const enabled = await fake.send({type: 'vault:enableEncryption', password: 'local-master-password'});
  assert.equal(enabled.ok, true, enabled.error);
  const initial = await fake.send({type: 'configBackup:session'});
  const source = {
    id: 'auth-source', name: 'auth-source', type: 'webdav', sharedSync: true, syncMember: true,
    url: 'https://auth-source.example/vault.json', username: '', secret: '',
  };
  const saved = await fake.send({
    type: 'configBackup:saveSources', sources: [source], key: initial.key, kdf: initial.kdf, revision: initial.revision,
  });
  assert.equal(saved.ok, true, saved.error);
  const session = await fake.send({type: 'configBackup:session'});
  const authorize = password => fake.send({
    type: 'sync:authorizeMember', id: source.id, password, key: session.key, revision: session.revision,
  });

  dav.seed('/vault-config.json', JSON.stringify({ format: 'pwdmg-config', version: 1 }));
  const missing = await authorize('source-password');
  assert.equal(missing.ok, false);
  assert.equal(missing.code, 'source-not-found');
  assert.match(missing.error, /未找到密码库同步文件/);
  assert.doesNotMatch(missing.error, /没有可验证的加密密码库/);

  dav.seed('/vault.json', V.serialize(V.empty()));
  const plaintext = await authorize('source-password');
  assert.equal(plaintext.ok, false);
  assert.match(plaintext.error, /明文或不是加密密码库/);

  const sourceKdf = C.createKdf(10000);
  const sourceKey = await C.deriveKey('correct-source-password', sourceKdf);
  const vault = V.upsert(V.empty(), {url: 'https://remote.example', username: 'remote', password: 'pw'}).vault;
  const envelope = C.serializeEnvelope(await C.encryptText(V.serialize(vault), sourceKey, sourceKdf));
  dav.seed('/vault.json', envelope);
  const wrongPassword = await authorize('wrong-source-password');
  assert.equal(wrongPassword.ok, false);
  assert.match(wrongPassword.error, /当前输入未能通过远端密文校验/);
  assert.match(wrongPassword.error, /无法仅凭此结果判断密码是否正确/);

  const verified = await authorize('correct-source-password');
  assert.equal(verified.ok, true, verified.error);
  assert.ok(verified.sources[0].syncReadKey, '验证成功后只保存可加密保护的派生读取密钥');
});

test('多源替换恢复：离线来源恢复后生成删除标记并继续，重启不丢恢复意图', async t => {
  const servers = await Promise.all([startWebDavServer(), startWebDavServer()]);
  t.after(async () => { await Promise.all(servers.map(server => server.close())); });
  const old = global.fetch; let secondOffline = false;
  global.fetch = (url, options) => {
    const parsed = new URL(url), index = parsed.hostname === 'restore1.example' ? 0 : parsed.hostname === 'restore2.example' ? 1 : -1;
    if (index < 0) throw Error('unexpected host');
    if (index === 1 && secondOffline) throw new TypeError('offline');
    return old(servers[index].baseUrl + parsed.pathname + parsed.search, options);
  };
  t.after(() => { global.fetch = old; });
  let fake = loadBackground();
  assert.equal((await fake.send({type: 'vault:enableEncryption', password: 'master-password'})).ok, true);
  assert.equal((await fake.send({type: 'vault:saveEntry', entry: {url: 'https://keep.example', username: 'keep', password: 'pw'}})).ok, true);
  const selected = V.serialize((await fake.send({type: 'vault:list'})).vault);
  assert.equal((await fake.send({type: 'vault:saveEntry', entry: {url: 'https://remove.example', username: 'remove', password: 'pw'}})).ok, true);
  const session = await fake.send({type: 'configBackup:session'});
  const sources = [0, 1].map(n => ({id: String(n), name: 'dav' + n, type: 'webdav', enabled: true, sharedSync: true, syncMember: true, syncConsent: true, url: 'https://restore' + (n + 1) + '.example/vault.json'}));
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify(sources), await C.importKey(session.key), session.kdf));
  fake.store.set('settings', {syncSourceId: '0', webdavUrl: sources[0].url, webdavRotationConsent: sources[0].url, syncGroupEnabled: true, encryptVault: true});
  let result = await fake.send({type: 'vault:sync'}); assert.equal(result.ok, true, result.error);
  const key = await C.importKey(fake.session.get('vaultKey')), kdf = fake.store.get('vaultCache').kdf;
  const secondary = M.create({...sources[1], mainSync: true}, P, C, V);
  const remote = await secondary.read(key);
  const extra = V.upsert(remote.vault, {url: 'https://extra.example', username: 'extra', password: 'pw'}).vault;
  await secondary.write(remote.etag, V.serialize(extra), {encrypted: true, key, kdf}, key);
  const oldSet = fake.api.storage.local.set;
  let releaseJournal, enterJournal;
  const journalGate = new Promise(resolve => { releaseJournal = resolve; });
  const journalEntered = new Promise(resolve => { enterJournal = resolve; });
  fake.api.storage.local.set = async items => {
    if (Object.prototype.hasOwnProperty.call(items, 'syncGroupRestore')) { enterJournal(); await journalGate; throw Error('disk full'); }
    return oldSet(items);
  };
  fake.store.set('backupAutoKey', session.key);
  await installHistorySnapshot(fake, selected, 'selected-snapshot');
  const restoreAttempt = fake.send({type: 'vault:restoreHistory', id: 'selected-snapshot'});
  await journalEntered;
  fake.listeners.alarm.forEach(fn => fn({name: 'pwdmg-config-backup'}));
  await waitFor(() => fake.store.get('configBackupLastStatus'));
  assert.match(fake.store.get('configBackupLastStatus').text, /提交结果未确认/);
  assert.ok(!servers.some(server => [...server.files.keys()].some(path => path.includes('-bak-'))));
  fake.store.delete('backupAutoKey');
  releaseJournal();
  const rejected = await restoreAttempt;
  assert.equal(rejected.ok, false); assert.match(rejected.error, /disk full/);
  assert.equal(fake.store.has('syncGroupRestore'), false);
  assert.deepEqual((await fake.send({type: 'vault:list'})).vault.entries.map(entry => entry.username).sort(), ['keep', 'remove']);
  fake.api.storage.local.set = oldSet;
  secondOffline = true;
  const restored = await fake.send({type: 'vault:restoreHistory', id: 'selected-snapshot'});
  assert.equal(restored.ok, true, restored.error); assert.equal(restored.sync.pending, true);
  assert.ok(fake.store.get('syncGroupRestore'));
  fake = loadBackground({store: fake.store});
  const unlocked = await fake.send({type: 'vault:unlock', password: 'master-password'}); assert.equal(unlocked.ok, true, unlocked.error);
  await fake.send({type: 'vault:sync'});
  secondOffline = false;
  result = await fake.send({type: 'vault:sync'});
  assert.equal(result.ok, true, result.error); assert.equal(result.pending, false);
  assert.equal(fake.store.has('syncGroupRestore'), false);
  const currentKey = await C.importKey(fake.session.get('vaultKey'));
  for (const source of sources) {
    const vault = (await M.create({...source, mainSync: true}, P, C, V).read(currentKey)).vault;
    assert.deepEqual(vault.entries.map(entry => entry.username), ['keep']);
    assert.ok(Object.keys(vault.tombstones).length >= 2);
  }
  const currentKdf = fake.store.get('vaultCache').kdf;
  const beforePush = await secondary.read(currentKey);
  const unexpected = V.upsert(beforePush.vault, {url: 'https://unwanted.example', username: 'unwanted', password: 'pw'}).vault;
  await secondary.write(beforePush.etag, V.serialize(unexpected), {encrypted: true, key: currentKey, kdf: currentKdf}, currentKey);
  const pushed = await fake.send({type: 'vault:push'});
  assert.equal(pushed.ok, true, pushed.error); assert.equal(pushed.pending, false);
  assert.deepEqual((await secondary.read(currentKey)).vault.entries.map(entry => entry.username), ['keep']);
  const primary = M.create({...sources[0], mainSync: true}, P, C, V);
  const beforePull = await primary.read(currentKey);
  const desired = V.upsert(beforePull.vault, {url: 'https://primary.example', username: 'primary', password: 'pw'}).vault;
  await primary.write(beforePull.etag, V.serialize(desired), {encrypted: true, key: currentKey, kdf: currentKdf}, currentKey);
  // A durable local replacement followed by an unexpected group failure is
  // still pending, not a completed pull.
  const saveBeforePull = fake.api.storage.local.set, getBeforePull = fake.api.storage.local.get;
  let journalWritten = false, injected = false;
  fake.api.storage.local.set = async items => { await saveBeforePull(items); if (items.syncGroupRestore) journalWritten = true; };
  fake.api.storage.local.get = async keys => {
    if (journalWritten && !injected && Array.isArray(keys) && keys.includes('backupMasterWrap')) { injected = true; throw Error('settings unavailable'); }
    return getBeforePull(keys);
  };
  const incompletePull = await fake.send({type: 'vault:pull'});
  fake.api.storage.local.set = saveBeforePull; fake.api.storage.local.get = getBeforePull;
  assert.equal(injected, true); assert.equal(incompletePull.ok, true); assert.equal(incompletePull.pending, true);
  assert.match(incompletePull.error, /settings unavailable/); assert.ok(fake.store.get('syncGroupRestore'));
  const resumedPull = await fake.send({type: 'vault:sync'}); assert.equal(resumedPull.ok, true, resumedPull.error);
  const pulled = await fake.send({type: 'vault:pull'});
  assert.equal(pulled.ok, true, pulled.error); assert.equal(pulled.pending, false);
  for (const source of sources) {
    const vault = (await M.create({...source, mainSync: true}, P, C, V).read(currentKey)).vault;
    assert.deepEqual(vault.entries.map(entry => entry.username).sort(), ['keep', 'primary']);
  }
  secondOffline = true;
  const disabled = await fake.send({type: 'vault:disableEncryption'});
  assert.equal(disabled.ok, false); assert.equal(disabled.pending, true);
  assert.ok(fake.store.get('syncGroupDisable'));
  assert.equal((await fake.send({type: 'vault:list'})).encrypted, true);
  fake = loadBackground({store: fake.store});
  const again = await fake.send({type: 'vault:unlock', password: 'master-password'}); assert.equal(again.ok, true, again.error);
  await fake.send({type: 'vault:sync'});
  secondOffline = false;
  const normalSet = fake.api.storage.local.set; let lostCommitResponse = false;
  fake.api.storage.local.set = async items => {
    if (!lostCommitResponse && Array.isArray(items.syncGroupPlainSources) && items.vaultCache && items.vaultCache.encrypted === false) {
      lostCommitResponse = true; await normalSet(items); throw Error('storage response lost');
    }
    return normalSet(items);
  };
  const completed = await fake.send({type: 'vault:sync'});
  fake.api.storage.local.set = normalSet;
  assert.equal(lostCommitResponse, true);
  assert.equal(completed.ok, true, completed.error); assert.equal(completed.disableCompleted, true);
  assert.equal((await fake.send({type: 'vault:list'})).encrypted, false);
  assert.equal(fake.store.get('settings').syncGroupEnabled, true);
  assert.equal(fake.store.get('settings').encryptVault, false);
  assert.equal(fake.store.get('syncGroupDisable'), null);
  assert.ok(Array.isArray(fake.store.get('syncGroupPlainSources')));
  assert.doesNotMatch(JSON.stringify(fake.store.get('syncGroupPlainSources')), /syncReadKey|master-password/);
  fake = loadBackground({store: fake.store});
  const plainSync = await fake.send({type: 'vault:sync'});
  assert.equal(plainSync.ok, true, plainSync.error);
  for (const source of sources) {
    const remote = await M.create({...source, mainSync: true}, P, C, V).read();
    assert.equal(remote.encrypted, false);
    assert.deepEqual(remote.vault.entries.map(entry => entry.username).sort(), ['keep', 'primary']);
  }
  const enabled = await fake.send({type: 'vault:enableEncryption', password: 'new-master-password'});
  assert.equal(enabled.ok, true, enabled.error); assert.equal(enabled.pending, false);
  assert.equal(fake.store.get('syncGroupPlainSources'), null);
  const newKey = await C.importKey(fake.session.get('vaultKey'));
  for (const source of sources) {
    const remote = await M.create({...source, mainSync: true}, P, C, V).read(newKey);
    assert.equal(remote.encrypted, true);
    assert.deepEqual(remote.vault.entries.map(entry => entry.username).sort(), ['keep', 'primary']);
  }
});

test('多源恢复日志写入失败且并发编辑时，重启后不能把恢复误降级为普通合并', async t => {
  const server = await startWebDavServer(); t.after(() => server.close());
  const oldFetch = global.fetch;
  global.fetch = (url, options) => oldFetch(server.baseUrl + new URL(url).pathname, options);
  t.after(() => { global.fetch = oldFetch; });
  let fake = loadBackground();
  assert.equal((await fake.send({type: 'vault:enableEncryption', password: 'master-password'})).ok, true);
  assert.equal((await fake.send({type: 'vault:saveEntry', entry: {url: 'https://old.example', username: 'old-remote', password: 'pw'}})).ok, true);
  const session = await fake.send({type: 'configBackup:session'});
  const source = {id: 'main', name: 'main', type: 'webdav', sharedSync: true, syncMember: true, syncConsent: true, url: 'https://restore-race.example/vault.json'};
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify([source]), await C.importKey(session.key), session.kdf));
  fake.store.set('settings', {syncSourceId: source.id, webdavUrl: source.url, webdavRotationConsent: source.url, syncGroupEnabled: true, encryptVault: true});
  const initial = await fake.send({type: 'vault:sync'}); assert.equal(initial.ok, true, initial.error);
  const selected = V.serialize(V.upsert(V.empty(), {url: 'https://selected.example', username: 'selected', password: 'pw'}).vault);
  await installHistorySnapshot(fake, selected, 'race-snapshot');

  const oldSet = fake.api.storage.local.set, oldGet = fake.api.storage.local.get;
  const durableCacheBeforeRestore = JSON.stringify(fake.store.get('vaultCache'));
  let enterJournal, releaseJournal, failJournalCheck = false;
  const journalEntered = new Promise(resolve => { enterJournal = resolve; });
  const journalGate = new Promise(resolve => { releaseJournal = resolve; });
  fake.api.storage.local.set = async items => {
    if (Object.prototype.hasOwnProperty.call(items, 'syncGroupRestore')) { enterJournal(); await journalGate; throw Error('journal disk failure'); }
    return oldSet(items);
  };
  fake.api.storage.local.get = async keys => {
    if (failJournalCheck && keys === 'syncGroupRestore') throw Error('journal read failure');
    return oldGet(keys);
  };
  const restore = fake.send({type: 'vault:restoreHistory', id: 'race-snapshot'});
  await journalEntered;
  failJournalCheck = true;
  const concurrentEdit = fake.send({type: 'vault:saveEntry', entry: {url: 'https://during.example', username: 'during-restore', password: 'pw'}});
  const concurrentNotice = fake.send({type: 'vault:clearNotice'});
  const [editResult, noticeResult] = await Promise.all([concurrentEdit, concurrentNotice]);
  releaseJournal();
  const restoreResult = await restore;
  fake.api.storage.local.set = oldSet; fake.api.storage.local.get = oldGet;
  assert.equal(restoreResult.ok, false); assert.match(restoreResult.error, /journal disk failure/);
  assert.equal(editResult.ok, false); assert.match(editResult.error, /解锁/);
  assert.equal(noticeResult.ok, false); assert.match(noticeResult.error, /恢复提交尚未确认/);
  assert.equal(fake.store.has('syncGroupRestore'), false);
  const blockedAfterAmbiguous = await fake.send({type: 'vault:saveEntry', entry: {url: 'https://after.example', username: 'after-restore', password: 'pw'}});
  assert.equal(blockedAfterAmbiguous.ok, false); assert.match(blockedAfterAmbiguous.error, /解锁/);
  assert.equal((await fake.send({type: 'vault:list'})).locked, true);
  const blockedUnlock = await fake.send({type: 'vault:unlock', password: 'master-password'});
  assert.equal(blockedUnlock.ok, false); assert.match(blockedUnlock.error, /恢复提交结果未确认/);
  assert.equal(JSON.stringify(fake.store.get('vaultCache')), durableCacheBeforeRestore, '未核验的恢复状态不能经其他持久化路径写入');
  fake = loadBackground({store: fake.store});
  assert.equal((await fake.send({type: 'vault:unlock', password: 'master-password'})).ok, true);
  const afterRestart = await fake.send({type: 'vault:sync'});
  assert.equal(afterRestart.ok, true, afterRestart.error);
  assert.deepEqual((await fake.send({type: 'vault:list'})).vault.entries.map(entry => entry.username), ['old-remote']);
});

test('多源关闭加密本地提交失败时保留日志，重启后自动恢复', async t => {
  const server = await startWebDavServer(); t.after(() => server.close());
  const old = global.fetch;
  global.fetch = (url, options) => old(server.baseUrl + new URL(url).pathname, options);
  t.after(() => { global.fetch = old; });
  let fake = loadBackground();
  assert.equal((await fake.send({type: 'vault:enableEncryption', password: 'master-password'})).ok, true);
  assert.equal((await fake.send({type: 'vault:saveEntry', entry: {url: 'https://local.example', username: 'alice', password: 'pw'}})).ok, true);
  const session = await fake.send({type: 'configBackup:session'});
  const source = {id: 'main', name: 'main', type: 'webdav', sharedSync: true, syncMember: true, syncConsent: true, enabled: true, url: 'https://recovery.example/vault.json'};
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify([source]), await C.importKey(session.key), session.kdf));
  fake.store.set('settings', {syncSourceId: source.id, webdavUrl: source.url, webdavRotationConsent: source.url, syncGroupEnabled: true, encryptVault: true});
  const first = await fake.send({type: 'vault:sync'}); assert.equal(first.ok, true, first.error);
  const oldSet = fake.api.storage.local.set;
  fake.api.storage.local.set = async items => {
    if (Array.isArray(items.syncGroupPlainSources)) throw Error('storage write failed');
    return oldSet(items);
  };
  const failed = await fake.send({type: 'vault:disableEncryption'});
  assert.equal(failed.ok, false); assert.equal(failed.pending, true);
  assert.ok(fake.store.get('syncGroupDisable'));
  assert.equal(fake.store.get('vaultCache').encrypted, true);
  const blocked = await fake.send({type: 'vault:sync'});
  assert.equal(blocked.ok, false); assert.match(blocked.error, /未确认/);
  fake.store.set('backupAutoKey', session.key);
  fake.listeners.alarm.forEach(fn => fn({name: 'pwdmg-config-backup'}));
  await waitFor(() => fake.store.get('configBackupLastStatus'));
  assert.match(fake.store.get('configBackupLastStatus').text, /提交结果未确认/);
  assert.ok(![...server.files.keys()].some(path => path.includes('-bak-')));
  fake = loadBackground({store: fake.store});
  const unlocked = await fake.send({type: 'vault:unlock', password: 'master-password'}); assert.equal(unlocked.ok, true, unlocked.error);
  await fake.send({type: 'vault:sync'});
  assert.equal((await fake.send({type: 'vault:list'})).encrypted, false);
  assert.equal(fake.store.get('syncGroupDisable'), null);
  assert.equal(fake.store.get('vaultCache').vault.entries[0].username, 'alice');
});

test('S3 来源确认后启用三槽同步，保留单对象并可重启', async t => {
  const files = new Map(); let version = 0;
  const oldFetch = global.fetch;
  global.fetch = async (url, options) => {
    const item = files.get(url), h = options.headers || {};
    if (options.method === 'GET') return item ? new Response(item.text, {headers: {etag: item.etag}}) : new Response('', {status: 404});
    if (options.method === 'PUT') {
      if ((h['if-none-match'] === '*' && item) || (h['if-match'] && (!item || item.etag !== h['if-match']))) return new Response('', {status: 412});
      files.set(url, {text: options.body, etag: '"' + (++version) + '"'}); return new Response('', {status: 200});
    }
    if (options.method === 'DELETE') {
      if (h['if-match'] && (!item || item.etag !== h['if-match'])) return new Response('', {status: 412});
      files.delete(url); return new Response(null, {status: 204});
    }
    throw Error('unexpected method');
  };
  t.after(() => { global.fetch = oldFetch; });
  let fake = loadBackground();
  assert.equal((await fake.send({type: 'vault:enableEncryption', password: 'master-password'})).ok, true);
  const session = await fake.send({type: 'configBackup:session'});
  const source = {id: 'object', name: 'objects', type: 's3', sharedSync: true, bucket: 'test-bucket', region: 'us-east-1', accessKeyId: 'access', secretAccessKey: 'secret', prefix: 'main'};
  const saved = await fake.send({type: 'configBackup:saveSources', key: session.key, kdf: session.kdf, revision: session.revision, sources: [source]});
  assert.equal(saved.ok, true, saved.error);
  const legacy = 'https://test-bucket.s3.us-east-1.amazonaws.com/main/pwdmg.json';
  const vault = V.upsert(V.empty(), {url: 'https://remote.example', username: 'remote', password: 'pw'}).vault;
  const key = await C.importKey(fake.session.get('vaultKey')), kdf = fake.store.get('vaultCache').kdf;
  const original = C.serializeEnvelope(await C.encryptText(V.serialize(vault), key, kdf));
  files.set(legacy, {text: original, etag: '"legacy"'});
  const activated = await fake.send({type: 'sync:activateSource', key: session.key, source, revision: saved.revision, rotationConsent: true});
  assert.equal(activated.ok, true, activated.error);
  const synced = await fake.send({type: 'vault:sync'}); assert.equal(synced.ok, true, synced.error);
  assert.equal(fake.store.get('settings').syncSource.syncConsent, true);
  assert.ok([...files.keys()].some(url => /pwdmg-history-\d\.json$/.test(url)));
  assert.equal(files.get(legacy).text, original);
  fake = loadBackground({store: fake.store});
  const unlocked = await fake.send({type: 'vault:unlock', password: 'master-password'}); assert.equal(unlocked.ok, true, unlocked.error);
  const after = await fake.send({type: 'vault:sync'}); assert.equal(after.ok, true, after.error);
  assert.equal((await fake.send({type: 'vault:list'})).vault.entries[0].username, 'remote');
  assert.equal(files.get(legacy).text, original);
});

test('未确认对象历史的主源可读取旧对象但不会写入旧对象或新槽', async t => {
  const files = new Map(), puts = [];
  const oldFetch = global.fetch;
  global.fetch = async (url, options) => {
    if (options.method === 'GET') {
      const item = files.get(url);
      return item ? new Response(item.text, {headers: {etag: item.etag}}) : new Response('', {status: 404});
    }
    if (options.method === 'PUT') { puts.push(url); throw Error('unexpected write without history consent'); }
    throw Error('unexpected method');
  };
  t.after(() => { global.fetch = oldFetch; });
  const fake = loadBackground();
  assert.equal((await fake.send({type: 'vault:enableEncryption', password: 'master-password'})).ok, true);
  const local = await fake.send({type: 'vault:saveEntry', entry: {url: 'https://local.example', username: 'local', password: 'pw'}});
  assert.equal(local.ok, true);
  const session = await fake.send({type: 'configBackup:session'});
  const source = {id: 'object', name: 'objects', type: 's3', sharedSync: true, syncMember: true, syncConsent: false, bucket: 'test-bucket', region: 'us-east-1', accessKeyId: 'access', secretAccessKey: 'secret', prefix: 'main'};
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify([source]), await C.importKey(session.key), session.kdf));
  fake.store.set('settings', {syncSourceId: source.id, syncSource: source, encryptVault: true, syncGroupEnabled: false});
  const key = await C.importKey(fake.session.get('vaultKey')), kdf = fake.store.get('vaultCache').kdf;
  const remoteVault = V.upsert(V.empty(), {url: 'https://remote.example', username: 'remote', password: 'pw'}).vault;
  const legacy = 'https://test-bucket.s3.us-east-1.amazonaws.com/main/pwdmg.json';
  const legacyText = C.serializeEnvelope(await C.encryptText(V.serialize(remoteVault), key, kdf));
  files.set(legacy, {text: legacyText, etag: '"legacy"'});
  const result = await fake.send({type: 'vault:sync'});
  assert.equal(result.ok, false); assert.match(result.error, /历史尚未确认/);
  assert.equal(result.pending, undefined);
  assert.deepEqual(puts, []);
  assert.equal(files.get(legacy).text, legacyText);
  assert.equal(fake.store.get('vaultCache').dirty, true);
});

test('未确认历史的多源对象成员可读并合并，但拒绝写入旧对象', async t => {
  const files = new Map(); let version = 0, puts = [];
  const old = global.fetch;
  global.fetch = async (url, options) => {
    const parsed = new URL(url), current = files.get(parsed.href), headers = options.headers || {};
    if (options.method === 'GET') return current ? new Response(current.text, {headers: {etag: current.etag}}) : new Response('', {status: 404});
    if (options.method === 'PUT') {
      if ((headers['if-none-match'] === '*' && current) || (headers['if-match'] && (!current || headers['if-match'] !== current.etag))) return new Response('', {status: 412});
      const value = {text: options.body, etag: '"' + (++version) + '"'};
      files.set(parsed.href, value); puts.push(parsed.href);
      return new Response('', {status: 200, headers: {etag: value.etag}});
    }
    if (options.method === 'DELETE') {
      if (headers['if-match'] && (!current || headers['if-match'] !== current.etag)) return new Response('', {status: 412});
      files.delete(parsed.href); return new Response(null, {status: 204});
    }
    throw Error('unexpected method');
  };
  t.after(() => { global.fetch = old; });
  const fake = loadBackground();
  assert.equal((await fake.send({type: 'vault:enableEncryption', password: 'master-password'})).ok, true);
  assert.equal((await fake.send({type: 'vault:saveEntry', entry: {url: 'https://local.example', username: 'local', password: 'pw'}})).ok, true);
  const session = await fake.send({type: 'configBackup:session'});
  const sources = [
    {id: 'primary', name: 'primary', type: 's3', sharedSync: true, syncMember: true, syncConsent: true, bucket: 'test-bucket', region: 'us-east-1', accessKeyId: 'access', secretAccessKey: 'secret', prefix: 'primary'},
    {id: 'legacy', name: 'legacy', type: 's3', sharedSync: true, syncMember: true, syncConsent: false, bucket: 'test-bucket', region: 'us-east-1', accessKeyId: 'access', secretAccessKey: 'secret', prefix: 'legacy'},
  ];
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify(sources), await C.importKey(session.key), session.kdf));
  fake.store.set('settings', {syncSourceId: 'primary', syncSource: sources[0], syncGroupEnabled: true, encryptVault: true});
  const key = await C.importKey(fake.session.get('vaultKey')), kdf = fake.store.get('vaultCache').kdf;
  const remoteVault = V.upsert(V.empty(), {url: 'https://remote.example', username: 'remote', password: 'pw'}).vault;
  const legacyUrl = 'https://test-bucket.s3.us-east-1.amazonaws.com/legacy/pwdmg.json';
  const legacyText = C.serializeEnvelope(await C.encryptText(V.serialize(remoteVault), key, kdf));
  files.set(legacyUrl, {text: legacyText, etag: '"legacy"'});
  const result = await fake.send({type: 'vault:sync'});
  assert.equal(result.pending, true);
  assert.ok(puts.some(url => /\/primary\/pwdmg-history-\d\.json$/.test(new URL(url).pathname)));
  assert.ok(!puts.some(url => /\/legacy\/(?:pwdmg\.json|pwdmg-history-\d\.json)$/.test(new URL(url).pathname)));
  assert.equal(files.get(legacyUrl).text, legacyText);
  const usernames = (await fake.send({type: 'vault:list'})).vault.entries.map(entry => entry.username).sort();
  assert.deepEqual(usernames, ['local', 'remote']);
});

test('多源 S3 历史槽验证不同主密码后合并并迁移，不覆盖旧对象', async t => {
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const old = global.fetch, files = new Map(); let version = 0, s3Offline = false;
  global.fetch = async (url, options) => {
    const parsed = new URL(url);
    if (parsed.hostname === 'group-dav.example') return old(dav.baseUrl + parsed.pathname, options);
    if (parsed.hostname !== 'group-s3.example') throw Error('unexpected host');
    if (s3Offline) throw new TypeError('offline');
    const item = files.get(url), h = options.headers || {};
    if (options.method === 'GET') return item ? new Response(item.text, {headers: {etag: item.etag}}) : new Response('', {status: 404});
    if (options.method === 'PUT') {
      if ((h['if-none-match'] === '*' && item) || (h['if-match'] && (!item || item.etag !== h['if-match']))) return new Response('', {status: 412});
      files.set(url, {text: options.body, etag: '"' + (++version) + '"'}); return new Response('', {status: 200});
    }
    if (options.method === 'DELETE') {
      if (h['if-match'] && (!item || item.etag !== h['if-match'])) return new Response('', {status: 412});
      files.delete(url); return new Response(null, {status: 204});
    }
    throw Error('unexpected method');
  };
  t.after(() => { global.fetch = old; });
  let fake = loadBackground();
  assert.equal((await fake.send({type: 'vault:enableEncryption', password: 'master-password'})).ok, true);
  assert.equal((await fake.send({type: 'vault:saveEntry', entry: {url: 'https://local.example', username: 'local', password: 'pw'}})).ok, true);
  const session = await fake.send({type: 'configBackup:session'});
  const sources = [
    {id: 'dav', name: 'dav', type: 'webdav', sharedSync: true, url: 'https://group-dav.example/vault.json'},
    {id: 's3', name: 's3', type: 's3', sharedSync: true, endpoint: 'https://group-s3.example', bucket: 'test-bucket', region: 'us-east-1', prefix: 'group', accessKeyId: 'access', secretAccessKey: 'secret'},
  ];
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify(sources), await C.importKey(session.key), session.kdf));
  fake.store.set('settings', {syncSourceId: 'dav', webdavUrl: sources[0].url, webdavRotationConsent: sources[0].url, encryptVault: true});
  const refreshed = await fake.send({type: 'configBackup:session'});
  const joined = await fake.send({type: 'sync:setMember', id: 's3', enabled: true, consent: true, key: session.key, revision: refreshed.revision});
  assert.equal(joined.ok, true, joined.error);
  const foreignKdf = C.createKdf(10000), foreignKey = await C.deriveKey('foreign-password', foreignKdf);
  const remoteVault = V.upsert(V.empty(), {url: 'https://remote.example', username: 'remote', password: 'pw'}).vault;
  const legacyText = C.serializeEnvelope(await C.encryptText(V.serialize(remoteVault), foreignKey, foreignKdf));
  const legacy = 'https://group-s3.example/test-bucket/group/pwdmg.json'; files.set(legacy, {text: legacyText, etag: '"legacy"'});
  const first = await fake.send({type: 'vault:sync'}); assert.equal(first.pending, true);
  assert.equal(files.get(legacy).text, legacyText);
  const current = await fake.send({type: 'configBackup:session'});
  const authorized = await fake.send({type: 'sync:authorizeMember', id: 's3', password: 'foreign-password', key: session.key, revision: current.revision});
  assert.equal(authorized.ok, true, authorized.error);
  const done = await fake.send({type: 'vault:sync'}); assert.equal(done.ok, true, done.error); assert.equal(done.pending, false);
  const key = await C.importKey(fake.session.get('vaultKey'));
  const remote = await M.create({...sources[1], mainSync: true}, P, C, V).read(key);
  assert.deepEqual(remote.vault.entries.map(entry => entry.username).sort(), ['local', 'remote']);
  assert.equal(files.get(legacy).text, legacyText);
  const changed = await fake.send({type: 'vault:changeMasterPassword', oldPassword: 'master-password', newPassword: 'new-master-password'});
  assert.equal(changed.ok, true, changed.error);
  const newKey = await C.importKey(fake.session.get('vaultKey'));
  const objectClient = M.create({...sources[1], mainSync: true}, P, C, V);
  assert.deepEqual((await objectClient.read(newKey)).vault.entries.map(entry => entry.username).sort(), ['local', 'remote']);
  const disabled = await fake.send({type: 'vault:disableEncryption'});
  assert.equal(disabled.ok, true, disabled.error);
  const plain = await objectClient.read(null);
  assert.equal(plain.encrypted, false);
  assert.deepEqual(plain.vault.entries.map(entry => entry.username).sort(), ['local', 'remote']);
  assert.equal(files.get(legacy).text, legacyText);
  const enabled = await fake.send({type: 'vault:enableEncryption', password: 'third-master-password'});
  assert.equal(enabled.ok, true, enabled.error); assert.equal(enabled.pending, false);
  const finalKey = await C.importKey(fake.session.get('vaultKey'));
  const final = await objectClient.read(finalKey);
  assert.equal(final.encrypted, true);
  assert.deepEqual(final.vault.entries.map(entry => entry.username).sort(), ['local', 'remote']);
  assert.equal(files.get(legacy).text, legacyText);
  s3Offline = true;
  const localChange = await fake.send({type: 'vault:saveEntry', entry: {url: 'https://offline.example', username: 'offline', password: 'pw'}});
  assert.equal(localChange.ok, true, localChange.error);
  const pending = await fake.send({type: 'vault:sync'}); assert.equal(pending.ok, true, pending.error); assert.equal(pending.pending, true);
  fake = loadBackground({store: fake.store});
  const unlocked = await fake.send({type: 'vault:unlock', password: 'third-master-password'}); assert.equal(unlocked.ok, true, unlocked.error);
  await fake.send({type: 'vault:sync'});
  s3Offline = false;
  const recovered = await fake.send({type: 'vault:sync'}); assert.equal(recovered.ok, true, recovered.error); assert.equal(recovered.pending, false);
  const recoveredKey = await C.importKey(fake.session.get('vaultKey'));
  assert.deepEqual((await objectClient.read(recoveredKey)).vault.entries.map(entry => entry.username).sort(), ['local', 'offline', 'remote']);
  assert.equal(files.get(legacy).text, legacyText);
});

test('已有 S3 主源在同步组启用历史后，移出其他成员不会退回旧对象', async t => {
  const old = global.fetch; global.fetch = async () => { throw new TypeError('offline'); }; t.after(() => { global.fetch = old; });
  const fake = loadBackground();
  assert.equal((await fake.send({type: 'vault:enableEncryption', password: 'master-password'})).ok, true);
  const session = await fake.send({type: 'configBackup:session'});
  const primary = {id: 'primary', name: 'objects', type: 's3', sharedSync: true, syncMember: true, bucket: 'test-bucket', region: 'us-east-1', accessKeyId: 'access', secretAccessKey: 'secret'};
  const secondary = {id: 'dav', name: 'dav', type: 'webdav', sharedSync: true, syncMember: true, syncConsent: true, url: 'https://offline.example/vault.json'};
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify([primary, secondary]), await C.importKey(session.key), session.kdf));
  fake.store.set('settings', {syncSourceId: 'primary', syncSource: primary, syncGroupEnabled: true, encryptVault: true});
  const current = await fake.send({type: 'configBackup:session'});
  const migrated = await fake.send({type: 'sync:setMember', id: 'primary', enabled: true, consent: true, key: session.key, revision: current.revision});
  assert.equal(migrated.ok, true, migrated.error);
  assert.equal(fake.store.get('settings').syncSource.syncConsent, true);
  const removed = await fake.send({type: 'sync:setMember', id: 'dav', enabled: false, key: session.key, revision: migrated.revision});
  assert.equal(removed.ok, true, removed.error);
  assert.equal(fake.store.get('settings').syncGroupEnabled, false);
  assert.equal(fake.store.get('settings').syncSource.syncConsent, true);
});

test('旧版来源编辑器遗漏历史许可时不退回旧对象，地址变更时撤销许可', async t => {
  const old = global.fetch; global.fetch = async () => { throw new TypeError('offline'); }; t.after(() => { global.fetch = old; });
  const fake = loadBackground();
  assert.equal((await fake.send({type: 'vault:enableEncryption', password: 'master-password'})).ok, true);
  const session = await fake.send({type: 'configBackup:session'});
  const source = {id: 'primary', name: 'objects', type: 's3', sharedSync: true, syncConsent: true, syncReadKey: 'validated-key', bucket: 'test-bucket', region: 'us-east-1', accessKeyId: 'access', secretAccessKey: 'secret'};
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify([source]), await C.importKey(session.key), session.kdf));
  fake.store.set('settings', {syncSourceId: 'primary', syncSource: source, encryptVault: true});
  const current = await fake.send({type: 'configBackup:session'});
  const oldEditor = {...source}; delete oldEditor.syncConsent; delete oldEditor.syncReadKey; oldEditor.name = 'renamed';
  const saved = await fake.send({type: 'configBackup:saveSources', key: session.key, kdf: session.kdf, revision: current.revision, sources: [oldEditor]});
  assert.equal(saved.ok, true, saved.error);
  assert.equal(saved.sources[0].syncConsent, true); assert.equal(saved.sources[0].syncReadKey, 'validated-key');
  assert.equal(fake.store.get('settings').syncSource.syncConsent, true);
  const changed = {...saved.sources[0], prefix: 'new-location'};
  const moved = await fake.send({type: 'configBackup:saveSources', key: session.key, kdf: session.kdf, revision: saved.revision, sources: [changed]});
  assert.equal(moved.ok, true, moved.error);
  assert.equal(moved.sources[0].syncConsent, false); assert.equal(moved.sources[0].syncReadKey, undefined);
  assert.equal(fake.store.get('settings').syncSource.syncConsent, false);
});
