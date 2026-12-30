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
function configLockTestPayload(sequence) { return JSON.stringify({ format: 'config-lock-test', sequence }); }
async function verifyConfigLockTestPayload(text) {
  const value = JSON.parse(text);
  if (value.format !== 'config-lock-test' || !Number.isSafeInteger(value.sequence)) throw new Error('invalid test backup');
  return { sequence: value.sequence };
}
async function makeConfigLockTestPayload(sequence) { return configLockTestPayload(sequence); }
function manualIntervals() {
  const originalSetInterval = global.setInterval, originalClearInterval = global.clearInterval, timers = [];
  global.setInterval = (callback, delay) => { const timer = { callback, delay, cleared: false }; timers.push(timer); return timer; };
  global.clearInterval = timer => { if (timer) timer.cleared = true; };
  return { timers, restore() { global.setInterval = originalSetInterval; global.clearInterval = originalClearInterval; } };
}
function fastLockMonitorTimers() {
  const originalSetTimeout = global.setTimeout;
  global.setTimeout = (callback, delay, ...args) => originalSetTimeout(callback, delay === 10_000 ? 0 : delay, ...args);
  return () => { global.setTimeout = originalSetTimeout; };
}
function advancingLockMonitorTimers() {
  const originalSetTimeout = global.setTimeout, originalNow = Date.now;
  let clock = originalNow();
  Date.now = () => clock;
  global.setTimeout = (callback, delay, ...args) => {
    if (delay === 10_000) clock += delay;
    return originalSetTimeout(callback, 0, ...args);
  };
  return { now: () => clock, restore() { global.setTimeout = originalSetTimeout; Date.now = originalNow; } };
}

test('连接配置格式仅保存来源、同步连接与自动备份选项，不含密码库条目或派生同步密钥', () => {
  const config = ConfigBackup.create({
    sources: [configSource({ syncReadKey: 'vault-derived-key', syncConsent: true, remoteRef: undefined })],
    sync: {
      syncSourceId: 'dav-config', syncSourceName: 'Main', syncGroupEnabled: false, syncSource: null,
      webdavUrl: 'https://dav.example/dir/vault.json', webdavRotationConsent: 'https://dav.example/dir/vault.json',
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
  assert.equal(config.connections.sources[0].syncConsent, undefined);
  assert.equal(config.connections.sync.webdavRotationConsent, undefined);
  assert.equal(config.connections.sync.password, 'sync-secret');
  assert.equal(config.automation.automaticBackupEnabled, true);
  assert.doesNotMatch(text, /vault-entry-secret-must-not-be-exported|"entries"|"tombstones"|vault-derived-key/);
  assert.deepEqual(ConfigBackup.parseStrict(text), config);
  assert.equal(ConfigBackup.withSequence(config, 8).sequence, 8);
});

test('读取旧连接来源时清除 WebDAV 多槽确认标记', async () => {
  const fake = loadBackground();
  const session = await openConfigSession(fake);
  const legacySource = configSource({ syncConsent: true });
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify([legacySource]), await C.importKey(session.key), session.kdf));
  const loaded = await fake.send({ type: 'configBackup:session' });
  assert.equal(loaded.ok, true, loaded.error);
  assert.equal(loaded.sources[0].syncConsent, undefined);
  const saved = JSON.parse(await C.decryptText(fake.store.get('encryptedBackupSources'), await C.importKey(session.key)));
  assert.equal(saved[0].syncConsent, undefined);
});

test('配置备份仅对 S3/R2 保留独立的同步历史许可', () => {
  const config = ConfigBackup.create({
    sources: [
      configSource({ syncConsent: true }),
      { id: 'objects', name: 'Objects', type: 's3', enabled: true, sharedSync: true, syncConsent: true,
        bucket: 'test-bucket', region: 'us-east-1', accessKeyId: 'access', secretAccessKey: 'secret' },
    ],
    sync: { syncSourceId: 'objects', syncSourceName: 'Objects', syncGroupEnabled: false,
      syncSource: { type: 's3', sharedSync: true, syncConsent: true, bucket: 'test-bucket', region: 'us-east-1', accessKeyId: 'access', secretAccessKey: 'secret' } },
  });
  assert.equal(config.connections.sources[0].syncConsent, undefined, 'WebDAV 不保存旧设备确认标记');
  assert.equal(config.connections.sources[1].syncConsent, true, 'S3/R2 保留其独立历史许可');
  assert.equal(config.connections.sync.syncSource.syncConsent, true);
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
  assert.deepEqual(syncPaths.slots, Array.from({ length: 12 }, (_, index) => index + 1)
    .map(n => `https://dav.example/dir/vault-sync-history-${n}.json`));
  assert.notEqual(configPaths.lock, syncPaths.lock);
  assert.throws(() => P.configUrl('http://192.168.1.2/vault.json'), /HTTPS/);
  assert.equal(P.configUrl('http://127.0.0.1:8080/vault.json'), 'http://127.0.0.1:8080/vault-config.json');
});

test('WebDAV配置备份锁每 10 秒更新心跳，但不延长首次心跳后的固定期限', async t => {
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const source = configSource({ url: dav.baseUrl + '/vault.json' });
  const paths = P.rotationUrls(source), lockPath = new URL(paths.lock).pathname;
  const originalFetch = global.fetch, originalNow = Date.now, intervals = manualIntervals();
  let clock = Date.now(), triggered = false;
  Date.now = () => clock;
  const lockPuts = [];
  global.fetch = async (input, options) => {
    const url = new URL(String(input));
    if (url.pathname === lockPath && options.method === 'PUT') {
      lockPuts.push({ body: JSON.parse(options.body), headers: { ...options.headers } });
    }
    const response = await originalFetch(input, options);
    if (!triggered && options.method === 'GET' && url.pathname === new URL(paths.slots[0]).pathname) {
      triggered = true;
      const timer = intervals.timers[0];
      assert.ok(timer, '获取配置备份锁后启动心跳计时器');
      assert.equal(timer.delay, 10_000);
      clock += 10_000;
      await timer.callback();
    }
    return response;
  };
  try {
    await P.writeRotated(source, verifyConfigLockTestPayload, makeConfigLockTestPayload, {});
    const initial = lockPuts.find(call => call.headers['If-None-Match'] === '*').body;
    const renewal = lockPuts.find(call => call.body.heartbeatAt > initial.heartbeatAt);
    assert.ok(renewal, '执行 10 秒心跳');
    assert.equal(initial.expiresAt, initial.heartbeatAt + 5 * 60 * 1000);
    assert.equal(renewal.body.heartbeatAt, initial.heartbeatAt + 10_000);
    assert.equal(renewal.body.expiresAt, initial.expiresAt, '心跳不延长 expiresAt');
    assert.ok(renewal.headers['If-Match']);
    assert.equal(intervals.timers[0].cleared, true);
  } finally {
    intervals.restore(); global.fetch = originalFetch; Date.now = originalNow;
  }
});

test('WebDAV配置备份新设备在心跳变化后重置计数，并于后续 5 次未变化时强制回收', async t => {
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const restoreFast = fastLockMonitorTimers();
  const source = configSource({ url: dav.baseUrl + '/vault.json' });
  const paths = P.rotationUrls(source), lockPath = new URL(paths.lock).pathname;
  const now = Date.now(); let lockGets = 0;
  dav.seed(lockPath, JSON.stringify({format: 'future-config-lock-v2', token: 'reset-counter', createdAt: now, heartbeatAt: now, expiresAt: now + 5 * 60 * 1000}));
  const originalFetch = global.fetch;
  global.fetch = async (input, options) => {
    const url = new URL(String(input));
    if (url.pathname === lockPath && options.method === 'GET') {
      const current = dav.files.get(lockPath);
      if (current && JSON.parse(current.content).token === 'reset-counter') {
        lockGets++;
        if (lockGets === 4) {
          const lease = JSON.parse(current.content);
          dav.seed(lockPath, JSON.stringify({ ...lease, heartbeatAt: lease.heartbeatAt + 10_000 }));
        }
      }
    }
    return originalFetch(input, options);
  };
  try {
    await P.writeRotated(source, verifyConfigLockTestPayload, makeConfigLockTestPayload, {});
    const deleteIndex = dav.calls.findIndex(call => call.method === 'DELETE' && call.path === lockPath);
    assert.notEqual(deleteIndex, -1);
    const checksBeforeDelete = dav.calls.slice(0, deleteIndex).filter(call => call.method === 'GET' && call.path === lockPath).length;
    assert.equal(checksBeforeDelete, 9, '心跳变化将前两次未变化观察清零，之后再累计 5 次');
    assert.equal(dav.calls[deleteIndex].ifMatch, null, '强制回收不使用 ETag 或锁版本');
    assert.equal(dav.files.has(lockPath), false, '新设备接管后清除自己的锁');
  } finally { restoreFast(); global.fetch = originalFetch; }
});

test('WebDAV配置备份新设备在心跳持续变化时仍于首次心跳后 5 分钟回收锁', async t => {
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const timers = advancingLockMonitorTimers();
  const source = configSource({ url: dav.baseUrl + '/vault.json' });
  const paths = P.rotationUrls(source), lockPath = new URL(paths.lock).pathname;
  const firstHeartbeat = Date.now(), expiresAt = firstHeartbeat + 5 * 60 * 1000;
  let lockGets = 0, clockAtForcedDelete = null; const observedExpiries = [];
  dav.seed(lockPath, JSON.stringify({format: 'future-config-lock-v2', token: 'moving-heartbeat', createdAt: firstHeartbeat, heartbeatAt: firstHeartbeat, expiresAt}));
  const originalFetch = global.fetch;
  global.fetch = async (input, options) => {
    const url = new URL(String(input));
    if (url.pathname === lockPath && options.method === 'DELETE') {
      const current = dav.files.get(lockPath);
      if (current && JSON.parse(current.content).token === 'moving-heartbeat') clockAtForcedDelete = timers.now();
    }
    if (url.pathname === lockPath && options.method === 'GET') {
      const current = dav.files.get(lockPath);
      if (current && JSON.parse(current.content).token === 'moving-heartbeat') {
        const lease = JSON.parse(current.content);
        lockGets++;
        observedExpiries.push(lease.expiresAt);
        dav.seed(lockPath, JSON.stringify({ ...lease, heartbeatAt: lease.heartbeatAt + 10_000 }));
      }
    }
    return originalFetch(input, options);
  };
  try {
    await P.writeRotated(source, verifyConfigLockTestPayload, makeConfigLockTestPayload, {});
    assert.equal(clockAtForcedDelete, expiresAt, '恰在首次心跳固定截止时间执行强制删除');
    assert.ok(timers.now() >= expiresAt);
    assert.ok(lockGets >= 30, '心跳持续更新至五分钟截止时间');
    assert.deepEqual([...new Set(observedExpiries)], [expiresAt], '监控期间 expiresAt 始终固定');
    const deleteIndex = dav.calls.findIndex(call => call.method === 'DELETE' && call.path === lockPath);
    assert.notEqual(deleteIndex, -1);
    const checksBeforeDelete = dav.calls.slice(0, deleteIndex).filter(call => call.method === 'GET' && call.path === lockPath).length;
    assert.equal(checksBeforeDelete, 31, '固定期限在 30 个 10 秒间隔后到达');
    assert.equal(dav.calls[deleteIndex].ifMatch, null, '到期回收不依赖 ETag');
  } finally { timers.restore(); global.fetch = originalFetch; }
});

test('WebDAV配置备份重复提交会轮换旧槽、保留最近三版并正常释放锁', async t => {
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const source = configSource({ url: dav.baseUrl + '/vault.json' });
  const paths = P.rotationUrls(source), lockPath = new URL(paths.lock).pathname;
  for (let sequence = 1; sequence <= 4; sequence++) {
    const result = await P.writeRotated(source, verifyConfigLockTestPayload, makeConfigLockTestPayload, {});
    assert.equal(result.warning, '');
    assert.equal(dav.files.has(lockPath), false, `第 ${sequence} 次备份完成后释放同步锁`);
    const versions = paths.slots.map(url => dav.files.get(new URL(url).pathname)).filter(Boolean)
      .map(file => JSON.parse(file.content).sequence).sort((a, b) => b - a);
    assert.deepEqual(versions, Array.from({ length: Math.min(sequence, 3) }, (_, index) => sequence - index));
  }
  assert.equal(paths.slots.map(url => dav.files.get(new URL(url).pathname)).filter(Boolean).length, 3);
});

test('正常备份的锁删除失败后，新设备无条件回收并完成下一次覆盖', async t => {
  const { startWebDavServer } = require('./helpers/webdav-server');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const source = configSource({ url: dav.baseUrl + '/vault.json' });
  const paths = P.rotationUrls(source), lockPath = new URL(paths.lock).pathname;
  const originalFetch = global.fetch, lockDeletes = [];
  let failFirstRelease = true;
  global.fetch = async (input, options) => {
    const url = new URL(String(input));
    if (url.pathname === lockPath && options.method === 'DELETE') {
      lockDeletes.push({ headers: { ...(options.headers || {}) }, body: dav.files.get(lockPath)?.content || '' });
      if (failFirstRelease) { failFirstRelease = false; return new Response('', { status: 500 }); }
    }
    return originalFetch(input, options);
  };
  try {
    const first = await P.writeRotated(source, verifyConfigLockTestPayload, makeConfigLockTestPayload, {});
    assert.match(first.warning, /锁未能自动清除/);
    assert.ok(dav.files.has(lockPath), '模拟远端拒绝正常释放后锁仍留在服务器');
    const abandoned = JSON.parse(dav.files.get(lockPath).content);
    assert.equal(abandoned.format, 'pwdmg-lock-v1');
    assert.equal(abandoned.expiresAt, abandoned.heartbeatAt + 5 * 60 * 1000);
    assert.ok(lockDeletes[0].headers['If-Match'], '正常释放仍按拥有者 ETag 删除');

    const startCall = dav.calls.length, restoreFast = fastLockMonitorTimers();
    try {
      const second = await P.writeRotated(source, verifyConfigLockTestPayload, makeConfigLockTestPayload, {});
      assert.equal(second.warning, '');
    } finally { restoreFast(); }
    const forcedDelete = lockDeletes.find(call => !call.headers['If-Match']);
    assert.ok(forcedDelete, '恢复删除不附带 If-Match');
    assert.equal(JSON.parse(forcedDelete.body).token, abandoned.token, '被回收的是遗留的旧锁');
    const deleteIndex = dav.calls.findIndex((call, index) => index >= startCall && call.method === 'DELETE' && call.path === lockPath);
    assert.notEqual(deleteIndex, -1);
    const checksBeforeDelete = dav.calls.slice(startCall, deleteIndex).filter(call => call.method === 'GET' && call.path === lockPath).length;
    assert.equal(checksBeforeDelete, 6, '新设备先读取一次，再连续观察 5 次');
    assert.equal(dav.files.has(lockPath), false, '下一次备份也正常释放新锁');
    const versions = paths.slots.map(url => dav.files.get(new URL(url).pathname)).filter(Boolean)
      .map(file => JSON.parse(file.content).sequence).sort((a, b) => b - a);
    assert.deepEqual(versions, [2, 1], '回收陈旧锁后新备份成功覆盖到下一个历史槽');
  } finally { global.fetch = originalFetch; }
});

test('配置备份连接检查区分文件存在与尚未创建，并检查配置备份路径', async () => {
  const originalFetch = global.fetch, requests = [];
  let responseStatus = 404;
  global.fetch = async (url, options) => {
    requests.push({ url: String(url), method: options.method });
    return new Response('', { status: responseStatus });
  };
  try {
    const source = configSource();
    const missing = await P.transfer(source, 'test');
    assert.equal(missing.exists, false, 'HTTP 404 表示端点可访问，但配置备份文件尚不存在');
    responseStatus = 200;
    const existing = await P.transfer(source, 'test');
    assert.equal(existing.exists, true, 'HTTP 200 表示配置备份文件存在');
    assert.equal(requests.length, 2);
    assert.ok(requests.every(request => request.method === 'HEAD'));
    assert.ok(requests.every(request => request.url.endsWith('/dir/vault-config.json')),
      '配置备份检查不得误认为检查密码库同步文件');
  } finally { global.fetch = originalFetch; }
});

test('配置位置检查把 WebDAV 认证、HEAD 不支持和对象存储权限与密码库密码错误区分', async () => {
  const originalFetch = global.fetch;
  let responseStatus = 401;
  global.fetch = async () => new Response('', { status: responseStatus });
  try {
    const davSource = configSource();
    await assert.rejects(P.transfer(davSource, 'test'), /WebDAV 用户名或应用专用密码未通过认证.*不是密码库主密码错误/);
    responseStatus = 405;
    await assert.rejects(P.transfer(davSource, 'test'), /服务器不支持 HEAD 文件检查.*无法判断配置备份文件是否存在/);

    responseStatus = 403;
    const objectSource = {
      id: 's3-auth', ...configSource({ type: 's3', name: 'Objects', url: undefined, bucket: 'test-bucket', region: 'us-east-1', accessKeyId: 'access', secretAccessKey: 'secret' }),
    };
    await assert.rejects(P.transfer(objectSource, 'test'), /S3\/R2 检查对象失败（HTTP 403）.*存储服务拒绝访问.*不是密码库主密码校验结果/);
  } finally { global.fetch = originalFetch; }
});

test('S3/R2 配置备份与同步分别使用 pwdmg-config.json 和 pwdmg.json', async () => {
  const oldFetch = global.fetch, requests = [];
  global.fetch = async (url, options) => {
    requests.push({ url: String(url), options });
    return options.method === 'GET' ? new Response('', { status: 404 }) : new Response('', { status: 200 });
  };
  try {
    const source = { id: 's3', ...configSource({ type: 's3', name: 'Objects', url: undefined, bucket: 'test-bucket', region: 'us-east-1', accessKeyId: 'access', secretAccessKey: 'secret', prefix: 'backup/path' }) };
    const configCheck = await P.transfer(source, 'test');
    assert.equal(configCheck.exists, true, 'S3 连接检查应报告配置备份对象存在');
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
