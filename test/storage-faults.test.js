'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { loadBackground } = require('./helpers/background-harness');
const { startWebDavServer } = require('./helpers/webdav-server');
const C = require('../src/shared/crypto');
const V = require('../src/shared/vault');
const P = require('../src/shared/backup-providers');
const M = require('../src/shared/main-sync');

const MASTER = 'master-password';
const NEXT_MASTER = 'next-master-password';

function hasKeyArg(arg, key) {
  const keys = typeof arg === 'string' ? [arg] : Array.isArray(arg) ? arg : Object.keys(arg || {});
  return keys.includes(key);
}

function faultStorage(fake, { area = 'local', method, matches, after = false, repeat = false, message = 'injected storage fault' }) {
  const target = fake.api.storage[area];
  const original = target[method];
  let hits = 0;
  target[method] = async arg => {
    if (matches(arg) && (repeat || hits === 0)) {
      hits++;
      if (after) { const result = await original(arg); throw new Error(message); }
      throw new Error(message);
    }
    return original(arg);
  };
  return {
    get hits() { return hits; },
    restore() { target[method] = original; },
  };
}

function faultCommittedWriteWithUnreadableVerification(fake, { area = 'local', method = 'set', matches, verifyMatches, message = 'response lost after commit' }) {
  const target = fake.api.storage[area];
  const originalWrite = target[method], originalGet = target.get;
  let committed = false;
  target[method] = async arg => {
    if (!committed && matches(arg)) {
      await originalWrite(arg);
      committed = true;
      throw new Error(message);
    }
    return originalWrite(arg);
  };
  target.get = async arg => {
    if (committed && verifyMatches(arg)) throw new Error('verification read unavailable');
    return originalGet(arg);
  };
  return {
    get committed() { return committed; },
    restore() { target[method] = originalWrite; target.get = originalGet; },
  };
}

async function makeEncryptedLockedVault() {
  const fake = loadBackground();
  const saved = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com/login', username: 'alice', password: 'saved-password' } });
  assert.equal(saved.ok, true, saved.error);
  const encrypted = await fake.send({ type: 'vault:enableEncryption', password: MASTER });
  assert.equal(encrypted.ok, true, encrypted.error);
  const locked = await fake.send({ type: 'vault:lock' });
  assert.equal(locked.ok, true, locked.error);
  return fake;
}

async function makeEncryptedUnlockedVault() {
  const fake = loadBackground();
  const saved = await fake.send({ type: 'vault:saveEntry', entry: { url: 'https://example.com/login', username: 'alice', password: 'saved-password' } });
  assert.equal(saved.ok, true, saved.error);
  const encrypted = await fake.send({ type: 'vault:enableEncryption', password: MASTER });
  assert.equal(encrypted.ok, true, encrypted.error);
  return fake;
}

function restartWorker(fake) {
  return loadBackground({ store: fake.store, session: fake.session, alarms: fake.alarms });
}

async function assertVaultHas(fake, usernames) {
  const list = await fake.send({ type: 'vault:list' });
  assert.equal(list.ok, true, list.error);
  assert.equal(list.locked, false);
  assert.deepEqual(list.vault.entries.map(entry => entry.username).sort(), usernames.slice().sort());
}

async function assertLocked(fake) {
  const list = await fake.send({ type: 'vault:list' });
  assert.equal(list.ok, true, list.error);
  assert.equal(list.locked, true);
  assert.equal(list.vault.entries.length, 0);
}

test('unlock: local/session read failures are conservative and an explicit retry recovers', async () => {
  // A cache read fault is raised while the worker hydrates. Settings/history
  // reads are raised from inside unlock after the cache has been loaded.
  for (const scenario of [
    { name: 'local.get(vaultCache)', area: 'local', method: 'get', key: 'vaultCache', early: true, failFirst: true },
    { name: 'local.get(settings)', area: 'local', method: 'get', key: 'settings', early: false, failFirst: true },
    { name: 'session.get(vaultKey)', area: 'session', method: 'get', key: 'vaultKey', early: true, failFirst: false },
    { name: 'local.get(rememberedKey)', area: 'local', method: 'get', key: 'rememberedKey', early: true, failFirst: false },
    { name: 'local.get(vaultHistory)', area: 'local', method: 'get', key: 'vaultHistory', early: false, failFirst: true, addHistory: true },
  ]) {
    const seeded = await makeEncryptedLockedVault();
    if (scenario.addHistory) {
      seeded.store.set('vaultHistory', [{ id: 'legacy-plain', at: '2026-01-01T00:00:00.000Z', kind: 'legacy', bytes: 20, text: V.serialize(V.empty()) }]);
    }
    const fake = restartWorker(seeded);
    if (!scenario.early) {
      await fake.send({ type: 'vault:list' });
      if (scenario.addHistory) fake.store.set('vaultHistory', [{ id: 'legacy-plain', at: '2026-01-01T00:00:00.000Z', kind: 'legacy', bytes: 20, text: V.serialize(V.empty()) }]);
    }
    const fault = faultStorage(fake, {
      area: scenario.area, method: scenario.method,
      matches: arg => hasKeyArg(arg, scenario.key),
      message: scenario.name + ' failed',
    });
    try {
      const result = await fake.send({ type: 'vault:unlock', password: MASTER });
      if (scenario.failFirst) {
        assert.equal(result.ok, false, scenario.name + ' must not claim success');
        assert.equal(fault.hits, 1, scenario.name + ' fault must hit the intended operation');
        await assertLocked(fake);
        fault.restore();
        const retry = await fake.send({ type: 'vault:unlock', password: MASTER });
        assert.equal(retry.ok, true, retry.error);
      } else {
        // Session/remembered-key lookup errors do not replace the explicitly
        // supplied password; the data remains unlockable through that input.
        assert.equal(result.ok, true, scenario.name + ': ' + result.error);
        assert.equal(fault.hits, 1, scenario.name + ' fault must hit hydration');
      }
      await assertVaultHas(fake, ['alice']);
      if (scenario.addHistory) assert.ok(C.parseEnvelope(fake.store.get('vaultHistory')[0].text), 'plaintext history migrates on a later successful unlock');
    } finally { fault.restore(); }
  }
});

test('unlock: failure/lost response at every critical write either stays locked or confirms exact commit', async () => {
  const scenarios = [
    { name: 'session.set before commit', area: 'session', method: 'set', match: arg => hasKeyArg(arg, 'vaultKey'), after: false, success: false },
    { name: 'session.set response lost after commit', area: 'session', method: 'set', match: arg => hasKeyArg(arg, 'vaultKey'), after: true, success: true },
    { name: 'local.set vaultCache before commit', area: 'local', method: 'set', match: arg => hasKeyArg(arg, 'vaultCache'), after: false, success: false },
    { name: 'local.set vaultCache response lost', area: 'local', method: 'set', match: arg => hasKeyArg(arg, 'vaultCache'), after: true, success: true },
    { name: 'local.remove rememberedKey before commit', area: 'local', method: 'remove', match: arg => hasKeyArg(arg, 'rememberedKey'), after: false, success: false, remembered: true },
    { name: 'local.remove rememberedKey response lost', area: 'local', method: 'remove', match: arg => hasKeyArg(arg, 'rememberedKey'), after: true, success: true, remembered: true },
    { name: 'local.set rememberedKey before commit', area: 'local', method: 'set', match: arg => hasKeyArg(arg, 'rememberedKey'), after: false, success: false, rememberDevice: true },
    { name: 'local.set rememberedKey response lost', area: 'local', method: 'set', match: arg => hasKeyArg(arg, 'rememberedKey'), after: true, success: true, rememberDevice: true },
  ];
  for (const scenario of scenarios) {
    const seeded = await makeEncryptedLockedVault();
    if (scenario.remembered) seeded.store.set('settings', { sharedMode: true });
    if (scenario.rememberDevice) seeded.store.set('settings', { rememberDevice: true, rememberDeviceDays: 7 });
    const fake = restartWorker(seeded);
    await fake.send({ type: 'vault:list' });
    if (scenario.remembered) {
      await new Promise(resolve => setTimeout(resolve, 20));
      fake.store.set('rememberedKey', { key: 'stale-key', expired: false, expiresAt: null, savedAt: '2026-01-01T00:00:00.000Z', days: 0 });
    }
    const fault = faultStorage(fake, {
      area: scenario.area, method: scenario.method, matches: scenario.match,
      after: scenario.after, message: scenario.name,
    });
    try {
      const result = await fake.send({ type: 'vault:unlock', password: MASTER });
      assert.equal(result.ok, scenario.success, scenario.name + ': ' + result.error);
      assert.equal(fault.hits, 1, scenario.name + ' must target one write boundary');
      if (scenario.success) {
        await assertVaultHas(fake, ['alice']);
      } else {
        await assertLocked(fake);
        fault.restore();
        const retry = await fake.send({ type: 'vault:unlock', password: MASTER });
        assert.equal(retry.ok, true, retry.error);
        await assertVaultHas(fake, ['alice']);
      }
    } finally { fault.restore(); }
  }
});

test('unlock: cache commit followed by an uncertain read stays locked and restart reconciles the durable record', async () => {
  const seeded = await makeEncryptedLockedVault();
  const fake = restartWorker(seeded);
  await fake.send({ type: 'vault:list' });
  const fault = faultCommittedWriteWithUnreadableVerification(fake, {
    matches: items => hasKeyArg(items, 'vaultCache'),
    verifyMatches: keys => hasKeyArg(keys, 'vaultCache'),
  });
  try {
    const result = await fake.send({ type: 'vault:unlock', password: MASTER });
    assert.equal(result.ok, false);
    assert.match(result.error, /核实|未确认|read unavailable|回读/i);
    assert.equal(fault.committed, true);
    fault.restore();
    await assertLocked(fake);
  } finally { fault.restore(); }
  const restarted = restartWorker(fake);
  await assertLocked(restarted);
  const unlock = await restarted.send({ type: 'vault:unlock', password: MASTER });
  assert.equal(unlock.ok, true, unlock.error);
  await assertVaultHas(restarted, ['alice']);
});

test('本地改密: storage.session 与 vaultCache 提交失败会回滚旧密钥，响应丢失后精确回读认定成功', async () => {
  for (const scenario of [
    { name: 'session.set before commit', area: 'session', method: 'set', match: arg => hasKeyArg(arg, 'vaultKey'), after: false, success: false },
    { name: 'vaultCache.set before commit', area: 'local', method: 'set', match: arg => hasKeyArg(arg, 'vaultCache'), after: false, success: false },
    { name: 'vaultCache.set response lost', area: 'local', method: 'set', match: arg => hasKeyArg(arg, 'vaultCache'), after: true, success: true },
    { name: 'session.set response lost', area: 'session', method: 'set', match: arg => hasKeyArg(arg, 'vaultKey'), after: true, success: true },
  ]) {
    const fake = await makeEncryptedUnlockedVault();
    const fault = faultStorage(fake, {
      area: scenario.area, method: scenario.method, matches: scenario.match,
      after: scenario.after, message: scenario.name,
    });
    try {
      const changed = await fake.send({ type: 'vault:changeMasterPassword', oldPassword: MASTER, newPassword: NEXT_MASTER });
      assert.equal(changed.ok, scenario.success, scenario.name + ': ' + changed.error);
      assert.equal(fault.hits, 1, scenario.name);
      if (scenario.success) {
        await fake.send({ type: 'vault:lock' });
        const restarted = restartWorker(fake);
        assert.equal((await restarted.send({ type: 'vault:unlock', password: NEXT_MASTER })).ok, true, scenario.name + ' new credential must survive restart');
        await assertVaultHas(restarted, ['alice']);
      } else {
        await assertVaultHas(fake, ['alice']);
        await fake.send({ type: 'vault:lock' });
        const restarted = restartWorker(fake);
        assert.equal((await restarted.send({ type: 'vault:unlock', password: MASTER })).ok, true, scenario.name + ' old credential must remain authoritative');
        await assertVaultHas(restarted, ['alice']);
        const rejected = await restarted.send({ type: 'vault:unlock', password: NEXT_MASTER });
        assert.equal(rejected.ok, false, scenario.name + ' rejected migration cannot activate the new password');
      }
    } finally { fault.restore(); }
  }
});

async function makeLegacyBackupMigrationFixture() {
  const fake = await makeEncryptedUnlockedVault();
  const legacyKdf = C.createKdf(10000);
  const legacyKey = await C.deriveKey('legacy-backup-password', legacyKdf);
  const raw = await C.exportKey(legacyKey);
  const sources = [{ id: 'legacy', name: 'legacy source', type: 'webdav', url: 'https://dav.example/backup.json', enabled: true }];
  const config = await C.encryptText(JSON.stringify(sources), legacyKey, legacyKdf);
  fake.store.set('encryptedBackupSources', config);
  fake.store.set('backupAutoKey', raw);
  fake.store.delete('backupMasterWrap');
  fake.store.delete('backupMasterPending');
  fake.store.delete('backupMasterMigration');
  return { fake, config, sources };
}

test('备份密钥迁移: 日志/数据提交失败可重试，提交后响应丢失由回读确认', async () => {
  for (const scenario of [
    { name: 'journal write before commit', match: arg => hasKeyArg(arg, 'backupMasterMigration'), after: false, success: false, restart: false },
    { name: 'migration data write before commit', match: arg => hasKeyArg(arg, 'backupLegacyConfig'), after: false, success: false, restart: false },
    { name: 'migration data response lost after commit', match: arg => hasKeyArg(arg, 'backupLegacyConfig'), after: true, success: true, restart: false },
    { name: 'journal cleanup response lost after commit', remove: true, match: arg => hasKeyArg(arg, 'backupMasterMigration'), after: true, success: true, restart: false },
  ]) {
    const { fake, config: oldConfig } = await makeLegacyBackupMigrationFixture();
    const fault = faultStorage(fake, {
      area: 'local', method: scenario.remove ? 'remove' : 'set', matches: scenario.match,
      after: scenario.after, message: scenario.name,
    });
    try {
      const result = await fake.send({ type: 'backup:session' });
      assert.equal(result.ok, scenario.success, scenario.name + ': ' + result.error);
      assert.equal(fault.hits, 1, scenario.name);
      if (!scenario.success) {
        if (scenario.name === 'journal write before commit') {
          assert.equal(fake.store.has('backupMasterMigration'), false, 'a confirmed pre-commit failure creates no partial journal');
          assert.deepEqual(fake.store.get('encryptedBackupSources'), oldConfig);
        } else {
          assert.ok(fake.store.get('backupMasterMigration'), 'failed data commit preserves its recovery journal');
        }
        fault.restore();
        const recovered = await fake.send({ type: 'backup:session' });
        assert.equal(recovered.ok, true, recovered.error);
      }
      assert.ok(fake.store.get('backupMasterWrap'));
      assert.equal(fake.store.has('backupMasterMigration'), false);
      const context = await fake.send({ type: 'backup:session' });
      assert.equal(context.ok, true, context.error);
    } finally { fault.restore(); }
  }
});

test('备份迁移提交后回读不确定时暂停当前 worker，重启按持久 journal 补齐', async () => {
  const { fake } = await makeLegacyBackupMigrationFixture();
  const fault = faultCommittedWriteWithUnreadableVerification(fake, {
    matches: items => hasKeyArg(items, 'backupLegacyConfig'),
    verifyMatches: keys => hasKeyArg(keys, 'backupLegacyConfig'),
  });
  try {
    const failed = await fake.send({ type: 'backup:session' });
    assert.equal(failed.ok, false);
    assert.ok(fault.committed);
    assert.ok(fake.store.get('backupMasterMigration'));
    assert.equal((await fake.send({ type: 'backup:session' })).ok, false, 'in-memory uncertainty blocks unsafe continuation');
  } finally { fault.restore(); }
  const restarted = restartWorker(fake);
  const recovered = await restarted.send({ type: 'backup:session' });
  assert.equal(recovered.ok, true, recovered.error);
  assert.equal(restarted.store.has('backupMasterMigration'), false);
  assert.ok(restarted.store.get('backupMasterWrap'));
});

async function makeBackupReadyVault() {
  const fake = await makeEncryptedUnlockedVault();
  const session = await fake.send({ type: 'backup:session' });
  assert.equal(session.ok, true, session.error);
  return { fake, rawBackupKey: session.key, oldWrap: fake.store.get('backupMasterWrap') };
}

test('本地主密码轮换: backupMasterPending 写失败安全中止，journal 提交不确定时重启恢复稳定备份密钥', async () => {
  {
    const { fake, rawBackupKey, oldWrap } = await makeBackupReadyVault();
    const fault = faultStorage(fake, {
      area: 'local', method: 'set', matches: items => hasKeyArg(items, 'backupMasterPending'),
      after: false, message: 'pending wrap rejected',
    });
    const result = await fake.send({ type: 'vault:changeMasterPassword', oldPassword: MASTER, newPassword: NEXT_MASTER });
    assert.equal(result.ok, false);
    assert.equal(fault.hits, 1);
    assert.equal(fake.store.get('backupMasterWrap'), oldWrap);
    assert.equal(fake.store.has('backupMasterPending'), false);
    fault.restore();
    await fake.send({ type: 'vault:lock' });
    const restarted = restartWorker(fake);
    assert.equal((await restarted.send({ type: 'vault:unlock', password: MASTER })).ok, true);
    const backup = await restarted.send({ type: 'backup:session' });
    assert.equal(backup.ok, true, backup.error);
    assert.equal(backup.key, rawBackupKey);
    assert.equal((await restarted.send({ type: 'vault:unlock', password: NEXT_MASTER })).ok, false);
  }

  {
    const { fake, rawBackupKey, oldWrap } = await makeBackupReadyVault();
    const fault = faultCommittedWriteWithUnreadableVerification(fake, {
      matches: items => hasKeyArg(items, 'backupMasterMigration'),
      verifyMatches: keys => hasKeyArg(keys, 'backupMasterMigration'),
      message: 'rotation journal response lost',
    });
    const result = await fake.send({ type: 'vault:changeMasterPassword', oldPassword: MASTER, newPassword: NEXT_MASTER });
    assert.equal(result.ok, true, result.error);
    assert.ok(fault.committed);
    assert.equal(fake.store.get('backupMasterWrap'), oldWrap, 'the old wrap remains authoritative until journal replay');
    assert.ok(fake.store.get('backupMasterMigration'));
    assert.notEqual(fake.store.get('backupMasterMigration').items.backupMasterWrap, oldWrap, 'the journal contains the new wrap for recovery');
    assert.equal((await fake.send({ type: 'backup:session' })).ok, false, 'live worker blocks further backup work while commit is uncertain');
    fault.restore();

    await fake.send({ type: 'vault:lock' });
    const restarted = restartWorker(fake);
    assert.equal((await restarted.send({ type: 'vault:unlock', password: NEXT_MASTER })).ok, true);
    const recovered = await restarted.send({ type: 'backup:session' });
    assert.equal(recovered.ok, true, recovered.error);
    assert.equal(recovered.key, rawBackupKey, 'recovery preserves the random backup data key');
    assert.equal(restarted.store.has('backupMasterMigration'), false);
    assert.equal(restarted.store.has('backupMasterPending'), false);
    assert.notEqual(restarted.store.get('backupMasterWrap'), oldWrap);
    assert.equal((await restarted.send({ type: 'vault:lock' })).ok, true);
    assert.equal((await restarted.send({ type: 'vault:unlock', password: MASTER })).ok, false);
    assert.equal((await restarted.send({ type: 'vault:unlock', password: NEXT_MASTER })).ok, true);
  }
});

async function makeGroupSyncEnvironment(t) {
  const server = await startWebDavServer();
  t.after(() => server.close());
  const oldFetch = global.fetch;
  global.fetch = (url, options) => oldFetch(server.baseUrl + new URL(url).pathname + new URL(url).search, options);
  t.after(() => { global.fetch = oldFetch; });
  return { server, nextId: 0 };
}

async function makeGroupSyncFixture(environment) {
  const { server } = environment;
  const fixtureId = ++environment.nextId;
  const fake = await makeEncryptedUnlockedVault();
  const session = await fake.send({ type: 'backup:session' });
  assert.equal(session.ok, true, session.error);
  const source = {
    id: 'main', name: 'main', type: 'webdav', sharedSync: true, syncMember: true,
    syncConsent: true, enabled: true, url: 'https://sync.example/group-' + fixtureId + '/vault.json',
  };
  fake.store.set('encryptedBackupSources', await C.encryptText(JSON.stringify([source]), await C.importKey(session.key), session.kdf));
  fake.store.set('settings', {
    syncSourceId: source.id, syncSourceName: source.name, syncGroupEnabled: true,
    encryptVault: true, webdavUrl: source.url, webdavRotationConsent: source.url,
    authType: 'none', createDirs: true,
  });
  const initial = await fake.send({ type: 'vault:sync' });
  assert.equal(initial.ok, true, initial.error);
  return { fake, server, source };
}

async function addRemoteGroupEntry(fake, source, username) {
  const key = await C.importKey(fake.session.get('vaultKey'));
  const kdf = fake.store.get('vaultCache').kdf;
  const client = M.create(Object.assign({}, source, { mainSync: true }), P, C, V);
  const remote = await client.read(key);
  const updated = V.upsert(remote.vault, { url: 'https://' + username + '.example/login', username, password: username + '-password' }).vault;
  await client.write(remote.text, V.serialize(updated), { encrypted: true, key, kdf }, key);
}

test('多源改密 journal: 写前失败可重试，提交后响应丢失回读确认，读取不确定时重启恢复', async t => {
  const environment = await makeGroupSyncEnvironment(t);
  // A deterministic lost response is confirmed from exact read-back and can
  // finish the rotation in the same worker.
  {
    const { fake } = await makeGroupSyncFixture(environment);
    const lost = faultStorage(fake, {
      area: 'local', method: 'set', matches: items => hasKeyArg(items, 'syncGroupRekey'),
      after: true, message: 'journal response lost',
    });
    try {
      const changed = await fake.send({ type: 'vault:changeMasterPassword', oldPassword: MASTER, newPassword: NEXT_MASTER });
      assert.equal(changed.ok, true, changed.error);
      assert.equal(lost.hits, 1);
      assert.equal(fake.store.has('syncGroupRekey'), false);
      await fake.send({ type: 'vault:lock' });
      assert.equal((await fake.send({ type: 'vault:unlock', password: NEXT_MASTER })).ok, true);
      await assertVaultHas(fake, ['alice']);
    } finally { lost.restore(); }
  }

  // Confirmed pre-commit failure leaves the old key and remote generation
  // intact; retry writes a fresh journal and completes normally.
  {
    const { fake } = await makeGroupSyncFixture(environment);
    const denied = faultStorage(fake, {
      area: 'local', method: 'set', matches: items => hasKeyArg(items, 'syncGroupRekey'),
      after: false, message: 'journal denied',
    });
    const failed = await fake.send({ type: 'vault:changeMasterPassword', oldPassword: MASTER, newPassword: NEXT_MASTER });
    assert.equal(failed.ok, false);
    assert.equal(fake.store.has('syncGroupRekey'), false);
    denied.restore();
    const retried = await fake.send({ type: 'vault:changeMasterPassword', oldPassword: MASTER, newPassword: NEXT_MASTER });
    assert.equal(retried.ok, true, retried.error);
    assert.equal(fake.store.has('syncGroupRekey'), false);
  }

  // A committed journal whose verification read is uncertain blocks the live
  // worker and all remote writes. On restart, the durable journal resumes.
  {
    const { fake } = await makeGroupSyncFixture(environment);
    const fault = faultCommittedWriteWithUnreadableVerification(fake, {
      matches: items => hasKeyArg(items, 'syncGroupRekey'),
      verifyMatches: keys => hasKeyArg(keys, 'syncGroupRekey'),
    });
    const failed = await fake.send({ type: 'vault:changeMasterPassword', oldPassword: MASTER, newPassword: NEXT_MASTER });
    assert.equal(failed.ok, false);
    assert.ok(fault.committed);
    assert.ok(fake.store.get('syncGroupRekey'));
    await assertLocked(fake);
    fault.restore();
    const restarted = restartWorker(fake);
    await restarted.send({ type: 'vault:list' });
    const resumed = await restarted.send({ type: 'vault:sync' });
    assert.equal(resumed.ok, true, resumed.error);
    assert.equal(resumed.rekeyCompleted, true);
    assert.equal(restarted.store.has('syncGroupRekey'), false);
    await restarted.send({ type: 'vault:lock' });
    const unlocked = await restarted.send({ type: 'vault:unlock', password: NEXT_MASTER });
    assert.equal(unlocked.ok, true, unlocked.error);
    await assertVaultHas(restarted, ['alice']);
  }
});

test('多源恢复 journal: 缓存与日志已提交但回读不确定时不写远端，重启按日志继续', async t => {
  const environment = await makeGroupSyncEnvironment(t);
  const { fake, server } = await makeGroupSyncFixture(environment);
  const baselineWrites = server.calls.filter(call => call.method === 'PUT').length;
  const selected = V.upsert(V.empty(), { url: 'https://replacement.example', username: 'replacement', password: 'replacement-password' }).vault;
  const fault = faultCommittedWriteWithUnreadableVerification(fake, {
    matches: items => hasKeyArg(items, 'syncGroupRestore'),
    verifyMatches: keys => hasKeyArg(keys, 'syncGroupRestore') || hasKeyArg(keys, 'vaultCache'),
  });
  const failed = await fake.send({ type: 'vault:restoreBackup', text: V.serialize(selected) });
  assert.equal(failed.ok, false);
  assert.ok(fault.committed);
  assert.ok(fake.store.get('syncGroupRestore'));
  assert.equal(server.calls.filter(call => call.method === 'PUT').length, baselineWrites, 'unconfirmed local restore cannot start remote writes');
  await assertLocked(fake);
  fault.restore();

  const restarted = restartWorker(fake);
  await restarted.send({ type: 'vault:list' });
  const resumed = await restarted.send({ type: 'vault:sync' });
  assert.equal(resumed.ok, true, resumed.error);
  assert.equal(restarted.store.has('syncGroupRestore'), false);
  await assertVaultHas(restarted, ['replacement']);
});

test('多源 checkpoint: 缓慢 local.set 窗口中的并发本地编辑会被再次纳入提交并写入远端', async t => {
  const environment = await makeGroupSyncEnvironment(t);
  const { fake, source } = await makeGroupSyncFixture(environment);
  await addRemoteGroupEntry(fake, source, 'remote-only');

  const originalSet = fake.api.storage.local.set;
  let enterGate, releaseGate, gated = false;
  const entered = new Promise(resolve => { enterGate = resolve; });
  const gate = new Promise(resolve => { releaseGate = resolve; });
  fake.api.storage.local.set = async items => {
    if (!gated && hasKeyArg(items, 'vaultCache')) {
      gated = true;
      enterGate();
      await gate;
    }
    return originalSet(items);
  };
  try {
    const syncing = fake.send({ type: 'vault:sync' });
    await entered;
    const saving = fake.send({ type: 'vault:saveEntry', entry: { url: 'https://concurrent.example', username: 'concurrent', password: 'concurrent-password' } });
    await new Promise(resolve => setTimeout(resolve, 25));
    releaseGate();
    const [syncResult, saveResult] = await Promise.all([syncing, saving]);
    assert.equal(saveResult.ok, true, saveResult.error);
    assert.equal(syncResult.ok, true, syncResult.error);
    assert.equal(syncResult.pending, false);
    await assertVaultHas(fake, ['alice', 'concurrent', 'remote-only']);
    const restarted = restartWorker(fake);
    const unlocked = await restarted.send({ type: 'vault:unlock', password: MASTER });
    assert.equal(unlocked.ok, true, unlocked.error);
    await assertVaultHas(restarted, ['alice', 'concurrent', 'remote-only']);
    const nextSync = await restarted.send({ type: 'vault:sync' });
    assert.equal(nextSync.ok, true, nextSync.error);
    await assertVaultHas(restarted, ['alice', 'concurrent', 'remote-only']);
  } finally { releaseGate?.(); fake.api.storage.local.set = originalSet; }
});

test('多源 checkpoint: local.set 失败或提交后读回不确定都会停在 checkpoint，下一轮可收敛', async t => {
  const environment = await makeGroupSyncEnvironment(t);
  for (const scenario of [
    { name: 'write rejected before commit', type: 'before' },
    { name: 'write committed but read uncertain', type: 'uncertain' },
  ]) {
    const { fake, source, server } = await makeGroupSyncFixture(environment);
    await addRemoteGroupEntry(fake, source, 'remote-only');
    const writesBefore = server.calls.filter(call => call.method === 'PUT').length;
    let fault;
    if (scenario.type === 'before') {
      fault = faultStorage(fake, {
        area: 'local', method: 'set', matches: items => hasKeyArg(items, 'vaultCache'),
        after: false, message: 'checkpoint write rejected',
      });
    } else {
      fault = faultCommittedWriteWithUnreadableVerification(fake, {
        matches: items => hasKeyArg(items, 'vaultCache'),
        verifyMatches: keys => hasKeyArg(keys, 'vaultCache'),
      });
    }
    try {
      const first = await fake.send({ type: 'vault:sync' });
      assert.equal(first.ok, false, scenario.name + ' must not report a completed synchronization');
      assert.equal(server.calls.filter(call => call.method === 'PUT').length, writesBefore, scenario.name + ' must not write a source before checkpoint confirmation');
      fault.restore();
      const retry = await fake.send({ type: 'vault:sync' });
      assert.equal(retry.ok, true, retry.error);
      assert.equal(retry.pending, false);
      await assertVaultHas(fake, ['alice', 'remote-only']);
    } finally { fault.restore(); }
  }
});
