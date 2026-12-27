'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const Crypto = require('../src/shared/crypto');
const Vault = require('../src/shared/vault');
const { loadBackground } = require('./helpers/background-harness');
const { startWebDavServer } = require('./helpers/webdav-server');

const MASTER_PASSWORD = 'local-sync-repro-password';

function settingsFor(url) {
  return { webdavUrl: url, authType: 'none', createDirs: true };
}

function entry(url, username, password) {
  return { url, username, password };
}

function newestSlot(dav) {
  return [...dav.files.entries()]
    .map(([path, file]) => {
      try {
        const slot = JSON.parse(file.content);
        return slot.format === 'pwdmg-sync-slot' && Number.isSafeInteger(slot.sequence)
          ? { path, file, slot }
          : null;
      } catch (_) {
        return null;
      }
    })
    .filter(Boolean)
    .sort((a, b) => b.slot.sequence - a.slot.sequence)[0] || null;
}

function makeLocalFetchOnly(dav) {
  const originalFetch = global.fetch;
  let faultPath = null;
  let faultResponses = 0;
  let faultsApplied = 0;

  global.fetch = async (input, init) => {
    const url = new URL(String(input));
    if (url.origin !== dav.baseUrl) {
      throw new Error('本地同步复现已阻止非本机网络请求：' + url.origin);
    }
    const method = String((init && init.method) || 'GET').toUpperCase();
    const response = await originalFetch(input, init);
    if (faultResponses > 0 && method === 'GET' && url.pathname === faultPath && response.status === 200) {
      faultResponses -= 1;
      faultsApplied += 1;
      const slot = JSON.parse(await response.text());
      const bytes = Crypto.base64ToBytes(slot.envelope.data);
      bytes[0] ^= 0x01;
      slot.envelope.data = Crypto.bytesToBase64(bytes);
      return new Response(JSON.stringify(slot), {
        status: response.status,
        statusText: response.statusText,
        headers: new Headers(response.headers),
      });
    }
    return response;
  };

  return {
    setCorruption(pathname, responseCount) {
      faultPath = pathname;
      faultResponses = responseCount;
      faultsApplied = 0;
    },
    faultsApplied: () => faultsApplied,
    restore() { global.fetch = originalFetch; },
  };
}

test('本地 WebDAV 两设备加密同步收敛，单次损坏响应可重读恢复', async t => {
  const dav = await startWebDavServer();
  t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json';
  const syncSettings = settingsFor(url);
  const fetchGuard = makeLocalFetchOnly(dav);
  t.after(() => fetchGuard.restore());

  const deviceA = loadBackground();
  const savedA = await deviceA.send({
    type: 'vault:saveEntry',
    entry: entry('https://device-a.example', 'device-a', 'synthetic-a-secret'),
  });
  assert.equal(savedA.ok, true);
  deviceA.store.set('settings', syncSettings);

  const initialSync = await deviceA.send({ type: 'vault:sync' });
  assert.equal(initialSync.ok, true, initialSync.error);
  const enabled = await deviceA.send({ type: 'vault:enableEncryption', password: MASTER_PASSWORD });
  assert.equal(enabled.ok, true, enabled.error);

  // Make another encrypted generation so the next test has an older slot
  // authenticated by the same KDF, matching the normal post-encryption path.
  deviceA.store.set('settings', { ...syncSettings, webdavUrl: '' });
  const savedAfterEncryption = await deviceA.send({
    type: 'vault:saveEntry',
    entry: entry('https://device-a-2.example', 'device-a-2', 'synthetic-a2-secret'),
  });
  assert.equal(savedAfterEncryption.ok, true);
  deviceA.store.set('settings', syncSettings);
  const secondEncryptedSync = await deviceA.send({ type: 'vault:sync' });
  assert.equal(secondEncryptedSync.ok, true, secondEncryptedSync.error);

  const deviceB = loadBackground();
  deviceB.store.set('settings', syncSettings);
  const unlockedB = await deviceB.send({ type: 'vault:unlock', password: MASTER_PASSWORD });
  assert.equal(unlockedB.ok, true, unlockedB.error);
  const syncedB = await deviceB.send({ type: 'vault:sync' });
  assert.equal(syncedB.ok, true, syncedB.error);

  // Save locally without triggering a background upload; the explicit sync
  // below is the operation under test.
  deviceB.store.set('settings', { ...syncSettings, webdavUrl: '' });
  const savedB = await deviceB.send({
    type: 'vault:saveEntry',
    entry: entry('https://device-b.example', 'device-b', 'synthetic-b-secret'),
  });
  assert.equal(savedB.ok, true);
  deviceB.store.set('settings', syncSettings);

  const beforeFault = newestSlot(dav);
  assert.ok(beforeFault, '应有本地 WebDAV 历史槽');
  assert.equal(beforeFault.slot.encrypted, true);
  const beforeRemoteText = beforeFault.file.content;
  fetchGuard.setCorruption(beforeFault.path, 1);

  const recoveredSync = await deviceB.send({ type: 'vault:sync' });
  assert.equal(recoveredSync.ok, true, recoveredSync.error);
  assert.equal(fetchGuard.faultsApplied(), 1, '仅第一次 GET 响应被篡改');
  assert.equal(dav.files.get(beforeFault.path).content, beforeRemoteText, '故障注入只改读取响应，不改服务器文件');

  const restartedA = loadBackground({ store: deviceA.store });
  const unlockedA = await restartedA.send({ type: 'vault:unlock', password: MASTER_PASSWORD });
  assert.equal(unlockedA.ok, true, unlockedA.error);
  const converged = await restartedA.send({ type: 'vault:sync' });
  assert.equal(converged.ok, true, converged.error);

  const localEntries = (await restartedA.send({ type: 'vault:list' })).vault.entries;
  assert.deepEqual(
    localEntries.map(item => item.username).sort(),
    ['device-a', 'device-a-2', 'device-b'],
  );

  const latest = newestSlot(dav);
  assert.ok(latest);
  assert.equal(latest.slot.encrypted, true);
  const key = await Crypto.deriveKey(MASTER_PASSWORD, latest.slot.envelope.kdf);
  const decoded = await Crypto.decodeSyncSlot(latest.file.content, key);
  const remoteVault = Vault.parseStrict(decoded.vault);
  assert.deepEqual(
    remoteVault.entries.map(item => item.username).sort(),
    ['device-a', 'device-a-2', 'device-b'],
  );

  t.diagnostic('本机回归场景通过：两个隔离的扩展实例经 loopback WebDAV 同步；最新槽的一次 GET 响应损坏后重读成功，双方最终保留三笔合成记录。');
});

test('持续损坏的加密槽会重现校验错误，但不写入远端并保留本机数据', async t => {
  const dav = await startWebDavServer();
  t.after(() => dav.close());
  const url = dav.baseUrl + '/vault.json';
  const settings = settingsFor(url);
  const kdf = Crypto.createKdf(10000);
  const key = await Crypto.deriveKey(MASTER_PASSWORD, kdf);

  const localVault = Vault.upsert(Vault.empty(), entry(
    'https://local-only.example',
    'local-only',
    'synthetic-local-secret',
  )).vault;
  const remoteVault = Vault.upsert(Vault.empty(), entry(
    'https://remote-only.example',
    'remote-only',
    'synthetic-remote-secret',
  )).vault;
  const localCipher = await Crypto.encryptText(Vault.serialize(localVault), key, kdf);
  const remoteSlot = JSON.parse(await Crypto.encodeSyncSlot(
    Vault.serialize(remoteVault), 1, { encrypted: true, key, kdf },
  ));
  // Damage the synthetic server's stored ciphertext while keeping its JSON
  // envelope and KDF metadata readable. The supplied cached key is correct.
  const remoteBytes = Crypto.base64ToBytes(remoteSlot.envelope.data);
  remoteBytes[0] ^= 0x01;
  remoteSlot.envelope.data = Crypto.bytesToBase64(remoteBytes);
  const remoteSlotText = JSON.stringify(remoteSlot);
  dav.seed('/vault-sync-history-1.json', remoteSlotText);

  const store = new Map([
    ['settings', { ...settings, encryptVault: true }],
    ['vaultCache', {
      encrypted: true,
      kdf,
      cipher: localCipher,
      dirty: true,
      rev: 1,
      lastSyncAt: null,
      notice: '',
      remoteKeyConflict: false,
    }],
  ]);
  const session = new Map([['vaultKey', await Crypto.exportKey(key)]]);
  const fake = loadBackground({ store, session });
  const fetchGuard = makeLocalFetchOnly(dav);
  t.after(() => fetchGuard.restore());

  const remotePath = '/vault-sync-history-1.json';
  const storedRemoteBefore = dav.files.get(remotePath).content;

  const result = await fake.send({ type: 'vault:sync' });
  assert.equal(result.ok, false);
  assert.equal(result.code, 'bad-key');
  assert.match(result.error, /同步历史无法验证/);
  assert.match(result.error, /槽位 1，序号 1/);
  assert.match(result.error, /无法判断密码是否正确/);
  assert.doesNotMatch(result.error, /主密码不正确/);
  assert.equal(dav.calls.filter(call => call.method === 'GET' && call.path === remotePath).length, 2,
    '缓存密钥校验失败后只重新读取一次仍失败');
  assert.equal(dav.calls.some(call => call.method === 'PUT'), false, '验证失败时不应写入任何远端对象');
  assert.equal(dav.files.get(remotePath).content, storedRemoteBefore, '服务器持久化槽内容保持原样');

  const localAfter = await fake.send({ type: 'vault:list' });
  assert.equal(localAfter.locked, false);
  assert.deepEqual(localAfter.vault.entries.map(item => item.username), ['local-only']);
  assert.equal(fake.store.get('vaultCache').dirty, true);

  t.diagnostic('本机复现通过：合成 WebDAV 上持久损坏的密文槽在正确缓存密钥下仍出现 bad-key；重新读取一次仍失败，PUT=0，本机合成记录可读取，远端文件未变。该结果只证明此故障模型会产生相似报错，不证明它是 W0 根因。');
});
