'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const C = require('../src/shared/crypto.js');

const PAYLOAD = JSON.stringify({
  version: 1,
  updatedAt: '2025-01-01T00:00:00.000Z',
  entries: [{ id: 'e1', host: 'example.com', username: 'alice', password: 's3cret!' }],
  tombstones: {},
});

test('PBKDF2 派生 + AES-GCM 加解密往返', async () => {
  const kdf = C.createKdf(10000); // 测试里降低迭代次数加快速度
  const key = await C.deriveKey('master-password', kdf);
  const envelope = await C.encryptText(PAYLOAD, key, kdf);

  assert.equal(envelope.encrypted, true);
  assert.equal(envelope.format, 'pwdmg-vault');
  assert.equal(envelope.kdf.iterations, 10000);
  assert.equal(envelope.kdf.salt, kdf.salt);
  assert.notEqual(envelope.data, PAYLOAD);

  const text = await C.decryptText(envelope, key);
  assert.equal(text, PAYLOAD);
});

test('不同主密码无法解密', async () => {
  const kdf = C.createKdf(10000);
  const key = await C.deriveKey('correct', kdf);
  const envelope = await C.encryptText(PAYLOAD, key, kdf);

  const wrong = await C.deriveKey('wrong', kdf);
  await assert.rejects(
    () => C.decryptText(envelope, wrong),
    (err) => {
      assert.equal(err.code, 'bad-key');
      assert.match(err.message, /主密码不正确/);
      return true;
    }
  );
});

test('每次加密使用不同的随机 IV', async () => {
  const kdf = C.createKdf(10000);
  const key = await C.deriveKey('pw', kdf);
  const a = await C.encryptText(PAYLOAD, key, kdf);
  const b = await C.encryptText(PAYLOAD, key, kdf);
  assert.notEqual(a.cipher.iv, b.cipher.iv);
  assert.notEqual(a.data, b.data);
});

test('密文被篡改时认证失败', async () => {
  const kdf = C.createKdf(10000);
  const key = await C.deriveKey('pw', kdf);
  const envelope = await C.encryptText(PAYLOAD, key, kdf);

  const bytes = C.base64ToBytes(envelope.data);
  bytes[0] ^= 0xff;
  const tampered = Object.assign({}, envelope, { data: C.bytesToBase64(bytes) });

  await assert.rejects(() => C.decryptText(tampered, key), /主密码不正确/);
});

test('parseEnvelope 只认加密信封', async () => {
  const kdf = C.createKdf(10000);
  const key = await C.deriveKey('pw', kdf);
  const envelope = await C.encryptText(PAYLOAD, key, kdf);

  const parsed = C.parseEnvelope(C.serializeEnvelope(envelope));
  assert.ok(parsed);
  assert.equal(parsed.encrypted, true);

  assert.equal(C.parseEnvelope(PAYLOAD), null, '明文密码库不算信封');
  assert.equal(C.parseEnvelope(''), null);
  assert.equal(C.parseEnvelope('not json'), null);
  assert.equal(C.parseEnvelope('{"encrypted":true}'), null, '缺少字段不算信封');
});

test('导出的原始密钥可以重新导入并解密', async () => {
  const kdf = C.createKdf(10000);
  const key = await C.deriveKey('pw', kdf);
  const envelope = await C.encryptText(PAYLOAD, key, kdf);

  const exported = await C.exportKey(key);
  assert.match(exported, /^[A-Za-z0-9+/=]+$/);

  const imported = await C.importKey(exported);
  assert.equal(await C.decryptText(envelope, imported), PAYLOAD);
});

test('非法 KDF 参数会被拒绝', async () => {
  await assert.rejects(() => C.deriveKey('pw', { salt: '' }), /salt/);
  await assert.rejects(() => C.deriveKey('pw', { salt: 'AAAA', iterations: 10 }), /iterations/);
});

test('KDF 参数比较按规范化值进行，不受 JSON 属性顺序影响', () => {
  const kdf = C.createKdf(10000);
  const reordered = { salt: kdf.salt, iterations: String(kdf.iterations), hash: kdf.hash, name: kdf.name, ignored: 'legacy-metadata' };
  assert.equal(C.sameKdf(kdf, reordered), true);
  assert.equal(C.sameKdf(kdf, { ...kdf, salt: C.createKdf(10000).salt }), false);
  assert.equal(C.sameKdf(kdf, { ...kdf, iterations: kdf.iterations + 1 }), false);
  assert.equal(C.sameKdf(kdf, { ...kdf, hash: 'SHA-1' }), false);
  assert.equal(C.sameKdf(kdf, { ...kdf, salt: 'invalid' }), false);
});

test('密码提示', () => {
  assert.equal(C.passwordHint('123'), '至少 8 位');
  assert.equal(C.passwordHint('12345678'), '建议 12 位以上');
  assert.equal(C.passwordHint('123456789012'), '强度不错');
});

test('主同步槽版本序号经过加密认证，明文校验可发现截断与误改', async () => {
  const kdf = C.createKdf(10000);
  const key = await C.deriveKey('sync-password', kdf);
  const other = await C.deriveKey('wrong-password', kdf);
  const body = await C.encodeSyncSlot('{"entries":[]}', 42, { encrypted: true, key, kdf });
  assert.equal(C.inspectSyncSlot(body).envelope.kdf.salt, kdf.salt);
  assert.equal((await C.decodeSyncSlot(body, key)).sequence, 42);
  await assert.rejects(C.decodeSyncSlot(body, other), /主密码不正确/);
  await assert.rejects(C.decodeSyncSlot(body, null), /解锁/);
  const tampered = JSON.parse(body); tampered.sequence = 43;
  await assert.rejects(C.decodeSyncSlot(JSON.stringify(tampered), key), /序号/);
  const plain = await C.encodeSyncSlot('{"entries":[]}', 1, {});
  assert.equal((await C.decodeSyncSlot(plain)).vault, '{"entries":[]}');
  const damaged = JSON.parse(plain); damaged.payload += ' ';
  await assert.rejects(C.decodeSyncSlot(JSON.stringify(damaged)), /校验/);
  await assert.rejects(C.decodeSyncSlot(plain.slice(0, -2)), /格式/);
});

test('同步槽 createdAt 必须规范且与认证 payload 一致', async () => {
  const createdAt = '2026-12-13T00:00:00.000Z';
  const plain = await C.encodeSyncSlot('{"entries":[]}', 7, {encrypted: false}, [], createdAt);
  assert.equal((await C.decodeSyncSlot(plain)).createdAt, createdAt);
  const tampered = JSON.parse(plain);
  tampered.createdAt = '2026-12-14T00:00:00.000Z';
  await assert.rejects(C.decodeSyncSlot(JSON.stringify(tampered)), /时间戳校验失败/);
  await assert.rejects(C.encodeSyncSlot('{}', 8, {}, [], '2026-12-13'), /时间戳无效/);
  const legacy = await C.encodeSyncSlot('{"entries":[]}', 9, {});
  assert.equal((await C.decodeSyncSlot(legacy)).createdAt, null, '旧格式没有时间戳仍可读取');
});

test('认证成功但明文含无效 UTF-8 时不静默替换密码字符', async () => {
  const kdf = C.createKdf(10000), key = await C.deriveKey('master-password', kdf);
  const iv = C.randomBytes(12);
  const bytes = new Uint8Array([123, 34, 112, 97, 115, 115, 34, 58, 34, 0xff, 34, 125]);
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, tagLength: 128 }, key, bytes);
  const envelope = { encrypted: true, cipher: { iv: C.bytesToBase64(iv) }, data: C.bytesToBase64(new Uint8Array(ciphertext)) };
  await assert.rejects(C.decryptText(envelope, key), /文件已损坏/);
});

test('同步槽认证不可变版本 ID 与 parents 血缘，并兼容旧槽格式', async () => {
  const versionId = 'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11';
  const parent = 'c0a80124-1234-4abc-8def-0123456789ab';
  const createdAt = '2026-12-13T00:00:00.000Z';
  const plain = await C.encodeSyncSlot(PAYLOAD, 2, {encrypted: false}, [], createdAt, {versionId, parents: [parent]});
  const inspected = C.inspectSyncSlot(plain);
  assert.equal(inspected.versionId, versionId);
  assert.deepEqual(inspected.parents, [parent]);
  const decoded = await C.decodeSyncSlot(plain);
  assert.equal(decoded.versionId, versionId);
  assert.deepEqual(decoded.parents, [parent]);

  const kdf = C.createKdf(10000), key = await C.deriveKey('lineage-password', kdf);
  const encrypted = await C.encodeSyncSlot(PAYLOAD, 3, {encrypted: true, key, kdf}, [], createdAt, {versionId, parents: [parent]});
  const encryptedDecoded = await C.decodeSyncSlot(encrypted, key);
  assert.equal(encryptedDecoded.versionId, versionId);
  assert.deepEqual(encryptedDecoded.parents, [parent]);
  const outerTamper = JSON.parse(encrypted); outerTamper.parents = [];
  await assert.rejects(C.decodeSyncSlot(JSON.stringify(outerTamper), key), /继承关系校验失败/);

  const old = await C.encodeSyncSlot(PAYLOAD, 4, {encrypted: false});
  assert.equal((await C.decodeSyncSlot(old)).versionId, null, '旧版同步槽仍可读取');
  await assert.rejects(C.encodeSyncSlot(PAYLOAD, 5, {}, [], createdAt, {versionId, parents: [versionId]}), /继承关系无效/);
  await assert.rejects(C.encodeSyncSlot(PAYLOAD, 5, {}, [], createdAt, {versionId, parents: [parent, parent]}), /继承关系无效/);
});

test('syncVersionId 为版本路径提供确定的 SHA-256 指纹', async () => {
  const first = await C.syncVersionId('path\nbody');
  assert.match(first, /^v1-[A-Za-z0-9_-]{43}$/);
  assert.equal(await C.syncVersionId('path\nbody'), first);
  assert.notEqual(await C.syncVersionId('other\nbody'), first);
});

test('不明确或畸形的 KDF 参数不会被静默当作 SHA-256 或截断处理', async () => {
  const kdf = C.createKdf(10000);
  for (const change of [
    { name: 'scrypt' }, { hash: 'SHA-512' }, { iterations: 10000.5 },
    { salt: 'AAAA!' }, { salt: 'AB==' }, { salt: 'A'.repeat(176) },
  ]) await assert.rejects(C.deriveKey('password', { ...kdf, ...change }), /加密参数|不支持/);
  const sha1 = { ...kdf, hash: 'SHA-1' };
  const key = await C.deriveKey('password', sha1);
  const envelope = await C.encryptText('ok', key, sha1);
  assert.equal(await C.decryptText(envelope, key), 'ok');
});
