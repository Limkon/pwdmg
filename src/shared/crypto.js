/*!
 * pwdmg · 主密码加密（PBKDF2 + AES-GCM）
 *
 * 加密后的密码库文件格式（WebDAV 上的 vault.json）：
 * {
 *   "format": "pwdmg-vault",
 *   "version": 2,
 *   "encrypted": true,
 *   "kdf":    { "name": "PBKDF2", "hash": "SHA-256", "iterations": 310000, "salt": "base64" },
 *   "cipher": { "name": "AES-GCM", "iv": "base64", "tagLength": 128 },
 *   "data":   "base64(密文+认证标签)",
 *   "updatedAt": "..."
 * }
 *
 * 主密码本身永远不会被保存或上传；只保存 KDF 参数（盐 + 迭代次数）。
 * 挂载为 globalThis.PwdmgCrypto，同时支持 Node require（用于单元测试）。
 */
(function (root, factory) {
  'use strict';
  const mod = factory();
  if (typeof module === 'object' && module && module.exports) module.exports = mod;
  if (root) root.PwdmgCrypto = mod;
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  'use strict';

  const FORMAT = 'pwdmg-vault';
  const ENVELOPE_VERSION = 2;
  const DEFAULT_ITERATIONS = 310000; // OWASP 对 PBKDF2-HMAC-SHA256 的建议量级
  /* 迭代次数上限：信封里的 iterations 来自远端文件，若不设上限，
     一个被篡改 / 恶意构造的信封可以让解锁卡住几分钟（PBKDF2 是故意慢的）。
     2,000,000 次约等于 4 秒，足够覆盖未来几年的强度提升。 */
  const MAX_ITERATIONS = 2000000;
  const MIN_ITERATIONS = 10000;
  const SALT_BYTES = 16;
  const IV_BYTES = 12;
  const TAG_BITS = 128;

  class CryptoError extends Error {
    constructor(message, code) {
      super(message);
      this.name = 'CryptoError';
      this.code = code || 'crypto';
    }
  }

  function webcrypto() {
    const c = typeof globalThis !== 'undefined' ? globalThis.crypto : null;
    if (!c || !c.subtle || typeof c.getRandomValues !== 'function') {
      throw new CryptoError('当前环境不支持 WebCrypto', 'unsupported');
    }
    return c;
  }

  function randomBytes(length) {
    const bytes = new Uint8Array(length);
    webcrypto().getRandomValues(bytes);
    return bytes;
  }

  function bytesToBase64(bytes) {
    const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (typeof Buffer !== 'undefined' && typeof Buffer.from === 'function') {
      return Buffer.from(view).toString('base64');
    }
    let binary = '';
    for (const byte of view) binary += String.fromCharCode(byte);
    return btoa(binary);
  }

  function base64ToBytes(text) {
    const raw = String(text || '');
    if (typeof Buffer !== 'undefined' && typeof Buffer.from === 'function') {
      return new Uint8Array(Buffer.from(raw, 'base64'));
    }
    const binary = atob(raw);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
    return out;
  }

  function encodeText(text) {
    return new TextEncoder().encode(String(text));
  }

  function decodeText(bytes) {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  }

  function normalizeKdf(kdf) {
    const input = kdf || {};
    const salt = typeof input.salt === 'string' ? input.salt : '';
    if (!salt) throw new CryptoError('缺少加密参数（salt）', 'invalid-envelope');
    // Reject ambiguous/noncanonical base64 rather than relying on browser
    // atob versus Node's more permissive Buffer decoder. Bound remote input
    // before decoding to avoid large allocations during key derivation.
    if (salt.length > 172 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(salt)) throw new CryptoError('加密参数（salt）不合法', 'invalid-envelope');
    let saltBytes;
    try { saltBytes = base64ToBytes(salt); } catch (_) { throw new CryptoError('加密参数（salt）不合法', 'invalid-envelope'); }
    if (!saltBytes.length || saltBytes.length > 128 || bytesToBase64(saltBytes) !== salt) throw new CryptoError('加密参数（salt）不合法', 'invalid-envelope');
    if (input.name !== undefined && input.name !== 'PBKDF2') throw new CryptoError('不支持的密钥派生算法', 'invalid-envelope');
    if (input.hash !== undefined && !['SHA-1', 'SHA-256'].includes(input.hash)) throw new CryptoError('不支持的密钥派生哈希算法', 'invalid-envelope');
    const iterations = Number(input.iterations);
    if (!Number.isSafeInteger(iterations) || iterations < MIN_ITERATIONS) {
      throw new CryptoError('加密参数（iterations）不合法', 'invalid-envelope');
    }
    if (iterations > MAX_ITERATIONS) {
      throw new CryptoError(
        '加密参数（iterations）超出上限（' + MAX_ITERATIONS + '），文件可能已被篡改',
        'invalid-envelope'
      );
    }
    return {
      name: 'PBKDF2',
      hash: input.hash === 'SHA-1' ? 'SHA-1' : 'SHA-256',
      iterations: Math.floor(iterations),
      salt,
    };
  }

  // KDF metadata is persisted both beside local ciphertext and in remote
  // envelopes. Compare the normalized algorithm parameters, not JSON property
  // order or incidental extra fields.
  function sameKdf(left, right) {
    try {
      const a = normalizeKdf(left), b = normalizeKdf(right);
      return a.name === b.name && a.hash === b.hash &&
        a.iterations === b.iterations && a.salt === b.salt;
    } catch (_) {
      return false;
    }
  }

  /** 由主密码派生 AES-GCM-256 密钥 */
  async function deriveKey(password, kdf) {
    const params = normalizeKdf(kdf);
    const subtle = webcrypto().subtle;
    const baseKey = await subtle.importKey('raw', encodeText(password), { name: 'PBKDF2' }, false, [
      'deriveKey',
    ]);
    return subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: base64ToBytes(params.salt),
        iterations: params.iterations,
        hash: params.hash,
      },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      true, // 需要导出原始密钥以便放进 session storage
      ['encrypt', 'decrypt']
    );
  }

  /** 生成一套新的 KDF 参数（每次启用 / 修改主密码都换新盐） */
  function createKdf(iterations) {
    return {
      name: 'PBKDF2',
      hash: 'SHA-256',
      iterations: Math.min(
        MAX_ITERATIONS,
        Math.max(MIN_ITERATIONS, Math.floor(Number(iterations) || DEFAULT_ITERATIONS))
      ),
      salt: bytesToBase64(randomBytes(SALT_BYTES)),
    };
  }

  /** 加密任意 JSON 文本，返回信封对象（每次都用新的随机 IV） */
  async function encryptText(plaintext, key, kdf) {
    const params = normalizeKdf(kdf);
    const subtle = webcrypto().subtle;
    const iv = randomBytes(IV_BYTES);
    const ciphertext = await subtle.encrypt(
      { name: 'AES-GCM', iv, tagLength: TAG_BITS },
      key,
      encodeText(plaintext)
    );
    return {
      format: FORMAT,
      version: ENVELOPE_VERSION,
      encrypted: true,
      kdf: params,
      cipher: { name: 'AES-GCM', iv: bytesToBase64(iv), tagLength: TAG_BITS },
      data: bytesToBase64(new Uint8Array(ciphertext)),
      updatedAt: new Date().toISOString(),
    };
  }

  /** 解密信封，返回明文 JSON 文本；主密码错误时抛 code='bad-key' */
  async function decryptText(envelope, key) {
    const env = envelope || {};
    if (env.encrypted !== true || typeof env.data !== 'string' || !env.cipher || !env.cipher.iv) {
      throw new CryptoError('不是有效的加密密码库文件', 'invalid-envelope');
    }
    const subtle = webcrypto().subtle;
    try {
      const plaintext = await subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: base64ToBytes(env.cipher.iv),
          tagLength: TAG_BITS,
        },
        key,
        base64ToBytes(env.data)
      );
      return decodeText(plaintext);
    } catch (err) {
      throw new CryptoError('主密码不正确，或文件已损坏', 'bad-key');
    }
  }

  /** 判断文本是不是加密信封；不是则返回 null（明文密码库 / 空文件） */
  function parseEnvelope(text) {
    const raw = String(text == null ? '' : text).trim();
    if (!raw || raw.charAt(0) !== '{') return null;
    let data;
    try {
      data = JSON.parse(raw);
    } catch (err) {
      return null;
    }
    if (!data || typeof data !== 'object') return null;
    if (data.encrypted !== true) return null;
    if (typeof data.data !== 'string' || !data.kdf || !data.cipher) return null;
    return data;
  }

  function serializeEnvelope(envelope) {
    return JSON.stringify(envelope, null, 2) + '\n';
  }

  // Rotation metadata must be checked against the authenticated plaintext, not
  // trusted merely because it appears beside an AES-GCM envelope. A checksum
  // detects accidental damage in plaintext mode; it is not authentication.
  const SYNC_FORMAT = 'pwdmg-sync-slot';
  const SYNC_VERSION_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  const SYNC_PARENT_ID = /^(?:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}|v1-[A-Za-z0-9_-]{43})$/i;
  const SYNC_PARENT_LIMIT = 256;
  async function syncChecksum(text) {
    const bytes = await webcrypto().subtle.digest('SHA-256', encodeText(text));
    return bytesToBase64(new Uint8Array(bytes));
  }

  async function syncVersionId(text) {
    return 'v1-' + (await syncChecksum(String(text))).replace(/=/g, '').split('+').join('-').split('/').join('_');
  }

  function validSyncLineage(versionId, parents) {
    if (!SYNC_VERSION_UUID.test(String(versionId || '')) || !Array.isArray(parents) || parents.length > SYNC_PARENT_LIMIT) return false;
    if (parents.some(id => typeof id !== 'string' || !SYNC_PARENT_ID.test(id) || id === versionId)) return false;
    return new Set(parents).size === parents.length;
  }

  function canonicalSyncTimestamp(value) {
    if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)) return false;
    const parsed = Date.parse(value);
    return Number.isFinite(parsed) && new Date(parsed).toISOString() === value;
  }

  async function encodeSyncSlot(vaultText, sequence, mode, retire, createdAt, lineage) {
    if (!Number.isSafeInteger(sequence) || sequence < 1 || typeof vaultText !== 'string') {
      throw new CryptoError('同步版本数据无效', 'invalid-sync-slot');
    }
    if (createdAt !== undefined && createdAt !== null && !canonicalSyncTimestamp(createdAt)) {
      throw new CryptoError('同步版本时间戳无效', 'invalid-sync-slot');
    }
    const retired = retire || [];
    if (!Array.isArray(retired) || retired.length > 3 || retired.some(x => typeof x !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(x))) throw new CryptoError('同步历史认证数据无效', 'invalid-sync-slot');
    if (lineage && !validSyncLineage(lineage.versionId, lineage.parents)) throw new CryptoError('同步版本继承关系无效', 'invalid-sync-slot');
    const payloadValue = { format: SYNC_FORMAT, version: 1, sequence, vault: vaultText, retired };
    if (createdAt) payloadValue.createdAt = createdAt;
    if (lineage) Object.assign(payloadValue, { versionId: lineage.versionId, parents: lineage.parents.slice() });
    const payload = JSON.stringify(payloadValue);
    if (mode && mode.encrypted) {
      if (!mode.key || !mode.kdf) throw new CryptoError('缺少同步加密密钥', 'invalid-key');
      const envelope = await encryptText(payload, mode.key, mode.kdf);
      const slot = { format: SYNC_FORMAT, version: 1, sequence, encrypted: true, envelope };
      if (createdAt) slot.createdAt = createdAt;
      if (lineage) Object.assign(slot, { versionId: lineage.versionId, parents: lineage.parents.slice() });
      return JSON.stringify(slot);
    }
    const slot = { format: SYNC_FORMAT, version: 1, sequence, encrypted: false, payload, checksum: await syncChecksum(payload) };
    if (createdAt) slot.createdAt = createdAt;
    if (lineage) Object.assign(slot, { versionId: lineage.versionId, parents: lineage.parents.slice() });
    return JSON.stringify(slot);
  }

  function inspectSyncSlot(text) {
    let slot;
    try { slot = JSON.parse(text); } catch (_) { throw new CryptoError('同步版本格式无效', 'invalid-sync-slot'); }
    if (!slot || slot.format !== SYNC_FORMAT || slot.version !== 1 || !Number.isSafeInteger(slot.sequence) || slot.sequence < 1 || typeof slot.encrypted !== 'boolean') {
      throw new CryptoError('同步版本格式无效', 'invalid-sync-slot');
    }
    if (slot.createdAt !== undefined && !canonicalSyncTimestamp(slot.createdAt)) throw new CryptoError('同步版本时间戳无效', 'invalid-sync-slot');
    const hasVersionId = Object.prototype.hasOwnProperty.call(slot, 'versionId');
    const hasParents = Object.prototype.hasOwnProperty.call(slot, 'parents');
    if (hasVersionId !== hasParents || (hasVersionId && !validSyncLineage(slot.versionId, slot.parents))) {
      throw new CryptoError('同步版本继承关系无效', 'invalid-sync-slot');
    }
    if (slot.encrypted && (!slot.envelope || !parseEnvelope(JSON.stringify(slot.envelope)))) {
      throw new CryptoError('同步版本加密信封无效', 'invalid-sync-slot');
    }
    if (!slot.encrypted && (typeof slot.payload !== 'string' || typeof slot.checksum !== 'string')) {
      throw new CryptoError('同步版本明文格式无效', 'invalid-sync-slot');
    }
    return slot;
  }

  async function decodeSyncSlot(text, key) {
    const slot = inspectSyncSlot(text);
    let plaintext;
    if (slot.encrypted) {
      if (!key) throw new CryptoError('请先解锁同步密码库', 'locked');
      plaintext = await decryptText(slot.envelope, key);
    } else {
      if (await syncChecksum(slot.payload) !== slot.checksum) throw new CryptoError('同步版本校验失败', 'invalid-sync-slot');
      plaintext = slot.payload;
    }
    let payload;
    try { payload = JSON.parse(plaintext); } catch (_) { throw new CryptoError('同步版本内容无效', 'invalid-sync-slot'); }
    if (!payload || payload.format !== SYNC_FORMAT || payload.version !== 1 || payload.sequence !== slot.sequence || typeof payload.vault !== 'string') {
      throw new CryptoError('同步版本序号或内容校验失败', 'invalid-sync-slot');
    }
    if (payload.createdAt !== undefined && !canonicalSyncTimestamp(payload.createdAt)) throw new CryptoError('同步版本时间戳无效', 'invalid-sync-slot');
    if ((slot.createdAt === undefined) !== (payload.createdAt === undefined) ||
        (slot.createdAt !== undefined && slot.createdAt !== payload.createdAt)) {
      throw new CryptoError('同步版本时间戳校验失败', 'invalid-sync-slot');
    }
    const slotHasLineage = Object.prototype.hasOwnProperty.call(slot, 'versionId');
    const payloadHasLineage = Object.prototype.hasOwnProperty.call(payload, 'versionId') || Object.prototype.hasOwnProperty.call(payload, 'parents');
    if (slotHasLineage !== payloadHasLineage ||
        (payloadHasLineage && (!validSyncLineage(payload.versionId, payload.parents) ||
          slot.versionId !== payload.versionId || JSON.stringify(slot.parents) !== JSON.stringify(payload.parents)))) {
      throw new CryptoError('同步版本继承关系校验失败', 'invalid-sync-slot');
    }
    const retired = payload.retired === undefined ? [] : payload.retired;
    if (!Array.isArray(retired) || retired.length > 3 || retired.some(x => typeof x !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(x))) throw new CryptoError('同步历史认证数据无效', 'invalid-sync-slot');
    return {
      sequence: slot.sequence,
      createdAt: payload.createdAt || null,
      vault: payload.vault,
      encrypted: slot.encrypted,
      envelope: slot.envelope || null,
      retired,
      versionId: payload.versionId || null,
      parents: payload.parents || [],
    };
  }

  /** 导出 / 导入原始密钥（base64），用于 storage.session 缓存 */
  async function exportKey(key) {
    const raw = await webcrypto().subtle.exportKey('raw', key);
    return bytesToBase64(new Uint8Array(raw));
  }

  async function importKey(base64) {
    const raw = base64ToBytes(base64);
    if (!raw.length) throw new CryptoError('密钥为空', 'invalid-key');
    return webcrypto().subtle.importKey('raw', raw, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
  }

  /** 密码强度提示（只用于 UI 提示，不强制） */
  function passwordHint(password) {
    const value = String(password || '');
    if (value.length < 8) return '至少 8 位';
    if (value.length >= 12) return '强度不错';
    return '建议 12 位以上';
  }

  return {
    FORMAT,
    ENVELOPE_VERSION,
    DEFAULT_ITERATIONS,
    MAX_ITERATIONS,
    MIN_ITERATIONS,
    CryptoError,
    randomBytes,
    bytesToBase64,
    base64ToBytes,
    deriveKey,
    createKdf,
    normalizeKdf,
    sameKdf,
    encryptText,
    decryptText,
    parseEnvelope,
    serializeEnvelope,
    encodeSyncSlot,
    syncChecksum,
    syncVersionId,
    inspectSyncSlot,
    decodeSyncSlot,
    exportKey,
    importKey,
    passwordHint,
  };
});
