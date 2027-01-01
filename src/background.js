/*!
 * pwdmg · 后台脚本（Chrome MV3 service worker / Firefox MV3 event page）
 *
 * 职责：
 *  1. 维护本地密码库缓存（storage.local；启用主密码后只存密文）
 *  2. 与 WebDAV 双向同步（ETag 乐观锁 + 按 updatedAt 合并 + 删除墓碑）
 *  3. 主密码（PBKDF2 + AES-GCM）解锁 / 锁定 / 启用 / 修改
 *  4. 接收内容脚本的“记录凭据”请求，并识别“密码已变化，需要确认更新”
 *  5. 向 popup / options 提供查询与增删改接口
 */
(function () {
  'use strict';

  const g = typeof globalThis !== 'undefined' ? globalThis : self;

  // Chrome 的 service worker 没有自动加载脚本的能力，用 importScripts 引入依赖。
  // Firefox 的 MV3 使用 background.scripts，manifest 里已经按顺序列出这些文件。
  if (typeof importScripts === 'function') {
    importScripts(
      '/src/shared/api.js',
      '/src/shared/util.js',
      '/src/shared/vault.js',
      '/src/shared/webdav.js',
      '/src/shared/crypto.js',
      '/src/shared/config-backup.js',
      '/src/shared/backup-providers.js',
      '/src/shared/main-sync.js',
      '/src/shared/multi-sync.js',
      '/src/shared/store.js'
    );
  }

  const { api, action } = g.PwdmgApi;
  const U = g.PwdmgUtil;
  const V = g.PwdmgVault;
  const D = g.PwdmgWebdav;
  const Crypto = g.PwdmgCrypto;
  const ConfigBackup = g.PwdmgConfigBackup;
  const S = g.PwdmgStore;

  const hasSyncSource = settings => !!(settings.syncSource || settings.webdavUrl);
  function syncIdentity(settings) {
    return JSON.stringify({
      syncSource: settings.syncSource, syncSourceId: settings.syncSourceId, syncGroupEnabled: settings.syncGroupEnabled,
      webdavUrl: settings.webdavUrl,
      authType: settings.authType, username: settings.username, password: settings.password,
      token: settings.token, noIfMatch: settings.noIfMatch, createDirs: settings.createDirs,
    });
  }
  const syncClient = settings => {
    if (settings.syncSource) {
      const client = g.PwdmgBackupProviders.createSyncClient(settings.syncSource);
      const source = Object.assign({}, settings.syncSource, { mainSync: true });
      client.rotation = g.PwdmgMainSync.create(source, g.PwdmgBackupProviders, Crypto, V);
      client.rotationConsent = settings.syncSource.syncConsent === true;
      return client;
    }
    const client = D.createClient(settings);
    const source = { name: '主同步', type: 'webdav', mainSync: true, url: client.url,
      username: settings.username, secret: settings.password, authType: settings.authType, token: settings.token };
    client.rotation = g.PwdmgMainSync.create(source, g.PwdmgBackupProviders, Crypto, V);
    return client;
  };

  const BACKUP_ALARM = 'pwdmg-config-backup';
  const SYNC_ALARM = 'pwdmg-sync';
  const RETRY_ALARM = 'pwdmg-retry';
  const MIN_IDLE_SECONDS = 15; // chrome.idle / browser.idle 允许的最小检测间隔
  const BADGE_COLOR = { ok: '#2563eb', dirty: '#f59e0b', error: '#dc2626', locked: '#64748b' };
  const CACHE_WRITE_UNCONFIRMED_NOTICE = '本地密码库写入结果无法确认；已暂停密码库修改和同步，请重新启动扩展并核对数据。';
  const MIN_MASTER_PASSWORD = 8;

  let cache = null;
  let cachePromise = null;
  let syncChain = Promise.resolve();
  let securityChain = Promise.resolve();
  let syncSourceSetRevision = 0;
  let lockInProgress = false;
  let groupRestoreUnconfirmed = false;
  let groupRestoreCommitInProgress = false;
  let groupDisableUnconfirmed = false;
  let groupRekeyUnconfirmed = false;
  let backupMasterUnconfirmed = false;
  let localCacheWriteUnconfirmed = false;
  let vaultCommitInProgress = false;
  let vaultSecurityTransitionInProgress = false;
  let encryptionTransitionPending = false;
  let persistedCacheRecord;
  let persistedCacheRecordKnown = false;
  let localStorageRestricted = false;
  if (api.storage && api.storage.local && typeof api.storage.local.setAccessLevel === 'function') {
    try {
      Promise.resolve(api.storage.local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' }))
        .then(() => { localStorageRestricted = true; }).catch(() => undefined);
    } catch (_) { /* Firefox / older browsers may not support this API. */ }
  }
  let initialSyncStarted = false;
  let lastAttemptAt = 0;
  let followUpTimer = null;
  let consecutiveFailures = 0;
  const recentCaptures = new Map();

  /* ------------------------------------------------------------------ *
   * 小工具
   * ------------------------------------------------------------------ */

  function errText(err) {
    if (!err) return '未知错误';
    if (typeof err === 'string') return err;
    return err.message || String(err);
  }

  function syncSourceLabel(source) {
    const type = String(source && source.type || 'webdav').toLowerCase();
    const typeName = ({ webdav: 'WebDAV', s3: 'S3', r2: 'R2', telegram: 'Telegram' })[type] || '存储源';
    let name = String(source && source.name || '').trim().replace(/[\r\n\u2028\u2029]+/g, ' ');
    let host = '';
    if (type === 'webdav') {
      try { host = new URL(source && source.url).host; } catch (_) { /* legacy or invalid URL */ }
    }
    if (!name) name = host || '未命名';
    return `${typeName}「${name}」${host && name !== host ? `（${host}）` : ''}`;
  }

  function primarySyncSourceLabel(settings) {
    const source = settings && settings.syncSource
      ? Object.assign({}, settings.syncSource, { name: settings.syncSource.name || settings.syncSourceName || '主同步源' })
      : { type: 'webdav', url: settings && settings.webdavUrl, name: settings && settings.syncSourceName || '旧版主同步源' };
    return syncSourceLabel(source);
  }

  function singleSyncFailure(settings, phase, error) {
    return `单源同步结果：本轮仅尝试 1 个主同步源（${primarySyncSourceLabel(settings)}）；${phase}阶段未完成：${error}`;
  }

  function summarizeGroupSync(sources, statuses) {
    const statusById = new Map((statuses || []).map(status => [status.id, status]));
    const sourceStatuses = (sources || []).map(source => {
      const status = statusById.get(source.id);
      return {
        id: source.id,
        name: String(source.name || ''),
        type: String(source.type || 'webdav'),
        label: syncSourceLabel(source),
        ok: status ? !!status.ok : null,
        phase: status && status.phase || 'unknown',
        error: status && !status.ok ? errText(status.error) : status ? '' : '本轮未收到该来源状态',
      };
    });
    const succeeded = sourceStatuses.filter(status => status.ok === true).length;
    const failed = sourceStatuses.filter(status => status.ok === false).length;
    const unknown = sourceStatuses.filter(status => status.ok === null).length;
    const total = sourceStatuses.length;
    const phaseName = phase => phase === 'read' ? '读取' : phase === 'write' ? '写入' : '同步';
    const details = sourceStatuses.map(status => {
      const outcome = status.ok === true ? '成功'
        : status.ok === false ? phaseName(status.phase) + '失败'
          : '状态未确认';
      return `${status.label}：${outcome}${status.error ? `（${status.error}）` : ''}`;
    });
    const message = `多源同步结果（共 ${total} 个来源）：成功 ${succeeded}，失败 ${failed}，状态未确认 ${unknown}。${details.join('；')}`;
    return { total, succeeded, failed, unknown, message, sources: sourceStatuses };
  }

  function lockedError(message) {
    const err = new Error(message || '密码库已加密，请先解锁');
    err.code = 'locked';
    return err;
  }

  function vaultCommitError() {
    const err = new Error('本地密码库正在提交；已暂停并发同步和备份，请稍后重试');
    err.code = 'vault-commit-in-progress';
    return err;
  }

  function serialize(task) {
    const run = syncChain.then(task, task);
    syncChain = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }

  let vaultMutationChain = Promise.resolve();
  function serializeVaultMutation(task) {
    const run = vaultMutationChain.then(task, task);
    vaultMutationChain = run.then(() => undefined, () => undefined);
    return run;
  }

  function vaultSecurityTransitionError() {
    const err = new Error('密码库正在更改加密状态；已暂停新修改和自动配置备份，请稍后重试');
    err.code = 'vault-security-transition';
    return err;
  }

  async function withVaultSecurityTransition(task) {
    if (vaultSecurityTransitionInProgress) throw vaultSecurityTransitionError();
    // Close the gate before draining, so no queued write can slip behind the
    // snapshot used by a key migration or encryption-mode change.
    vaultSecurityTransitionInProgress = true;
    try {
      await vaultMutationChain;
      return await task();
    } finally {
      vaultSecurityTransitionInProgress = false;
    }
  }

  // Encryption/key state changes cannot overlap: a lock must not invalidate a
  // key rotation halfway through its remote commit. The caller waits for it.
  function serializeSecurity(task) {
    const run = securityChain.then(task, task);
    securityChain = run.then(() => undefined, () => undefined);
    return run;
  }

  /**
   * Schedule an encrypted connection-config backup after a config change.
   * Vault mutations deliberately do not call this; vault data uses sync only.
   */
  function scheduleAutoConfigBackup() {
    api.storage.local.get('backupAutoKey').then(data => {
      if (data.backupAutoKey) api.alarms.create(BACKUP_ALARM, { delayInMinutes: 0.5 });
    }).catch(() => {
      // The alarm rechecks the setting before it uploads any configuration.
      try { api.alarms.create(BACKUP_ALARM, { delayInMinutes: 5 }); } catch (_) { /* browser alarm unavailable */ }
    });
  }

  function bumpRev(c) {
    c.rev = (c.rev || 0) + 1;
    return c.rev;
  }

  function senderWebUrl(message, sender) {
    const candidates = [
      sender && sender.url,
      sender && sender.tab && sender.tab.url,
      message && message.url,
    ];
    for (const candidate of candidates) {
      if (U.isWebUrl(candidate)) return candidate;
    }
    return '';
  }

  function isLocked(c) {
    return lockInProgress || groupRestoreCommitInProgress || groupRestoreUnconfirmed || groupDisableUnconfirmed || groupRekeyUnconfirmed || (!!c.encrypted && !c.key);
  }

  async function setBadge(text, color) {
    const a = action();
    if (!a) return;
    try {
      await a.setBadgeBackgroundColor({ color: color || BADGE_COLOR.ok });
      await a.setBadgeText({ text: text || '' });
    } catch (err) {
      /* 某些浏览器不支持，忽略 */
    }
  }

  async function refreshBadge() {
    const a = action();
    if (!a) return;
    const s = await S.getSettings();
    const c = await getCache();
    let text = '';
    let color = BADGE_COLOR.ok;
    let title = '秦二密码管理 · WebDAV 同步';

    if (localCacheWriteUnconfirmed) {
      text = '!';
      color = BADGE_COLOR.error;
      title += ' · ' + CACHE_WRITE_UNCONFIRMED_NOTICE;
    } else if (!hasSyncSource(s)) {
      title += '（未配置 WebDAV）';
    } else if (isLocked(c)) {
      text = '锁';
      color = BADGE_COLOR.locked;
      title += ' · 已加密（未解锁）';
    } else if (c.lastError) {
      text = '!';
      color = BADGE_COLOR.error;
      title += ' · 同步失败：' + c.lastError;
    } else if (c.dirty) {
      text = '•';
      color = BADGE_COLOR.dirty;
      title += ' · 有改动待上传';
    } else {
      title +=
        ' · 已同步 ' + U.formatRelativeTime(c.lastSyncAt) + ' · ' + c.vault.entries.length + ' 个账号' +
        (c.encrypted ? '（已加密）' : '');
    }
    await setBadge(text, color);
    try {
      await a.setTitle({ title });
    } catch (err) {
      /* ignore */
    }
  }

  /* ------------------------------------------------------------------ *
   * 缓存（明文在内存，落盘时按需加密）
   * ------------------------------------------------------------------ */

  function emptyCache() {
    return {
      vault: V.empty(),
      etag: null,
      lastSyncAt: null,
      lastError: null,
      dirty: false,
      rev: 0,
      encrypted: false,
      kdf: null,
      key: null,
      cipher: null,
      locked: false,
      notice: '',
      remoteKeyConflict: false,
    };
  }

  function cloneStorageValue(value) {
    return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
  }

  function stableStorageValue(value) {
    if (Array.isArray(value)) return '[' + value.map(stableStorageValue).join(',') + ']';
    if (value && typeof value === 'object') {
      return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + stableStorageValue(value[key])).join(',') + '}';
    }
    return JSON.stringify(value);
  }

  function sameStorageValue(left, right) {
    return stableStorageValue(left) === stableStorageValue(right);
  }

  async function setLocalStorageConfirmed(items, label, onUnconfirmed) {
    try { await api.storage.local.set(items); }
    catch (writeError) {
      let actual;
      try { actual = await api.storage.local.get(Object.keys(items)); }
      catch (readError) {
        const error = new Error((label || '本地存储') + '提交结果未确认：' + errText(writeError) + '；回读失败：' + errText(readError));
        error.code = 'storage-write-unconfirmed';
        if (onUnconfirmed) onUnconfirmed(error);
        throw error;
      }
      const keys = Object.keys(items);
      const matches = keys.map(key => Object.prototype.hasOwnProperty.call(actual || {}, key) && sameStorageValue(actual[key], items[key]));
      if (matches.every(Boolean)) return;
      const partial = keys.length > 1 && matches.some(Boolean);
      const error = new Error((label || '本地存储') + (partial ? '部分提交，结果未确认：' : '写入失败：') + errText(writeError));
      if (partial) {
        error.code = 'storage-write-unconfirmed';
        if (onUnconfirmed) onUnconfirmed(error);
      }
      throw error;
    }
  }

  async function removeLocalStorageConfirmed(keys, label, onUnconfirmed) {
    const list = Array.isArray(keys) ? keys : [keys];
    try { await api.storage.local.remove(keys); }
    catch (writeError) {
      let actual;
      try { actual = await api.storage.local.get(list); }
      catch (readError) {
        const error = new Error((label || '本地存储') + '清除结果未确认：' + errText(writeError) + '；回读失败：' + errText(readError));
        error.code = 'storage-write-unconfirmed';
        if (onUnconfirmed) onUnconfirmed(error);
        throw error;
      }
      if (list.every(key => !Object.prototype.hasOwnProperty.call(actual || {}, key))) return;
      throw new Error((label || '本地存储') + '清除失败：' + errText(writeError));
    }
  }

  function rememberPersistedCacheRecord(record) {
    persistedCacheRecord = record == null ? undefined : cloneStorageValue(record);
    persistedCacheRecordKnown = true;
  }

  function cacheRecordFields(c) {
    return {
      etag: c.etag || null,
      lastSyncAt: c.lastSyncAt || null,
      lastError: c.lastError || null,
      dirty: !!c.dirty,
      rev: c.rev || 0,
      encrypted: !!c.encrypted,
      kdf: c.kdf || null,
      notice: c.notice || '',
      remoteKeyConflict: !!c.remoteKeyConflict,
    };
  }

  function snapshotCache(c) {
    return {
      cache: c,
      vault: c.vault,
      key: c.key,
      cipher: c.cipher,
      fields: cacheRecordFields(c),
      fieldsText: stableStorageValue(cacheRecordFields(c)),
      kdfText: stableStorageValue(c.kdf),
    };
  }

  function cacheMatchesSnapshot(snapshot) {
    const c = cache;
    return c === snapshot.cache && c.vault === snapshot.vault && c.key === snapshot.key &&
      c.cipher === snapshot.cipher && stableStorageValue(cacheRecordFields(c)) === snapshot.fieldsText &&
      stableStorageValue(c.kdf) === snapshot.kdfText;
  }

  function reportedCacheNotice(c) {
    return [localCacheWriteUnconfirmed ? CACHE_WRITE_UNCONFIRMED_NOTICE : '', c.notice || ''].filter(Boolean).join(' ');
  }

  async function getKey(c) {
    if (c && c.key) return c.key;
    const raw = await S.readSessionKey();
    if (raw) {
      try {
        return await Crypto.importKey(raw);
      } catch (err) {
        /* 会话密钥损坏，继续尝试本机记住的密钥 */
      }
    }
    // 共享电脑模式：禁止用「本机记住」的密钥自动恢复，必须手动输主密码解锁
    try {
      const settings = await S.getSettings();
      if (settings && settings.sharedMode) return null;
    } catch (err) {
      // If the shared-mode setting is unavailable, do not assume this is a
      // trusted device and recover a persistent key.
      return null;
    }
    // 「记住本机」：会话密钥丢了（浏览器重启 / 新会话）时，用本地记住的密钥恢复，
    // 主密码不需要再输入。密钥过期或损坏时统一返回 null（保持锁定）。
    const remembered = await S.readRememberedKey();
    if (!remembered) return null;
    try {
      const key = await Crypto.importKey(remembered);
      await S.writeSessionKey(remembered).catch(() => undefined);
      return key;
    } catch (err) {
      await S.clearRememberedKey().catch(() => undefined);
      return null;
    }
    // 注：过期记录已在 store 里换成「expired 标记」，这里readRememberedKey() 返回 null
  }

  async function hydrateCache(record) {
    const settings = await S.getSettings();
    const base = emptyCache();

    if (!record) {
      // 本地缓存丢了（清过扩展数据 / 缓存损坏），但设置里写着“启用了加密”。
      // 不能直接当成锁定：如果远端也是明文，那就再也没有任何 KDF 参数，
      // 用户会卡在“解锁失败 → 关闭加密也要求先解锁”的死循环里。
      // 这里先按未加密处理，等 performSync 读到远端真实内容再决定：
      //   远端是信封 → 自动进入锁定态，照常用主密码解锁；
      //   远端是明文 → 恢复成明文模式，并在设置页提示重新启用加密。
      return base;
    }

    base.etag = record.etag || null;
    base.lastSyncAt = record.lastSyncAt || null;
    base.lastError = record.lastError || null;
    base.dirty = !!record.dirty;
    base.rev = Number(record.rev) || 0;
    base.encrypted = !!record.encrypted;
    base.cipher = record.cipher || null;
    // The cipher envelope is the source of truth for how this local ciphertext
    // was sealed. The record-level KDF is retained for older cache versions,
    // but must not override the parameters needed to unlock record.cipher.
    base.kdf = (record.cipher && record.cipher.kdf) || record.kdf || null;
    base.notice = typeof record.notice === 'string' ? record.notice : '';
    base.remoteKeyConflict = !!record.remoteKeyConflict || base.notice === '远端密码库已重加密（其他设备可能改过主密码），请重新输入当前主密码';

    if (record.cipher) {
      base.encrypted = true;
      const key = await getKey(base);
      if (!key) {
        base.locked = true;
        return base;
      }
      try {
        base.vault = V.parseStrict(await Crypto.decryptText(record.cipher, key));
        base.key = key;
      } catch (err) {
        base.locked = true;
        base.vault = V.empty();
        await S.writeSessionKey(null);
        // 密钥解不开（远端换过主密码 / 文件损坏）：本机记住的密钥同样失效
        await S.clearRememberedKey();
      }
      return base;
    }

    if (record.vault) base.vault = V.normalize(record.vault);
    if (settings.encryptVault) {
      // 记录是明文但设置要求加密：保持明文直到重新启用加密（避免把明文误判为已加密）
      base.encrypted = false;
    }
    if (!base.kdf) base.encrypted = !!record.encrypted;
    return base;
  }

  function getCache() {
    if (cache) return Promise.resolve(cache);
    if (!cachePromise) {
      cachePromise = S.readCacheRecord()
        .then((record) => { rememberPersistedCacheRecord(record); return hydrateCache(record); })
        .then((value) => {
          cache = value;
          cachePromise = null;
          return cache;
        })
        .catch((err) => {
          cachePromise = null;
          throw err;
        });
    }
    return cachePromise;
  }

  let persistChain = Promise.resolve();
  function persist(additionalData, options) {
    const transactionalMutation = !!(options && options.transactionalMutation);
    const restoreJournalManaged = !!(additionalData && Object.prototype.hasOwnProperty.call(additionalData, 'syncGroupRestore'));
    const task = persistChain.then(() => persistCurrent(additionalData, { transactionalMutation, restoreJournalManaged })).catch(error => {
      if (!transactionalMutation && !restoreJournalManaged && error && error.cacheWriteState === 'not-committed') localCacheWriteUnconfirmed = true;
      throw error;
    });
    persistChain = task.then(() => undefined, () => undefined);
    return task;
  }

  function cacheWriteError(message, state, cause) {
    const error = new Error(message);
    error.code = 'local-cache-write-' + state;
    error.cacheWriteState = state;
    if (cause) error.cause = cause;
    return error;
  }

  function storedItemsMatch(actual, expected) {
    return Object.keys(expected).every(key => Object.prototype.hasOwnProperty.call(actual || {}, key) && sameStorageValue(actual[key], expected[key]));
  }

  async function persistCurrent(additionalData, options) {
    const transactionalMutation = !!(options && options.transactionalMutation);
    const restoreJournalManaged = !!(options && options.restoreJournalManaged);
    if (vaultCommitInProgress && !transactionalMutation && !restoreJournalManaged) throw vaultCommitError();
    if (groupDisableUnconfirmed) throw new Error('关闭加密的本地提交结果未确认，请重新启动扩展后重试');
    if (groupRestoreUnconfirmed && !(additionalData && additionalData.syncGroupRestore)) throw new Error('本地恢复提交结果未确认，请重新启动扩展后重试');
    if (!cache) return;

    let committedDuringCall = false;
    try {
      // Encryption and storage are asynchronous. Retry from a fresh snapshot if
      // a vault edit lands while an older snapshot is being prepared or saved.
      for (let attempt = 0; attempt < 4; attempt++) {
        const snapshot = snapshotCache(cache);
        const record = Object.assign({}, snapshot.fields);
        if (snapshot.fields.encrypted) {
          if (snapshot.key && snapshot.fields.kdf) {
            const plaintext = V.serialize(snapshot.vault);
            record.cipher = await Crypto.encryptText(plaintext, snapshot.key, snapshot.fields.kdf);
          } else if (snapshot.cipher) {
            record.cipher = snapshot.cipher;
          } else {
            throw lockedError('无法安全保存本地密码库');
          }
        } else {
          record.vault = V.normalize(snapshot.vault);
        }
        if (!cacheMatchesSnapshot(snapshot)) continue;

        const items = Object.assign({}, additionalData || {}, { vaultCache: record });
        const baselineKnown = persistedCacheRecordKnown;
        const baseline = baselineKnown ? cloneStorageValue(persistedCacheRecord) : undefined;
        let confirmed = false;
        try {
          await S.writeCacheRecord(record, additionalData);
          confirmed = true;
        } catch (writeError) {
          let actual;
          try {
            actual = await api.storage.local.get(Object.keys(items));
          } catch (verifyError) {
            if (!restoreJournalManaged) localCacheWriteUnconfirmed = true;
            throw cacheWriteError('本地密码库写入失败，且无法核实是否已保存：' + errText(writeError) + '；核验失败：' + errText(verifyError), 'unconfirmed', writeError);
          }
          if (storedItemsMatch(actual, items)) {
            // The API response may be lost after storage committed. Exact
            // read-back makes this an acknowledged write, not a failure.
            confirmed = true;
          } else {
            const cacheOnlyWrite = Object.keys(items).length === 1 && Object.prototype.hasOwnProperty.call(items, 'vaultCache');
            const actualRecord = Object.prototype.hasOwnProperty.call(actual || {}, 'vaultCache') ? actual.vaultCache : undefined;
            const unchanged = cacheOnlyWrite && baselineKnown && sameStorageValue(actualRecord, baseline);
            const state = unchanged && !committedDuringCall ? 'not-committed' : 'unconfirmed';
            if (state === 'unconfirmed' && !restoreJournalManaged) localCacheWriteUnconfirmed = true;
            throw cacheWriteError('本地密码库写入失败' + (state === 'unconfirmed' ? '，当前状态无法确认' : '') + '：' + errText(writeError), state, writeError);
          }
        }
        if (confirmed) {
          committedDuringCall = true;
          rememberPersistedCacheRecord(record);
        }
        if (!cacheMatchesSnapshot(snapshot)) continue;
        // Do not publish a newly encrypted cache cipher until its storage write
        // is confirmed; otherwise a later retry could mistake it for durable.
        if (snapshot.fields.encrypted && record.cipher) snapshot.cache.cipher = record.cipher;
        localCacheWriteUnconfirmed = false;
        if (localStorageRestricted) notifyTabs().catch(() => undefined);
        return record;
      }
      const state = committedDuringCall ? 'unconfirmed' : 'not-committed';
      if (state === 'unconfirmed' && !restoreJournalManaged) localCacheWriteUnconfirmed = true;
      throw cacheWriteError('密码库在本地写入期间持续变化，最新状态' + (state === 'unconfirmed' ? '尚未确认' : '未保存'), state);
    } catch (error) {
      if (!error.cacheWriteState) {
        error.cacheWriteState = committedDuringCall ? 'unconfirmed' : 'not-committed';
        if (!error.code) error.code = 'local-cache-write-' + error.cacheWriteState;
      }
      if (error.cacheWriteState === 'unconfirmed' && !restoreJournalManaged) localCacheWriteUnconfirmed = true;
      throw error;
    }
  }

  const CACHE_MUTATION_FIELDS = ['vault', 'cipher', 'dirty', 'rev', 'encrypted', 'key', 'kdf', 'locked', 'etag', 'lastSyncAt', 'lastError', 'notice', 'remoteKeyConflict', 'encryptionDisabled'];
  const CACHE_MUTABLE_RESULT_FIELDS = new Set(['encrypted', 'key', 'kdf', 'locked', 'dirty', 'etag', 'lastSyncAt', 'lastError', 'notice', 'remoteKeyConflict', 'encryptionDisabled']);

  function cacheMutationState(c) {
    const state = {};
    for (const field of CACHE_MUTATION_FIELDS) state[field] = field === 'rev' ? (c.rev || 0) : c[field];
    return state;
  }

  function cacheMutationMatches(c, state) {
    return CACHE_MUTATION_FIELDS.every(field => Object.is(field === 'rev' ? (c.rev || 0) : c[field], state[field]));
  }

  function restoreCacheMutationState(c, state) {
    for (const field of CACHE_MUTATION_FIELDS) c[field] = state[field];
  }

  function commitVaultMutation(c, update, options) {
    return serializeVaultMutation(async () => {
      if (localCacheWriteUnconfirmed) throw new Error('本地密码库写入结果未确认，已暂停修改；请重新启动扩展并核对数据');
      if (vaultSecurityTransitionInProgress) throw vaultSecurityTransitionError();
      if (cache !== c) throw new Error('密码库状态已重新载入，请刷新后重试');
      if (isLocked(c) || groupDisableUnconfirmed) throw lockedError('密码库正在锁定或迁移，暂时不能修改');
      const opts = options || {};
      if (opts.expectedVault !== undefined && c.vault !== opts.expectedVault) throw new Error('密码库在保存前发生变化，请刷新后重试');
      if (opts.expectedRev !== undefined && (c.rev || 0) !== opts.expectedRev) throw new Error('密码库在保存前发生变化，请刷新后重试');
      if (vaultCommitInProgress) throw vaultCommitError();
      const previous = cacheMutationState(c);
      vaultCommitInProgress = true;
      try {
        const outcome = typeof update === 'function' ? await update(c.vault, c) : { vault: update };
        if (!outcome || !Object.prototype.hasOwnProperty.call(outcome, 'vault')) throw new Error('密码库变更无效');
        const nextVault = outcome.vault;
        const fields = outcome.fields && typeof outcome.fields === 'object' ? outcome.fields : {};
        const hasFields = Object.keys(fields).some(field => CACHE_MUTABLE_RESULT_FIELDS.has(field));
        if ((outcome.changed === false || nextVault === c.vault) && !hasFields) return outcome.output;
        c.vault = nextVault;
        for (const [field, value] of Object.entries(fields)) {
          if (CACHE_MUTABLE_RESULT_FIELDS.has(field)) c[field] = value;
        }
        if (!Object.prototype.hasOwnProperty.call(fields, 'dirty')) c.dirty = true;
        const mutationRev = bumpRev(c);
        const expected = cacheMutationState(c);
        try {
          await persist(undefined, { transactionalMutation: true });
          return outcome.output;
        } catch (error) {
          const unchanged = cache === c && cacheMutationMatches(c, expected);
          if (error.cacheWriteState === 'not-committed' && unchanged) {
            restoreCacheMutationState(c, previous);
            // Keep the in-process revision monotonic so an in-flight sync notices
            // that the transient candidate was discarded.
            c.rev = mutationRev + 1;
            throw new Error('本地密码库写入失败；本次变更已撤销并保留原数据：' + errText(error));
          }
          if (error.cacheWriteState === 'unconfirmed' && unchanged) {
            // An idempotent retry can resolve a lost storage response without
            // exposing an unconfirmed in-memory edit to sync or automatic backup.
            try {
              await persist(undefined, { transactionalMutation: true });
              return outcome.output;
            } catch (retryError) {
              localCacheWriteUnconfirmed = true;
              throw new Error(CACHE_WRITE_UNCONFIRMED_NOTICE + ' ' + errText(retryError));
            }
          }
          localCacheWriteUnconfirmed = true;
          throw new Error(CACHE_WRITE_UNCONFIRMED_NOTICE + ' ' + errText(error));
        }
      } finally {
        vaultCommitInProgress = false;
      }
    });
  }

  /* ------------------------------------------------------------------ *
   * 同步
   * ------------------------------------------------------------------ */

  /** 读取远端并解密（如需要）；locked 为 true 表示缺少密钥 */
  /* ------------------------------------------------------------------ *
   * 历史快照：每次覆盖远端前，把旧文件留在本地一份
   *
   * - 加密库存的是密文信封，不会因为快照而多一份明文
   * - 条数与总体积都有限制，避免把 storage.local 撑爆
   * ------------------------------------------------------------------ */

  const HISTORY_MAX = 5;
  const HISTORY_MAX_BYTES = 4 * 1024 * 1024;

  let historyChain = Promise.resolve();
  function queueHistory(task) {
    const result = historyChain.then(task, task);
    historyChain = result.then(() => undefined, () => undefined);
    return result;
  }
  function rememberHistory(kind, text) { return queueHistory(() => rememberHistoryInternal(kind, text)); }
  function encryptPlainHistory(c) { return queueHistory(() => encryptPlainHistoryInternal(c)); }
  function rekeyHistory(oldKey, newMode) { return queueHistory(() => rekeyHistoryInternal(oldKey, newMode)); }

  async function rememberHistoryInternal(kind, text) {
    let value = String(text == null ? '' : text);
    if (!value.trim()) return false;
    const c = await getCache();
    if (c.encrypted && !Crypto.parseEnvelope(value)) {
      const key = c.key || (await getKey(c));
      if (!key || !c.kdf) throw lockedError('无法安全保存快照：请先解锁');
      value = Crypto.serializeEnvelope(await Crypto.encryptText(value, key, c.kdf));
    }
    // Do not evict existing snapshots when a new one cannot fit at all.
    if (value.length > HISTORY_MAX_BYTES) return false;
    const list = await S.readHistory();
    if (list.length && list[0].text === value) return true;
    const entry = { id: U.uid(), at: U.nowIso(), kind: String(kind || 'snapshot'), bytes: value.length, text: value };
    list.unshift(entry);

    const kept = [];
    let total = 0;
    for (const item of list) {
      total += item.text.length;
      if (kept.length >= HISTORY_MAX || total > HISTORY_MAX_BYTES) break;
      kept.push(item);
    }
    await S.writeHistory(kept);
    return kept.includes(entry);
  }

  async function snapshotRemoteBeforeWrite(text) {
    if (text && !(await rememberHistory('remote', text))) {
      throw new Error('远端内容过大，无法保存安全快照；为防止中断导致数据丢失，已停止覆盖');
    }
  }

  // Older versions stored local snapshots in plaintext even for encrypted vaults.
  async function encryptPlainHistoryInternal(c) {
    if (!c.encrypted || !c.key || !c.kdf) return;
    const list = await S.readHistory();
    let changed = false;
    const next = [];
    for (const item of list) {
      if (Crypto.parseEnvelope(item.text)) { next.push(item); continue; }
      const text = Crypto.serializeEnvelope(await Crypto.encryptText(item.text, c.key, c.kdf));
      next.push(Object.assign({}, item, { text, bytes: text.length }));
      changed = true;
    }
    if (changed) await S.writeHistory(next);
  }

  /**
   * 主密码变更 / 关闭加密后，历史快照里的密文也得跟着换密钥，
   * 否则旧快照会变成“解不开的垃圾”（恢复时报主密码错误）。
   */
  async function rekeyHistoryInternal(oldKey, newMode) {
    const list = await S.readHistory();
    if (!list.length) return;
    let changed = false;
    const next = [];
    for (const item of list) {
      const envelope = Crypto.parseEnvelope(item.text);
      if (!envelope) {
        next.push(item);
        continue;
      }
      let plain = null;
      try {
        plain = await Crypto.decryptText(envelope, oldKey);
      } catch (err) {
        next.push(item); // 不是这把钥匙加密的，原样保留
        continue;
      }
      let text;
      if (newMode && newMode.encrypted) {
        text = Crypto.serializeEnvelope(await Crypto.encryptText(plain, newMode.key, newMode.kdf));
      } else {
        text = plain; // 关闭加密：快照也转成明文，之后仍然可以恢复
      }
      next.push(Object.assign({}, item, { text, bytes: text.length }));
      changed = true;
    }
    if (changed) await S.writeHistory(next);
  }

  function describeHistory(list) {
    return (list || []).map((item) => {
      const envelope = Crypto.parseEnvelope(item.text);
      let entries = null;
      if (!envelope) {
        try {
          entries = V.parseStrict(item.text).entries.length;
        } catch (err) {
          entries = null;
        }
      }
      return {
        id: item.id || null,
        at: item.at,
        kind: item.kind,
        bytes: item.bytes || item.text.length,
        entries,
        encrypted: !!envelope,
      };
    });
  }

  /* 以本地为准强制写远端：不合并远端内容，成功后清理 dirty。
     远端文件损坏、需要回滚时都走这里。 */
  async function forcePushLocal(c, settings) {
    if (vaultCommitInProgress) return { ok: false, pending: true, error: vaultCommitError().message };
    if (localCacheWriteUnconfirmed) return { ok: false, pending: true, error: CACHE_WRITE_UNCONFIRMED_NOTICE };
    if (settings.syncGroupEnabled) {
      const restored = await startGroupRestore(c, c.vault, settings, c.rev || 0);
      if (!restored.ok) return restored;
      return { ok: !!(restored.sync && restored.sync.ok), entries: restored.entries, pending: !!(restored.sync && restored.sync.pending), error: restored.sync && restored.sync.error };
    }
    const key = c.key || (await getKey(c));
    if (c.encrypted && (!key || !c.kdf)) return { ok: false, code: 'locked', error: '请先解锁' };

    const client = syncClient(settings);
    const directRotationReplace = !!client.rotation;
    const previousSyncError = c.lastError;
    let written = null;
    let writtenRev = c.rev || 0;

    try {
      const compat = !!settings.noIfMatch && !client.rotation;
      const maxAttempts = compat ? 1 : 3;
      for (let attempt = 0; attempt < maxAttempts && !written; attempt++) {
        const conditional = !compat;
        let etag = null;
        let remoteSnapshot = '';
        let remoteMissing = false;
        let remoteExists = false;
        let versionProtocol, expectedHeads;
        if (directRotationReplace) {
          // This button is an explicit user-authorized replacement. A readable
          // remote snapshot is still useful for recovery, but probing/decoding
          // old slots is best-effort only and can never block the local write.
          remoteExists = true;
          if (!c.remoteKeyConflict && !c.lastError) {
            try {
              const remote = await client.rotation.readForForce(key);
              remoteExists = remote.exists;
              versionProtocol = remote.versionProtocol;
              expectedHeads = remote.versionHeads;
              if (remote.exists) remoteSnapshot = remote.vault ? V.serialize(remote.vault) : (remote.text || '');
            } catch (_) { /* unreadable, mismatched-key, or full history is replaceable */ }
          }
        } else {
          try {
            const remote = await client.read();
            remoteExists = remote.exists;
            remoteMissing = !remote.exists;
            if (remote.exists) {
              etag = remote.etag || null;
              remoteSnapshot = remote.text || '';
            }
          } catch (err) {
            // HTML 响应无法获取可靠的条件写入标识，仅允许用户明确选择兼容模式后覆盖。
            if (!err || err.code !== 'html' || !compat) {
              return { ok: false, error: errText(err) };
            }
          }
        }

        try {
          if (remoteExists && remoteSnapshot) await snapshotRemoteBeforeWrite(remoteSnapshot);
          // A failed or unverifiable forced write must remain pending locally.
          if (!c.dirty) { c.dirty = true; await persist(); }
          writtenRev = c.rev || 0;
          written = await writeVault(client, settings, c.vault, client.rotation ? etag : conditional ? etag : null, {
            encrypted: c.encrypted,
            key,
            kdf: c.kdf,
            conditional,
            createOnly: remoteMissing,
            remoteExists,
            forceReplace: directRotationReplace,
            versionProtocol,
            expectedHeads,
          });
        } catch (err) {
          // 后台自动同步可能正在上传，etag 过期就拿最新的再覆盖一次
          if (err.code !== 'conflict' || !conditional) throw err;
        }
      }
      if (!written) throw new Error('覆盖远端失败：重试次数已用尽');

      c.key = c.encrypted ? key : c.key;
      c.etag = client.rotation ? null : written.etag || null;
      c.dirty = (c.rev || 0) !== writtenRev;
      c.lastError = null;
      c.remoteKeyConflict = false;
      if (c.notice && c.notice === previousSyncError) c.notice = '';
      c.lastSyncAt = U.nowIso();
      await persist();
      await refreshBadge();
      if (c.dirty) scheduleFollowUpSync();
      return { ok: true, entries: c.vault.entries.length, etag: c.etag, pending: c.dirty };
    } catch (err) {
      c.lastError = errText(err);
      await persist();
      await refreshBadge();
      return { ok: false, error: errText(err) };
    }
  }

  async function readRemoteVault(client, key) {
    if (client.rotation) return client.rotation.read(key);
    const remote = await client.read();
    if (!remote.exists) {
      return { exists: false, etag: null, vault: V.empty(), encrypted: false, envelope: null, locked: false, text: '' };
    }
    if (!String(remote.text || '').trim()) throw new Error('远端密码库文件为空，本地数据未更改');
    const envelope = Crypto.parseEnvelope(remote.text);
    if (envelope) {
      if (!key) {
        return {
          exists: true,
          etag: remote.etag || null,
          vault: null,
          encrypted: true,
          envelope,
          locked: true,
          text: remote.text,
        };
      }
      const text = await Crypto.decryptText(envelope, key);
      return {
        exists: true,
        etag: remote.etag || null,
        vault: V.parseStrict(text),
        encrypted: true,
        envelope,
        locked: false,
        text: remote.text,
      };
    }
    return {
      exists: true,
      etag: remote.etag || null,
      vault: V.parseStrict(remote.text),
      encrypted: false,
      envelope: null,
      locked: false,
      text: remote.text,
    };
  }

  async function writeVault(client, settings, vaultObject, etag, mode) {
    const text = V.serialize(vaultObject);
    let body = text;
    if (mode && mode.encrypted) {
      if (!mode.key || !mode.kdf) throw lockedError();
      body = Crypto.serializeEnvelope(await Crypto.encryptText(text, mode.key, mode.kdf));
    }
    const assertRemoteWriteAllowed = () => {
      if (encryptionTransitionPending && !(mode && mode.allowEncryptionTransition)) {
        const error = new Error('正在启用主密码加密；其他同步写入已暂停，请稍后重试');
        error.code = 'encryption-transition-in-progress';
        throw error;
      }
      if (localCacheWriteUnconfirmed) throw new Error(CACHE_WRITE_UNCONFIRMED_NOTICE);
      if (vaultCommitInProgress) throw vaultCommitError();
    };
    if (client.rotation) {
      if (settings.syncSource && !client.rotationConsent) throw new Error('对象存储安全历史尚未确认；请先确认所有旧版设备已升级或停止同步，再启用同步历史');
      if (settings.createDirs && typeof client.ensureDirs === 'function') await client.ensureDirs();
      assertRemoteWriteAllowed();
      const rotationMode = Object.assign({}, mode || {}, { beforeWrite: assertRemoteWriteAllowed });
      const result = await client.rotation.write(etag, text, rotationMode, mode && (mode.readKey || mode.key));
      const notices = [];
      if (result.warning) notices.push(result.warning.replace(/备份/g, '同步'));
      if (notices.length) {
        const c = await getCache();
        c.notice = notices.join('；');
      }
      return { etag: null };
    }
    // 兼容模式（settings.noIfMatch）下不带 If-Match：有些服务器的 ETag 是弱校验符
    // 或者每次都变，带条件写永远 412。mode.conditional 可以让调用方强制指定。
    let conditional =
      mode && mode.conditional !== undefined ? !!mode.conditional : !settings.noIfMatch;
    const unsafeObjectWrite = !!(settings.syncSource && (!conditional || (mode && mode.remoteExists &&
      (typeof etag !== 'string' || !/^"[\x21\x23-\x7e\x80-\xff]*"$/.test(etag)))));
    if (unsafeObjectWrite) conditional = false;
    if (conditional && mode && mode.remoteExists && !etag) {
      throw new Error('远端未提供 ETag，无法安全条件写入');
    }
    assertRemoteWriteAllowed();
    const written = await client.write(body, {
      etag: conditional ? etag : null,
      conditional,
      createOnly: conditional && !!(mode && mode.createOnly),
      createDirs: settings.createDirs,
      beforeWrite: assertRemoteWriteAllowed,
    });
    // A successful PUT response does not prove that an interrupted or faulty
    // WebDAV server stored the entire body. Never mark such a write as synced.
    if (!settings.syncSource || unsafeObjectWrite) {
      const checked = await client.read();
      if (!checked.exists || checked.text !== body) {
        throw new Error('远端写入后回读不一致：本地数据和覆盖前快照已保留，请检查远端文件');
      }
      if (unsafeObjectWrite) {
        const c = await getCache();
        c.notice = '本次使用无条件写入同步文件；多设备并发可能丢失数据，网络中断可能损坏文件。';
      }
      return Object.assign({}, written, { etag: checked.etag || written.etag || null });
    }
    return written;
  }

  async function pushMerged(client, settings, localVault, firstRemote, mode) {
    let remote = firstRemote;
    const compat = !!settings.noIfMatch && !client.rotation;
    // 兼容模式必须由用户明确开启；冲突重试耗尽时不能自动无条件覆盖。
    const maxAttempts = compat ? 1 : 3;

    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      const conditional = !compat;
      const remoteVault = remote && remote.vault ? remote.vault : V.empty();
      const merged = V.merge(remoteVault, localVault);
      try {
        if (remote && remote.exists && remote.text) await snapshotRemoteBeforeWrite(client.rotation && remote.vault ? V.serialize(remote.vault) : remote.text);
        const res = await writeVault(
          client,
          settings,
          merged,
          client.rotation ? remote && remote.etag : conditional ? remote && remote.etag : null,
          Object.assign({}, mode, {
            conditional,
            createOnly: !!(remote && !remote.exists),
            remoteExists: !!(remote && remote.exists),
            versionProtocol: remote && remote.versionProtocol,
            expectedHeads: remote && remote.versionProtocol === 2 ? remote.versionHeads : undefined,
          })
        );
        return { vault: merged, etag: res.etag };
      } catch (err) {
        if (err.code !== 'conflict') throw err;
        if (!conditional) throw err;
        remote = await readRemoteVault(client, mode.key);
        if (remote.locked) throw lockedError();
      }
    }
    throw new Error('同步冲突重试次数已用尽');
  }

  /**
   * 失败退避：0.5 → 1 → 2 → 4 … 最多 30 分钟。
   * 否则配置错了一个密码就会每 30 秒撞一次服务器。
   */
  function retryDelayMinutes() {
    const n = Math.min(Math.max(consecutiveFailures, 1), 7);
    return Math.min(0.5 * Math.pow(2, n - 1), 30);
  }

  function scheduleRetry() {
    try {
      api.alarms.create(RETRY_ALARM, { delayInMinutes: retryDelayMinutes() });
    } catch (err) {
      /* ignore */
    }
  }

  /** 上传期间本地又变了：稍等一下再同步一次（同时留一个 alarm 兜底） */
  function scheduleFollowUpSync() {
    if (followUpTimer) return;
    followUpTimer = setTimeout(() => {
      followUpTimer = null;
      syncNow().then((result) => {
        if (result && !result.ok && result.configured && !result.locked) scheduleRetry();
        return undefined;
      });
    }, 250);
    try {
      api.alarms.create(RETRY_ALARM, { delayInMinutes: 1 });
    } catch (err) {
      /* ignore */
    }
  }

  function groupSourceLocation(source) {
    if (source.type === 'webdav') return 'dav:' + D.normalizeUrl(source.url);
    const base = g.PwdmgBackupProviders.endpoint(source);
    const prefix = String(source.prefix || '').replace(/^\/+|\/+$/g, '');
    const virtual = source.type === 's3' && !source.endpoint;
    return 'object:' + base.origin + base.pathname.replace(/\/$/, '') + '/' + (virtual ? '' : source.bucket + '/') + (prefix ? prefix + '/' : '') + 'pwdmg.json';
  }

  async function startGroupRestore(c, vault, settings, expectedRev) {
    if (c.encrypted) {
      const context = await backupMasterContext(false);
      if (context.needsMigration) return { ok: false, error: '请先完成旧备份密码迁移，再执行多源恢复' };
      settings = await S.getSettings();
    }
    const state = await api.storage.local.get(['syncGroupRekey', 'syncGroupRestore', 'syncGroupDisable']);
    if (state.syncGroupRekey || state.syncGroupRestore || state.syncGroupDisable || groupRestoreUnconfirmed || groupDisableUnconfirmed || groupRekeyUnconfirmed) return { ok: false, error: '已有多源改密或恢复尚未完成，请先等待其结束' };
    if (isLocked(c) || (c.encrypted && (!c.key || !c.kdf))) return { ok: false, error: '请先解锁密码库' };
    const key = c.key, kdf = c.kdf;
    const data = { version: 1, id: U.uid() };
    const marker = c.encrypted ? await Crypto.encryptText(JSON.stringify(data), key, kdf) : data;
    if (isLocked(c) || c.key !== key || (c.rev || 0) !== expectedRev) return { ok: false, error: '恢复期间密码库已变化，请重新操作' };
    const previous = { vault: c.vault, cipher: c.cipher, dirty: c.dirty };
    // The backup alarm and content-script mutations can run outside the vault
    // serialization queue. Reject new vault operations until both the local
    // replacement and its recovery journal have a confirmed outcome.
    groupRestoreCommitInProgress = true;
    groupRestoreUnconfirmed = true;
    c.vault = vault; c.dirty = true; bumpRev(c);
    const restoreRev = c.rev || 0;
    try {
      try { await persist({ syncGroupRestore: marker }); groupRestoreUnconfirmed = false; }
      catch (error) {
        // A failed storage response may still have committed. Do not write to a
        // remote unless the journal is verifiably present. If not, roll back
        // only when no intervening vault mutation occurred.
        groupRestoreUnconfirmed = true;
        try {
          const check = await api.storage.local.get('syncGroupRestore');
          if (check.syncGroupRestore) { groupRestoreUnconfirmed = false; scheduleRetry(); }
          else if ((c.rev || 0) === restoreRev) { c.vault = previous.vault; c.cipher = previous.cipher; c.dirty = previous.dirty; bumpRev(c); groupRestoreUnconfirmed = false; }
        } catch (_) { /* remain blocked until the storage state can be verified */ }
        return { ok: false, pending: true, error: '本地恢复提交未确认，已停止远端写入，请保留所有数据：' + errText(error) };
      }
    } finally { groupRestoreCommitInProgress = false; }
    const sync = await performGroupSync(settings, c);
    return { ok: true, entries: c.vault.entries.length, sync };
  }

  // Both directions are sealed: either locally persisted master key can resume
  // a crash-interrupted rotation without storing either password in plaintext.
  async function readGroupRekey(currentKey, currentKdf) {
    let data;
    try { data = await api.storage.local.get('syncGroupRekey'); }
    catch (error) {
      groupRekeyUnconfirmed = true;
      throw new Error('多源改密日志读取结果未确认，请重新启动扩展后重试：' + errText(error));
    }
    if (!data.syncGroupRekey) return null;
    const journal = data.syncGroupRekey;
    try {
      const payload = JSON.parse(await Crypto.decryptText(journal.fromOld, currentKey));
      return { oldKey: currentKey, oldKdf: currentKdf, newKey: await Crypto.importKey(payload.key), newKdf: payload.kdf, currentIsNew: false };
    } catch (_) { /* try the other committed local state */ }
    try {
      const payload = JSON.parse(await Crypto.decryptText(journal.fromNew, currentKey));
      return { oldKey: await Crypto.importKey(payload.key), oldKdf: payload.kdf, newKey: currentKey, newKdf: currentKdf, currentIsNew: true };
    } catch (_) { throw new Error('无法验证未完成的多源改密记录，已保留所有数据'); }
  }

  async function startGroupRekey(settings, c, newPassword) {
    return serialize(() => withVaultSecurityTransition(async () => {
      if (isLocked(c)) return { ok: false, code: 'locked', error: '请先解锁' };
      if (syncIdentity(await S.getSettings()) !== syncIdentity(settings)) return { ok: false, error: '同步源已变化，请重新操作' };
      const pending = await api.storage.local.get(['syncGroupRekey', 'syncGroupRestore', 'syncGroupDisable']);
      if (pending.syncGroupRekey || pending.syncGroupRestore || pending.syncGroupDisable || groupRestoreUnconfirmed || groupDisableUnconfirmed || groupRekeyUnconfirmed) return { ok: false, error: '已有多源改密或恢复正在进行，请等待同步完成' };
      const ctx = await backupMasterContext(false);
      if (ctx.needsMigration) return { ok: false, error: '请先完成存储源密码迁移' };
      const stableSettings = await S.getSettings();
      if (syncIdentity(stableSettings) !== syncIdentity(settings)) return { ok: false, error: '存储源设置恢复后已变化，请重新检查再改密' };
      settings = stableSettings;
      const oldKey = c.key, oldKdf = c.kdf, newKdf = Crypto.createKdf();
      const newKey = await Crypto.deriveKey(newPassword, newKdf);
      const oldRaw = await Crypto.exportKey(oldKey), newRaw = await Crypto.exportKey(newKey);
      const fromOld = await Crypto.encryptText(JSON.stringify({ key: newRaw, kdf: newKdf }), oldKey, oldKdf);
      const fromNew = await Crypto.encryptText(JSON.stringify({ key: oldRaw, kdf: oldKdf }), newKey, newKdf);
      // Prepare the stable backup key first; pending wrap is harmless if the
      // journal write fails and is reused during recovery after restart.
      await prepareBackupMasterRekey(oldKey, newKey, newKdf);
      await setLocalStorageConfirmed({ syncGroupRekey: { fromOld, fromNew } }, '多源改密日志', () => { groupRekeyUnconfirmed = true; });
      c.dirty = true; bumpRev(c); await persist();
      const result = await performGroupSync(settings, c);
      if (result.rekeyCompleted) return { ok: true, encrypted: true, entries: c.vault.entries.length };
      return { ok: false, encrypted: true, pending: true, error: '多源改密尚未完成，程序会自动重试；请保留新旧主密码和所有数据。' + (result.error || '') };
    }));
  }

  // A persisted source-settings journal blocks synchronization until an
  // unlocked worker has restored the previous, internally consistent pair.
  async function ensureBackupSourceSettingsReady(c) {
    const data = await api.storage.local.get(BACKUP_SOURCES_JOURNAL);
    if (!data[BACKUP_SOURCES_JOURNAL]) return false;
    if (!c || !c.encrypted || isLocked(c)) throw new Error('存储源设置恢复待处理；请先解锁主密码并重新打开备份设置');
    const context = await backupMasterContext(false);
    if (context.needsMigration) throw new Error('请先完成旧备份密码迁移，再恢复存储源设置');
    const check = await api.storage.local.get(BACKUP_SOURCES_JOURNAL);
    if (check[BACKUP_SOURCES_JOURNAL]) throw new Error('存储源设置恢复尚未确认，已暂停远端写入');
    return true;
  }

  // Member configuration remains encrypted with the existing backup key.
  async function performGroupSync(settings, c, options) {
    const deferRemoteWrite = !!(options && options.deferRemoteWrite);
    let remoteWriteDeferred = false;
    const sourceSetRevisionAtStart = syncSourceSetRevision;
    if (await ensureBackupSourceSettingsReady(c)) settings = await S.getSettings();
    if (localCacheWriteUnconfirmed) throw new Error(CACHE_WRITE_UNCONFIRMED_NOTICE);
    if (groupRekeyUnconfirmed) throw new Error('多源改密日志状态未确认，请重新启动扩展后检查');
    if (vaultCommitInProgress) throw vaultCommitError();
    lastAttemptAt = Date.now();
    await setBadge('↻', BADGE_COLOR.ok);
    try {
      if (groupDisableUnconfirmed) throw new Error('关闭加密的本地提交结果未确认，请保留数据并重新启动扩展后重试');
      if (!settings.syncSourceId) throw new Error('多源同步缺少主同步源');
      const encrypted = !!c.encrypted, key = c.key, kdf = c.kdf;
      if (encrypted && (!key || !kdf)) throw lockedError();
      let configured;
      if (encrypted) {
        const ctx = await backupMasterContext(false);
        if (!ctx.needsMigration) configured = JSON.parse(await Crypto.decryptText(ctx.config, ctx.key));
        else {
          const data = await api.storage.local.get('syncGroupEncryptedSources');
          if (!data.syncGroupEncryptedSources) throw new Error('无法解密同步源设置，请先完成存储源迁移');
          configured = JSON.parse(await Crypto.decryptText(data.syncGroupEncryptedSources, key));
        }
      } else configured = (await api.storage.local.get('syncGroupPlainSources')).syncGroupPlainSources;
      if (!Array.isArray(configured)) throw new Error('存储源设置无效');
      assertSourceIdsRequired(configured);
      const sources = configured.filter(source => source && (source.syncMember || source.id === settings.syncSourceId));
      if (!sources.some(source => source.id === settings.syncSourceId)) throw new Error('主同步源已不存在，已保留本地数据');
      const recoveryData = await api.storage.local.get(['syncGroupRestore', 'syncGroupDisable']);
      if (groupRestoreUnconfirmed && !recoveryData.syncGroupRestore) throw new Error('本地恢复提交结果未确认，已暂停远端写入，请保留所有数据');
      const restoring = !!recoveryData.syncGroupRestore;
      if (restoring) {
        const marker = encrypted ? JSON.parse(await Crypto.decryptText(recoveryData.syncGroupRestore, key)) : recoveryData.syncGroupRestore;
        if (!marker || marker.version !== 1 || typeof marker.id !== 'string') throw new Error('多源恢复记录无效，已保留所有数据');
        groupRestoreUnconfirmed = false;
      }
      const disabling = !!recoveryData.syncGroupDisable;
      if (disabling) {
        if (!encrypted) throw new Error('关闭加密状态异常，已保留所有数据');
        const marker = JSON.parse(await Crypto.decryptText(recoveryData.syncGroupDisable, key));
        if (!marker || marker.version !== 1 || typeof marker.id !== 'string') throw new Error('多源关闭加密记录无效，已保留所有数据');
      }
      const rekey = encrypted ? await readGroupRekey(key, kdf) : null;
      if ((restoring && rekey) || (disabling && (rekey || restoring))) throw new Error('多源恢复、改密和关闭加密不能同时进行，已保留所有数据');
      const assertSession = () => {
        if (encryptionTransitionPending && !(options && options.allowEncryptionTransition)) {
          const error = new Error('正在启用主密码加密；其他多源同步任务已暂缓');
          error.code = 'encryption-transition-in-progress';
          throw error;
        }
        if (isLocked(c) || !!c.encrypted !== encrypted || (encrypted && (c.key !== key || c.kdf !== kdf))) throw lockedError('同步期间密码库已锁定或密钥已变化');
      };
      const clients = new Map(), locations = new Set();
      for (const source of sources) {
        try {
          if (!source.sharedSync || !['webdav', 's3', 'r2'].includes(source.type)) throw new Error('此存储源不支持密码库同步');
          g.PwdmgBackupProviders.validate(Object.assign({}, source, { mainSync: false }));
          const location = groupSourceLocation(source);
          if (locations.has(location)) throw new Error('同步组中存在重复远端地址');
          locations.add(location);
          const url = source.type === 'webdav' ? D.normalizeUrl(source.url) : '';
          const perSettings = source.type === 'webdav'
            ? Object.assign({}, settings, { syncSource: null, webdavUrl: url, authType: 'basic', username: source.username || '', password: source.secret || '', token: '', noIfMatch: false })
            : Object.assign({}, settings, { syncSource: source, webdavUrl: '', noIfMatch: false });
          const client = syncClient(perSettings);
          clients.set(source.id, { client, settings: perSettings });
        } catch (error) { clients.set(source.id, { error }); }
      }
      let checkpointRev = c.rev || 0, observed = V.empty();
      const result = await g.PwdmgMultiSync.reconcile({
        sources, local: c.vault,
        merge: restoring ? ((current, remote) => { observed = V.merge(observed, remote); return current; }) : V.merge,
        async read(source) {
          assertSession();
          const pair = clients.get(source.id);
          if (pair.error) throw pair.error;
          let remote, readKey = key, lastError;
          const candidates = [key];
          if (rekey) candidates.push(rekey.currentIsNew ? rekey.oldKey : rekey.newKey);
          if (source.syncReadKey) candidates.push(await Crypto.importKey(source.syncReadKey));
          for (const candidate of candidates) {
            try { remote = await readRemoteVault(pair.client, candidate); readKey = candidate; break; }
            catch (error) { if (error.code !== 'bad-key') throw error; lastError = error; }
          }
          if (!remote) {
            const detail = lastError ? errText(lastError) : '没有可用的同步密钥';
            const error = new Error('该来源密码库验证失败：' + detail + '。如需关联其主密码，请在存储源设置选择「验证密码库密码」。原文件未修改');
            error.code = (lastError && lastError.code) || 'bad-key'; throw error;
          }
          remote.groupReadKey = readKey;
          assertSession();
          if (remote.locked) throw lockedError('远端密码库无法解锁');
          return remote;
        },
        async checkpoint(merged) {
          assertSession();
          if (vaultCommitInProgress) throw vaultCommitError();
          const before = V.serialize(c.vault);
          c.vault = restoring ? V.replacementForSync(c.vault, observed) : V.merge(merged, c.vault);
          if (before !== V.serialize(c.vault)) bumpRev(c);
          c.dirty = true;
          // Mutations can occur while encryption/storage is in flight. Persist
          // again until the exact revision returned below has been saved.
          for (let attempt = 0; attempt < 4; attempt++) {
            if (restoring) c.vault = V.replacementForSync(c.vault, observed);
            checkpointRev = c.rev || 0;
            const snapshot = V.serialize(c.vault);
            await persist();
            assertSession();
            if ((c.rev || 0) === checkpointRev) return V.parseStrict(snapshot);
          }
          throw new Error('本地数据持续变化，已暂停写入并安排重试');
        },
        async write(source, vault, remote) {
          assertSession();
          const pair = clients.get(source.id);
          const targetEncrypted = encrypted && !disabling;
          const alreadyCurrent = remote.exists && !!remote.encrypted === targetEncrypted && V.serialize(remote.vault) === V.serialize(vault);
          if (alreadyCurrent && (!targetEncrypted || (!rekey && remote.groupReadKey === key) || (rekey && remote.groupReadKey === rekey.newKey && Crypto.sameKdf(remote.envelope && remote.envelope.kdf, rekey.newKdf)))) return;
          if (deferRemoteWrite) { remoteWriteDeferred = true; return; }
          if (remote.exists && remote.text) await snapshotRemoteBeforeWrite(pair.client.rotation ? V.serialize(remote.vault) : remote.text);
          assertSession();
          await writeVault(pair.client, pair.settings, vault, remote.etag, {
            encrypted: targetEncrypted, key: rekey ? rekey.newKey : key, kdf: rekey ? rekey.newKdf : kdf,
            readKey: remote.groupReadKey || key, conditional: true, createOnly: !remote.exists, remoteExists: !!remote.exists,
            allowEncryptionTransition: !!(options && options.allowEncryptionTransition),
          });
        },
      });
      assertSession();
      let rekeyCompleted = false;
      if (rekey && result.ok && !result.pending) {
        // Only switch the local master after every member has confirmed its
        // new ciphertext. The journal survives any partial local commit.
        if (!rekey.currentIsNew) {
          // Backup key migration must not observe the new key until the new
          // local ciphertext has been durably committed. Otherwise another
          // backup operation could promote its wrap while disk still contains
          // the old vault, leaving the old password unable to open settings.
          const transition = backupContextChain.then(async () => {
            const oldCipher = c.cipher;
            c.key = rekey.newKey; c.kdf = rekey.newKdf; c.dirty = true;
            try { await persist(); }
            catch (error) { c.key = key; c.kdf = kdf; c.cipher = oldCipher; throw error; }
            await rememberKey(c, rekey.newKey);
          });
          backupContextChain = transition.then(() => undefined, () => undefined);
          await transition;
        }
        await rekeyHistory(rekey.oldKey, { encrypted: true, key: rekey.newKey, kdf: rekey.newKdf });
        await finishBackupMasterRekey(rekey.newKey);
        await removeLocalStorageConfirmed('syncGroupRekey', '多源改密日志', () => { groupRekeyUnconfirmed = true; });
        rekeyCompleted = true;
      }
      let disableCompleted = false;
      if (disabling && result.ok && !result.pending && (c.rev || 0) === checkpointRev) {
        // Only the minimum sync connection details are kept without encryption;
        // never copy derived vault or backup keys into this record.
        const plainSources = sources.map(source => {
          const copy = {};
          for (const field of ['id', 'name', 'type', 'sharedSync', 'syncMember', 'syncConsent', 'url', 'username', 'secret', 'endpoint', 'accountId', 'bucket', 'region', 'prefix', 'accessKeyId', 'secretAccessKey']) {
            if (field === 'syncConsent' && (source.type || 'webdav') === 'webdav') continue;
            if (source[field] !== undefined) copy[field] = source[field];
          }
          return copy;
        });
        lockInProgress = true;
        try {
          await persistChain; // drain earlier encrypted-cache writes
          await S.writeSessionKey(null); await S.clearRememberedKey();
          await rekeyHistory(key, null);
          const record = { vault: V.normalize(c.vault), etag: null, lastSyncAt: U.nowIso(), lastError: null, dirty: false, rev: c.rev || 0, encrypted: false, kdf: null, notice: '', remoteKeyConflict: false };
          // These fields must commit together, otherwise a restart could see a
          // plaintext vault with inaccessible source credentials or vice versa.
          try {
            await S.saveSettings({ encryptVault: false }, { vaultCache: record, syncGroupPlainSources: plainSources, syncGroupDisable: null });
          } catch (error) {
            // The storage response may be lost after an atomic commit. Never
            // overwrite the new plaintext record with an old encrypted cache.
            try {
              const state = await api.storage.local.get(['settings', 'vaultCache', 'syncGroupPlainSources', 'syncGroupDisable']);
              if (!(state.settings && !state.settings.encryptVault && state.vaultCache && state.vaultCache.encrypted === false && Array.isArray(state.syncGroupPlainSources) && !state.syncGroupDisable)) throw error;
            } catch (verifyError) { groupDisableUnconfirmed = true; throw verifyError; }
          }
          rememberPersistedCacheRecord(record);
          localCacheWriteUnconfirmed = false;
          c.encrypted = false; c.key = null; c.kdf = null; c.cipher = null; c.locked = false;
          disableCompleted = true;
        } finally { lockInProgress = false; }
        notifyTabs().catch(() => undefined);
      }
      const report = summarizeGroupSync(sources, result.statuses);
      const unresolved = report.failed > 0 || report.unknown > 0;
      const localChanged = (c.rev || 0) !== checkpointRev;
      const sourceSetChanged = syncSourceSetRevision !== sourceSetRevisionAtStart;
      c.dirty = result.pending || unresolved || localChanged || sourceSetChanged || remoteWriteDeferred;
      if (result.ok && !remoteWriteDeferred) c.lastSyncAt = U.nowIso();
      c.lastError = unresolved ? report.message : null;
      if (unresolved) { consecutiveFailures += 1; scheduleRetry(); }
      else consecutiveFailures = 0;
      await persist();
      if (restoring && result.ok && !result.pending) await removeLocalStorageConfirmed('syncGroupRestore', '多源恢复日志', () => { groupRestoreUnconfirmed = true; });
      await refreshBadge();
      if (!deferRemoteWrite && (localChanged || sourceSetChanged)) scheduleFollowUpSync();
      return { ok: result.ok, configured: true, pending: !!c.dirty, entries: c.vault.entries.length,
        lastSyncAt: c.lastSyncAt, rekeyCompleted, disableCompleted, error: c.lastError,
        syncReport: { total: report.total, succeeded: report.succeeded, failed: report.failed, unknown: report.unknown },
        sources: report.sources };
    } catch (err) {
      if (err && err.code === 'vault-commit-in-progress') {
        consecutiveFailures += 1;
        scheduleRetry();
        return { ok: false, configured: true, pending: true, error: errText(err), code: err.code };
      }
      c.dirty = true; c.lastError = errText(err); consecutiveFailures += 1;
      try { if (!groupRestoreUnconfirmed && !groupDisableUnconfirmed && !groupRekeyUnconfirmed) await persist(); await refreshBadge(); } catch (_) { /* retain original error */ }
      scheduleRetry();
      return { ok: false, configured: true, pending: true, error: errText(err), code: err.code || 'error' };
    }
  }

  /** 拉取 + （如有本地改动）上传 */
  async function performSync(options) {
    const deferRemoteWrite = !!(options && options.deferRemoteWrite);
    const sourceSetRevisionAtStart = syncSourceSetRevision;
    const c = await getCache();
    try { await ensureBackupSourceSettingsReady(c); }
    catch (error) { return { ok: false, configured: true, pending: true, locked: isLocked(c), error: errText(error) }; }
    const settings = await S.getSettings();

    if (encryptionTransitionPending && !(options && options.allowEncryptionTransition)) {
      return { ok: false, configured: hasSyncSource(settings), pending: true,
        error: '正在启用主密码加密；其他同步任务已暂缓', code: 'encryption-transition-in-progress' };
    }
    if (localCacheWriteUnconfirmed) return { ok: false, configured: hasSyncSource(settings), pending: true, error: CACHE_WRITE_UNCONFIRMED_NOTICE };
    if (vaultCommitInProgress) return { ok: false, configured: hasSyncSource(settings), pending: true, error: vaultCommitError().message, code: 'vault-commit-in-progress' };
    if (!hasSyncSource(settings)) {
      await refreshBadge();
      return { ok: false, configured: false, error: '尚未配置 WebDAV 地址' };
    }
    if (isLocked(c)) {
      await refreshBadge();
      return { ok: false, configured: true, locked: true, error: '密码库已加密，请先解锁' };
    }

    if (settings.syncGroupEnabled) return performGroupSync(settings, c, options);

    lastAttemptAt = Date.now();
    await setBadge('↻', BADGE_COLOR.ok);

    const startRev = c.rev || 0;
    const changedMeanwhile = () => (c.rev || 0) !== startRev;
    let syncPhase = '准备';

    try {
      const client = syncClient(settings);
      const key = c.key || (await getKey(c));
      syncPhase = '读取远端';
      const first = await readRemoteVault(client, key);
      if (vaultCommitInProgress) throw vaultCommitError();
      if (first.fallback) c.notice = '部分同步历史无法验证，已回退到可用版本；请保留所有远端文件并检查数据。';
      // A cached raw AES key can decrypt ciphertext without consulting the
      // envelope's public KDF metadata. Do not silently adopt different KDF
      // parameters: a later password unlock could then fail even though this
      // session appeared to sync successfully. Keep the local vault unlocked,
      // then let the extension page verify the remote in place with the password.
      if (first.encrypted && c.encrypted && c.kdf && first.envelope && !Crypto.sameKdf(c.kdf, first.envelope.kdf)) {
        const error = new Error('远端加密参数与本地密钥状态不一致，无法确认主密码派生参数');
        error.code = 'remote-kdf-mismatch';
        throw error;
      }

      if (first.locked) {
        c.encrypted = true;
        c.locked = true;
        notifyLockPages();
        if (first.envelope) c.kdf = first.envelope.kdf;
        // A plaintext local cache has no cipher to persist yet. Keep it
        // untouched on disk and in memory until the user unlocks the remote;
        // unlock merges it and persists the result under the remote key.
        if (c.cipher) await persist();
        await refreshBadge();
        return { ok: false, configured: true, locked: true,
          error: `${primarySyncSourceLabel(settings)} 上的远端密码库已加密，请先解锁。本地已有数据在解锁合并前仍保留原状态。` };
      }

      syncPhase = '合并本地数据';
      // 远端是明文、本地也没有任何加密参数：主密码加密实际上已经不存在了。
      // 继续抛“缺少加密参数”只会让密码库彻底不可用，这里降级为明文并提示。
      if (!first.encrypted && !c.kdf && !c.cipher && (settings.encryptVault || c.encrypted)) {
        c.encrypted = false;
        c.locked = false;
        c.notice =
          '远端密码库是明文，本地也找不到主密码参数，主密码加密已失效（通常是清理过扩展数据）。' +
          '已恢复为明文模式，请到「主密码加密」里重新设置主密码。';
        if (settings.encryptVault) {
          await S.saveSettings({ encryptVault: false });
          settings.encryptVault = false;
        }
      }

      if (first.encrypted && !c.encryptionDisabled) {
        c.encrypted = true;
        c.kdf = first.envelope.kdf;
        if (key) {
          c.key = key;
          c.locked = false;
        }
      }

      const wantEncrypt =
        c.encrypted || settings.encryptVault || (first.encrypted && !c.encryptionDisabled);
      if (wantEncrypt) {
        c.encrypted = true;
        if (!c.kdf) c.kdf = first.envelope ? first.envelope.kdf : null;
        if (!c.kdf) throw new Error('缺少加密参数，请在设置里重新启用主密码加密');
        if (!c.key && key) {
          c.key = key;
          c.locked = false;
        }
        if (!c.key) throw lockedError();
      } else {
        c.encrypted = false;
      }

      let resultVault;
      let etag = first.etag;
      // 远端文件不见了（被别的程序删了 / 目录被清空），本地有数据就补传回去，
      // 否则会出现“本地显示已同步、远端其实什么都没有”的假象。
      const localHasData =
        c.vault.entries.length > 0 || Object.keys(c.vault.tombstones || {}).length > 0;
      const remoteMissing = !first.exists && localHasData;
      const needsRemoteWrite = c.dirty || remoteMissing;
      if (needsRemoteWrite && deferRemoteWrite) {
        // Enabling encryption first merges remote data locally, but must not
        // upload a plaintext intermediate snapshot before the encrypted commit.
        resultVault = V.merge(first.vault || V.empty(), c.vault);
      } else if (needsRemoteWrite) {
        syncPhase = '写入远端';
        const pushed = await pushMerged(client, settings, c.vault, first, {
          encrypted: c.encrypted,
          key: c.key,
          kdf: c.kdf,
          allowEncryptionTransition: !!(options && options.allowEncryptionTransition),
        });
        resultVault = pushed.vault;
        etag = pushed.etag;
      } else {
        resultVault = V.merge(first.vault || V.empty(), c.vault);
      }

      const remoteWriteDeferred = needsRemoteWrite && deferRemoteWrite;
      if (vaultCommitInProgress) throw vaultCommitError();
      const sourceSetChanged = syncSourceSetRevision !== sourceSetRevisionAtStart;
      if (changedMeanwhile() || sourceSetChanged) {
        c.vault = V.merge(resultVault, c.vault);
        c.dirty = true;
      } else {
        c.vault = resultVault;
        c.dirty = remoteWriteDeferred;
      }
      c.etag = client.rotation ? null : etag || c.etag || null;
      if (!remoteWriteDeferred) c.lastSyncAt = U.nowIso();
      c.lastError = null;
      if (c.remoteKeyConflict) {
        c.remoteKeyConflict = false;
        if (c.notice && /远端同步历史无法验证|远端密码库已重加密|本地已解锁，但远端密码库无法验证/.test(c.notice)) c.notice = '';
      }
      consecutiveFailures = 0;
      syncPhase = '确认本地状态';
      await persist();
      await refreshBadge();
      if (c.dirty && !deferRemoteWrite) scheduleFollowUpSync();

      return {
        ok: true,
        entries: c.vault.entries.length,
        lastSyncAt: c.lastSyncAt,
        exists: first.exists,
        pending: !!c.dirty,
        encrypted: !!c.encrypted,
        compat: !!settings.noIfMatch,
      };
    } catch (err) {
      const code = err && err.code;
      const message = errText(err);
      if (code === 'vault-commit-in-progress') {
        consecutiveFailures += 1;
        scheduleRetry();
        return { ok: false, configured: true, pending: true, error: message, code };
      }
      if (code === 'locked') {
        c.locked = true;
        c.lastError = null;
      } else if (code === 'bad-key' || code === 'remote-kdf-mismatch') {
        // A remote verification failure does not invalidate the local key.
        // Preserve access to local data; never write unverifiable remote data.
        c.remoteKeyConflict = true;
        const detail = message || '远端加密数据未通过校验';
        const nextStep = code === 'remote-kdf-mismatch'
          ? '已停止写入，本地仍保持解锁；请先导出本地备份，再输入主密码验证远端'
          : '已停止写入，本地仍保持解锁；请核对当前主密码并保留所有远端文件';
        c.lastError = singleSyncFailure(settings, '读取远端', detail + '。' + nextStep);
        c.notice = c.lastError;
      } else {
        c.lastError = singleSyncFailure(settings, syncPhase, message);
        consecutiveFailures += 1;
      }
      await persist();
      await refreshBadge();
      return { ok: false, configured: true, locked: code === 'locked', error: code === 'locked' ? message : c.lastError, code: code || 'error' };
    }
  }

  function syncNow() {
    return serialize(performSync).catch(err => {
      // Failures before performSync's guarded section (e.g. settings/cache
      // storage), or while recording an error, must still trigger retry. The
      // write outcome may be unknown, so never report a completed sync.
      consecutiveFailures += 1;
      return { ok: false, configured: true, error: errText(err) + '；同步结果未确认，请保留现有数据', code: (err && err.code) || 'error' };
    });
  }

  function requestSync() {
    return getCache().then((c) => {
      if (isLocked(c)) return { ok: false, configured: true, locked: true, error: '密码库已加密，请先解锁' };
      return syncNow().then((result) => {
        if (!result.ok && result.configured && !result.locked) scheduleRetry();
        return result;
      });
    });
  }

  /**
   * 首次运行（本地还没有任何缓存）时，先探一次远端：
   * 只有这样才能知道远端的密码库是不是加密的，避免把明文写进加密库。
   */
  /**
   * 通知所有已打开的页面重新读取状态（解锁 / 锁定后立即生效，无需刷新页面）。
   * 没有内容脚本的标签页（扩展页、about: 等）会抛错，直接忽略。
   */
  function notifyLockPages() {
    try { Promise.resolve(api.runtime.sendMessage({ type: 'vault:locked' })).catch(() => undefined); } catch (_) { /* no open extension pages */ }
  }

  function notifyVaultPages() {
    // Extension pages can remain open in another popup/options tab after an
    // unlock, encryption-mode change, or password rotation. Send only a
    // versionless invalidation; each page must re-read the current state.
    try { Promise.resolve(api.runtime.sendMessage({ type: 'vault:state-changed' })).catch(() => undefined); } catch (_) { /* no open extension pages */ }
  }

  async function notifyTabs() {
    notifyVaultPages();
    try {
      const tabs = api.tabs;
      if (!tabs || typeof tabs.query !== 'function' || typeof tabs.sendMessage !== 'function') return;
      const list = await tabs.query({});
      await Promise.all(
        (list || []).map((tab) => {
          if (!tab || typeof tab.id !== 'number' || tab.id < 0) return null;
          return Promise.resolve()
            .then(() => tabs.sendMessage(tab.id, { type: 'content:rescan' }))
            .catch(() => undefined);
        })
      );
    } catch (err) {
      /* 忽略：没有权限或没有接收方 */
    }
  }

  async function probeRemoteState() {
    const settings = await S.getSettings();
    const c = await getCache();
    if (!hasSyncSource(settings)) return c;
    if (c.encrypted || c.lastSyncAt || c.dirty) return c;
    await syncNow().catch(() => undefined);
    return c;
  }

  async function ensureInitialSync() {
    if (initialSyncStarted) return;
    const settings = await S.getSettings();
    const c = await getCache();
    if (!hasSyncSource(settings)) return;
    if (isLocked(c)) return;
    if (c.lastSyncAt || c.dirty) return;
    if (Date.now() - lastAttemptAt < 20000) return;
    initialSyncStarted = true;
    lastAttemptAt = Date.now();
    try {
      await syncNow();
    } finally {
      initialSyncStarted = false;
    }
  }

  async function setupAlarm() {
    const settings = await S.getSettings();
    try {
      await api.alarms.clear(SYNC_ALARM);
    } catch (err) {
      /* ignore */
    }
    if (hasSyncSource(settings)) {
      try {
        api.alarms.create(SYNC_ALARM, {
          delayInMinutes: Math.max(1, settings.syncIntervalMin),
          periodInMinutes: Math.max(1, settings.syncIntervalMin),
        });
      } catch (err) {
        /* ignore */
      }
    }
  }

  /* ------------------------------------------------------------------ *
   * 共享电脑模式：闲置自动锁定（真正的活动闲置检测）
   *
   * 用 chrome.idle / browser.idle：系统级监测键盘 / 鼠标有没有输入，
   * 跟倒计时无关——只要用户还在操作（不管在哪个标签页、哪个程序），状态就
   * 一直是 active；真的停手不动超过 autoLockMinutes 分钟，状态变成 idle
   * （或者锁屏变成 locked）才触发锁定。
   *
   * - setDetectionInterval()：告诉浏览器按多少秒算「闲置」，分钟数改了就
   *   要重新设置一次（在「解锁」「设置变更」「脚本重新执行」时都会调用）。
   * - onStateChanged：状态变化时浏览器会主动唤醒 service worker 派发事件，
   *   不需要自己弄轮询或者计时器。
   * - 保险起见，脚本每次被系统唤醒（周期同步 / 消息等任意事件）时，额外主动
   *   查一次当前状态（queryState）：万一状态变化恰好发生在 service worker
   *   被回收的间隙、错过了 onStateChanged 事件，也能在下次被唤醒时补上。
   * - 只有共享模式 + 已加密 + 当前解锁中才会真的触发锁定；没开共享模式或者
   *   没加密时，就算系统真的闲置了也什么都不做。
   * - 浏览器被整个关掉再打开：这个 API 本来就没法在浏览器没跑的时候继续计
   *   时，但共享模式下「本机记住」已经被强制关闭、解锁用的会话密钥只存在
   *   chrome.storage.session 里（浏览器一退出就清空），所以重新打开浏览器
   *   本来就是锁定状态，不需要额外处理。
   * ------------------------------------------------------------------ */

  function idleThresholdSeconds(settings) {
    const minutes = Math.min(Math.max(Number(settings && settings.autoLockMinutes) || 5, 1), 60);
    return Math.max(MIN_IDLE_SECONDS, Math.round(minutes * 60));
  }

  /** 分钟数 / 共享模式开关变了，就把检测间隔设成最新值 */
  async function syncIdleWatch() {
    if (!api.idle || typeof api.idle.setDetectionInterval !== 'function') return;
    try {
      const settings = await S.getSettings();
      api.idle.setDetectionInterval(idleThresholdSeconds(settings));
    } catch (err) {
      /* ignore */
    }
  }

  let idleStateRevision = 0;
  let lastIdleState = null;
  const idleStateWaiters = new Set();

  function recordIdleState(state) {
    lastIdleState = state;
    idleStateRevision += 1;
    for (const waiter of [...idleStateWaiters]) {
      if (waiter.revision !== idleStateRevision) {
        idleStateWaiters.delete(waiter);
        waiter.resolve();
      }
    }
    return idleStateRevision;
  }

  function waitForIdleStateChange(revision) {
    let resolve;
    const promise = new Promise(done => { resolve = done; });
    const waiter = { revision, resolve };
    if (revision !== idleStateRevision) resolve();
    else idleStateWaiters.add(waiter);
    return { promise, cancel: () => idleStateWaiters.delete(waiter) };
  }

  async function stillIdleAtRevision(settings, revision, fallbackState) {
    if (revision !== idleStateRevision) return false;
    let current = lastIdleState || fallbackState;
    if (api.idle && typeof api.idle.queryState === 'function') {
      current = await api.idle.queryState(idleThresholdSeconds(settings));
    }
    if (revision !== idleStateRevision) return false;
    return current === 'idle' || current === 'locked';
  }

  /**
   * state 由 onStateChanged 事件带来；省略时主动查一次当前状态。锁操作会
   * 排在当前同步后执行，所以必须在真正锁定前复查闲置状态；否则慢同步期间
   * 用户已经回来操作，旧 idle 事件仍会迟到地锁库并阻塞设置页操作。
   */
  async function lockIfIdle(state, revision) {
    try {
      const settings = await S.getSettings();
      if (!settings || !settings.sharedMode) return;
      const c = await getCache();
      if (!c || !c.encrypted || isLocked(c)) return;
      if (state && state !== 'idle' && state !== 'locked') return;
      if (!state && (!api.idle || typeof api.idle.queryState !== 'function')) return;
      const expectedRevision = revision === undefined ? idleStateRevision : revision;
      if (expectedRevision !== idleStateRevision || !await stillIdleAtRevision(settings, expectedRevision, state)) return;

      await serializeSecurity(async () => {
        const latestSettings = await S.getSettings();
        if (!latestSettings || !latestSettings.sharedMode) return;
        const latestCache = await getCache();
        if (!latestCache || !latestCache.encrypted || isLocked(latestCache) ||
            !await stillIdleAtRevision(latestSettings, expectedRevision, state)) return;

        const guard = { revision: expectedRevision, started: false };
        const activity = waitForIdleStateChange(expectedRevision);
        const lockTask = lockVault(guard);
        // If activity invalidates a queued lock, the underlying serialized task
        // still needs a rejection handler and will recheck the revision on entry.
        lockTask.catch(() => undefined);
        try {
          await Promise.race([lockTask, activity.promise]);
          // Once the lock has begun, let its atomic cleanup finish before another
          // security transition is allowed to use the session key.
          if (guard.started) await lockTask;
        } finally {
          activity.cancel();
        }
      });
    } catch (err) {
      /* ignore */
    }
  }

  if (api.idle && api.idle.onStateChanged) {
    // 必须在脚本顶层同步注册：迟注册会错过唤醒 service worker 的那次状态变化
    api.idle.onStateChanged.addListener((state) => {
      const revision = recordIdleState(state);
      lockIfIdle(state, revision).catch(() => undefined);
    });
  }

  /* ------------------------------------------------------------------ *
   * 凭据记录（含“密码已变化”检测）
   * ------------------------------------------------------------------ */

  /* ------------------------------------------------------------------ *
   * 待确认的密码变更（页面跳转 / 刷新后仍能继续确认）
   *
   * 只放在 storage.session：加密用户的明文新密码不会落到磁盘上，
   * 浏览器重启后自然失效，超过 30 分钟也自动丢弃。
   * ------------------------------------------------------------------ */

  const PENDING_KEY = 'pendingChange';
  const PENDING_TTL = 30 * 60 * 1000;
  let pendingChain = Promise.resolve();
  function serializePending(fn) {
    const task = pendingChain.then(fn);
    pendingChain = task.then(() => undefined, () => undefined);
    return task;
  }
  function pendingToken(pending) {
    return pending.id || JSON.stringify([pending.at, pending.host, pending.username]);
  }

  async function readPendingChange() {
    const value = await S.readSession(PENDING_KEY);
    if (!value || typeof value !== 'object' || !value.host || !value.password) return null;
    if (Date.now() - Number(value.at || 0) > PENDING_TTL) {
      await S.writeSession(PENDING_KEY, null);
      return null;
    }
    return value;
  }

  async function savePendingChange(pending) {
    await S.writeSession(PENDING_KEY, pending);
  }

  async function clearPendingChange() {
    await S.writeSession(PENDING_KEY, null);
  }

  async function captureCredential(message, sender, confirmed, pendingGuard) {
    let settings = await S.getSettings();
    if (!settings.autoSave) return { ok: false, saved: false, reason: 'disabled' };

    const url = senderWebUrl(message, sender);
    if (!url) return { ok: false, saved: false, reason: 'invalid-url' };

    const password = String((message && message.password) || '');
    let username = String((message && message.username) || '').trim();
    if (!password) return { ok: false, saved: false, reason: 'empty-password' };
    if (password.length > 4096) return { ok: false, saved: false, reason: 'too-long' };

    const c = await getCache();
    if (!c.encrypted && !c.lastSyncAt && !c.dirty) await probeRemoteState();
    if (isLocked(c)) return { ok: false, saved: false, reason: 'locked' };

    // 分步登录（先填用户名、下一页只有密码框）时，沿用该站点唯一账号的用户名
    if (!username) {
      const matches = V.find(c.vault, url, settings);
      if (matches.length === 1) username = matches[0].username;
    }

    const pending = await readPendingChange();
    // Settings may have changed while probing remote state or reading session
    // storage. Recheck immediately before deciding whether to write.
    settings = await S.getSettings();
    if (!settings.autoSave) return { ok: false, saved: false, reason: 'disabled' };
    if (isLocked(c)) return { ok: false, saved: false, reason: 'locked' };
    // The current backend setting, not a stale or forged content-script
    // flag, determines whether an update requires explicit confirmation.
    const force = !!confirmed || !settings.confirmPasswordChange;
    const updateOnly = !!message.updateOnly;
    const existing = V.lookup(c.vault, { url, username }, settings);
    if (pendingGuard && (!existing || existing.id !== pendingGuard.entryId || existing.updatedAt !== pendingGuard.expectedUpdatedAt)) {
      return { ok: false, saved: false, reason: 'stale-pending', error: '密码库中的账号在确认期间已变化；未应用这次待确认密码，请重新提交后再确认' };
    }
    if (existing && !V.find(c.vault, url, settings).some(entry => entry.id === existing.id)) {
      return { ok: false, saved: false, reason: 'insecure-existing' };
    }

    // 已存在同站点同用户名、但密码不同：默认先询问用户是否更新
    if (existing && existing.password !== password && !force) {
      const pendingId = crypto.randomUUID();
      await savePendingChange({
        id: pendingId,
        entryId: existing.id,
        expectedUpdatedAt: existing.updatedAt,
        host: existing.host || U.hostOf(url),
        username: existing.username || username,
        password,
        url,
        title: (message && message.title) || '',
        at: Date.now(),
      });
      // Locking can finish while session storage is being written. Do not
      // leave a newly written plaintext pending password after that point.
      if (isLocked(c)) {
        await clearPendingChange();
        return { ok: false, saved: false, reason: 'locked' };
      }
      return {
        ok: true,
        saved: false,
        reason: 'password-changed',
        pendingToken: pendingId,
        entry: { id: existing.id, host: existing.host, username: existing.username },
        host: existing.host,
      };
    }
    if (!existing && updateOnly) return { ok: false, saved: false, reason: 'no-entry', host: U.hostOf(url) };

    const key = U.hostOf(url) + '\u0000' + username + '\u0000' + password;
    const now = Date.now();
    for (const [k, ts] of recentCaptures) {
      if (now - ts > 10000) recentCaptures.delete(k);
    }
    if (recentCaptures.has(key) && !force) return { ok: false, saved: false, reason: 'duplicate' };
    recentCaptures.set(key, now);

    const captureBase = c.vault;
    let outcome;
    try {
      outcome = V.upsert(captureBase, {
        url,
        username,
        password,
        title: (message && message.title) || U.prettyHost(U.hostOf(url)),
      }, settings);
    } catch (err) {
      return { ok: false, saved: false, reason: 'invalid', error: errText(err) };
    }

    if (outcome.action === 'unchanged') return { ok: true, saved: false, reason: 'unchanged' };

    try {
      await commitVaultMutation(c, () => ({ vault: outcome.vault, output: outcome }), { expectedVault: captureBase });
    } catch (error) {
      recentCaptures.delete(key);
      throw error;
    }
    if (pending && pending.host === (outcome.entry.host || '') && pending.username === outcome.entry.username) {
      const currentPending = await readPendingChange();
      if (currentPending && currentPending.at === pending.at && currentPending.host === pending.host && currentPending.username === pending.username) await clearPendingChange();
    }
    await refreshBadge();
    requestSync().catch(() => undefined);

    return {
      ok: true,
      saved: true,
      action: outcome.action,
      entry: { id: outcome.entry.id, host: outcome.entry.host, username: outcome.entry.username, updatedAt: outcome.entry.updatedAt },
      host: outcome.entry.host,
    };
  }

  /* ------------------------------------------------------------------ *
   * 主密码
   * ------------------------------------------------------------------ */

  /**
   * 「在本机记住」的当前状态。
   *
   * 开关打开 != 现在真的能免密：密钥可能还没写入（当前是锁定态）、
   * 已经过期、或者被「锁定」清掉了。界面必须能看出「现在是什么状态、还剩几天」。
   */
  async function rememberedStatus(c) {
    const settings = await S.getSettings();
    // 共享电脑模式下「本机记住」被强制关闭，状态一律报未开启
    const on = settings && settings.sharedMode ? false : !!settings.rememberDevice;
    const out = {
      on,
      days: Number(settings.rememberDeviceDays) || 0,
      active: false, // 现在真的有可用的记住密钥
      expiresAt: null,
      savedAt: null,
      remainingMs: null,
      remainingDays: null,
      expired: false,
    };
    let record = null;
    try {
      record = await S.readRememberedRecord();
    } catch (err) {
      record = null;
    }
    if (!record) return out;

    out.savedAt = record.savedAt || null;
    out.expiresAt = record.expiresAt || null;
    if (record.expired || !record.key) {
      out.expired = true;
      return out;
    }
    if (!record.expiresAt) {
      out.active = true; // 0 天 = 永久
      return out;
    }
    const expiresAt = Date.parse(record.expiresAt);
    if (!Number.isFinite(expiresAt)) {
      out.expired = true;
      return out;
    }
    const remainingMs = expiresAt - Date.now();
    if (remainingMs <= 0) {
      out.expired = true;
      return out;
    }
    // 有记录且未过期，但密码库现在是锁定态：密钥还在，解锁时会被清掉/覆盖
    out.active = !isLocked(c);
    out.remainingMs = remainingMs;
    out.remainingDays = Math.max(1, Math.ceil(remainingMs / 86400000));
    return out;
  }

  async function writeRememberedKeyForSettings(raw) {
    const settings = await S.getSettings();
    if (settings && settings.sharedMode) {
      // 共享电脑模式：绝不落盘记住密钥
      await S.clearRememberedKey();
    } else if (settings && settings.rememberDevice) {
      const days = Number(settings.rememberDeviceDays);
      // days <= 0 表示永久（直到手动锁定）
      await S.writeRememberedKey(raw, Number.isFinite(days) ? days : 7);
    } else {
      await S.clearRememberedKey();
    }
  }

  async function rememberKey(c, key, options) {
    const raw = await Crypto.exportKey(key);
    const strict = !!(options && options.strict);
    if (strict) await writeRememberedKeyForSettings(raw);
    await S.writeSessionKey(raw);
    c.key = key;
    c.locked = false;
    if (!strict) {
      try { await writeRememberedKeyForSettings(raw); }
      catch (_) { /* Non-critical preference; never hide a failed session-key write. */ }
    }
  }

  function unlockVault(message) {
    return withVaultSecurityTransition(() => unlockVaultInternal(message));
  }

  async function verifyRemoteForUnlockedVault(message) {
    const c = await getCache();
    if (isLocked(c)) return { ok: false, code: 'locked', error: '本地密码库已锁定，请先解锁' };
    if (!c.remoteKeyConflict) return { ok: false, code: 'remote-verify-not-required', error: '当前没有待验证的远端冲突' };
    const result = await unlockVault(message);
    if (!result.ok) return result;
    if (!result.remoteVerificationRequired || !result.remoteVerified) {
      return {
        ok: false,
        code: 'remote-verify',
        localUnlocked: true,
        error: '远端验证未通过：' + (result.remoteVerificationError || '远端密码库无法验证') + '。本地仍保持解锁，远端文件未修改。',
      };
    }
    return result;
  }

  async function unlockVaultInternal(message) {
    const password = String((message && message.password) || '');
    if (!password) return { ok: false, error: '请输入主密码' };

    const c = await getCache();
    const settings = await S.getSettings();
    let kdf = c.kdf || (c.cipher && c.cipher.kdf) || null;
    let envelope = null;

    // 已有本地密文时优先用本地信封验证主密码；新设备没有本地缓存时，
    // 必须先从远端拿信封，才能派生候选密钥。
    if (!kdf) {
      if (hasSyncSource(settings)) {
        try {
          const client = syncClient(settings);
          const remote = client.rotation ? await client.rotation.read() : await client.read();
          const remoteEnvelope = remote.exists ? (client.rotation ? remote.envelope : Crypto.parseEnvelope(remote.text)) : null;
          if (remoteEnvelope) {
            envelope = remoteEnvelope;
            kdf = remoteEnvelope.kdf;
          }
        } catch (err) {
          return { ok: false, error: '无法读取远端密码库：' + errText(err) };
        }
      }
      if (!kdf) return { ok: false, code: 'not-encrypted', error: '密码库还没有启用主密码加密' };
    }

    let key;
    try {
      key = await Crypto.deriveKey(password, kdf);
    } catch (err) {
      return { ok: false, error: errText(err) };
    }

    // 用本地密文验证主密码（无网络请求）。
    let verified = false;
    let localVault = null;
    if (c.cipher) {
      try {
        localVault = V.parseStrict(await Crypto.decryptText(c.cipher, key));
        verified = true;
      } catch (err) {
        verified = false;
      }
    }

    // 本地密文无法用当前 KDF 验证，或已有远端冲突需要复核时，
    // 使用远端信封里的 KDF 验证输入的主密码。只有认证通过后才采用远端密钥代际。
    const localVerified = verified;
    const localKey = localVerified ? key : null;
    const mustVerifyRemote = !!c.remoteKeyConflict && hasSyncSource(settings);
    let remoteVerificationRequired = mustVerifyRemote;
    let remoteVerified = false, remoteVerificationError = '';

    // When the supplied password just verified the local ciphertext, inspect
    // the remote envelope before the first background sync. A same-password
    // re-key can use a new random KDF salt, so the already-derived local key
    // will not authenticate the remote ciphertext even though the password is
    // correct. If the KDF generation differs, verify the remote with the
    // entered password now and adopt its authenticated key/KDF in this unlock.
    if (localVerified && !remoteVerificationRequired && hasSyncSource(settings) && !settings.syncGroupEnabled) {
      try {
        const client = syncClient(settings);
        const probe = client.rotation ? await client.rotation.read() : await client.read();
        const remoteEnvelope = probe.exists
          ? (client.rotation ? probe.envelope : Crypto.parseEnvelope(probe.text))
          : null;
        if (remoteEnvelope && !Crypto.sameKdf(kdf, remoteEnvelope.kdf)) remoteVerificationRequired = true;
      } catch (_) {
        // Keep local unlock available when the source cannot be probed. The
        // normal sync path will report transport/format failures without
        // overwriting either side.
      }
    }

    if ((!verified || remoteVerificationRequired) && hasSyncSource(settings)) {
      try {
        const client = syncClient(settings);
        const remote = client.rotation ? await client.rotation.read(null, password) : await client.read();
        envelope = remote.exists ? (client.rotation ? remote.envelope : Crypto.parseEnvelope(remote.text)) : null;
        if (!remote.exists) {
          remoteVerificationError = '远端同步文件不存在，无法验证主密码；如已清空远端，可在本地确认数据后使用“立即同步（以本地为准）”创建新版本';
        } else if (!envelope) {
          remoteVerificationError = '远端没有可验证的加密密码库文件';
        }
        if (envelope) {
          kdf = envelope.kdf;
          key = client.rotation ? remote.key : await Crypto.deriveKey(password, kdf);
          const remoteVault = client.rotation ? remote.vault : V.parseStrict(await Crypto.decryptText(envelope, key));
          localVault = localVault ? V.merge(remoteVault, localVault) : remoteVault;
          verified = true;
          remoteVerified = true;
        }
      } catch (err) {
        if (remoteVerificationRequired) remoteVerificationError = errText(err);
      }
    }
    if (remoteVerificationRequired && !remoteVerified) {
      if (!localVerified) return { ok: false, code: 'remote-verify', error: '无法验证远端密码库（密码可能不同、历史损坏或连接失败）：' + (remoteVerificationError || '未找到加密密码库') + '。本地及远端数据均未覆盖。' };
      // Offline/local recovery must remain possible, including exporting
      // unsynced changes with the old local password.
      key = localKey; kdf = c.kdf; verified = true;
      c.remoteKeyConflict = true;
      const detail = remoteVerificationError || '远端没有可验证的加密密码库文件';
      c.lastError = '本地已解锁，但远端密码库无法验证：' + detail + '。同步已暂停；请核对主密码、连接权限和同步文件，并先导出或备份本地数据。';
      c.notice = c.lastError;
    }
    if (!verified) return { ok: false, code: 'bad-password', error: '主密码不正确' };

    if (remoteVerified && c.cipher && !localVerified) {
      if (c.dirty) return { ok: false, code: 'local-unsynced', error: '当前密码无法解密本机尚未同步的数据，已停止操作并保留本地及远端文件。请先用原主密码解锁并导出本机数据。' };
      if (!await rememberHistory('local-before-remote-rekey', Crypto.serializeEnvelope(c.cipher))) return { ok: false, error: '无法安全保存本地原加密数据，已停止解锁并保留原数据。' };
    }
    const keyChanged = remoteVerified && localKey && !Crypto.sameKdf(c.kdf, kdf);
    if (keyChanged) await prepareBackupMasterRekey(localKey, key, kdf);

    // Keep status/list callers fail-closed while the decrypted cache, history,
    // remembered-key preference, and session key cross their async boundaries.
    const previousCache = cacheMutationState(c);
    const previousLockState = lockInProgress;
    let cacheCommitted = false;
    lockInProgress = true;
    try {
      c.encrypted = true;
      c.kdf = kdf;
      c.key = key;
      c.locked = false;
      await encryptPlainHistory(c);
      if (localVault) {
        // 远端 / 本地密文解出来的内容为准，但合并本地缓存里还没上传的条目：
        // 例如离线时记录过密码，之后远端被别的设备加密，解锁不能把它冲掉。
        const before = V.serialize(c.vault);
        c.vault = V.merge(localVault, c.vault);
        if (V.serialize(c.vault) !== before) c.dirty = true;
      }
      if (!remoteVerificationRequired || remoteVerified) c.lastError = null;
      if (remoteVerified) {
        c.remoteKeyConflict = false;
        if (c.notice && /远端同步历史无法验证|远端密码库已重加密|本地已解锁，但远端密码库无法验证/.test(c.notice)) c.notice = '';
      }
      // A verified cache commit is the durable point. Session/local key storage
      // failure afterwards keeps the new cache locked and retryable, never a
      // half-unlocked in-memory vault.
      await persist(undefined, { transactionalMutation: true });
      cacheCommitted = true;
      await rememberKey(c, key, { strict: true });
    } catch (error) {
      if (cacheCommitted) {
        c.key = null;
        c.locked = true;
        c.vault = V.empty();
      } else {
        restoreCacheMutationState(c, previousCache);
      }
      lockInProgress = previousLockState;
      throw error;
    }
    lockInProgress = previousLockState;

    if (keyChanged) {
      try { await finishBackupMasterRekey(key); await rekeyHistory(localKey, { encrypted: true, key, kdf }); }
      catch (_) {
        c.notice = '密码库已解锁，但本地备份密钥或快照迁移尚未完成，请保留原数据并检查。';
        try { await persist(undefined, { transactionalMutation: true }); } catch (_) { /* keep the already confirmed unlock */ }
      }
    }
    await refreshBadge().catch(() => undefined);

    // 解锁立即返回，同步在后台继续执行，避免因远端/写入慢而卡住界面
    if (!remoteVerificationRequired || remoteVerified) requestSync().catch(() => undefined);
    notifyTabs();
    // 共享电脑模式：解锁后按当前分钟数设好闲置检测
    syncIdleWatch().catch(() => undefined);
    return {
      ok: true,
      encrypted: true,
      locked: false,
      entries: c.vault.entries.length,
      remoteVerificationRequired,
      remoteVerified,
      remoteVerificationError: remoteVerificationRequired && !remoteVerified
        ? (remoteVerificationError || '远端没有可验证的加密密码库')
        : '',
    };
  }

  function lockVault(idleGuard) { return serialize(() => lockVaultInternal(idleGuard)); }

  async function lockVaultInternal(idleGuard) {
    const c = await getCache();
    if (!c.encrypted) return { ok: false, error: '密码库未启用加密' };
    if (idleGuard) {
      const settings = await S.getSettings();
      if (!settings || !settings.sharedMode || isLocked(c) ||
          !await stillIdleAtRevision(settings, idleGuard.revision, lastIdleState)) {
        return { ok: false, locked: isLocked(c), cancelled: true };
      }
      // From this point the lock is atomic: if activity resumes during cleanup,
      // finish clearing the session key before allowing another security action.
      idleGuard.started = true;
    }
    // Block new mutations before waiting for an in-flight commit. Otherwise a
    // commit can be queued behind the chain we are draining and run after the
    // lock captured its snapshot. Already-running commits may finish; queued
    // commits observe isLocked() and are rejected.
    lockInProgress = true;
    try {
      await vaultMutationChain;
      await persist(); // 先确保密文是最新的
      await S.writeSessionKey(null);
      await S.clearRememberedKey();
      c.key = null;
      c.locked = true;
      c.vault = V.empty();
      // Extension pages may already hold rendered passwords; clear them as
      // soon as the key is gone, even if later session cleanup fails.
      notifyLockPages();
      notifyTabs();
      await clearPendingChange();
      await refreshBadge();
      return { ok: true, locked: true };
    } finally {
      lockInProgress = false;
    }
  }

  function enableEncryption(message) {
    if (encryptionTransitionPending) return Promise.resolve({ ok: false, error: '主密码加密切换正在进行，请稍后重试' });
    // Gate queued automatic syncs immediately, before waiting for the sync chain.
    // This prevents a save-triggered retry from uploading plaintext after the
    // user has started enabling encryption.
    encryptionTransitionPending = true;
    const run = serialize(() => enableEncryptionInternal(message));
    return run.finally(() => { encryptionTransitionPending = false; });
  }

  async function enableEncryptionInternal(message) {
    const password = String((message && message.password) || '');
    if (password.length < MIN_MASTER_PASSWORD) {
      return { ok: false, error: '主密码至少 ' + MIN_MASTER_PASSWORD + ' 位' };
    }
    const c = await getCache();
    if (c.encrypted) return { ok: false, error: '密码库已处于加密状态' };

    // 先只读合并远端内容，避免启用加密前把本地明文暂时上传到远端。
    // 加密提交完成后，再由后续 performSync 写入合并后的密文。
    const pre = await performSync({ deferRemoteWrite: true, allowEncryptionTransition: true });
    if (pre.configured && !pre.ok) {
      return { ok: false, error: '同步失败，暂时无法启用加密：' + (pre.error || '未知错误') };
    }

    const kdf = Crypto.createKdf();
    const key = await Crypto.deriveKey(password, kdf);
    const enableSettings = await S.getSettings();
    if (enableSettings.syncGroupEnabled) {
      const data = await api.storage.local.get('syncGroupPlainSources');
      if (!Array.isArray(data.syncGroupPlainSources)) return { ok: false, error: '无法读取多源同步设置，已保留所有数据' };
      const sealed = await Crypto.encryptText(JSON.stringify(data.syncGroupPlainSources), key, kdf);
      await setLocalStorageConfirmed({ syncGroupEncryptedSources: sealed }, '多源加密设置迁移', () => { groupRekeyUnconfirmed = true; });
    }
    return withVaultSecurityTransition(async () => {
      const previousCache = cacheMutationState(c);
      let localPersisted = false, sessionKeySaved = false;
      try {
        // Keep the in-memory key/KDF pair coherent, and commit the encrypted
        // cache before touching session storage. If that storage write fails,
        // the user can still unlock the durable cipher with this password.
        c.encrypted = true;
        c.key = key;
        c.kdf = kdf;
        c.dirty = true;
        bumpRev(c);
        await encryptPlainHistory(c);
        await persist(enableSettings.syncGroupEnabled ? { syncGroupPlainSources: null } : undefined, { transactionalMutation: true });
        localPersisted = true;
        await rememberKey(c, key);
        sessionKeySaved = true;
        await refreshBadge();
        await S.saveSettings({ encryptVault: true });

        c.notice = '';
        const sync = await performSync({ allowEncryptionTransition: true });
        if (!sync.ok) {
          if (!sync.configured) {
            // 还没配置远端：先本地加密，等配置好再上传
            notifyTabs();
            return { ok: true, encrypted: true, localOnly: true, entries: c.vault.entries.length };
          }
          notifyTabs();
          return { ok: false, encrypted: true, error: '本地已启用加密，但远端更新失败：' + (sync.error || '未知错误') + '。远端可能仍有明文，请检查远端并保留数据。' };
        }
        notifyTabs();
        return { ok: true, encrypted: true, entries: c.vault.entries.length, pending: !!sync.pending, warning: sync.pending ? '部分来源尚未加密，将自动重试；远端可能仍保留明文' : '' };
      } catch (err) {
        if (localCacheWriteUnconfirmed) {
          c.key = null;
          c.locked = true;
          c.vault = V.empty();
        } else if (!localPersisted) {
          const attemptedRev = c.rev || 0;
          restoreCacheMutationState(c, previousCache);
          c.rev = attemptedRev + 1;
        } else if (!sessionKeySaved) {
          // The encrypted local cipher is confirmed; do not roll it back just
          // because the recoverable session-key cache could not be updated.
          c.key = null;
          c.locked = true;
          c.vault = V.empty();
        }
        notifyTabs();
        const status = localPersisted ? '本地密码库已加密' : '本地加密结果未确认';
        return { ok: false, encrypted: c.encrypted, error: status + '，后续操作失败：' + errText(err) + '。本地或远端可能仍有明文，可能需要刚输入的主密码；请保留数据并检查后再操作。' };
      }
    });
  }

  async function startGroupDisable(settings, c) {
    if (groupDisableUnconfirmed) return { ok: false, error: '关闭加密的本地提交结果未确认，请保留数据并重新启动扩展后重试' };
    const ctx = await backupMasterContext(false);
    settings = await S.getSettings();
    let configured;
    if (!ctx.needsMigration) configured = JSON.parse(await Crypto.decryptText(ctx.config, ctx.key));
    else {
      const fallback = (await api.storage.local.get('syncGroupEncryptedSources')).syncGroupEncryptedSources;
      if (!fallback) return { ok: false, error: '多源同步的存储源设置无法解密，请先完成迁移' };
      configured = JSON.parse(await Crypto.decryptText(fallback, c.key));
    }
    if (!Array.isArray(configured) || !configured.some(source => source.id === settings.syncSourceId)) return { ok: false, error: '多源同步配置无效，已保留所有数据' };
    const pending = await api.storage.local.get(['syncGroupRekey', 'syncGroupRestore', 'syncGroupDisable']);
    if (pending.syncGroupRekey || pending.syncGroupRestore || groupRestoreUnconfirmed || groupRekeyUnconfirmed) return { ok: false, error: '多源改密或恢复正在进行，请先等待完成' };
    if (!pending.syncGroupDisable) {
      const marker = await Crypto.encryptText(JSON.stringify({ version: 1, id: U.uid() }), c.key, c.kdf);
      if (isLocked(c)) return { ok: false, error: '密码库已锁定' };
      await setLocalStorageConfirmed({ syncGroupDisable: marker }, '关闭加密日志', () => { groupDisableUnconfirmed = true; });
      c.dirty = true; bumpRev(c); await persist();
    }
    const result = await performGroupSync(settings, c);
    if (result.disableCompleted) return { ok: true, encrypted: false, entries: c.vault.entries.length };
    return { ok: false, encrypted: true, pending: true, error: '多源关闭加密尚未完成，程序会自动重试；部分远端或本地快照可能已经是明文，请保留原密码和所有数据。' + (result.error || '') };
  }

  function disableEncryption() { return serialize(disableEncryptionInternal); }

  async function disableEncryptionInternal() {
    const c = await getCache();
    if (!c.encrypted) return { ok: false, error: '密码库未启用加密' };
    if (isLocked(c)) return { ok: false, code: 'locked', error: '请先解锁再关闭加密' };
    const key = c.key || (await getKey(c));
    if (!key) return { ok: false, code: 'locked', locked: true, error: '请先解锁再关闭加密' };
    const pendingSources = await api.storage.local.get(BACKUP_SOURCES_JOURNAL);
    if (pendingSources[BACKUP_SOURCES_JOURNAL]) {
      try {
        const context = await backupMasterContext(false);
        if (context.needsMigration) throw new Error('请先完成旧备份密码迁移');
      } catch (error) {
        return { ok: false, error: '存储源设置恢复尚未完成，不能关闭主密码加密：' + errText(error) };
      }
    }
    const settings = await S.getSettings();
    if (settings.syncGroupEnabled) return withVaultSecurityTransition(() => startGroupDisable(settings, c));

    return withVaultSecurityTransition(async () => {
    // Clear persistent keys before changing in-memory encryption state. If
    // storage rejects either operation, the encrypted vault remains intact.
    await S.writeSessionKey(null);
    await S.clearRememberedKey();
    let localPersisted = false;
    try {
    c.encrypted = false;
    c.kdf = null;
    c.cipher = null;
    c.dirty = true;
    c.encryptionDisabled = true;
    bumpRev(c);
    await S.saveSettings({ encryptVault: false });
    await persist();
    localPersisted = true;
    await refreshBadge();

    await rekeyHistory(key, null);

    // c.key 暂时保留，用于解密远端密文后以明文覆盖
    const sync = await performSync();
    // 这次上传会把“加密版远端”留成快照，同样转成明文，别留一堆打不开的东西
    await rekeyHistory(key, null);
    delete c.encryptionDisabled;
    c.key = null;
    await persist();
    await refreshBadge();

    if (!sync.ok && sync.configured) {
      notifyTabs();
      return { ok: false, encrypted: false, error: '本地已关闭加密，但远端更新失败：' + (sync.error || '未知错误') + '。远端可能仍使用旧主密码，请保留该密码并检查远端。' };
    }
    notifyTabs();
    return { ok: true, encrypted: false, localOnly: !sync.configured, entries: c.vault.entries.length };
    } catch (err) {
      // A storage failure can happen after the state or remote file changed.
      // Do not imply that the operation was rolled back; the old key may be
      // needed for remote recovery or a retry.
      notifyTabs();
      const status = localPersisted ? '本地已关闭加密' : '本地关闭加密结果未确认';
      return { ok: false, encrypted: c.encrypted, error: status + '，后续操作失败：' + errText(err) + '。远端和快照可能仍使用旧主密码，请保留该密码及所有数据并检查。' };
    }
    });
  }

  /**
   * 用新密钥重写远端：先用旧密钥解密远端密文、合并本地改动，再用新密钥加密上传。
   * 用于修改主密码（不能用普通 performSync，因为同步会先用新密钥去解旧密文）。
   */
  async function reencryptRemote(client, settings, localVault, oldKey, newMode, onWriteAttempt) {
    let remote = client.rotation ? await client.rotation.read(oldKey) : await client.read();
    // Each retry snapshots the exact version it is about to overwrite.
    const compat = !!settings.noIfMatch && !client.rotation;
    const maxAttempts = compat ? 1 : 3;
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      let remoteVault = V.empty();
      if (remote.exists) {
        if (client.rotation) remoteVault = remote.vault;
        else {
          const envelope = Crypto.parseEnvelope(remote.text);
          remoteVault = envelope ? V.parseStrict(await Crypto.decryptText(envelope, oldKey)) : V.parseStrict(remote.text);
        }
      }
      const merged = V.merge(remoteVault, localVault);
      const conditional = !compat;
      try {
        if (remote.exists && remote.text) await snapshotRemoteBeforeWrite(client.rotation && remote.vault ? V.serialize(remote.vault) : remote.text);
        if (onWriteAttempt) onWriteAttempt();
        const res = await writeVault(
          client,
          settings,
          merged,
          conditional ? remote.etag : null,
          Object.assign({}, newMode, {
            conditional,
            createOnly: !remote.exists,
            remoteExists: remote.exists,
            readKey: oldKey,
            versionProtocol: remote.versionProtocol,
            expectedHeads: remote.versionProtocol === 2 ? remote.versionHeads : undefined,
          })
        );
        return { vault: merged, etag: res.etag };
      } catch (err) {
        if (err.code !== 'conflict' || !conditional) throw err;
        remote = client.rotation ? await client.rotation.read(oldKey) : await client.read();
      }
    }
    throw new Error('重加密重试次数已用尽');
  }

  async function changeMasterPassword(message) {
    const oldPassword = String((message && message.oldPassword) || '');
    const newPassword = String((message && message.newPassword) || '');
    if (newPassword.length < MIN_MASTER_PASSWORD) {
      return { ok: false, error: '新主密码至少 ' + MIN_MASTER_PASSWORD + ' 位' };
    }
    const c = await getCache();
    if (!c.encrypted) return { ok: false, error: '密码库未启用加密' };
    if (isLocked(c)) return { ok: false, code: 'locked', error: '请先解锁再修改主密码' };
    if (!c.kdf) return { ok: false, error: '缺少加密参数' };

    let verified = false;
    try {
      const oldKey = await Crypto.deriveKey(oldPassword, c.kdf);
      if (c.cipher) {
        await Crypto.decryptText(c.cipher, oldKey);
        verified = true;
      } else if (c.key) {
        verified = (await Crypto.exportKey(oldKey)) === (await Crypto.exportKey(c.key));
      }
    } catch (err) {
      verified = false;
    }
    if (!verified) return { ok: false, code: 'bad-password', error: '原主密码不正确' };

    const settings = await S.getSettings();
    if (settings.syncGroupEnabled) return startGroupRekey(settings, c, newPassword);

    // 没有配置远端时只换本地密钥
    if (!hasSyncSource(settings)) return serialize(() => withVaultSecurityTransition(async () => {
      if (isLocked(c)) return { ok: false, code: 'locked', error: '请先解锁再修改主密码' };
      if (syncIdentity(await S.getSettings()) !== syncIdentity(settings)) return { ok: false, error: '同步源或连接设置已变化，请重新检查后再修改主密码' };
      const oldLocalKey = c.key || (await getKey(c));
      const localKdf = Crypto.createKdf();
      const localKey = await Crypto.deriveKey(newPassword, localKdf);
      const previousCache = cacheMutationState(c);
      const previousLockState = lockInProgress;
      const oldRaw = await Crypto.exportKey(oldLocalKey);
      let switched = false, persisted = false;
      try {
        await prepareBackupMasterRekey(oldLocalKey, localKey, localKdf);
        lockInProgress = true;
        c.kdf = localKdf;
        c.dirty = true;
        bumpRev(c);
        switched = true;
        await rememberKey(c, localKey);
        await persist(undefined, { transactionalMutation: true });
        persisted = true;
        try { await finishBackupMasterRekey(localKey); }
        catch (_) {
          c.notice = '主密码已修改，但备份密钥迁移尚未完成；解锁后打开备份设置可重试，旧备份未删除。';
          try { await persist(undefined, { transactionalMutation: true }); } catch (_) { /* main key commit already succeeded */ }
        }
        await rekeyHistory(oldLocalKey, { encrypted: true, key: localKey, kdf: localKdf });
        lockInProgress = previousLockState;
        await refreshBadge().catch(() => undefined);
        notifyTabs();
        return { ok: true, encrypted: true, entries: c.vault.entries.length };
      } catch (err) {
        if (!switched) throw err;
        if (!persisted) {
          if (err.cacheWriteState === 'unconfirmed' || localCacheWriteUnconfirmed) {
            // The durable cache may use either KDF. Do not expose either
            // in-memory interpretation; a restart rehydrates the actual record.
            c.key = null; c.locked = true; c.vault = V.empty();
          } else {
            const attemptedRev = c.rev || 0;
            restoreCacheMutationState(c, previousCache);
            c.rev = attemptedRev + 1;
            try { await S.writeSessionKey(oldRaw); }
            catch (_) { c.key = null; c.locked = true; c.vault = V.empty(); }
          }
        }
        lockInProgress = previousLockState;
        const status = persisted ? '本地主密码已修改为新密码' : '本地主密码切换结果未确认';
        return { ok: false, encrypted: true, error: status + '，但后续操作失败：' + errText(err) + '。请保留新旧主密码及本地数据，检查后再操作。' };
      } finally {
        lockInProgress = previousLockState;
      }
    }));

    // 先用旧密钥把两边同步一致，避免重加密时丢数据
    const pre = await syncNow();
    if (!pre.ok) return { ok: false, error: '修改前同步失败：' + (pre.error || '未知错误') };

    return serialize(async () => {
    if (isLocked(c)) return { ok: false, code: 'locked', error: '请先解锁再修改主密码' };
    if (syncIdentity(await S.getSettings()) !== syncIdentity(settings)) return { ok: false, error: '同步源或连接设置已变化，请重新检查后再修改主密码' };
    const oldKey = c.key || (await getKey(c));
    if (!oldKey) return { ok: false, code: 'locked', locked: true, error: '请先解锁' };

    const kdf = Crypto.createKdf();
    const key = await Crypto.deriveKey(newPassword, kdf);

    let remoteAttempted = false, remoteCommitted = false;
    try {
      await prepareBackupMasterRekey(oldKey, key, kdf);
      c.dirty = true; // 防止并发同步用旧密钥覆盖
      bumpRev(c);
      const rewriteRev = c.rev || 0;
      const client = syncClient(settings);
      const rewritten = await reencryptRemote(client, settings, c.vault, oldKey, {
        encrypted: true,
        key,
        kdf,
      }, () => { remoteAttempted = true; });
      remoteCommitted = true;

      // Local edits are allowed while the remote rewrite is in flight. Drain
      // them before switching keys, then switch the key and KDF together and
      // durably seal the cache before updating the session key. This prevents
      // a transient storage failure or concurrent mutation from persisting an
      // old AES key beside the new KDF parameters (an unrecoverable cache).
      await withVaultSecurityTransition(async () => {
        if (isLocked(c)) throw new Error('远端主密码已更改，但本地已锁定；请使用新主密码解锁并检查数据');
        const changedDuringRewrite = (c.rev || 0) !== rewriteRev;
        c.vault = changedDuringRewrite ? V.merge(rewritten.vault, c.vault) : rewritten.vault;
        c.etag = rewritten.etag || c.etag;
        c.dirty = changedDuringRewrite;
        c.lastError = null;
        c.lastSyncAt = U.nowIso();
        // Keep this pair coherent before the first await. persist() now always
        // encrypts with a key whose KDF metadata describes the same generation.
        c.key = key;
        c.kdf = kdf;
        await persist(undefined, { transactionalMutation: true });
        await rememberKey(c, key);
      });

      await rekeyHistory(oldKey, { encrypted: true, key, kdf });
      if (isLocked(c)) throw new Error('远端主密码已更改，但本地已锁定；请使用新主密码解锁并检查数据');
      try { await finishBackupMasterRekey(key); }
      catch (_) { c.notice = '主密码已修改，但备份密钥迁移尚未完成；解锁后打开备份设置可重试，旧备份未删除。'; await persist(); }
      await refreshBadge();
      if (c.dirty) scheduleFollowUpSync();
      notifyTabs();
      return { ok: true, encrypted: true, entries: c.vault.entries.length, pending: c.dirty };
    } catch (err) {
      const state = remoteCommitted ? '远端已使用新主密码，本机迁移可能未完成' : remoteAttempted ? '远端写入结果未确认，远端可能已使用新主密码' : '远端尚未开始写入';
      c.lastError = state + '：' + errText(err) + '。请保留新旧主密码及所有本地和远端数据，检查后再操作。';
      if (localCacheWriteUnconfirmed) {
        // The committed local cache may be either side of the key transition.
        // Do not overwrite it with another interpretation after an ambiguous
        // storage result; require a fresh read/restart before further writes.
        c.key = null;
        c.locked = true;
        c.vault = V.empty();
      } else {
        try { await persist(); } catch (persistError) {
          c.lastError += ' 本机状态保存失败：' + errText(persistError);
          if (localCacheWriteUnconfirmed) {
            c.key = null;
            c.locked = true;
            c.vault = V.empty();
          }
        }
      }
      try { await refreshBadge(); } catch (_) { /* retain the more important error */ }
      return { ok: false, encrypted: true, error: c.lastError };
    }
    });
  }

  /* ------------------------------------------------------------------ *
   * 消息处理
   * ------------------------------------------------------------------ */

  // Backup data keeps a stable random/legacy key. Only that key is wrapped by
  // the vault master key, so changing the master password does not invalidate
  // existing backup slots or require rewriting any remote file.
  function migrateBackupSources(sources) {
    return sources.map(source => {
      const next = Object.assign({}, source);
      delete next.backupGeneration;
      delete next.backupHistoryConsent;
      if ((source.type || 'webdav') === 'webdav') delete next.syncConsent;
      // Only retain Telegram file references explicitly tagged as config
      // backups; old file IDs may still point at password-vault exports.
      if (source.type === 'telegram' && (!source.remoteRef || source.remoteRef.purpose !== ConfigBackup.ENCRYPTED_FORMAT)) delete next.remoteRef;
      delete next.legacyRemoteRef;
      return next;
    });
  }
  function normalizeBackupSources(sources) {
    assertUniqueSourceIds(sources);
    const normalized = migrateBackupSources(sources);
    const idsAdded = ensureSourceIds(normalized);
    assertSourceIdsRequired(normalized);
    return { sources: normalized, changed: idsAdded || JSON.stringify(normalized) !== JSON.stringify(sources) };
  }
  async function readStoredBackupSources(config, key, label) {
    if (!config) throw new Error('连接来源配置缺失');
    const original = JSON.parse(await Crypto.decryptText(config, key));
    const normalized = normalizeBackupSources(original);
    let sealed = config;
    if (normalized.changed) {
      sealed = await Crypto.encryptText(JSON.stringify(normalized.sources), key, config.kdf);
      await setLocalStorageConfirmed({ encryptedBackupSources: sealed }, label || '连接来源配置整理', () => { backupMasterUnconfirmed = true; });
    }
    return { sources: normalized.sources, config: sealed };
  }
  async function commitBackupState(items, removeKeys, label) {
    const journal = { version: 1, items: items || {}, remove: Array.isArray(removeKeys) ? removeKeys : [] };
    const markUnconfirmed = () => { backupMasterUnconfirmed = true; };
    await setLocalStorageConfirmed({ backupMasterMigration: journal }, (label || '备份密钥迁移') + '日志', markUnconfirmed);
    await setLocalStorageConfirmed(journal.items, label || '备份密钥迁移', markUnconfirmed);
    if (journal.remove.length) await removeLocalStorageConfirmed(journal.remove, label || '备份密钥迁移', markUnconfirmed);
    await removeLocalStorageConfirmed('backupMasterMigration', (label || '备份密钥迁移') + '日志', markUnconfirmed);
  }

  const BACKUP_SOURCES_JOURNAL = 'backupSourcesJournal';
  const BACKUP_SOURCE_SETTING_KEYS = new Set([
    'syncSource', 'syncSourceId', 'syncSourceName', 'syncGroupEnabled',
    'webdavUrl', 'authType', 'username', 'password',
    'token', 'noIfMatch', 'createDirs',
  ]);

  const BACKUP_TRANSACTION_EXTRA_KEYS = new Set(['backupAutoKey']);
  async function recoverBackupSourcesJournal(data, key) {
    const envelope = data && data[BACKUP_SOURCES_JOURNAL];
    if (!envelope) return;
    let journal;
    try { journal = JSON.parse(await Crypto.decryptText(envelope, key)); }
    catch (_) { throw new Error('连接设置恢复日志无法解密，已保留所有配置；请检查主密码与本地数据'); }
    const extraKeys = journal && Array.isArray(journal.extraKeys) ? journal.extraKeys : [];
    const previousExtraPresent = journal && Array.isArray(journal.previousExtraPresent) ? journal.previousExtraPresent : [];
    const previousExtraItems = journal && journal.previousExtraItems && typeof journal.previousExtraItems === 'object' && !Array.isArray(journal.previousExtraItems)
      ? journal.previousExtraItems : {};
    if (!journal || journal.version !== 1 || !Array.isArray(journal.settingsKeys) ||
        journal.settingsKeys.some(name => !BACKUP_SOURCE_SETTING_KEYS.has(name)) ||
        !journal.previousSettings || typeof journal.previousSettings !== 'object' || Array.isArray(journal.previousSettings) ||
        Object.keys(journal.previousSettings).some(name => !journal.settingsKeys.includes(name)) ||
        typeof journal.previousConfigPresent !== 'boolean' ||
        (journal.previousConfigPresent && (!journal.previousConfig || typeof journal.previousConfig !== 'object' || Array.isArray(journal.previousConfig))) ||
        extraKeys.some(name => !BACKUP_TRANSACTION_EXTRA_KEYS.has(name)) ||
        previousExtraPresent.some(name => !extraKeys.includes(name)) ||
        Object.keys(previousExtraItems).some(name => !previousExtraPresent.includes(name))) {
      throw new Error('连接设置恢复日志格式无效，已保留所有配置');
    }
    const patch = {};
    for (const name of journal.settingsKeys) {
      patch[name] = Object.prototype.hasOwnProperty.call(journal.previousSettings, name)
        ? journal.previousSettings[name]
        : S.DEFAULT_SETTINGS[name];
    }
    const additional = journal.previousConfigPresent ? { encryptedBackupSources: journal.previousConfig } : undefined;
    if (Object.keys(patch).length) await S.restoreSettings(patch, additional);
    else if (additional) await setLocalStorageConfirmed(additional, '连接配置恢复', () => { backupMasterUnconfirmed = true; });
    if (!journal.previousConfigPresent) await removeLocalStorageConfirmed('encryptedBackupSources', '连接配置恢复', () => { backupMasterUnconfirmed = true; });

    const restoreExtra = {};
    const removeExtra = [];
    for (const name of extraKeys) {
      if (previousExtraPresent.includes(name)) restoreExtra[name] = previousExtraItems[name];
      else removeExtra.push(name);
    }
    if (Object.keys(restoreExtra).length) await setLocalStorageConfirmed(restoreExtra, '自动配置备份设置恢复', () => { backupMasterUnconfirmed = true; });
    if (removeExtra.length) await removeLocalStorageConfirmed(removeExtra, '自动配置备份设置恢复', () => { backupMasterUnconfirmed = true; });
    await removeLocalStorageConfirmed(BACKUP_SOURCES_JOURNAL, '连接设置恢复日志', () => { backupMasterUnconfirmed = true; });
    const restored = await api.storage.local.get(['settings', 'encryptedBackupSources', ...extraKeys]);
    if (restored.settings) data.settings = restored.settings;
    if (journal.previousConfigPresent) data.encryptedBackupSources = journal.previousConfig;
    else delete data.encryptedBackupSources;
    for (const name of extraKeys) {
      if (previousExtraPresent.includes(name)) data[name] = previousExtraItems[name];
      else delete data[name];
    }
    delete data[BACKUP_SOURCES_JOURNAL];
  }

  async function saveBackupSourcesAndSettings(patch, sealed, key, kdf, extraChanges) {
    const settingsKeys = Object.keys(patch || {});
    const extras = extraChanges || {};
    const extraItems = extras.set || {};
    const extraRemovals = Array.isArray(extras.remove) ? extras.remove : [];
    const extraKeys = [...new Set([...Object.keys(extraItems), ...extraRemovals])];
    if (settingsKeys.some(name => !BACKUP_SOURCE_SETTING_KEYS.has(name)) ||
        extraKeys.some(name => !BACKUP_TRANSACTION_EXTRA_KEYS.has(name)) ||
        extraRemovals.some(name => Object.prototype.hasOwnProperty.call(extraItems, name))) {
      throw new Error('连接设置事务字段无效');
    }
    let sealedJournal = null;
    const prepareJournal = async details => {
      const currentSettings = details && details.current;
      const previous = await api.storage.local.get(['encryptedBackupSources', ...extraKeys]);
      const previousSettings = {};
      for (const name of settingsKeys) {
        previousSettings[name] = currentSettings && Object.prototype.hasOwnProperty.call(currentSettings, name)
          ? currentSettings[name]
          : S.DEFAULT_SETTINGS[name];
      }
      const previousExtraPresent = extraKeys.filter(name => Object.prototype.hasOwnProperty.call(previous, name));
      const previousExtraItems = {};
      for (const name of previousExtraPresent) previousExtraItems[name] = previous[name];
      const journal = {
        version: 1,
        settingsKeys,
        previousSettings,
        previousConfigPresent: Object.prototype.hasOwnProperty.call(previous, 'encryptedBackupSources'),
        ...(Object.prototype.hasOwnProperty.call(previous, 'encryptedBackupSources') ? { previousConfig: previous.encryptedBackupSources } : {}),
        extraKeys,
        previousExtraPresent,
        previousExtraItems,
      };
      sealedJournal = await Crypto.encryptText(JSON.stringify(journal), key, kdf);
      await setLocalStorageConfirmed({ [BACKUP_SOURCES_JOURNAL]: sealedJournal }, '连接设置事务日志', () => { backupMasterUnconfirmed = true; });
    };
    const changes = Object.assign({}, extraItems, { encryptedBackupSources: sealed });
    try {
      if (settingsKeys.length) {
        // Capture the undo state while saveSettings holds its queue, so a
        // concurrent behavior-setting save cannot slip between snapshot and commit.
        await S.saveSettings(patch, changes, { beforeCommit: prepareJournal });
      } else {
        await prepareJournal(null);
        await setLocalStorageConfirmed(changes, '连接设置', () => { backupMasterUnconfirmed = true; });
      }
      if (extraRemovals.length) await removeLocalStorageConfirmed(extraRemovals, '自动配置备份设置', () => { backupMasterUnconfirmed = true; });
    } catch (writeError) {
      if (!sealedJournal) throw writeError;
      try { await recoverBackupSourcesJournal({ [BACKUP_SOURCES_JOURNAL]: sealedJournal }, key); }
      catch (restoreError) {
        backupMasterUnconfirmed = true;
        throw new Error('连接设置写入失败且回滚结果未确认：' + errText(writeError) + '；恢复失败：' + errText(restoreError) + '。请重启扩展后检查');
      }
      throw writeError;
    }
    try {
      await removeLocalStorageConfirmed(BACKUP_SOURCES_JOURNAL, '连接设置事务日志', () => { backupMasterUnconfirmed = true; });
    } catch (error) {
      backupMasterUnconfirmed = true;
      throw new Error('连接设置已写入，但恢复日志清理结果未确认：' + errText(error) + '。请重启扩展后检查');
    }
  }

  async function commitBackupMigration(config, sources, key, wrap) {
    const migrated = migrateBackupSources(sources);
    const sealed = await Crypto.encryptText(JSON.stringify(migrated), key, config.kdf);
    await commitBackupState({ backupLegacyConfig: config, encryptedBackupSources: sealed, backupMasterWrap: wrap }, [], '旧备份密钥迁移');
    return sealed;
  }
  let backupContextChain = Promise.resolve();
  function backupMasterContext(create) {
    const task = backupContextChain.then(() => backupMasterContextInternal(create));
    backupContextChain = task.then(() => undefined, () => undefined);
    return task;
  }
  async function backupMasterContextInternal(create) {
    if (backupMasterUnconfirmed) throw new Error('备份或存储源设置提交结果未确认，请重新启动扩展后检查设置');
    const c = await getCache();
    if (!c.encrypted || isLocked(c)) throw new Error('请先启用并解锁主密码加密，再使用备份和存储源');
    const masterKey = c.key || await getKey(c);
    if (!masterKey || !c.kdf) throw lockedError();
    const data = await api.storage.local.get(['encryptedBackupSources', 'backupMasterWrap', 'backupMasterPending', 'backupAutoKey', 'backupMasterMigration', BACKUP_SOURCES_JOURNAL]);
    if (data.backupMasterMigration) {
      const journal = data.backupMasterMigration;
      const allowed = new Set(['backupLegacyConfig', 'encryptedBackupSources', 'backupMasterWrap']);
      if (!journal || journal.version !== 1 || !journal.items || typeof journal.items !== 'object' ||
          Object.keys(journal.items).some(key => !allowed.has(key)) || !Array.isArray(journal.remove) ||
          journal.remove.some(key => !['backupMasterPending'].includes(key))) {
        throw new Error('备份密钥迁移记录无效，已保留所有数据');
      }
      const markUnconfirmed = () => { backupMasterUnconfirmed = true; };
      await setLocalStorageConfirmed(journal.items, '备份密钥迁移恢复', markUnconfirmed);
      if (journal.remove.length) await removeLocalStorageConfirmed(journal.remove, '备份密钥迁移恢复', markUnconfirmed);
      await removeLocalStorageConfirmed('backupMasterMigration', '备份密钥迁移日志', markUnconfirmed);
      Object.assign(data, journal.items);
      for (const key of journal.remove) delete data[key];
      delete data.backupMasterMigration;
    }
    if (!data.backupMasterWrap && !data.backupMasterPending) {
      if (data.encryptedBackupSources) {
        if (data.backupAutoKey) {
          let existingKey = null;
          try { existingKey = await Crypto.importKey(data.backupAutoKey); } catch (_) { /* legacy password required */ }
          if (existingKey && data[BACKUP_SOURCES_JOURNAL]) {
            try { await recoverBackupSourcesJournal(data, existingKey); }
            catch (error) { backupMasterUnconfirmed = true; throw new Error('存储源设置恢复失败：' + errText(error)); }
          }
          try {
            if (!existingKey) throw new Error('invalid backup key');
            const existing = JSON.parse(await Crypto.decryptText(data.encryptedBackupSources, existingKey));
            if (Array.isArray(existing)) {
              const wrap = await Crypto.encryptText(data.backupAutoKey, masterKey, c.kdf);
              const config = await commitBackupMigration(data.encryptedBackupSources, existing, existingKey, wrap);
              return { c, masterKey, data, raw: data.backupAutoKey, key: existingKey, config, wrap };
            }
          } catch (_) { /* legacy password required */ }
        }
        return { needsMigration: true, c, masterKey, data };
      }
      if (data[BACKUP_SOURCES_JOURNAL]) throw new Error('连接来源设置恢复日志存在，但加密配置缺失；请保留本地数据并检查配置');
      if (!create) throw new Error('尚未初始化配置备份密钥');
      const raw = Crypto.bytesToBase64(Crypto.randomBytes(32));
      const key = await Crypto.importKey(raw);
      const config = await Crypto.encryptText('[]', key, c.kdf);
      const wrap = await Crypto.encryptText(raw, masterKey, c.kdf);
      if (isLocked(c)) throw lockedError();
      await commitBackupState({ backupMasterWrap: wrap, encryptedBackupSources: config }, [], '备份密钥初始化');
      return { c, masterKey, data: { encryptedBackupSources: config, backupMasterWrap: wrap }, raw, key, config, wrap };
    }
    for (const wrap of [data.backupMasterWrap, data.backupMasterPending]) {
      if (!wrap) continue;
      let raw, key;
      try { raw = await Crypto.decryptText(wrap, masterKey); key = await Crypto.importKey(raw); }
      catch (_) { continue; }
      if (data[BACKUP_SOURCES_JOURNAL]) {
        try { await recoverBackupSourcesJournal(data, key); }
        catch (error) { backupMasterUnconfirmed = true; throw new Error('存储源设置恢复失败：' + errText(error)); }
      }
      try {
        if (!data.encryptedBackupSources) throw new Error('存储源配置缺失');
        const decoded = JSON.parse(await Crypto.decryptText(data.encryptedBackupSources, key));
        if (!Array.isArray(decoded)) throw new Error('存储源配置无效');
        if (wrap === data.backupMasterPending) {
          await commitBackupState({ backupMasterWrap: wrap }, ['backupMasterPending'], '备份密钥轮换完成');
        }
        return { c, masterKey, data, raw, key, config: data.encryptedBackupSources, wrap };
      } catch (_) { /* try the pending version, then request legacy password */ }
    }
    return { needsMigration: true, c, masterKey, data };
  }

  // Configuration recovery only needs the already-unlocked master session key
  // and the separately encrypted connection settings. Do not hydrate vaultCache
  // here: restoring connections must not read or rewrite password-library data.
  async function backupMasterContextFromSession() {
    if (backupMasterUnconfirmed) throw new Error('备份或存储源设置提交结果未确认，请重新启动扩展后检查设置');
    const settings = await S.getSettings();
    const masterRaw = await S.readSessionKey();
    if (!settings.encryptVault || !masterRaw) throw new Error('请先启用并解锁主密码加密，再恢复连接配置');
    const masterKey = await Crypto.importKey(masterRaw);
    const data = await api.storage.local.get([
      'encryptedBackupSources', 'backupMasterWrap', 'backupMasterPending', 'backupAutoKey',
      'backupMasterMigration', BACKUP_SOURCES_JOURNAL,
    ]);
    if (data.backupMasterMigration) throw new Error('连接来源密钥迁移尚未完成，请重新打开连接来源设置后重试');
    if (!data.encryptedBackupSources || (!data.backupMasterWrap && !data.backupMasterPending)) {
      throw new Error('请先打开连接来源设置，再恢复配置备份');
    }

    let raw = null, key = null, wrap = null;
    for (const candidate of [data.backupMasterWrap, data.backupMasterPending]) {
      if (!candidate) continue;
      try {
        raw = await Crypto.decryptText(candidate, masterKey);
        key = await Crypto.importKey(raw);
        wrap = candidate;
        break;
      } catch (_) { /* try the pending wrapper or report a migration requirement */ }
    }
    if (!key || !wrap) throw new Error('连接来源设置需要使用原密码迁移，请先打开连接来源设置并完成迁移');
    if (data[BACKUP_SOURCES_JOURNAL]) {
      try { await recoverBackupSourcesJournal(data, key); }
      catch (error) { backupMasterUnconfirmed = true; throw new Error('存储源设置恢复失败：' + errText(error)); }
    }
    let sources;
    try { sources = JSON.parse(await Crypto.decryptText(data.encryptedBackupSources, key)); }
    catch (error) { throw new Error('连接来源设置无法解密：' + errText(error)); }
    if (!Array.isArray(sources)) throw new Error('连接来源设置无效');
    if (wrap === data.backupMasterPending) {
      await commitBackupState({ backupMasterWrap: wrap }, ['backupMasterPending'], '备份密钥轮换完成');
    }
    return { masterRaw, masterKey, raw, key, wrap, config: data.encryptedBackupSources, data, settings, sources };
  }

  async function assertMasterSessionCurrent(expectedRaw) {
    if (backupMasterUnconfirmed) throw new Error('连接设置状态未确认，未恢复配置');
    const [settings, currentRaw] = await Promise.all([S.getSettings(), S.readSessionKey()]);
    if (!settings.encryptVault || !currentRaw || currentRaw !== expectedRaw) throw new Error('主密码状态已变化，未恢复连接配置');
  }

  async function prepareBackupMasterRekey(oldKey, newKey, newKdf) {
    const data = await api.storage.local.get(['backupMasterWrap', 'backupMasterPending', 'encryptedBackupSources']);
    if (!data.backupMasterWrap && !data.backupMasterPending) return false;
    let raw = null;
    for (const wrap of [data.backupMasterWrap, data.backupMasterPending]) {
      if (!wrap) continue;
      try { raw = await Crypto.decryptText(wrap, oldKey); break; } catch (_) { /* try next */ }
    }
    if (!raw) throw new Error('无法用当前主密码解锁备份密钥；请先完成备份密码迁移，再修改主密码');
    const backupKey = await Crypto.importKey(raw);
    if (data.encryptedBackupSources) await Crypto.decryptText(data.encryptedBackupSources, backupKey);
    const pending = await Crypto.encryptText(raw, newKey, newKdf);
    await setLocalStorageConfirmed({ backupMasterPending: pending }, '备份密钥轮换准备', () => { backupMasterUnconfirmed = true; });
    return true;
  }
  async function finishBackupMasterRekey(key) {
    if (backupMasterUnconfirmed) throw new Error('备份密钥迁移提交结果未确认，请重新启动扩展后检查备份设置');
    const data = await api.storage.local.get('backupMasterPending');
    if (!data.backupMasterPending) return;
    await Crypto.decryptText(data.backupMasterPending, key);
    await commitBackupState({ backupMasterWrap: data.backupMasterPending }, ['backupMasterPending'], '备份密钥轮换完成');
  }

  function assertUniqueSourceIds(sources) {
    if (!Array.isArray(sources)) throw new Error('存储源设置无效');
    const seen = new Set();
    for (const source of sources) {
      if (!source || typeof source !== 'object' || Array.isArray(source)) throw new Error('存储源设置无效');
      if (source.id == null || source.id === '') continue; // old records receive IDs when edited
      if (typeof source.id !== 'string' || seen.has(source.id)) throw new Error('存储源标识无效或重复，请检查设置后重试');
      seen.add(source.id);
    }
  }

  function requireSourceId(id) {
    if (typeof id !== 'string' || !id) throw new Error('请选择存储源');
    return id;
  }

  function assertSourceIdsRequired(sources) {
    assertUniqueSourceIds(sources);
    for (const source of sources) {
      if (typeof source.id !== 'string' || !source.id) throw new Error('存储源标识无效，请重新打开设置后重试');
    }
  }

  function ensureSourceIds(sources) {
    let changed = false;
    for (const source of sources) {
      if (source.id == null || source.id === '') {
        source.id = crypto.randomUUID();
        changed = true;
      }
    }
    return changed;
  }

  async function backupSourcesRevision(sources) {
    // Automatic Telegram uploads can refresh remoteRef without changing an
    // editable setting, so exclude it from the optimistic concurrency token.
    return Crypto.syncChecksum(JSON.stringify(sources.map(source => {
      const copy = Object.assign({}, source);
      delete copy.remoteRef;
      return copy;
    })));
  }

  async function assertBackupSourcesRevision(sources, message) {
    if (!message || typeof message.revision !== 'string') throw new Error('存储源版本缺失，请重新打开设置后再操作');
    if (message.revision !== await backupSourcesRevision(sources)) throw new Error('存储源已在其他页面修改，请重新打开设置后再操作');
  }

  // Config snapshots are independent from the password-vault data flow.
  // Only source connections, sync endpoints, and the auto-backup toggle enter
  // this document; the vault is never read by this code path.
  async function decodeConfigBackup(text, masterPassword) {
    const envelope = Crypto.parseEnvelope(String(text || ''));
    if (!envelope || envelope.format !== ConfigBackup.ENCRYPTED_FORMAT || envelope.version !== ConfigBackup.VERSION ||
        !Crypto.parseEnvelope(JSON.stringify(envelope.pwdmgKeyWrap || null))) throw new Error('不是有效的加密连接配置备份');
    const settings = await S.getSettings();
    const candidates = [];
    let masterKey = null;
    const masterRaw = await S.readSessionKey();
    if (!settings.encryptVault || !masterRaw) throw new Error('请先解锁主密码后恢复连接配置');
    if (masterRaw) {
      try {
        masterKey = await Crypto.importKey(masterRaw);
        const local = await api.storage.local.get(['backupMasterWrap', 'backupMasterPending', 'backupAutoKey']);
        if (local.backupAutoKey) {
          try { candidates.push(await Crypto.importKey(local.backupAutoKey)); } catch (_) { /* legacy or damaged key */ }
        }
        for (const wrap of [local.backupMasterWrap, local.backupMasterPending]) {
          if (!wrap) continue;
          try { candidates.push(await Crypto.importKey(await Crypto.decryptText(wrap, masterKey))); }
          catch (_) { /* another wrapper or an older master password may be needed */ }
        }
        try {
          candidates.push(await Crypto.importKey(await Crypto.decryptText(envelope.pwdmgKeyWrap, masterKey)));
        } catch (_) { /* an older master password may be needed */ }
      } catch (_) { /* fall back to an explicitly supplied source password */ }
    }
    if (masterPassword) {
      try {
        const sourceMaster = await Crypto.deriveKey(String(masterPassword), envelope.pwdmgKeyWrap.kdf);
        const raw = await Crypto.decryptText(envelope.pwdmgKeyWrap, sourceMaster);
        candidates.push(await Crypto.importKey(raw));
      } catch (_) { /* return a generic wrong-password/corruption error below */ }
    }

    let plain = null, usedKey = null;
    for (const key of candidates) {
      try { plain = await Crypto.decryptText(envelope, key); usedKey = key; break; }
      catch (_) { /* try the next wrapped key */ }
    }
    if (!plain || !usedKey) throw new Error(masterPassword ? '主密码不正确或连接配置备份已损坏' : '无法解密配置备份；请输入创建备份时的主密码');
    let config;
    try { config = ConfigBackup.parseStrict(plain); }
    catch (error) { throw new Error('备份内容不是连接配置：' + errText(error)); }
    return { config, envelope, key: usedKey, rawKey: await Crypto.exportKey(usedKey) };
  }

  async function makeConfigBackupText(config, key, kdf, wrap) {
    const envelope = await Crypto.encryptText(JSON.stringify(ConfigBackup.parseStrict(config)), key, kdf);
    envelope.format = ConfigBackup.ENCRYPTED_FORMAT;
    envelope.version = ConfigBackup.VERSION;
    envelope.pwdmgKeyWrap = wrap;
    return JSON.stringify(envelope);
  }

  let backupChain = Promise.resolve();
  function runBackup(keyText) {
    const task = backupChain.then(async () => {
      if (groupDisableUnconfirmed || groupRestoreUnconfirmed || groupRekeyUnconfirmed || backupMasterUnconfirmed) {
        throw new Error('连接设置或密钥迁移的本地提交结果未确认，已暂停配置备份，请重启扩展后检查');
      }
      const data = await api.storage.local.get(['encryptedBackupSources', 'backupAutoKey', 'backupMasterWrap']);
      if (!keyText && !data.backupAutoKey) throw new Error('自动配置备份已关闭');
      const rawKey = String(keyText || data.backupAutoKey || '');
      if (!rawKey) throw new Error('请先解锁并保存配置备份来源');
      const key = await Crypto.importKey(rawKey);
      if (!data.encryptedBackupSources) throw new Error('请先保存配置备份来源');
      const storedSources = await readStoredBackupSources(data.encryptedBackupSources, key, '配置备份来源整理');
      const sources = storedSources.sources;
      data.encryptedBackupSources = storedSources.config;

      let wrap = data.backupMasterWrap || null;
      let kdf = data.encryptedBackupSources.kdf;
      if (keyText) {
        const ctx = await backupMasterContext(false);
        if (ctx.needsMigration || ctx.raw !== rawKey) throw new Error('配置备份密钥已变化，请重新解锁配置设置');
        wrap = ctx.wrap;
        kdf = ctx.config.kdf;
      }
      if (!wrap) throw new Error('配置备份密钥尚未关联主密码，请先解锁配置设置');

      const settings = await S.getSettings();
      assertConfigBackupPathSeparation(sources, settings);
      const autoEnabled = !!data.backupAutoKey;
      const sourceRevision = await backupSourcesRevision(sources);
      const syncSnapshot = JSON.stringify(ConfigBackup.syncSettings(settings));
      const snapshot = ConfigBackup.create({
        sources,
        sync: ConfigBackup.syncSettings(settings),
        automaticBackupEnabled: autoEnabled,
        sequence: 0,
        createdAt: U.nowIso(),
      });
      const enabled = sources.filter(source => source.enabled);
      if (!enabled.length) throw new Error('没有启用的配置备份来源');

      async function assertConfigSnapshotCurrent() {
        if (groupDisableUnconfirmed || groupRestoreUnconfirmed || groupRekeyUnconfirmed || backupMasterUnconfirmed) {
          throw new Error('连接设置状态未确认，已停止配置备份');
        }
        const current = await api.storage.local.get(['encryptedBackupSources', 'backupAutoKey']);
        if (!current.encryptedBackupSources) throw new Error('配置备份来源已删除，已停止上传');
        const currentSources = JSON.parse(await Crypto.decryptText(current.encryptedBackupSources, key));
        if (await backupSourcesRevision(currentSources) !== sourceRevision) throw new Error('备份来源在准备期间已变化，未上传旧配置，请重试');
        if (!!current.backupAutoKey !== autoEnabled || (current.backupAutoKey && current.backupAutoKey !== rawKey)) {
          throw new Error('自动配置备份设置已变化，未上传旧配置，请重试');
        }
        const currentSettings = await S.getSettings();
        if (JSON.stringify(ConfigBackup.syncSettings(currentSettings)) !== syncSnapshot) {
          throw new Error('同步连接设置在准备期间已变化，未上传旧配置，请重试');
        }
      }

      async function verifyBackup(value) {
        const envelope = Crypto.parseEnvelope(value);
        if (!envelope || envelope.format !== ConfigBackup.ENCRYPTED_FORMAT || envelope.version !== ConfigBackup.VERSION ||
            !Crypto.parseEnvelope(JSON.stringify(envelope.pwdmgKeyWrap || null))) throw new Error('配置备份不是有效加密文件');
        const config = ConfigBackup.parseStrict(await Crypto.decryptText(envelope, key));
        return { sequence: config.sequence };
      }
      async function makeBackup(sequence) {
        return makeConfigBackupText(ConfigBackup.withSequence(snapshot, sequence), key, kdf, wrap);
      }

      const results = [];
      let failures = 0;
      for (const source of enabled) {
        try {
          await assertConfigSnapshotCurrent();
          g.PwdmgBackupProviders.validate(source);
          const initialText = await makeBackup(0);
          const result = (!source.type || source.type === 'webdav')
            ? await g.PwdmgBackupProviders.writeRotated(source, verifyBackup, makeBackup, {
              allowUnsafeFallback: true,
              beforeWrite: assertConfigSnapshotCurrent,
            })
            : source.type === 's3' || source.type === 'r2'
              ? await g.PwdmgBackupProviders.writeObjectRotated(source, verifyBackup, makeBackup, {
                beforeWrite: assertConfigSnapshotCurrent,
              })
              : await g.PwdmgBackupProviders.transfer(source, 'backup', initialText, { beforeWrite: assertConfigSnapshotCurrent });
          if (result.remoteRef) {
            source.remoteRef = result.remoteRef;
            const sealed = await Crypto.encryptText(JSON.stringify(sources), key, data.encryptedBackupSources.kdf);
            await setLocalStorageConfirmed({ encryptedBackupSources: sealed }, 'Telegram 配置备份引用', () => { backupMasterUnconfirmed = true; });
          }
          results.push(source.name + '：成功' + (result.warning ? '（' + result.warning + '）' : ''));
        } catch (err) {
          failures++;
          results.push(source.name + '：失败（' + errText(err) + '）');
        }
      }
      const report = results.join('；');
      await api.storage.local.set({ configBackupLastStatus: { at: U.nowIso(), text: report } });
      return { ok: failures === 0, report, failures };
    });
    backupChain = task.catch(() => undefined);
    return task;
  }

  function assertConfigBackupPathSeparation(sources, settings) {
    const configPaths = new Map();
    for (const source of sources) {
      if ((source.type || 'webdav') !== 'webdav') continue;
      const paths = g.PwdmgBackupProviders.rotationUrls(source);
      for (const url of [paths.base, paths.lock, ...paths.slots]) {
        const normalized = D.normalizeUrl(url);
        const previous = configPaths.get(normalized);
        if (previous && previous !== source.id) throw new Error('多个配置备份来源指向相同 WebDAV 文件或历史槽');
        configPaths.set(normalized, source.id);
      }
    }
    const syncUrls = new Set();
    if (settings && settings.webdavUrl) syncUrls.add(D.normalizeUrl(settings.webdavUrl));
    for (const source of sources) {
      if ((source.type || 'webdav') === 'webdav' && source.sharedSync &&
          (source.syncMember || (settings && source.id === settings.syncSourceId))) {
        syncUrls.add(D.normalizeUrl(source.url));
      }
    }
    for (const url of syncUrls) {
      const sync = g.PwdmgBackupProviders.rotationUrls({ mainSync: true, url });
      for (const path of [sync.base, sync.lock, ...sync.slots]) {
        if (configPaths.has(D.normalizeUrl(path))) throw new Error('配置备份文件与密码库同步文件路径冲突，已阻止操作');
      }
    }
  }

  function configBackupSummary(config) {
    const sources = config.connections.sources;
    return {
      createdAt: config.createdAt,
      sequence: config.sequence,
      sourceCount: sources.length,
      enabledSourceCount: sources.filter(source => source.enabled).length,
      automaticBackupEnabled: config.automation.automaticBackupEnabled,
      syncConfigured: !!(config.connections.sync.syncSourceId || config.connections.sync.syncSource || config.connections.sync.webdavUrl),
    };
  }

  function validateConfigBackup(config) {
    const sources = config.connections.sources.map(source => Object.assign({}, source));
    assertSourceIdsRequired(sources);
    for (const source of sources) g.PwdmgBackupProviders.validate(source);

    const sync = config.connections.sync;
    const patch = Object.assign({}, sync);
    if (sync.syncSourceId) {
      const active = sources.find(source => source.id === sync.syncSourceId);
      if (!active) throw new Error('配置中的主同步来源不在来源列表中');
      if (!active.sharedSync || !['webdav', 's3', 'r2'].includes(active.type)) throw new Error('配置中的主同步来源类型无效');
      if (active.type === 'webdav') {
        patch.syncSource = null;
        patch.syncSourceName = active.name;
        patch.webdavUrl = active.url;
        patch.authType = 'basic';
        patch.username = active.username || '';
        patch.password = active.secret || '';
        patch.token = '';
      } else {
        patch.syncSource = active;
        patch.syncSourceName = active.name;
        patch.webdavUrl = '';
        patch.username = '';
        patch.password = '';
        patch.token = '';
        patch.authType = 'basic';
      }
    } else if (sync.syncGroupEnabled) {
      throw new Error('多源同步设置缺少主同步来源');
    }
    if (patch.webdavUrl) D.validateTransportUrl(patch.webdavUrl);
    if (patch.syncSource) g.PwdmgBackupProviders.validate(patch.syncSource);
    assertConfigBackupPathSeparation(sources, patch);
    if (patch.syncGroupEnabled && sources.filter(source => source.syncMember).length < 2) {
      throw new Error('多源同步来源不足，至少需要主来源和一个成员来源');
    }
    return { sources, patch };
  }

  async function restoreConfigBackup(text, masterPassword) {
    const decoded = await decodeConfigBackup(text, masterPassword);
    const config = decoded.config;
    const { sources, patch } = validateConfigBackup(config);
    const ctx = await backupMasterContextFromSession();
    const sourceKdf = ctx.config.kdf;
    const sealed = await Crypto.encryptText(JSON.stringify(sources), ctx.key, sourceKdf);
    const extraChanges = config.automation.automaticBackupEnabled
      ? { set: { backupAutoKey: ctx.raw }, remove: [] }
      : { set: {}, remove: ['backupAutoKey'] };

    await serialize(async () => {
      await assertMasterSessionCurrent(ctx.masterRaw);
      const pending = await api.storage.local.get(['syncGroupRekey', 'syncGroupRestore', 'syncGroupDisable']);
      if (pending.syncGroupRekey || pending.syncGroupRestore || pending.syncGroupDisable ||
          groupRestoreUnconfirmed || groupDisableUnconfirmed || groupRekeyUnconfirmed) {
        throw new Error('多源同步迁移尚未完成，暂时不能恢复连接配置');
      }
      await saveBackupSourcesAndSettings(patch, sealed, ctx.key, sourceKdf, extraChanges);
    });

    if (config.automation.automaticBackupEnabled) scheduleAutoConfigBackup();
    else {
      try { await api.alarms.clear(BACKUP_ALARM); } catch (_) { /* best effort */ }
    }
    await setupAlarm();
    return {
      ok: true,
      sourceCount: sources.length,
      enabledSourceCount: sources.filter(source => source.enabled).length,
      automaticBackupEnabled: config.automation.automaticBackupEnabled,
      syncConfigured: !!(patch.syncSourceId || patch.syncSource || patch.webdavUrl),
    };
  }

  const handlers = {
    async ping() {
      return { ok: true, version: api.runtime.getManifest().version };
    },

    async 'vault:status'() {
      const settings = await S.getSettings();
      const c = localCacheWriteUnconfirmed ? await getCache() : await probeRemoteState();
      const locked = isLocked(c);
      return {
        ok: true,
        configured: !!hasSyncSource(settings),
        encrypted: !!c.encrypted,
        locked,
        dirty: !!(c.dirty || localCacheWriteUnconfirmed),
        lastSyncAt: c.lastSyncAt,
        lastError: localCacheWriteUnconfirmed ? CACHE_WRITE_UNCONFIRMED_NOTICE : c.lastError,
        entries: locked ? 0 : c.vault.entries.length,
        kdfIterations: c.kdf ? c.kdf.iterations : null,
        notice: reportedCacheNotice(c),
        remember: await rememberedStatus(c),
        sharedMode: !!settings.sharedMode,
        autoLockMinutes: settings.autoLockMinutes,
      };
    },

    /** 单独查询 / 刷新「本机记住」状态（设置页与弹窗共用） */
    async 'vault:rememberStatus'() {
      const c = await getCache();
      const settings = await S.getSettings();
      return { ok: true, remember: await rememberedStatus(c), settings };
    },

    /**
     * 站点识别线索（「智能识别」）。
     * 只存选择器与页面状态关键词，不含账号密码；纯本地，不参与同步。
     */
    async 'site:memory'(message, sender) {
      const host = U.hostOf(sender && sender.url) || U.normalizeHost((message && message.host) || '');
      const map = await S.readSiteMemory();
      return { ok: true, host, memory: (host && map[host]) || null };
    },

    async 'site:learn'(message, sender) {
      const host = U.hostOf(sender && sender.url) || U.normalizeHost((message && message.host) || '');
      if (!host) return { ok: false, error: '缺少站点' };
      const patch = (message && message.memory) || {};
      const clean = {
        user: typeof patch.user === 'string' ? patch.user : '',
        pass: typeof patch.pass === 'string' ? patch.pass : '',
        markers: Array.isArray(patch.markers) ? patch.markers : [],
      };
      const map = await S.saveSiteMemory(host, clean);
      return { ok: true, memory: map[host] || null };
    },

    async 'site:forget'(message) {
      const host = U.normalizeHost((message && message.host) || '');
      if (!host) return { ok: false, error: '缺少站点' };
      await S.forgetSiteMemory(host);
      return { ok: true };
    },

    async 'vault:clearNotice'() {
      const c = await getCache();
      if (groupRestoreCommitInProgress || groupRestoreUnconfirmed) return { ok: false, pending: true, error: '本地恢复提交尚未确认，请先保留数据并重新启动扩展后重试' };
      if (!c.notice) return { ok: true };
      const base = c.vault, rev = c.rev || 0;
      await commitVaultMutation(c, current => ({ vault: current, changed: false, fields: { notice: '', dirty: c.dirty } }), { expectedVault: base, expectedRev: rev });
      return { ok: true };
    },

    async 'content:getState'(message, sender) {
      const settings = await S.getSettings();
      const c = await getCache();
      const locked = isLocked(c);
      const url = senderWebUrl(message, sender);
      const entries = !locked && url ? V.find(c.vault, url, settings) : [];
      const pending = !!(hasSyncSource(settings) && !c.lastSyncAt && !c.dirty && !locked);
      if (pending) ensureInitialSync().catch(() => undefined);

      return {
        ok: true,
        host: U.hostOf(url),
        configured: !!hasSyncSource(settings),
        pending,
        locked,
        dirty: !!(c.dirty || localCacheWriteUnconfirmed),
        lastSyncAt: c.lastSyncAt,
        lastError: localCacheWriteUnconfirmed ? CACHE_WRITE_UNCONFIRMED_NOTICE : c.lastError,
        settings: {
          autoSave: settings.autoSave,
          autoPrompt: settings.autoPrompt,
          autoOpenPanel: settings.autoOpenPanel,
          autoFillSingle: settings.autoFillSingle,
          allowSubdomains: settings.allowSubdomains,
          confirmPasswordChange: settings.confirmPasswordChange,
          sharedMode: !!settings.sharedMode,
          autoLockMinutes: settings.autoLockMinutes,
        },
        entries: entries.map((e) => ({
          id: e.id,
          host: e.host,
          title: e.title,
          username: e.username,
          password: e.password,
          url: e.url,
        })),
      };
    },

    async 'credential:capture'(message, sender) {
      return captureCredential(message, sender);
    },

    async 'credential:pending'(message, sender) {
      const c = await getCache();
      if (isLocked(c)) return { ok: true, pending: null };
      const pending = await readPendingChange();
      if (!pending) return { ok: true, pending: null };
      const host = U.hostOf(sender && sender.url) || U.normalizeHost((message && message.host) || '');
      const settings = await S.getSettings();
      const page = U.tryParseUrl(sender && sender.url);
      const pendingUrl = U.tryParseUrl(pending.url);
      if (isLocked(c)) return { ok: true, pending: null };
      if ((host && pending.host && !U.hostMatches(pending.host, host, settings.allowSubdomains)) ||
          (page && page.protocol === 'http:' && pendingUrl && pendingUrl.protocol === 'https:')) {
        return { ok: true, pending: null };
      }
      return { ok: true, pending, pendingToken: pendingToken(pending) };
    },

    async 'credential:resolvePending'(message, sender) {
      const c = await getCache();
      if (isLocked(c)) return { ok: false, reason: 'locked' };
      const pending = await readPendingChange();
      if (!pending) return { ok: false, reason: 'no-pending' };
      const senderHost = U.hostOf(sender && sender.url);
      const settings = await S.getSettings();
      const page = U.tryParseUrl(sender && sender.url);
      const pendingUrl = U.tryParseUrl(pending.url);
      if (isLocked(c)) return { ok: false, reason: 'locked' };
      if ((senderHost && !U.hostMatches(pending.host, senderHost, settings.allowSubdomains)) ||
          (page && page.protocol === 'http:' && pendingUrl && pendingUrl.protocol === 'https:')) return { ok: false, reason: 'wrong-host' };
      if (!message || message.pendingToken !== pendingToken(pending)) return { ok: false, reason: 'pending-changed', error: '待确认的密码已变化，请重新确认' };
      const accept = !!message.accept;
      if (!accept) { await clearPendingChange(); return { ok: true, accepted: false }; }
      const result = await captureCredential(
        {
          url: pending.url,
          username: pending.username,
          password: pending.password,
          title: pending.title,
          updateOnly: true,
        },
        { url: pending.url },
        true,
        { entryId: pending.entryId, expectedUpdatedAt: pending.expectedUpdatedAt }
      );
      if (result && result.ok && (result.saved || result.reason === 'unchanged')) {
        const current = await readPendingChange();
        if (current && pendingToken(current) === pendingToken(pending)) await clearPendingChange();
      } else if (result && result.reason === 'stale-pending') {
        const current = await readPendingChange();
        if (current && pendingToken(current) === pendingToken(pending)) await clearPendingChange();
      }
      return Object.assign({ accepted: true }, result || {});
    },

    async 'credential:used'(message, sender) {
      const c = await getCache();
      if (isLocked(c)) return { ok: false, code: 'locked' };
      if (U.isWebUrl(sender && sender.url)) {
        const settings = await S.getSettings();
        if (!V.find(c.vault, sender.url, settings).some(entry => entry.id === message.id)) return { ok: false, error: '账号与当前页面不匹配' };
      }
      if (isLocked(c)) return { ok: false, code: 'locked' };
      await commitVaultMutation(c, current => current.entries.some(entry => entry.id === message.id)
        ? { vault: V.markUsed(current, message.id) }
        : { vault: current, changed: false });
      return { ok: true };
    },

    async 'credential:delete'(message, sender) {
      const c = await getCache();
      if (isLocked(c)) return { ok: false, code: 'locked', error: '请先解锁' };
      const deleteBase = c.vault, deleteRev = c.rev || 0;
      if (U.isWebUrl(sender && sender.url)) {
        const settings = await S.getSettings();
        if (!V.find(c.vault, sender.url, settings).some(entry => entry.id === message.id)) return { ok: false, error: '账号与当前页面不匹配' };
      }
      if (!await rememberHistory('before-delete', V.serialize(deleteBase))) return { ok: false, error: '无法保存删除前快照，已停止删除并保留原数据' };
      // The entry may have been edited for a different site while the
      // snapshot was being written. Reauthorize against the current vault.
      if (U.isWebUrl(sender && sender.url)) {
        const settings = await S.getSettings();
        if (!V.find(c.vault, sender.url, settings).some(entry => entry.id === message.id)) return { ok: false, error: '账号与当前页面不匹配' };
      }
      if ((c.rev || 0) !== deleteRev || c.vault !== deleteBase || isLocked(c)) return { ok: false, error: '删除期间密码库已变化，请刷新后重试' };
      if (message.expectedUpdatedAt) {
        const entry = c.vault.entries.find(item => item.id === message.id);
        if (!entry || entry.updatedAt !== message.expectedUpdatedAt) return { ok: false, error: '账号已发生变化，未撤销保存' };
      }
      await commitVaultMutation(c, () => ({ vault: V.remove(deleteBase, message.id) }), { expectedVault: deleteBase, expectedRev: deleteRev });
      await refreshBadge();
      requestSync().catch(() => undefined);
      return { ok: true };
    },

    async 'vault:list'() {
      const settings = await S.getSettings();
      const c = localCacheWriteUnconfirmed ? await getCache() : await probeRemoteState();
      const locked = isLocked(c);
      return {
        ok: true,
        configured: !!hasSyncSource(settings),
        dirty: !!(c.dirty || localCacheWriteUnconfirmed),
        lastSyncAt: c.lastSyncAt,
        lastError: localCacheWriteUnconfirmed ? CACHE_WRITE_UNCONFIRMED_NOTICE : c.lastError,
        etag: c.etag,
        encrypted: !!c.encrypted,
        locked,
        kdfIterations: c.kdf ? c.kdf.iterations : null,
        notice: reportedCacheNotice(c),
        remoteKeyConflict: !!c.remoteKeyConflict,
        remember: await rememberedStatus(c),
        vault: locked ? V.empty() : V.normalize(c.vault),
        settings: {
          autoSave: settings.autoSave,
          autoPrompt: settings.autoPrompt,
          autoOpenPanel: settings.autoOpenPanel,
          autoFillSingle: settings.autoFillSingle,
          allowSubdomains: settings.allowSubdomains,
          confirmPasswordChange: settings.confirmPasswordChange,
          syncIntervalMin: settings.syncIntervalMin,
          encryptVault: settings.encryptVault,
          lastExportAt: settings.lastExportAt,
          sharedMode: !!settings.sharedMode,
          syncGroupEnabled: !!settings.syncGroupEnabled,
          autoLockMinutes: settings.autoLockMinutes,
        },
        sharedMode: !!settings.sharedMode,
        autoLockMinutes: settings.autoLockMinutes,
      };
    },

    async 'vault:saveEntry'(message) {
      const c = await getCache();
      if (isLocked(c)) return { ok: false, code: 'locked', error: '请先解锁' };
      if (message.expectedUpdatedAt) {
        const current = c.vault.entries.find(item => item.id === (message.entry && message.entry.id));
        if (!current || current.updatedAt !== message.expectedUpdatedAt) return { ok: false, error: '账号已在其他页面或设备更改，请刷新后重试' };
      }
      const outcome = await commitVaultMutation(c, current => {
        if (message.expectedUpdatedAt) {
          const currentEntry = current.entries.find(item => item.id === (message.entry && message.entry.id));
          if (!currentEntry || currentEntry.updatedAt !== message.expectedUpdatedAt) throw new Error('账号已在其他页面或设备更改，请刷新后重试');
        }
        const next = V.put(current, message.entry);
        return { vault: next.vault, output: next };
      });
      await refreshBadge();
      requestSync().catch(() => undefined);
      return { ok: true, entry: outcome.entry, action: outcome.action };
    },

    async 'vault:deleteEntry'(message) {
      const c = await getCache();
      if (isLocked(c)) return { ok: false, code: 'locked', error: '请先解锁' };
      const deleteBase = c.vault, deleteRev = c.rev || 0;
      if (!await rememberHistory('before-delete', V.serialize(deleteBase))) return { ok: false, error: '无法保存删除前快照，已停止删除并保留原数据' };
      if ((c.rev || 0) !== deleteRev || c.vault !== deleteBase || isLocked(c)) return { ok: false, error: '删除期间密码库已变化，请刷新后重试' };
      if (message.expectedUpdatedAt) {
        const current = c.vault.entries.find(item => item.id === message.id);
        if (!current || current.updatedAt !== message.expectedUpdatedAt) return { ok: false, error: '账号已在其他页面或设备更改，请刷新后重试' };
      }
      await commitVaultMutation(c, current => {
        if (message.expectedUpdatedAt) {
          const entry = current.entries.find(item => item.id === message.id);
          if (!entry || entry.updatedAt !== message.expectedUpdatedAt) throw new Error('账号已在其他页面或设备更改，请刷新后重试');
        }
        return { vault: V.remove(current, message.id) };
      }, { expectedVault: deleteBase, expectedRev: deleteRev });
      await refreshBadge();
      requestSync().catch(() => undefined);
      return { ok: true };
    },

    async 'vault:sync'() {
      const result = await syncNow();
      return Object.assign({ ok: result.ok }, result);
    },

    async 'vault:test'(message) {
      const settings = message.settings ? S.normalizeSettings(message.settings) : await S.getSettings();
      if (!hasSyncSource(settings)) return { ok: false, error: '请先填写 WebDAV 文件地址' };
      try {
        const client = syncClient(settings);
        const info = await client.testConnection();
        let encrypted = false;
        if (client.rotation) {
          const read = await client.rotation.read();
          encrypted = read.encrypted;
          info.exists = read.exists;
          info.message = read.exists ? '连接成功，已找到远端密码库' : '连接成功，远端文件尚不存在';
        } else {
          try {
            const read = await client.read();
            encrypted = !!(read.exists && Crypto.parseEnvelope(read.text));
          } catch (err) { encrypted = false; }
        }
        return Object.assign({ ok: true, encrypted }, info);
      } catch (err) {
        return { ok: false, error: errText(err), code: err.code || 'error' };
      }
    },

    async 'vault:push'() {
      return serialize(async () => {
      const settings = await S.getSettings();
      if (!hasSyncSource(settings)) return { ok: false, configured: false, error: '尚未配置 WebDAV 地址' };
      const c = await getCache();
      if (isLocked(c)) return { ok: false, code: 'locked', error: '请先解锁' };
      return forcePushLocal(c, settings);
      });
    },

    async 'vault:history'() {
      const list = await S.readHistory();
      return { ok: true, items: describeHistory(list) };
    },

    async 'vault:restoreHistory'(message) {
      return serialize(async () => {
      const c = await getCache();
      if (isLocked(c)) return { ok: false, code: 'locked', error: '请先解锁' };
      const restoreBase = c.vault;
      const restoreRev = c.rev || 0;
      const at = String((message && message.at) || '');
      const list = await S.readHistory();
      const id = String((message && message.id) || '');
      const matches = id ? list.filter(entry => entry.id === id) : list.filter(entry => entry.at === at);
      if (!matches.length) return { ok: false, error: '找不到这条快照（可能已经过期被清理）' };
      if (matches.length !== 1) return { ok: false, error: '快照标识不唯一，请保留所有历史并检查' };
      const item = matches[0];

      let text = item.text;
      const envelope = Crypto.parseEnvelope(text);
      if (envelope) {
        if (!c.encrypted) {
          return { ok: false, error: '这是加密快照，请先在设置里启用主密码加密并解锁' };
        }
        const key = c.key || (await getKey(c));
        if (!key) return { ok: false, code: 'locked', error: '请先解锁' };
        try {
          text = await Crypto.decryptText(envelope, key);
        } catch (err) {
          return { ok: false, error: '无法解密这条快照：' + errText(err) };
        }
      }

      let vault;
      try {
        vault = V.parseStrict(text);
      } catch (err) {
        return { ok: false, error: '快照内容无法解析：' + errText(err) };
      }

      if (!await rememberHistory('before-restore', V.serialize(restoreBase))) return { ok: false, error: '无法保存恢复前快照，已停止恢复并保留原数据' };
      if ((c.rev || 0) !== restoreRev || c.vault !== restoreBase || isLocked(c)) return { ok: false, error: '恢复期间密码库已变化，请重新操作' };
      const restoreSettings = await S.getSettings();
      if (restoreSettings.syncGroupEnabled) return startGroupRestore(c, vault, restoreSettings, restoreRev);
      await commitVaultMutation(c, () => ({ vault }), { expectedVault: restoreBase, expectedRev: restoreRev });
      await refreshBadge();

      const settings = await S.getSettings();
      if (!hasSyncSource(settings)) {
        return { ok: true, entries: vault.entries.length, sync: { ok: false, pending: true } };
      }
      // 恢复是「回到那一次」，不能和远端再合并回来，所以强制覆盖
      const pushed = await forcePushLocal(c, settings);
      return { ok: true, entries: vault.entries.length, sync: pushed };
      });
    },

    async 'vault:clearHistory'() {
      await queueHistory(() => S.clearHistory());
      return { ok: true };
    },

    async 'sync:authorizeMember'(message) {
      const task = backupChain.then(async () => {
        const ctx = await backupMasterContext(false);
        if (ctx.needsMigration || ctx.raw !== message.key) throw new Error('请先解锁主密码和存储源设置');
        const sources = JSON.parse(await Crypto.decryptText(ctx.config, ctx.key));
        if (!Array.isArray(sources)) throw new Error('存储源设置无效');
        assertSourceIdsRequired(sources);
        await assertBackupSourcesRevision(sources, message);
        const sourceId = requireSourceId(message && message.id);
        const source = sources.find(item => item.id === sourceId);
        if (!source || !source.syncMember || !source.sharedSync || !['webdav', 's3', 'r2'].includes(source.type)) throw new Error('请选择同步组中的存储源');
        const password = String(message.password || '');
        if (!password) throw new Error('请输入该来源原先的主密码');
        g.PwdmgBackupProviders.validate(Object.assign({}, source, { mainSync: false }));
        let remote, derived;
        const missingVaultMessage = source.type === 'webdav'
          ? '未找到密码库同步文件（来源地址对应的文件或 -sync-history 历史槽）。配置备份使用独立的 -config 文件；请核对 WebDAV 文件地址。'
          : source.syncConsent
            ? '未找到该 Bucket/Prefix 下的密码库对象（pwdmg.json 或同步历史槽）；请核对存储源路径。'
            : '未找到该 Bucket/Prefix 下的传统密码库对象 pwdmg.json。若远端只有多槽同步历史，请先确认旧版设备已停止写入，再点击「启用同步历史」。';
        const unencryptedVaultMessage = source.type === 'webdav'
          ? '已找到远端文件，但它是明文或不是加密密码库；请确认该 WebDAV 地址指向密码库，而不是 -config 配置备份或旧明文文件。'
          : '已找到远端对象，但内容不是有效的加密密码库信封；可能是配置备份、旧明文库或服务器返回的网页/错误文档。请检查 pwdmg.json；配置备份对象 pwdmg-config.json 不能用于此验证。';
        const verificationError = (message, code) => {
          const error = new Error(message);
          error.code = code;
          return error;
        };
        const requireEncryptedVault = candidate => {
          if (!candidate || !candidate.exists) throw verificationError(missingVaultMessage, 'source-not-found');
          if (!candidate.encrypted) throw verificationError(unencryptedVaultMessage, 'source-unencrypted');
          if (!candidate.key || !candidate.vault) throw verificationError('远端加密文件未能解密为有效密码库；请检查文件完整性。', 'invalid-source-vault');
          return candidate.key;
        };
        const validationTarget = source.type === 'webdav' ? 'WebDAV 密码库同步文件' : 'S3/R2 密码库对象';
        try {
          if (source.type === 'webdav') {
            const syncSource = { name: source.name, type: 'webdav', mainSync: true, url: D.normalizeUrl(source.url), username: source.username || '', secret: source.secret || '' };
            remote = await g.PwdmgMainSync.create(syncSource, g.PwdmgBackupProviders, Crypto, V).read(null, password);
            derived = requireEncryptedVault(remote);
          } else if (source.syncConsent) {
            remote = await g.PwdmgMainSync.create(Object.assign({}, source, { mainSync: true }), g.PwdmgBackupProviders, Crypto, V).read(null, password);
            derived = requireEncryptedVault(remote);
          } else {
            remote = await g.PwdmgBackupProviders.createSyncClient(source).read();
            if (!remote || !remote.exists) throw verificationError(missingVaultMessage, 'source-not-found');
            const envelope = Crypto.parseEnvelope(remote.text);
            if (!envelope) throw new Error(unencryptedVaultMessage);
            derived = await Crypto.deriveKey(password, envelope.kdf);
            let plaintext;
            try { plaintext = await Crypto.decryptText(envelope, derived); }
            catch (error) {
              if (error && error.code === 'bad-key') {
                throw verificationError('已读取到有效的加密信封，但当前输入未能解密远端文件；可能是远端密钥/版本不同或文件数据已损坏，无法仅凭此结果判断密码是否正确。', 'bad-key');
              }
              throw error;
            }
            try { V.parseStrict(plaintext); }
            catch (error) { throw new Error('加密信封已通过密码校验，但解密内容不是有效密码库：' + errText(error)); }
          }
        } catch (error) {
          const rawDetail = errText(error);
          const detail = error && error.code === 'bad-key'
            ? rawDetail.replace(/主密码不正确，或(?:文件|密文)已损坏/g, '当前输入未能通过远端密文校验（可能是密码不匹配或密文损坏；无法仅凭此结果判断密码是否正确）')
            : rawDetail;
          const wrapped = new Error('读取并验证' + validationTarget + '失败：' + detail);
          wrapped.code = (error && error.code) || 'source-verification';
          throw wrapped;
        }
        const raw = await Crypto.exportKey(derived);
        await serialize(async () => {
          if (isLocked(ctx.c) || ctx.c.key !== ctx.masterKey) throw new Error('密码库已锁定或主密码已变化');
          if (groupDisableUnconfirmed || (await api.storage.local.get('syncGroupRekey')).syncGroupRekey) throw new Error('多源迁移尚未完成，暂时不能更改来源密钥');
          source.syncReadKey = raw;
          const sealed = await Crypto.encryptText(JSON.stringify(sources), ctx.key, ctx.config.kdf);
          ctx.c.dirty = true; bumpRev(ctx.c); await persist();
          await setLocalStorageConfirmed({ encryptedBackupSources: sealed }, '同步来源密钥更新', () => { backupMasterUnconfirmed = true; });
        });
        requestSync().catch(() => undefined);
        return { ok: true, sources, revision: await backupSourcesRevision(sources) };
      });
      backupChain = task.catch(() => undefined);
      return task;
    },
    async 'sync:setMember'(message) {
      const task = backupChain.then(async () => {
        const ctx = await backupMasterContext(false);
        if (ctx.needsMigration || ctx.raw !== message.key) throw new Error('请先解锁主密码和存储源设置');
        const sources = JSON.parse(await Crypto.decryptText(ctx.config, ctx.key));
        if (!Array.isArray(sources)) throw new Error('存储源设置无效');
        assertSourceIdsRequired(sources);
        await assertBackupSourcesRevision(sources, message);
        const sourceId = requireSourceId(message && message.id);
        const settings = await S.getSettings();
        const primary = sources.find(source => source.id === settings.syncSourceId);
        const selected = sources.find(source => source.id === sourceId);
        if (!primary) throw new Error('请先设置一个主同步源');
        if (!selected || !selected.sharedSync || !['webdav', 's3', 'r2'].includes(selected.type)) throw new Error('该来源不支持同步');
        g.PwdmgBackupProviders.validate(Object.assign({}, selected, { mainSync: false }));
        if (!message.enabled && selected.id === primary.id) throw new Error('主同步源不能从同步组移除，请先更换主同步源');
        const objectHistoryConsent = message.enabled && ['s3', 'r2'].includes(selected.type) && message.consent === true;
        if (message.enabled && ['s3', 'r2'].includes(selected.type) && message.consent !== true) throw new Error('请先确认旧版设备已停止同步');
        if (message.enabled) {
          const location = groupSourceLocation(selected);
          for (const other of sources) {
            if (other.id === selected.id || !(other.syncMember || other.id === primary.id)) continue;
            if (groupSourceLocation(other) === location) throw new Error('同步组中已存在相同远端地址，请勿重复添加');
          }
        }
        const memberStateChanged = !primary.syncMember || !!selected.syncMember !== !!message.enabled ||
          (objectHistoryConsent && !selected.syncConsent);
        const updateMember = async () => {
          if (isLocked(ctx.c) || ctx.c.key !== ctx.masterKey) throw new Error('密码库已锁定或主密码已变化');
          if (syncIdentity(await S.getSettings()) !== syncIdentity(settings)) throw new Error('同步源已变化，请重新操作');
          const pending = await api.storage.local.get(['syncGroupRekey', 'syncGroupRestore', 'syncGroupDisable']);
          if (pending.syncGroupRekey || pending.syncGroupRestore || pending.syncGroupDisable || groupRestoreUnconfirmed || groupDisableUnconfirmed) throw new Error('多源迁移尚未完成，暂时不能更改同步组');
          primary.syncMember = true;
          selected.syncMember = !!message.enabled;
          if (objectHistoryConsent) selected.syncConsent = true;
          for (const source of sources) if (source.type === 'webdav') delete source.syncConsent;
          assertConfigBackupPathSeparation(sources, settings);
          const members = sources.filter(source => source.syncMember);
          const sealed = await Crypto.encryptText(JSON.stringify(sources), ctx.key, ctx.config.kdf);
          await serializeVaultMutation(async () => {
            if (isLocked(ctx.c) || ctx.c.key !== ctx.masterKey ||
                syncIdentity(await S.getSettings()) !== syncIdentity(settings)) throw new Error('密码库或同步源已变化，请重新操作');
            ctx.c.dirty = true; bumpRev(ctx.c); await persist();
          });
          const patch = { syncGroupEnabled: members.length > 1 };
          if (selected.id === primary.id && settings.syncSource && ['s3', 'r2'].includes(selected.type)) patch.syncSource = selected;
          await saveBackupSourcesAndSettings(patch, sealed, ctx.key, ctx.config.kdf);
          if (memberStateChanged) {
            syncSourceSetRevision += 1;
            if (message.enabled) {
              // A sync already in flight could otherwise persist a clean cache
              // after the source-set transaction. Re-mark it after commit so a
              // restart still knows the new member needs a follow-up pass.
              await serializeVaultMutation(async () => {
                if (isLocked(ctx.c) || ctx.c.key !== ctx.masterKey) throw new Error('密码库已锁定或主密码已变化');
                ctx.c.dirty = true; bumpRev(ctx.c); await persist();
              });
            }
          }
        };
        if (message.enabled) {
          // Adding a member is monotonic: an in-flight sync captured the old
          // member set (or may see the atomic new config), and this revision
          // schedules a fresh pass. Do not make the options page wait for slow
          // remote I/O; removals remain serialized so no later write targets a
          // source after the removal action has completed.
          await updateMember();
        } else {
          await serialize(updateMember);
        }
        await setupAlarm(); await refreshBadge();
        scheduleAutoConfigBackup();
        requestSync().catch(() => undefined);
        return { ok: true, sources, revision: await backupSourcesRevision(sources) };
      });
      backupChain = task.catch(() => undefined);
      return task;
    },
    async 'sync:activateSource'(message) {
      const task = backupChain.then(async () => {
      const data = await api.storage.local.get(['encryptedBackupSources', 'backupMasterWrap', BACKUP_SOURCES_JOURNAL]);
      if (!message.key) throw new Error('请先解锁存储源设置');
      const key = await Crypto.importKey(message.key);
      let authorizedContext = null;
      if (data.backupMasterWrap) {
        const ctx = await backupMasterContext(false);
        if (ctx.needsMigration || ctx.raw !== message.key) throw new Error('请先解锁主密码和存储源设置');
        authorizedContext = ctx;
        data.encryptedBackupSources = ctx.config;
        data.backupMasterWrap = ctx.wrap;
        delete data[BACKUP_SOURCES_JOURNAL];
      } else if (data[BACKUP_SOURCES_JOURNAL]) {
        try { await recoverBackupSourcesJournal(data, key); }
        catch (error) { backupMasterUnconfirmed = true; throw new Error('存储源设置恢复失败：' + errText(error)); }
      }
      if (!data.encryptedBackupSources) throw new Error('请先解锁存储源设置');
      const sources = JSON.parse(await Crypto.decryptText(data.encryptedBackupSources, key));
      assertSourceIdsRequired(sources);
      await assertBackupSourcesRevision(sources, message);
      const sourceId = requireSourceId(message.source && message.source.id);
      const source = sources.find(item => item.id === sourceId);
      if (!source || !source.sharedSync || !['webdav', 's3', 'r2'].includes(source.type)) throw new Error('请选择已保存的共享同步源');
      g.PwdmgBackupProviders.validate(source);
      if (source.type === 'webdav') delete source.syncConsent;
      const rotationConsentGranted = ['s3', 'r2'].includes(source.type) && message.rotationConsent === true;
      if (rotationConsentGranted) source.syncConsent = true;
      await serialize(async () => {
        const c = await getCache();
        const oldSettings = await S.getSettings();
        if (oldSettings.syncGroupEnabled) { const pending = await api.storage.local.get(['syncGroupRekey', 'syncGroupRestore', 'syncGroupDisable']); if (pending.syncGroupRekey || pending.syncGroupRestore || pending.syncGroupDisable || groupRestoreUnconfirmed || groupDisableUnconfirmed) throw new Error('多源迁移尚未完成，暂时不能更改同步源'); }
        if (oldSettings.syncGroupEnabled && !source.syncMember) throw new Error('请先将此存储源加入同步组');
        if (authorizedContext && (isLocked(c) || c.key !== authorizedContext.masterKey)) throw new Error('密码库已锁定或主密码已变化，请重新打开存储源');
        c.dirty = true; bumpRev(c); await persist();
        const patch = source.type === 'webdav'
          ? { syncSource: null, syncSourceId: source.id, syncSourceName: String(source.name || ''), noIfMatch: false, webdavUrl: source.url, authType: 'basic', username: source.username || '', password: source.secret || '', token: '' }
          : { syncSource: source, syncSourceId: source.id, syncSourceName: String(source.name || ''), noIfMatch: false, webdavUrl: '', username: '', password: '', token: '' };
        assertConfigBackupPathSeparation(sources, Object.assign({}, oldSettings, patch));
        if (rotationConsentGranted) {
          const sealed = await Crypto.encryptText(JSON.stringify(sources), key, data.encryptedBackupSources.kdf);
          await saveBackupSourcesAndSettings(patch, sealed, key, data.encryptedBackupSources.kdf);
        } else await S.saveSettings(patch);
      });
      await setupAlarm(); await refreshBadge();
      scheduleAutoConfigBackup();
      requestSync().catch(() => undefined);
      return { ok: true, sources, revision: await backupSourcesRevision(sources) };
      });
      backupChain = task.catch(() => undefined);
      return task;
    },
    async 'configBackup:session'() {
      const task = backupChain.then(async () => {
        const ctx = await backupMasterContext(true);
        if (ctx.needsMigration) return { ok: false, code: 'config-migration', error: '本机存储来源设置需要使用原密码解锁一次，才能关联当前主密码' };
        const storedSources = await readStoredBackupSources(ctx.config, ctx.key, '配置备份来源整理');
        ctx.config = storedSources.config;
        const sources = storedSources.sources;
        return { ok: true, key: ctx.raw, kdf: ctx.config.kdf, sources, revision: await backupSourcesRevision(sources) };
      });
      backupChain = task.catch(() => undefined);
      return task;
    },
    async 'configBackup:migrateSources'(message) {
      const task = backupChain.then(async () => {
        const ctx = await backupMasterContext(false);
        if (!ctx.needsMigration) {
          const storedSources = await readStoredBackupSources(ctx.config, ctx.key, '配置备份来源整理');
          ctx.config = storedSources.config;
          const sources = storedSources.sources;
          return { ok: true, key: ctx.raw, kdf: ctx.config.kdf, sources, revision: await backupSourcesRevision(sources) };
        }
        const pass = String((message && message.masterPassword) || '');
        if (!pass) throw new Error('请输入原存储来源配置使用的密码');
        const data = ctx.data;
        let raw = null;
        for (const wrap of [data.backupMasterWrap, data.backupMasterPending]) {
          if (!wrap) continue;
          try { raw = await Crypto.decryptText(wrap, await Crypto.deriveKey(pass, wrap.kdf)); break; } catch (_) { /* try legacy backup */ }
        }
        if (!raw && data.encryptedBackupSources && !data.backupMasterWrap && !data.backupMasterPending) {
          const key = await Crypto.deriveKey(pass, data.encryptedBackupSources.kdf);
          await Crypto.decryptText(data.encryptedBackupSources, key);
          raw = await Crypto.exportKey(key);
        }
        if (!raw) throw new Error('旧密码不正确，原有备份和存储源未更改');
        const key = await Crypto.importKey(raw);
        if (data[BACKUP_SOURCES_JOURNAL]) {
          try { await recoverBackupSourcesJournal(data, key); }
          catch (error) { backupMasterUnconfirmed = true; throw new Error('存储源设置恢复失败：' + errText(error)); }
        }
        const decoded = JSON.parse(await Crypto.decryptText(data.encryptedBackupSources, key));
        if (!Array.isArray(decoded)) throw new Error('旧存储源配置无效，未更改任何文件');
        const sources = normalizeBackupSources(decoded).sources;
        const wrap = await Crypto.encryptText(raw, ctx.masterKey, ctx.c.kdf);
        if (!data.backupMasterWrap && !data.backupMasterPending) {
          await commitBackupMigration(data.encryptedBackupSources, sources, key, wrap);
        } else {
          const update = { backupMasterWrap: wrap };
          if (data.encryptedBackupSources) update.encryptedBackupSources = await Crypto.encryptText(JSON.stringify(sources), key, data.encryptedBackupSources.kdf);
          await commitBackupState(update, ['backupMasterPending'], '连接来源密钥迁移');
        }
        if (!data.backupMasterWrap && !data.backupMasterPending) await removeLocalStorageConfirmed('backupMasterPending', '旧备份密钥迁移清理', () => { backupMasterUnconfirmed = true; });
        return { ok: true, key: raw, kdf: data.encryptedBackupSources.kdf, sources, revision: await backupSourcesRevision(sources) };
      });
      backupChain = task.catch(() => undefined);
      return task;
    },
    async 'configBackup:export'() {
      const task = backupChain.then(async () => {
        const ctx = await backupMasterContext(true);
        if (ctx.needsMigration) throw new Error('请先完成连接来源设置的主密码迁移');
        const storedSources = await readStoredBackupSources(ctx.config, ctx.key, '配置备份来源整理');
        ctx.config = storedSources.config;
        const sources = storedSources.sources;
        const settings = await S.getSettings();
        const data = await api.storage.local.get('backupAutoKey');
        const config = ConfigBackup.create({
          sources,
          sync: ConfigBackup.syncSettings(settings),
          automaticBackupEnabled: !!data.backupAutoKey,
          sequence: 0,
          createdAt: U.nowIso(),
        });
        const text = await makeConfigBackupText(config, ctx.key, ctx.config.kdf, ctx.wrap);
        return { ok: true, text, summary: configBackupSummary(config) };
      });
      backupChain = task.catch(() => undefined);
      return task;
    },
    async 'configBackup:decode'(message) {
      const decoded = await decodeConfigBackup(String(message.text || ''), String(message.masterPassword || ''));
      return { ok: true, summary: configBackupSummary(decoded.config) };
    },
    async 'configBackup:restore'(message) {
      const task = backupChain.then(() => restoreConfigBackup(String(message.text || ''), String(message.masterPassword || '')));
      backupChain = task.catch(() => undefined);
      return task;
    },
    async 'configBackup:run'(message) { return runBackup(message.key); },
    async 'configBackup:setAuto'(message) {
      const task = backupChain.then(async () => {
        if (!message.enabled) {
          await removeLocalStorageConfirmed('backupAutoKey', '自动配置备份密钥', () => { backupMasterUnconfirmed = true; });
          try { await api.alarms.clear(BACKUP_ALARM); } catch (_) { /* best effort */ }
          return { ok: true, enabled: false };
        }
        const ctx = await backupMasterContext(false);
        if (ctx.needsMigration || ctx.raw !== message.key || isLocked(ctx.c)) throw new Error('请先解锁主密码和连接来源设置');
        await setLocalStorageConfirmed({ backupAutoKey: ctx.raw }, '自动配置备份密钥', () => { backupMasterUnconfirmed = true; });
        scheduleAutoConfigBackup();
        return { ok: true, enabled: true };
      });
      backupChain = task.catch(() => undefined);
      return task;
    },
    async 'configBackup:saveSources'(message) {
      const task = backupChain.then(async () => {
        const key = await Crypto.importKey(message.key);
        const data = await api.storage.local.get(['encryptedBackupSources', 'backupMasterWrap', BACKUP_SOURCES_JOURNAL]);
        let authorizedContext = null;
        if (data.backupMasterWrap) {
          const ctx = await backupMasterContext(false);
          if (ctx.needsMigration || ctx.raw !== message.key) throw new Error('请先解锁主密码和存储源设置');
          authorizedContext = ctx;
          data.encryptedBackupSources = ctx.config;
          data.backupMasterWrap = ctx.wrap;
          delete data[BACKUP_SOURCES_JOURNAL];
        } else if (data[BACKUP_SOURCES_JOURNAL]) {
          try { await recoverBackupSourcesJournal(data, key); }
          catch (error) { backupMasterUnconfirmed = true; throw new Error('存储源设置恢复失败：' + errText(error)); }
        }
        let previous = [];
        if (data.encryptedBackupSources) {
          previous = JSON.parse(await Crypto.decryptText(data.encryptedBackupSources, key));
          assertUniqueSourceIds(previous);
          if (previous.length) assertSourceIdsRequired(previous);
        }
        await assertBackupSourcesRevision(previous, message);
        const sources = message.sources;
        assertSourceIdsRequired(sources);
        const sourceKdf = data.encryptedBackupSources && data.encryptedBackupSources.kdf;
        if (!sourceKdf) throw new Error('存储源配置缺少加密参数，请重新打开设置后重试');
        for (const source of sources) {
          source.type = source.type || 'webdav';
          if (source.type === 'webdav') D.validateTransportUrl(source.url);
          const old = previous.find(item => item.id === source.id);
          if (old && (old.type || 'webdav') !== source.type) throw new Error('存储源类型不能在编辑时更改，请保留原来源并另建新来源');
          if (source.type === 'webdav') delete source.syncConsent;
          if (old && ['webdav', 's3', 'r2'].includes(source.type)) {
            try {
              if (groupSourceLocation(old) !== groupSourceLocation(source)) {
                delete source.syncReadKey;
                if (source.type === 'webdav') delete source.syncConsent;
                else source.syncConsent = false;
              } else {
                if (source.type === 'webdav') delete source.syncConsent;
                else source.syncConsent = !!old.syncConsent;
                if (old.syncReadKey) source.syncReadKey = old.syncReadKey;
                else delete source.syncReadKey;
              }
            } catch (_) {
              delete source.syncReadKey;
              if (source.type === 'webdav') delete source.syncConsent;
              else source.syncConsent = false;
            }
          }
          if (source.type === 'telegram' && source.remoteRef) {
            source.remoteRef = Object.assign({}, source.remoteRef, { purpose: ConfigBackup.ENCRYPTED_FORMAT });
          }
          if (old && source.type === 'telegram' && source.botToken === old.botToken && source.chatId === old.chatId && !source.resetRef) {
            source.remoteRef = old.remoteRef;
            source.refRevision = old.refRevision;
          } else if (source.type === 'telegram' && source.resetRef) {
            // File IDs are editable, unlike automatic reference refreshes.
            // Mark a manual reset so another stale editor cannot overwrite it.
            source.refRevision = crypto.randomUUID();
          }
          delete source.resetRef;
        }
        let groupChanged = false;
        const saveSourceChanges = async serializedForSync => {
          if (authorizedContext && (isLocked(authorizedContext.c) || authorizedContext.c.key !== authorizedContext.masterKey)) throw new Error('密码库已锁定或主密码已变化，请重新打开存储源');
          const settings = await S.getSettings();
          if (settings.syncGroupEnabled) {
            const pending = await api.storage.local.get(['syncGroupRekey', 'syncGroupRestore', 'syncGroupDisable']);
            if (pending.syncGroupRekey || groupRestoreUnconfirmed || groupDisableUnconfirmed) throw new Error('多源迁移尚未完成，暂时不能更改存储源');
            if (pending.syncGroupRestore || pending.syncGroupDisable) {
              const beforeMembers = previous.filter(item => item.syncMember || item.id === settings.syncSourceId);
              for (const oldSource of beforeMembers) {
                const next = sources.find(item => item.id === oldSource.id);
                if (!next || (!next.syncMember && next.id !== settings.syncSourceId) || groupSourceLocation(oldSource) !== groupSourceLocation(next)) throw new Error('多源恢复尚未完成，不能删除或更换同步来源；可修改凭据后重试');
              }
              if (sources.filter(item => item.syncMember || item.id === settings.syncSourceId).length !== beforeMembers.length) throw new Error('多源恢复尚未完成，暂时不能更改同步组');
            }
          }
          const active = settings.syncSourceId && sources.find(source => source.id === settings.syncSourceId);
          if (settings.syncSourceId && active) {
            if (!active.sharedSync || !['webdav', 's3', 'r2'].includes(active.type)) throw new Error('同步源配置无效');
            g.PwdmgBackupProviders.validate(active);
          }
          const oldActive = settings.syncSourceId && previous.find(source => source.id === settings.syncSourceId);
          const activeChanged = !!settings.syncSourceId && (!active || JSON.stringify(active) !== JSON.stringify(oldActive));
          groupChanged = !!(settings.syncGroupEnabled && JSON.stringify(previous.filter(source => source.syncMember)) !== JSON.stringify(sources.filter(source => source.syncMember)));
          const nextGroupEnabled = !!active && sources.filter(source => source.syncMember).length > 1;
          const groupModeChanged = !!settings.syncGroupEnabled && nextGroupEnabled !== !!settings.syncGroupEnabled;

          // Adding/editing a backup-only source does not affect the source set
          // or credentials used by an in-flight vault sync. Do not queue these
          // local config writes behind potentially slow remote network I/O.
          if (!serializedForSync && (groupChanged || activeChanged || groupModeChanged)) {
            await serialize(() => saveSourceChanges(true));
            return;
          }

          const sealed = await Crypto.encryptText(JSON.stringify(sources), key, sourceKdf);
          if (groupChanged) { const c = await getCache(); c.dirty = true; bumpRev(c); await persist(); }
          if (settings.syncSourceId) {
            if (active && activeChanged) {
              const c = await getCache(); c.dirty = true; bumpRev(c); await persist();
            }
            const patch = !active ? { syncSourceId: '', syncSourceName: '', syncSource: null, webdavUrl: '', username: '', password: '', token: '' }
              : active.type === 'webdav' ? { syncSource: null, syncSourceName: String(active.name || ''), webdavUrl: active.url, authType: 'basic', username: active.username || '', password: active.secret || '', token: '' }
              : { syncSource: active, syncSourceName: String(active.name || ''), webdavUrl: '', username: '', password: '', token: '' };
            if (settings.syncGroupEnabled) patch.syncGroupEnabled = nextGroupEnabled;
            assertConfigBackupPathSeparation(sources, Object.assign({}, settings, patch));
            // The encrypted undo journal makes partial source-only or paired
            // source/settings commits recoverable, including worker interruption
            // before read-back confirms the commit. Leave identical sync
            // settings untouched for backup-only source additions/edits.
            await saveBackupSourcesAndSettings(activeChanged || groupChanged || groupModeChanged ? patch : {}, sealed, key, sourceKdf);
          } else {
            assertConfigBackupPathSeparation(sources, settings);
            await saveBackupSourcesAndSettings({}, sealed, key, sourceKdf);
          }
        };
        await saveSourceChanges(false);
        scheduleAutoConfigBackup();
        if (groupChanged) requestSync().catch(() => undefined);
        return { ok: true, sources, revision: await backupSourcesRevision(sources) };
      });
      backupChain = task.catch(() => undefined);
      return task;
    },

    async 'vault:importEntries'(message) {
      const c = await getCache();
      if (isLocked(c)) return { ok: false, code: 'locked', error: '请先解锁再导入' };
      const list = Array.isArray(message && message.entries) ? message.entries : [];
      if (!list.length) return { ok: false, error: '没有可导入的条目' };
      const overwrite = !!(message && message.overwrite);

      // 单次导入上限：再多就让用户分批，避免一条消息卡死后台
      const MAX_IMPORT = 5000;
      const limited = list.slice(0, MAX_IMPORT);
      const skipped = list.length - limited.length;

      // upsertMany：只 normalize 一次，5000 行从 ~22 秒降到 ~0.1 秒
      const importBase = c.vault;
      const importRev = c.rev || 0;
      const outcome = V.upsertMany(importBase, limited, { exact: true, overwrite });
      const stats = Object.assign({}, outcome.stats, { total: list.length, skipped });
      if (skipped) stats.truncated = true;

      if (!outcome.stats.added && !outcome.stats.updated) {
        return Object.assign({ ok: true, sync: null }, stats);
      }

      if (!await rememberHistory('before-import', V.serialize(importBase))) return { ok: false, error: '无法保存导入前快照，已停止导入并保留原数据' };
      if ((c.rev || 0) !== importRev || c.vault !== importBase || isLocked(c)) return { ok: false, error: '导入期间密码库已变化，请重新操作' };
      await commitVaultMutation(c, () => ({ vault: outcome.vault }), { expectedVault: importBase, expectedRev: importRev });
      await refreshBadge();
      const sync = await syncNow();
      return Object.assign({ ok: true, sync }, stats);
    },

    async 'vault:import'(message) {
      const c = await getCache();
      if (isLocked(c)) return { ok: false, code: 'locked', error: '请先解锁' };
      const importBase = c.vault;
      const importRev = c.rev || 0;
      const before = V.serialize(importBase);
      const imported = V.parseStrict(message.text);
      if (!await rememberHistory('before-import', before)) return { ok: false, error: '无法保存导入前快照，已停止导入并保留原数据' };
      if ((c.rev || 0) !== importRev || c.vault !== importBase || isLocked(c)) return { ok: false, error: '导入期间密码库已变化，请重新操作' };
      await commitVaultMutation(c, current => ({ vault: V.merge(current, imported) }), { expectedVault: importBase, expectedRev: importRev });
      await refreshBadge();
      const result = await syncNow();
      return { ok: true, imported: imported.entries.length, sync: result };
    },

    async 'vault:export'() {
      return serialize(() => serializeVaultMutation(async () => {
        const c = await getCache();
        if (isLocked(c)) return { ok: false, code: 'locked', error: '请先解锁' };
        const text = V.serialize(c.vault);
        const warning = localCacheWriteUnconfirmed ? CACHE_WRITE_UNCONFIRMED_NOTICE : '';
        if (!warning) await S.saveSettings({ lastExportAt: U.nowIso() });
        return { ok: true, text, entries: c.vault.entries.length, warning };
      }));
    },

    async 'vault:pull'() {
      return serialize(async () => {
        const settings = await S.getSettings();
        if (!hasSyncSource(settings)) return { ok: false, error: '尚未配置 WebDAV 地址' };
        const c = await getCache();
        if (isLocked(c)) return { ok: false, code: 'locked', error: '请先解锁' };
        const pullBase = c.vault;
        const rev = c.rev || 0;
        const key = c.key || (await getKey(c));
        const client = syncClient(settings);
        let remote;
        try { remote = await readRemoteVault(client, key); }
        catch (error) {
          if (!settings.syncGroupEnabled || error.code !== 'bad-key') throw error;
          const ctx = await backupMasterContext(false);
          if (ctx.needsMigration) throw error;
          const sources = JSON.parse(await Crypto.decryptText(ctx.config, ctx.key));
          const primary = sources.find(source => source.id === settings.syncSourceId);
          if (!primary || !primary.syncReadKey) throw error;
          remote = await readRemoteVault(client, await Crypto.importKey(primary.syncReadKey));
        }
        if (!remote.exists) return { ok: false, error: '远端文件不存在，本地数据未更改' };
        if (remote.locked) return { ok: false, code: 'locked', error: '远端已加密，请先解锁；本地数据未更改' };
        if ((c.rev || 0) !== rev || c.vault !== pullBase || isLocked(c)) return { ok: false, error: '读取期间本地数据已变化，请重新操作' };
        if (!await rememberHistory('before-pull', V.serialize(pullBase))) return { ok: false, error: '无法保存拉取前快照，已停止覆盖并保留原数据' };
        if ((c.rev || 0) !== rev || c.vault !== pullBase || isLocked(c)) return { ok: false, error: '读取期间本地数据已变化，请重新操作' };
        if (settings.syncGroupEnabled) {
          const restored = await startGroupRestore(c, remote.vault, settings, rev);
          if (!restored.ok) return restored;
          return { ok: true, entries: restored.entries, pending: !!(restored.sync && restored.sync.pending), error: restored.sync && restored.sync.error };
        }
        if (remote.encrypted) {
          // History migration can yield to local edits. Do not switch cache
          // mode or overwrite the vault until its revision is checked again.
          await encryptPlainHistory({ encrypted: true, key, kdf: remote.envelope.kdf });
          if ((c.rev || 0) !== rev || c.vault !== pullBase || isLocked(c)) return { ok: false, error: '读取期间本地数据已变化，请重新操作' };
        }
        const fields = {
          etag: client.rotation ? null : remote.etag || null,
          dirty: false,
          lastError: null,
          lastSyncAt: U.nowIso(),
        };
        if (remote.encrypted) Object.assign(fields, { encrypted: true, kdf: remote.envelope.kdf, key, locked: false });
        if (remote.fallback) fields.notice = '部分同步历史无法验证，已回退到可用版本；请保留所有远端文件并检查数据。';
        await commitVaultMutation(c, () => ({ vault: remote.vault, fields }), { expectedVault: pullBase, expectedRev: rev });
        await refreshBadge();
        return { ok: true, entries: c.vault.entries.length };
      });
    },

    async 'vault:unlock'(message) {
      return serialize(() => unlockVault(message));
    },

    async 'vault:verifyRemote'(message) {
      return serialize(() => verifyRemoteForUnlockedVault(message));
    },

    async 'vault:lock'() {
      return lockVault();
    },

    async 'vault:enableEncryption'(message) {
      return enableEncryption(message);
    },

    async 'vault:disableEncryption'() {
      return disableEncryption();
    },

    async 'vault:changeMasterPassword'(message) {
      return changeMasterPassword(message);
    },

    async 'vault:rememberDevice'(message) {
      const before = await S.getSettings();
      if (before && before.sharedMode) {
        await S.clearRememberedKey().catch(() => undefined);
        return { ok: false, error: '共享电脑模式下无法开启“本机记住”', settings: before };
      }
      const remember = !!(message && message.remember);
      const suppliedDays = message && message.days;
      const daysRaw = Number(suppliedDays);
      if (remember && (suppliedDays === undefined || suppliedDays === null || String(suppliedDays).trim() === '' || !Number.isInteger(daysRaw) || daysRaw < 0 || daysRaw > 365)) {
        return { ok: false, error: '请输入 0 至 365 的整数天数；0 表示永久', settings: before };
      }
      const days = remember ? daysRaw : 7;
      const settings = await S.saveSettings({ rememberDevice: remember, rememberDeviceDays: days });
      if (!remember) {
        await S.clearRememberedKey();
        return { ok: true, settings };
      }
      // 当前处于解锁状态时立即写入本机记住的密钥，
      // 否则下次输入主密码解锁时会写入（滚动有效期，0 = 永久）。
      const c = await getCache();
      const key = c && c.key ? c.key : await getKey(c);
      if (key && !isLocked(c)) {
        await S.writeRememberedKey(await Crypto.exportKey(key), days);
      }
      return { ok: true, settings };
    },

    async 'settings:saveBehavior'(message) {
      const supplied = message && message.patch;
      if (!supplied || typeof supplied !== 'object' || Array.isArray(supplied)) throw new Error('行为设置无效');
      const allowed = ['autoSave', 'autoPrompt', 'autoOpenPanel', 'autoFillSingle', 'confirmPasswordChange', 'allowSubdomains', 'syncIntervalMin', 'noIfMatch', 'sharedMode', 'autoLockMinutes'];
      const patch = {};
      for (const name of allowed) if (Object.prototype.hasOwnProperty.call(supplied, name)) patch[name] = supplied[name];
      const settings = await S.saveSettings(async () => {
        // Validate the whole patch before removing any key. Turning shared
        // mode off later must not resurrect a previously remembered key.
        if (patch.sharedMode) await S.clearRememberedKey();
        return patch;
      });
      await handlers['settings:changed']();
      if (Object.keys(patch).some(name => ConfigBackup.SYNC_SETTINGS_FIELDS.includes(name))) scheduleAutoConfigBackup();
      return { ok: true, settings };
    },

    async 'settings:changed'() {
      await setupAlarm();
      await refreshBadge();
      const settings = await S.getSettings();
      if (settings && settings.sharedMode) {
        await S.clearRememberedKey().catch(() => undefined);
        // 已强制关闭的本地行为无需额外动作，normalizeSettings 已保证
      }
      // 闲置分钟数 / 共享模式开关可能刚被改掉，按最新值重设检测间隔
      await syncIdleWatch();
      if (hasSyncSource(settings)) {
        const c = await getCache();
        if (!isLocked(c)) requestSync().catch(() => undefined);
      }
      return { ok: true };
    },

    async 'ui:openOptions'() {
      await api.runtime.openOptionsPage();
      return { ok: true };
    },
  };

  api.runtime.onMessage.addListener((message, sender, sendResponse) => {
    const type = message && message.type;
    const handler = handlers[type];
    if (!handler) return false;
    // Content scripts run on untrusted sites. They must not invoke privileged
    // options/popup operations such as exporting or replacing the whole vault.
    const webSender = U.isWebUrl(sender && sender.url);
    const extensionRoot = typeof api.runtime.getURL === 'function' ? api.runtime.getURL('') : '';
    const extensionSender = !!((extensionRoot && sender && typeof sender.url === 'string' && sender.url.startsWith(extensionRoot)) ||
      (sender && !sender.tab && sender.id && sender.id === api.runtime.id));
    // Only web frames (restricted below) and this extension's own contexts may
    // invoke handlers. Unknown or opaque senders without a tab must not inherit
    // extension-page privileges merely because sender.tab is absent.
    if (!webSender && !extensionSender) {
      sendResponse({ ok: false, error: '无法验证消息来源' });
      return false;
    }
    const contentTypes = new Set(['content:getState', 'credential:capture', 'credential:pending', 'credential:resolvePending', 'credential:used', 'credential:delete', 'site:memory', 'site:learn', 'ui:openOptions']);
    if (webSender && !contentTypes.has(type)) {
      sendResponse({ ok: false, error: '页面无权执行此操作' });
      return false;
    }
    const securityTypes = new Set(['vault:unlock', 'vault:verifyRemote', 'vault:lock', 'vault:enableEncryption', 'vault:disableEncryption', 'vault:changeMasterPassword', 'vault:rememberDevice', 'vault:pull', 'vault:restoreHistory', 'settings:saveBehavior', 'configBackup:session', 'configBackup:migrateSources', 'configBackup:export', 'configBackup:decode', 'configBackup:restore', 'configBackup:run', 'configBackup:setAuto', 'configBackup:saveSources', 'sync:setMember']);
    const safeDuringUnconfirmedWrite = new Set(['ping', 'ui:openOptions', 'vault:list', 'vault:status', 'vault:export', 'vault:lock']);
    Promise.resolve()
      .then(() => {
        if (groupDisableUnconfirmed && type !== 'vault:list') throw new Error('关闭加密的本地提交结果未确认，请重新启动扩展后重试');
        if (localCacheWriteUnconfirmed && !safeDuringUnconfirmedWrite.has(type)) throw new Error('本地密码库写入结果未确认，已暂停修改、同步和备份；请重新启动扩展并核对数据');
      })
      .then(() => securityTypes.has(type) ? serializeSecurity(() => handler(message, sender))
        : ['credential:capture', 'credential:pending', 'credential:resolvePending'].includes(type) ? serializePending(() => handler(message, sender))
          : handler(message, sender))
      .then((result) => sendResponse(result || { ok: true }))
      .catch((err) => sendResponse({
        ok: false,
        error: errText(err),
        ...(type === 'sync:authorizeMember' && err && typeof err.code === 'string' ? { code: err.code } : {}),
      }));
    return true;
  });

  /* ------------------------------------------------------------------ *
   * 生命周期
   * ------------------------------------------------------------------ */

  api.runtime.onInstalled.addListener((details) => {
    setupAlarm().catch(() => undefined);
    scheduleAutoConfigBackup();
    refreshBadge().catch(() => undefined);
    if (details && details.reason === 'install') {
      api.runtime.openOptionsPage().catch(() => undefined);
    } else {
      requestSync().catch(() => undefined);
    }
  });

  api.runtime.onStartup.addListener(() => {
    setupAlarm().catch(() => undefined);
    scheduleAutoConfigBackup();
    requestSync().catch(() => undefined);
  });

  api.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === BACKUP_ALARM) {
      api.storage.local.get('backupAutoKey').then(data => {
        // A queued alarm may fire after auto backup was disabled. Check before
        // backup context initialization, which can itself modify local state.
        return data.backupAutoKey ? runBackup() : null;
      }).then(async result => {
        if (result && result.failures) {
          const data = await api.storage.local.get('backupAutoKey');
          if (data.backupAutoKey) api.alarms.create(BACKUP_ALARM, { delayInMinutes: 5 });
        }
      }).catch(async err => {
        // Initialization and storage failures happen before per-source results
        // exist, but are still failures that can be transient. Retry while auto
        // backup remains enabled; a status-write failure must not suppress it.
        try { await api.storage.local.set({ configBackupLastStatus: { at: U.nowIso(), text: '自动配置备份失败：' + errText(err) } }); } catch (_) { /* retry independently */ }
        try {
          const data = await api.storage.local.get('backupAutoKey');
          if (data.backupAutoKey) api.alarms.create(BACKUP_ALARM, { delayInMinutes: 5 });
        } catch (_) {
          // State is unknown; recheck later. The alarm will not upload if the
          // user disabled automatic backup in the meantime.
          try { api.alarms.create(BACKUP_ALARM, { delayInMinutes: 5 }); } catch (_) { /* browser alarm unavailable */ }
        }
      });
    }
    if (alarm.name === SYNC_ALARM || alarm.name === RETRY_ALARM) {
      syncNow().then((result) => {
        if (!result.ok && result.configured && !result.locked) scheduleRetry();
        return undefined;
      });
    }
  });

  // 页面配置变化后（比如在设置页改了同步间隔 / 闲置分钟数）无需 reload 扩展
  if (api.storage && api.storage.onChanged) {
    api.storage.onChanged.addListener((changes, area) => {
      if (area === 'local' && changes.settings) {
        if (changes.settings.newValue && changes.settings.newValue.sharedMode) {
          S.clearRememberedKey().catch(() => undefined);
        }
        setupAlarm().catch(() => undefined);
        refreshBadge().catch(() => undefined);
        syncIdleWatch().catch(() => undefined);
      }
    });
  }

  setupAlarm()
    .then(() => S.getSettings())
    .then(settings => settings.sharedMode ? S.clearRememberedKey() : undefined)
    .then(() => getCache())
    .then(c => encryptPlainHistory(c))
    .then(() => refreshBadge())
    .then(() => syncIdleWatch())
    // 脚本每次被系统唤醒都会跑到这里：主动查一次当前状态，防止状态变化
    // 恰好发生在 service worker 被回收的间隙、错过了 onStateChanged 事件。
    .then(() => lockIfIdle())
    .catch(() => undefined);
})();
