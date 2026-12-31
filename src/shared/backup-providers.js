/* Independent encrypted backup transports. The payload supplied here must already be encrypted. */
(function (root, factory) {
  const sharedWebdav = root && root.PwdmgWebdav ||
    (typeof module === 'object' && module && module.exports ? require('./webdav.js') : null);
  const value = factory(sharedWebdav);
  if (typeof module === 'object' && module.exports) module.exports = value;
  if (root) root.PwdmgBackupProviders = value;
})(typeof globalThis !== 'undefined' ? globalThis : self, function (webdav) {
  'use strict';
  const encoder = new TextEncoder();
  const limit = 10 * 1024 * 1024;
  const telegramJsonLimit = 256 * 1024;
  const SYNC_LOCK_TTL_MS = 5 * 60 * 1000;
  const SYNC_LOCK_HEARTBEAT_MS = 10 * 1000;
  const SYNC_LOCK_STALE_CHECKS = 5;
  const SYNC_HISTORY_LIMIT = 10;
  // Two extra named files let each write create and verify a new copy before
  // pruning the oldest, even when the normal ten-version retention is full.
  const SYNC_HISTORY_SLOT_COUNT = SYNC_HISTORY_LIMIT + 2;
  const LEGACY_SYNC_LOCK_TTL_MS = 30 * 60 * 1000;
  const syncLockObservations = new Map();
  const hex = bytes => Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, '0')).join('');
  const hash = async value => hex(await crypto.subtle.digest('SHA-256', typeof value === 'string' ? encoder.encode(value) : value));
  async function hmac(key, text) {
    const imported = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return new Uint8Array(await crypto.subtle.sign('HMAC', imported, encoder.encode(text)));
  }
  function https(value) {
    const url = new URL(value);
    if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) throw new Error('请输入不含凭据、查询参数或片段的 HTTPS 地址');
    return url;
  }
  function lockTimestamp(value) {
    if (Number.isSafeInteger(value)) return value;
    if (typeof value === 'string' && value.trim()) {
      const parsed = Date.parse(value);
      if (Number.isFinite(parsed)) return parsed;
    }
    return null;
  }
  function lockLease(text) {
    try {
      const value = JSON.parse(String(text || ''));
      return value && typeof value === 'object' && !Array.isArray(value) ? value : null;
    } catch (_) { return null; }
  }
  function fixedLockDeadline(lease) {
    if (!lease) return null;
    const createdAt = lockTimestamp(lease.createdAt);
    const expiresAt = lockTimestamp(lease.expiresAt);
    if (createdAt !== null) return Math.min(createdAt + SYNC_LOCK_TTL_MS, expiresAt === null ? Infinity : expiresAt);
    return expiresAt;
  }
  function lockObservation(lock, identity, now) {
    const key = String(identity || 'unknown-sync-lock');
    const lease = lockLease(lock && lock.text);
    const owner = lease && typeof lease.token === 'string' ? lease.token : null;
    const heartbeatAt = lease && lockTimestamp(lease.heartbeatAt);
    let observation = syncLockObservations.get(key);
    if (!observation || (owner && observation.owner && owner !== observation.owner)) {
      observation = { owner, firstSeen: now, firstHeartbeatAt: heartbeatAt };
      syncLockObservations.set(key, observation);
    } else {
      if (!observation.owner && owner) observation.owner = owner;
      if (observation.firstHeartbeatAt === null && heartbeatAt !== null) observation.firstHeartbeatAt = heartbeatAt;
    }
    return observation;
  }
  function syncLockDeadline(lock, identity, now) {
    if (!lock || !lock.exists) return null;
    const currentTime = Number.isFinite(now) ? now : Date.now();
    const lease = lockLease(lock.text);
    const createdAt = lease && lockTimestamp(lease.createdAt);
    const heartbeatAt = lease && lockTimestamp(lease.heartbeatAt);
    const expiresAt = lease && lockTimestamp(lease.expiresAt);
    if (expiresAt !== null && expiresAt <= currentTime) return expiresAt;
    if (createdAt !== null) return Math.min(createdAt + SYNC_LOCK_TTL_MS, expiresAt === null ? Infinity : expiresAt);
    if (heartbeatAt !== null) {
      const observation = lockObservation(lock, identity, currentTime);
      return Math.min(observation.firstHeartbeatAt + SYNC_LOCK_TTL_MS, expiresAt === null ? Infinity : expiresAt);
    }
    if (lease && ['pwdmg-lock-v1', 'pwdmg-object-lock-v1'].includes(lease.format) && expiresAt !== null) {
      // Earlier clients used a 30-minute, non-renewing lease without a heartbeat.
      return Math.min(expiresAt - LEGACY_SYNC_LOCK_TTL_MS + SYNC_LOCK_TTL_MS, expiresAt);
    }
    if (expiresAt !== null) return expiresAt;
    const observation = lockObservation(lock, identity, currentTime);
    const modifiedAt = lockTimestamp(lock.lastModified);
    return modifiedAt === null
      ? observation.firstSeen + SYNC_LOCK_TTL_MS
      : Math.min(modifiedAt + SYNC_LOCK_TTL_MS, observation.firstSeen + SYNC_LOCK_TTL_MS);
  }
  function syncLockIsStale(lock, identity, now) {
    const deadline = syncLockDeadline(lock, identity, now);
    return deadline !== null && deadline <= (Number.isFinite(now) ? now : Date.now());
  }
  function syncLockActivity(lock) {
    const lease = lockLease(lock && lock.text);
    const heartbeatAt = lease && lockTimestamp(lease.heartbeatAt);
    if (heartbeatAt !== null) return 'heartbeat:' + heartbeatAt;
    const modifiedAt = lockTimestamp(lock && lock.lastModified);
    if (modifiedAt !== null) return 'modified:' + modifiedAt;
    if (lock && lock.etag) return 'etag:' + lock.etag;
    return 'body:' + String(lock && lock.text || '');
  }
  async function waitForSyncLockRecovery(options) {
    const opts = options || {};
    let current = opts.initial || await opts.read();
    if (!current.exists) { syncLockObservations.delete(String(opts.identity || 'unknown-sync-lock')); return; }
    let previousActivity = syncLockActivity(current), unchangedChecks = 0;
    while (current.exists) {
      if (syncLockIsStale(current, opts.identity)) {
        await opts.remove();
        syncLockObservations.delete(String(opts.identity || 'unknown-sync-lock'));
        return;
      }
      const interval = Number.isFinite(opts.intervalMs) && opts.intervalMs >= 0
        ? opts.intervalMs : SYNC_LOCK_HEARTBEAT_MS;
      const deadline = syncLockDeadline(current, opts.identity);
      const waitMs = Number.isFinite(deadline) ? Math.max(0, Math.min(interval, deadline - Date.now())) : interval;
      await new Promise(resolve => setTimeout(resolve, waitMs));
      const next = await opts.read();
      if (!next.exists) { syncLockObservations.delete(String(opts.identity || 'unknown-sync-lock')); return; }
      if (syncLockIsStale(next, opts.identity)) {
        await opts.remove();
        syncLockObservations.delete(String(opts.identity || 'unknown-sync-lock'));
        return;
      }
      const activity = syncLockActivity(next);
      if (activity === previousActivity) unchangedChecks++;
      else { previousActivity = activity; unchangedChecks = 0; }
      if (unchangedChecks >= SYNC_LOCK_STALE_CHECKS) {
        await opts.remove();
        syncLockObservations.delete(String(opts.identity || 'unknown-sync-lock'));
        return;
      }
      current = next;
    }
  }
  function createSyncLockBody(format, token, now) {
    const heartbeatAt = Number.isFinite(now) ? now : Date.now();
    return JSON.stringify({ format, token, createdAt: heartbeatAt, heartbeatAt, expiresAt: heartbeatAt + SYNC_LOCK_TTL_MS });
  }
  function syncHeartbeatBody(text, token, now) {
    const lease = lockLease(text);
    if (!lease || lease.token !== token) throw new Error('同步锁已变化，已停止写入');
    const heartbeatAt = Number.isFinite(now) ? now : Date.now();
    return JSON.stringify({ ...lease, heartbeatAt });
  }
  function createSyncLockHeartbeat(options) {
    const opts = options || {};
    const token = opts.token;
    const strong = opts.isStrong || (value => typeof value === 'string' && /^"[\x21\x23-\x7e\x80-\xff]*"$/.test(value));
    let timer = null, inFlight = null, failure = null;
    async function refresh() {
      if (failure) throw failure;
      if (inFlight) return inFlight;
      inFlight = (async () => {
        const current = await opts.read();
        const lease = current.exists && lockLease(current.text);
        const now = Date.now();
        if (!current.exists || !lease || lease.token !== token || !strong(current.etag)) {
          throw new Error('同步锁已丢失或缺少强 ETag，已停止写入');
        }
        const previousHeartbeat = lockTimestamp(lease.heartbeatAt);
        const fixedDeadline = fixedLockDeadline(lease);
        if ((fixedDeadline !== null && now >= fixedDeadline) ||
            (previousHeartbeat !== null && now - previousHeartbeat >= SYNC_LOCK_STALE_CHECKS * SYNC_LOCK_HEARTBEAT_MS)) {
          throw new Error('同步锁已到期或连续 5 次未更新心跳，已停止写入');
        }
        const nextText = syncHeartbeatBody(current.text, token, now);
        await opts.write(nextText, current.etag);
        const updated = await opts.read();
        const updatedLease = updated.exists && lockLease(updated.text);
        if (!updated.exists || updated.text !== nextText || !updatedLease || updatedLease.token !== token || !strong(updated.etag)) {
          throw new Error('同步锁续期后回读不一致，已停止写入');
        }
        return updated;
      })();
      try { return await inFlight; }
      catch (error) { failure = error; throw error; }
      finally { inFlight = null; }
    }
    return {
      start() {
        if (timer !== null) return;
        timer = setInterval(() => refresh().catch(() => {}), SYNC_LOCK_HEARTBEAT_MS);
      },
      async assertOwned() {
        if (inFlight) {
          try { await inFlight; } catch (error) { throw failure || error; }
        }
        if (failure) throw failure;
        const current = await opts.read();
        const lease = current.exists && lockLease(current.text);
        const now = Date.now();
        const previousHeartbeat = lease && lockTimestamp(lease.heartbeatAt);
        const fixedDeadline = fixedLockDeadline(lease);
        if (!current.exists || !lease || lease.token !== token || !strong(current.etag) ||
            (fixedDeadline !== null && now >= fixedDeadline) ||
            (previousHeartbeat !== null && now - previousHeartbeat >= SYNC_LOCK_STALE_CHECKS * SYNC_LOCK_HEARTBEAT_MS)) {
          const error = new Error('同步锁已变化、到期或连续 5 次未更新心跳，已停止写入');
          failure = error;
          throw error;
        }
        return current;
      },
      async stop() {
        if (timer !== null) { clearInterval(timer); timer = null; }
        if (inFlight) { try { await inFlight; } catch (_) { /* failure is reported before writes */ } }
      },
    };
  }
  function webdavTransport(value) {
    if (!webdav || typeof webdav.validateTransportUrl !== 'function') throw new Error('无法执行 WebDAV HTTPS 校验，请重新加载扩展');
    return webdav.validateTransportUrl(value);
  }
  function webdavEndpoint(value) {
    const url = webdavTransport(value);
    if (url.username || url.password || url.search || url.hash) throw new Error('WebDAV 地址不能包含凭据、查询参数或片段');
    return url;
  }
  function endpoint(source) {
    if (source.type === 'telegram') return new URL('https://api.telegram.org');
    if (!source.type || source.type === 'webdav') return webdavEndpoint(source.url);
    if (source.type === 'r2') return https('https://' + source.accountId + '.r2.cloudflarestorage.com');
    return https(source.endpoint || ('https://' + source.bucket + '.s3.' + source.region + '.amazonaws.com'));
  }
  function validate(source) {
    if (!source || !String(source.name || '').trim()) throw new Error('请填写存储源名称');
    const type = source.type || 'webdav';
    if (!['webdav', 's3', 'r2', 'telegram'].includes(type)) throw new Error('不支持的存储源类型');
    if (type === 'telegram') {
      if (!/^\d+:[\w-]{20,}$/.test(source.botToken || '') || !String(source.chatId || '').trim()) throw new Error('请填写有效的 Bot Token 和 Chat ID');
    } else if (type === 's3' || type === 'r2') {
      if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(source.bucket || '') || !/^[a-z0-9-]{1,64}$/.test(source.region || '') || !source.accessKeyId || !source.secretAccessKey) throw new Error('请检查 Bucket、Region 和访问密钥');
      if (type === 'r2' && !/^[a-f0-9]{32}$/i.test(source.accountId || '')) throw new Error('R2 Account ID 必须为 32 位十六进制');
      if (String(source.prefix || '').split('/').some(part => part === '.' || part === '..')) throw new Error('对象前缀不能包含 . 或 .. 路径段');
    }
    if (source.mainSync && type === 'webdav') {
      const u = webdavTransport(source.url);
      if (u.username || u.password || u.hash) throw new Error('WebDAV 地址无效');
    } else endpoint(source);
    return source;
  }
  async function fetchSafe(url, options, timeoutMs, allowLoopbackHttp) {
    if (allowLoopbackHttp) webdavTransport(url);
    else if (new URL(String(url)).protocol !== 'https:') throw new Error('远端传输必须使用 HTTPS');
    const duration = timeoutMs || 15000;
    // AbortSignal.timeout is unavailable in some otherwise supported browsers.
    // Keep the fallback timer alive after headers arrive so it also covers the
    // response body; aborting at the deadline is harmless for a completed body.
    let signal;
    if (typeof AbortSignal.timeout === 'function') signal = AbortSignal.timeout(duration);
    else {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), duration);
      if (timer && typeof timer.unref === 'function') timer.unref();
      signal = controller.signal;
    }
    return fetch(url, { ...options, cache: 'no-store', redirect: 'error', signal });
  }
  const DAV_TIMEOUT_MS = 60000;
  function davTimeout(error, stage) {
    if (!error) throw error;
    if (error.name !== 'TimeoutError' && error.name !== 'AbortError') {
      if (error.name !== 'TypeError') throw error;
      const network = new Error('WebDAV' + stage + '网络请求失败，请检查网络、服务器地址及浏览器授权；远端文件未确认，请保留后重试');
      network.code = 'network';
      throw network;
    }
    const message = stage === '读取历史槽' || stage === '读取旧文件'
      ? 'WebDAV' + stage + '超时（60 秒）；此请求是读取操作，远端文件内容未能读取确认。请检查网络或服务端后重试'
      : 'WebDAV' + stage + '超时（60 秒）；远端可能已收到写入，本地未确认同步。请保留所有远端文件，检查网络或服务端后重试';
    const result = new Error(message);
    result.code = 'network';
    throw result;
  }
  function davHttp(stage, status) {
    let hint = '';
    if (status === 401) hint = '，服务器未接受此请求的认证；请核对 WebDAV 凭据、认证方式及目标路径授权';
    else if (status === 403) hint = '，服务器拒绝了此操作；请检查目标路径和账号权限';
    else if (status === 404) hint = '，请检查文件路径和父目录';
    else if (status === 409) hint = '，父目录可能不存在或存在冲突';
    else if (status === 412) hint = '，条件请求不满足，文件可能已变化';
    else if (status === 423) hint = '，服务器报告文件已锁定';
    else if (status === 507) hint = '，服务器空间可能不足';
    else if (status >= 500) hint = '，请检查服务端状态';
    return 'WebDAV' + stage + '失败（HTTP ' + status + hint + '）';
  }
  function davStage(url, method) {
    const path = new URL(url).pathname;
    if (path.includes('.probe-') || path.includes('-probe-')) return '条件请求探测';
    if (/(?:-sync)?-history\.lock$/.test(path)) return method === 'DELETE' ? '释放安全锁' : '访问安全锁';
    if (/-sync-history-\d+\.[^/]+$/.test(path)) return method === 'PUT' ? '写入新同步文件' : '读取历史槽';
    if (/-history-\d+\.[^/]+$/.test(path)) return method === 'PUT' ? '写入历史槽' : '读取历史槽';
    return '读取旧文件';
  }
  async function davFetch(url, options, stage) {
    try { return await fetchSafe(url, options, DAV_TIMEOUT_MS, true); }
    catch (error) { return davTimeout(error, stage || davStage(url, options.method)); }
  }
  async function readLimited(response, maxBytes, label) {
    const readLimit = Number.isSafeInteger(maxBytes) && maxBytes > 0 ? maxBytes : limit;
    const description = label || '备份文件';
    function tooLarge() { const err = new Error(description + '过大'); err.code = 'too-large'; return err; }
    async function cancelBody() {
      try {
        if (response.body && typeof response.body.cancel === 'function') await response.body.cancel();
      } catch (_) { /* body may already be closed or locked */ }
    }
    const rawLength = response.headers && typeof response.headers.get === 'function'
      ? response.headers.get('content-length') : null;
    const lengthText = rawLength == null ? '' : String(rawLength).trim();
    const declaredLength = lengthText && /^\d+$/.test(lengthText) ? Number(lengthText) : null;
    const invalidLength = !!lengthText && (declaredLength === null || !Number.isSafeInteger(declaredLength));
    if (invalidLength || (declaredLength !== null && declaredLength > readLimit)) {
      await cancelBody();
      throw tooLarge();
    }
    if (!response.body || typeof response.body.getReader !== 'function') {
      // arrayBuffer() allocates the complete body before a size check. A
      // Content-Length header is only a hint and can be absent or incorrect,
      // so no-stream responses fail closed instead of risking unbounded memory.
      await cancelBody();
      const err = new Error(description + '无法安全限制响应大小：当前环境不支持流式读取');
      err.code = 'unsafe-size';
      throw err;
    }
    const reader = response.body.getReader(), chunks = [];
    let size = 0;
    while (true) {
      const { done, value } = await reader.read(); if (done) break;
      size += value.byteLength;
      if (size > readLimit) { try { await reader.cancel(); } catch (_) { /* closed stream */ } throw tooLarge(); }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size); let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
    try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
    catch (_) { const err = new Error(description + '不是有效 UTF-8'); err.code = 'invalid-utf8'; throw err; }
  }
  // Password-library sync and connection-config backup have disjoint remote
  // paths. The config payload is encrypted by the caller before transport.
  function configUrl(url) {
    const u = webdavEndpoint(url);
    const path = u.pathname;
    if (!path || path.endsWith('/')) throw new Error('请输入 WebDAV 文件地址');
    const slash = path.lastIndexOf('/'), dot = path.lastIndexOf('.');
    if (dot <= slash + 1 || dot === path.length - 1) throw new Error('WebDAV 地址必须是带扩展名的文件，例如 vault.json');
    u.pathname = path.slice(0, dot) + '-config' + path.slice(dot);
    return u.href;
  }
  function objectHttpFailure(method, status) {
    const action = method === 'HEAD' ? '检查对象' : method === 'GET' ? '读取对象' : method === 'PUT' ? '写入对象' : method === 'DELETE' ? '删除对象' : '访问对象';
    let reason;
    if (status === 401) reason = '访问密钥认证未通过，请核对 Access Key、Secret、Endpoint 和 Region；这不是密码库主密码校验结果';
    else if (status === 403) reason = '存储服务拒绝访问，请核对 Bucket/Prefix 权限、Access Key/Secret、Endpoint 和 Region；这不是密码库主密码校验结果';
    else if (status === 400) reason = '请求参数或签名被拒绝，常见原因是 Region、Endpoint 或系统时间不匹配';
    else if (status === 301 || status === 302 || status === 307 || status === 308) reason = '服务端要求重定向；扩展不会跟随重定向，请填写正确的 S3/R2 Endpoint 和 Region';
    else if ((status === 405 || status === 501) && method === 'HEAD') reason = '此端点不支持 HEAD 文件检查，无法判断对象是否存在；这不代表密码库主密码错误';
    else if (status === 404) reason = '目标对象不存在，请核对 Bucket/Prefix，或先创建配置备份';
    else if (status >= 500) reason = '存储服务暂时出错，请检查服务状态后重试';
    else reason = '请检查 S3/R2 端点配置和对象权限';
    const error = new Error('S3/R2 ' + action + '失败（HTTP ' + status + '）：' + reason);
    error.code = status === 401 || status === 403 ? 'storage-auth' : 'storage-http';
    error.status = status;
    return error;
  }
  function objectNetworkFailure(method, cause) {
    const action = method === 'HEAD' ? '检查对象' : method === 'GET' ? '读取对象' : method === 'PUT' ? '写入对象' : method === 'DELETE' ? '删除对象' : '访问对象';
    const reason = cause && (cause.name === 'AbortError' || cause.name === 'TimeoutError')
      ? '请求超过 15 秒仍未完成，请检查网络及服务状态'
      : '网络/TLS 连接失败，或端点重定向、浏览器扩展访问权限受阻；请核对 Endpoint 并确认扩展获准访问该主机';
    const suffix = method === 'PUT' || method === 'DELETE' ? '；远端结果未确认，重试前请先检查对象状态' : '；未能确认对象状态';
    const error = new Error('S3/R2 ' + action + '网络请求失败：' + reason + suffix);
    error.code = 'storage-network';
    return error;
  }
  async function s3(source, method, body, options) {
    if (method === 'PUT' && (typeof body !== 'string' || encoder.encode(body).length > limit)) throw new Error('对象内容无效或超过 10 MB，已停止写入');
    const base = endpoint(source);
    const virtual = source.type === 's3' && !source.endpoint;
    const key = [String(source.prefix || '').replace(/^\/+|\/+$/g, ''), options && options.sync ? 'pwdmg.json' : 'pwdmg-config.json'].filter(Boolean).join('/');
    const encode = str => encodeURIComponent(str).replace(/[!'()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase());
    const objectKey = options && options.syncLock ? key.replace(/\.json$/, '-sync-history' + options.syncLock) : options && options.historySlot ? key.replace(/\.json$/, '-history-' + options.historySlot + '.json') : key;
    const path = base.pathname.replace(/\/$/, '') + '/' + (virtual ? '' : encode(source.bucket) + '/') + objectKey.split('/').map(encode).join('/');
    const url = new URL(base.origin + path);
    const now = new Date().toISOString().replace(/[:-]|\.\d{3}/g, ''), day = now.slice(0, 8);
    const payloadHash = await hash(body || ''), region = source.region;
    const headers = { 'x-amz-content-sha256': payloadHash, 'x-amz-date': now };
    const canonical = [method, url.pathname, '', 'host:' + url.host + '\nx-amz-content-sha256:' + payloadHash + '\nx-amz-date:' + now + '\n', 'host;x-amz-content-sha256;x-amz-date', payloadHash].join('\n');
    const scope = day + '/' + region + '/s3/aws4_request';
    const toSign = 'AWS4-HMAC-SHA256\n' + now + '\n' + scope + '\n' + await hash(canonical);
    const k1 = await hmac(encoder.encode('AWS4' + source.secretAccessKey), day);
    const k2 = await hmac(k1, region), k3 = await hmac(k2, 's3'), k4 = await hmac(k3, 'aws4_request');
    headers.authorization = 'AWS4-HMAC-SHA256 Credential=' + source.accessKeyId + '/' + scope + ', SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=' + hex(await hmac(k4, toSign));
    if (body != null) headers['content-type'] = 'application/json';
    if (options && options.conditional !== false) {
      if (options.etag) headers['if-match'] = options.etag;
      else if (options.createOnly) headers['if-none-match'] = '*';
    }
    if (method === 'PUT' && options && typeof options.beforeWrite === 'function') await options.beforeWrite();
    let response;
    try { response = await fetchSafe(url.href, { method, headers, body: body == null ? undefined : body }); }
    catch (error) {
      if (error && (error.name === 'AbortError' || error.name === 'TimeoutError' || error instanceof TypeError)) throw objectNetworkFailure(method, error);
      throw error;
    }
    if (options && (options.sync || options.backupObject) && method === 'GET' && response.status === 404) return { exists: false, text: '', etag: null };
    if (options && options.syncLock && method === 'DELETE' && response.status === 404) return {};
    if (response.status === 412 || (options && (options.sync || options.backupObject) && response.status === 409)) {
      const err = new Error('对象已被其他设备修改（HTTP ' + response.status + '）'); err.code = 'conflict'; throw err;
    }
    if (!response.ok && !(method === 'HEAD' && response.status === 404)) throw objectHttpFailure(method, response.status);
    const etag = response.headers.get('etag');
    const lastModified = response.headers.get('last-modified');
    if (method === 'HEAD') return { exists: response.status !== 404, etag, lastModified };
    if (options && (options.sync || options.backupObject)) {
      if (method !== 'GET') return { etag };
      try { return { exists: true, text: await readLimited(response), etag, etagWeak: /^W\//i.test(etag || ''), lastModified }; }
      catch (error) {
        if (error && (error.code === 'invalid-utf8' || error.code === 'too-large')) Object.assign(error, { etag, lastModified });
        throw error;
      }
    }
    return method === 'GET' ? { text: await readLimited(response) } : {};
  }
  // Object history uses new fixed keys, never overwriting the old single
  // object. All slots are fetched before selecting a candidate; transport
  // errors are not interpreted as missing objects.
  async function scanObjectHistory(source, verify) {
    validate(source);
    if (!['s3', 'r2'].includes(source.type) || typeof verify !== 'function') throw new Error('对象备份缺少验证器');
    const rows = await Promise.all([1, 2, 3].map(async slot => {
      let row;
      try { row = Object.assign({ slot }, await s3(source, 'GET', null, { backupObject: true, historySlot: slot })); }
      catch (error) { if (error && (error.code === 'invalid-utf8' || error.code === 'too-large')) return { slot, exists: true, valid: false }; throw error; }
      if (row.exists) {
        try {
          const checked = await verify(row.text);
          if (!checked || !Number.isSafeInteger(checked.sequence) || checked.sequence < 0) throw new Error('invalid sequence');
          row.sequence = checked.sequence; row.valid = true;
        } catch (_) { row.valid = false; }
      }
      return row;
    }));
    const valid = rows.filter(row => row.valid).sort((a, b) => b.sequence - a.sequence || a.slot - b.slot);
    for (let i = 1; i < valid.length; i++) {
      if (valid[i].sequence === valid[i - 1].sequence && valid[i].text !== valid[i - 1].text) throw new Error('对象备份序号冲突；已保留所有历史文件');
    }
    return { rows, valid };
  }
  async function readObjectRotated(source, verify) {
    const { rows, valid } = await scanObjectHistory(source, verify);
    const fallback = rows.some(row => row.exists && !row.valid);
    if (valid.length) return { text: valid[0].text, fallback };
    throw new Error(fallback ? '对象配置备份历史均无法验证，已保留所有文件' : '没有找到配置备份文件');
  }
  async function writeObjectRotated(source, verify, makeText, options) {
    const { rows, valid } = await scanObjectHistory(source, verify);
    if (!valid.length && rows.some(row => row.exists)) throw new Error('对象配置备份历史均无法验证，已停止写入并保留所有文件');
    const strong = etag => typeof etag === 'string' && /^"[\x21\x23-\x7e\x80-\xff]*"$/.test(etag);
    // Never overwrite an invalid slot or the newest valid slot when a safe
    // older slot or an empty one can be used.
    let candidate = rows.find(row => !row.exists);
    if (!candidate) candidate = valid.slice(1).reverse().find(row => strong(row.etag));
    let unsafe = false;
    if (!candidate && valid.length && !valid.some(row => strong(row.etag))) { candidate = valid[0]; unsafe = true; }
    if (!candidate) throw new Error('没有可安全使用的对象历史槽，已保留所有文件');
    const sequence = (valid[0] ? valid[0].sequence : 0) + 1;
    if (!Number.isSafeInteger(sequence)) throw new Error('备份序号已用尽');
    const body = await makeText(sequence);
    if (typeof body !== 'string' || encoder.encode(body).length > limit) throw new Error('备份内容无效或超过 10 MB');
    const checked = await verify(body);
    if (!checked || checked.sequence !== sequence) throw new Error('新对象备份校验失败，未写入');
    if (unsafe) {
      // Recheck all slots before an authorized unconditional overwrite. This
      // narrows but cannot eliminate races with other devices.
      const fresh = await scanObjectHistory(source, verify);
      if (rows.some((row, index) => row.exists !== fresh.rows[index].exists || (row.exists && row.text !== fresh.rows[index].text))) {
        const error = new Error('对象历史备份已变化，请重新读取后重试'); error.code = 'conflict'; throw error;
      }
    }
    await s3(source, 'PUT', body, { backupObject: true, historySlot: candidate.slot,
      conditional: !unsafe, etag: !unsafe && candidate.exists ? candidate.etag : null, createOnly: !candidate.exists,
      beforeWrite: options && options.beforeWrite });
    const readback = await s3(source, 'GET', null, { backupObject: true, historySlot: candidate.slot });
    if (!readback.exists || readback.text !== body) throw new Error('对象历史备份回读不一致，写入结果未确认；请保留其他备份');
    const verified = await verify(readback.text);
    if (!verified || verified.sequence !== sequence) throw new Error('对象历史备份回读校验失败');
    return { warning: unsafe ? '对象存储缺少可安全覆盖的旧槽，本次直接覆盖最新有效版本；并发可能丢失数据，中断可能损坏该版本' : '' };
  }
  async function telegramCall(source, method, init) {
    const response = await fetchSafe('https://api.telegram.org/bot' + source.botToken + '/' + method, init);
    let result = null;
    try {
      const text = await readLimited(response, telegramJsonLimit, 'Telegram API JSON 响应');
      result = JSON.parse(text);
    } catch (error) {
      if (error && error.code === 'too-large') throw error;
    }
    if (!response.ok || !result || !result.ok) {
      const error = new Error('Telegram ' + method + ' 失败（HTTP ' + response.status + '）');
      error.status = response.status;
      throw error;
    }
    return result.result;
  }
  function form(source, body) {
    const f = new FormData(); f.append('chat_id', source.chatId); f.append('document', new Blob([body], { type: 'application/json' }), 'pwdmg-config.json'); return f;
  }
  async function telegram(source, action, body, options) {
    if (action === 'test') { await telegramCall(source, 'getChat', { method: 'POST', body: new URLSearchParams({ chat_id: source.chatId }) }); return {}; }
    if (action === 'restore') {
      const fileId = source.remoteRef && source.remoteRef.fileId;
      if (!fileId) throw new Error('尚无 Telegram 文件引用；请在原设备备份或手动填写文件 ID');
      const file = await telegramCall(source, 'getFile', { method: 'POST', body: new URLSearchParams({ file_id: fileId }) });
      if (!file.file_path || file.file_path.includes('..') || file.file_path.startsWith('/')) throw new Error('Telegram 文件路径无效');
      const response = await fetchSafe('https://api.telegram.org/file/bot' + source.botToken + '/' + file.file_path, {});
      if (!response.ok) throw new Error('Telegram 下载失败（HTTP ' + response.status + '）');
      return { text: await readLimited(response) };
    }
    // Bot API cannot reliably retrieve the current media of an arbitrary old
    // message or conditionally edit it. A stored file ID does not prove that
    // the message still contains that file. Send a new backup instead of
    // overwriting an unverifiable message; never delete old messages.
    const old = source.remoteRef;
    await beforeRemoteWrite(options);
    const sent = await telegramCall(source, 'sendDocument', { method: 'POST', body: form(source, body) });
    if (!sent.document || !sent.document.file_id) throw new Error('Telegram 未返回文件 ID');
    const result = { remoteRef: { purpose: 'pwdmg-config-backup', fileId: sent.document.file_id, messageId: sent.message_id, chatId: String((sent.chat && sent.chat.id) || source.chatId) } };
    if (old && old.messageId && old.chatId) result.warning = '旧 Telegram 备份消息已保留；新备份可能产生额外消息';
    return result;
  }
  function historyTimestamp(value) {
    if (Number.isSafeInteger(value)) return value;
    if (typeof value === 'string' && value.trim()) {
      const parsed = Date.parse(value);
      if (Number.isFinite(parsed)) return parsed;
    }
    return null;
  }
  function rowHistoryTimestamp(row) {
    // Only authenticated metadata may determine retention or ordering. An
    // unreadable slot stays in the pool until a later scan can verify it.
    if (!row || !row.verified || row.valid === false) return null;
    const embedded = historyTimestamp(row.verified.createdAt);
    return embedded !== null ? embedded : historyTimestamp(row.lastModified);
  }
  function rowHasEmbeddedTimestamp(row) {
    return !!(row && row.verified && historyTimestamp(row.verified.createdAt) !== null);
  }
  function timestampDifferenceIsRoundingNoise(a, b) {
    const at = rowHistoryTimestamp(a), bt = rowHistoryTimestamp(b);
    const usesServerTime = (row, time) => time !== null && row && row.verified &&
      historyTimestamp(row.verified.createdAt) === null && historyTimestamp(row.lastModified) !== null;
    return at !== null && bt !== null && Math.abs(at - bt) < 1000 &&
      (usesServerTime(a, at) || usesServerTime(b, bt));
  }
  function newestHistoryFirst(a, b) {
    const at = rowHistoryTimestamp(a), bt = rowHistoryTimestamp(b);
    const aSequence = Number(a && a.sequence), bSequence = Number(b && b.sequence);
    const sequenceKnown = Number.isSafeInteger(aSequence) && Number.isSafeInteger(bSequence);
    if (at !== null && bt !== null && at !== bt) {
      if (sequenceKnown && timestampDifferenceIsRoundingNoise(a, b) &&
          (!rowHasEmbeddedTimestamp(a) || !rowHasEmbeddedTimestamp(b))) return bSequence - aSequence;
      return bt - at;
    }
    if ((at === null || bt === null) && sequenceKnown && aSequence !== bSequence) return bSequence - aSequence;
    if (at !== null && bt === null) return -1;
    if (at === null && bt !== null) return 1;
    return (bSequence || 0) - (aSequence || 0) ||
      (Number(a && a.slot) || 0) - (Number(b && b.slot) || 0);
  }
  function nextHistoryTimestamp(rows) {
    let latest = 0;
    for (const row of rows || []) latest = Math.max(latest, rowHistoryTimestamp(row) || 0);
    return new Date(Math.max(Date.now(), latest + 1)).toISOString();
  }
  function historyRowsToPrune(rows, keep) {
    const limitCount = Number.isSafeInteger(keep) && keep >= 0 ? keep : SYNC_HISTORY_LIMIT;
    if (rows.length <= limitCount) return [];
    // Retain every unknown/unverified file, then keep the latest N verified
    // snapshots. Never trade away a known-good version just to make the raw
    // object count appear to be exactly N.
    const known = rows.filter(row => rowHistoryTimestamp(row) !== null).sort(newestHistoryFirst);
    return known.slice(limitCount);
  }
  function extractCreatedAtHint(text) {
    try {
      const value = JSON.parse(String(text || ''));
      return value && typeof value.createdAt === 'string' ? value.createdAt : null;
    } catch (_) { return null; }
  }
  function extractSequenceHint(text) {
    try {
      const value = JSON.parse(String(text || ''));
      return value && Number.isSafeInteger(value.sequence) && value.sequence >= 1 ? value.sequence : null;
    } catch (_) { return null; }
  }
  function nextForceHistoryTimestamp(rows) {
    // A manual replacement is explicitly allowed to discard unreadable remote
    // history. Use visible timestamps only to ensure every replacement sorts
    // after the files it overwrites; no password/decryption is needed here.
    const maxCanonical = Date.parse('9999-12-31T23:59:59.999Z');
    let latest = Math.min(Date.now(), maxCanonical);
    for (const row of rows || []) {
      for (const value of [row && row.createdAt, row && row.lastModified]) {
        const parsed = historyTimestamp(value);
        if (parsed !== null && parsed <= maxCanonical) latest = Math.max(latest, parsed);
      }
    }
    return new Date(Math.min(maxCanonical, latest + 1)).toISOString();
  }

  // Fixed names make history discoverable without directory listing or MOVE.
  // Main-sync uses an append-only pool: an existing file is deleted before its
  // name can be reused, and each new snapshot is verified before old files prune.
  function rotationUrls(source) {
    const base = source.mainSync
      ? webdavTransport(source.url).href
      : configUrl(source.url);
    const u = new URL(base), dot = u.pathname.lastIndexOf('.'), slash = u.pathname.lastIndexOf('/');
    const stem = dot > slash ? u.pathname.slice(0, dot) : u.pathname;
    const ext = dot > slash ? u.pathname.slice(dot) : '.json';
    // Password-library sync and connection-config backups have disjoint files,
    // slots, and locks, even when they use the same WebDAV account.
    const suffix = source.mainSync ? '-sync-history' : '-history';
    const slotCount = source.mainSync ? SYNC_HISTORY_SLOT_COUNT : 3;
    const urls = Array.from({ length: slotCount }, (_, index) => {
      const v = new URL(u); v.pathname = stem + suffix + '-' + (index + 1) + ext; return v.href;
    });
    const lock = new URL(u); lock.pathname = stem + suffix + '.lock';
    return { base, slots: urls, lock: lock.href, historyLimit: source.mainSync ? SYNC_HISTORY_LIMIT : 3 };
  }
  function rotationProbeUrl(paths, token) {
    const probe = new URL(paths.slots[0]);
    const dot = probe.pathname.lastIndexOf('.'), slash = probe.pathname.lastIndexOf('/');
    const hasExtension = dot > slash;
    const extension = hasExtension ? probe.pathname.slice(dot) : '';
    const numberedStem = hasExtension ? probe.pathname.slice(0, dot) : probe.pathname;
    if (!numberedStem.endsWith('-1')) throw new Error('无法生成同步条件探测路径');
    probe.pathname = numberedStem.slice(0, -2) + '-probe-' + token + (extension || '.json');
    return probe.href;
  }
  function davAuth(source) {
    if (source.mainSync && source.authType === 'none') return '';
    if (source.mainSync && source.authType === 'bearer') return source.token ? 'Bearer ' + source.token : '';
    return 'Basic ' + btoa(String.fromCharCode(...encoder.encode((source.username || '') + ':' + (source.secret || ''))));
  }
  async function davGet(url, auth, maxBytes, stage) {
    const operation = stage || davStage(url, 'GET');
    const res = await davFetch(url, { method: 'GET', headers: { Authorization: auth } }, operation);
    if (res.status === 404) return { exists: false };
    if (res.status === 401 || res.status === 403) throw new Error('WebDAV 认证失败（HTTP ' + res.status + '），请检查账号和权限');
    if (!res.ok) throw new Error(davHttp(operation, res.status) + '，未更改远端文件');
    const metadata = { etag: res.headers.get('etag'), lastModified: res.headers.get('last-modified') };
    try { return { exists: true, text: await readLimited(res, maxBytes), ...metadata }; }
    catch (error) {
      if (error && (error.code === 'invalid-utf8' || error.code === 'too-large')) Object.assign(error, metadata);
      return davTimeout(error, operation);
    }
  }
  async function scanRotation(source, verify, options) {
    const opts = options || {};
    const auth = davAuth(source), paths = rotationUrls(source);
    const rows = await Promise.all(paths.slots.map(async (url, index) => {
      let file;
      try { file = await davGet(url, auth, source.mainSync ? 32 * 1024 * 1024 : undefined); }
      catch (err) {
        if (opts.forceReplace || (err && (err.code === 'invalid-utf8' || err.code === 'too-large'))) {
          return { url, slot: index + 1, exists: true, text: '', valid: false, unreadable: true,
            etag: err && err.etag, lastModified: err && err.lastModified, sequenceHint: null };
        }
        throw err;
      }
      if (!file.exists) return { url, slot: index + 1, exists: false };
      const base = { url, slot: index + 1, exists: true, text: file.text, etag: file.etag, lastModified: file.lastModified,
        createdAt: extractCreatedAtHint(file.text), sequenceHint: extractSequenceHint(file.text) };
      try {
        const verified = await verify(file.text);
        if (!verified || !Number.isSafeInteger(verified.sequence) || verified.sequence < 0) throw new Error('无效备份');
        return { ...base, valid: true, sequence: verified.sequence, verified, createdAt: verified.createdAt || base.createdAt };
      } catch (_) { return { ...base, valid: false }; }
    }));
    return { auth, paths, rows };
  }
  function orderedVersions(rows, useTimestamp) {
    const valid = rows.filter(x => x.valid).sort(useTimestamp
      ? newestHistoryFirst
      : (a, b) => b.sequence - a.sequence || (Number(a.slot) || 0) - (Number(b.slot) || 0));
    const bySequence = new Map();
    for (const row of valid) {
      const previous = bySequence.get(row.sequence);
      if (previous && previous.text !== row.text) {
        throw new Error('备份版本序号冲突，已停止自动选择，请保留所有文件并检查');
      }
      if (!previous) bySequence.set(row.sequence, row);
    }
    return valid;
  }
  function conflictingSequenceRows(rows) {
    const bySequence = new Map(), conflicts = new Set();
    for (const row of rows || []) {
      if (!row || !row.valid || !Number.isSafeInteger(row.sequence)) continue;
      const previous = bySequence.get(row.sequence);
      if (previous && previous.text !== row.text) conflicts.add(row.sequence);
      else if (!previous) bySequence.set(row.sequence, row);
    }
    return (rows || []).filter(row => row && row.valid && conflicts.has(row.sequence));
  }
  const isStrongEtag = value => typeof value === 'string' && /^"[\x21\x23-\x7e\x80-\xff]*"$/.test(value);
  function retentionShortfall(rows, selected) {
    return Math.max(0, rows.filter(row => row.exists).length - selected.length - SYNC_HISTORY_LIMIT);
  }
  async function pruneWebDavHistory(auth, rows) {
    const existing = rows.filter(row => row.exists);
    if (existing.length <= SYNC_HISTORY_LIMIT) return { warning: '', deleted: 0 };
    const selected = historyRowsToPrune(existing, SYNC_HISTORY_LIMIT);
    const warnings = [];
    if (retentionShortfall(existing, selected) > 0) warnings.push('部分历史缺少可比较的时间戳，未删除以免误删可恢复版本');
    let deleted = 0;
    for (const row of selected) {
      if (!isStrongEtag(row.etag)) { warnings.push('旧历史缺少强 ETag，未安全删除'); continue; }
      try {
        const response = await davFetch(row.url, { method: 'DELETE', headers: { Authorization: auth, 'If-Match': row.etag } }, '清理旧同步历史');
        if (response.status === 404 || response.ok) deleted++;
        else if (response.status === 412) warnings.push('旧历史已被其他客户端更改，未删除');
        else warnings.push(davHttp('清理旧同步历史', response.status));
      } catch (error) { warnings.push((error && error.message) || '删除旧历史失败'); }
    }
    return { warning: warnings.length ? '新同步文件已验证，但历史清理未完全完成：' + [...new Set(warnings)].join('；') : '', deleted };
  }
  async function pruneObjectHistory(source, rows) {
    const existing = rows.filter(row => row.exists);
    if (existing.length <= SYNC_HISTORY_LIMIT) return { warning: '', deleted: 0 };
    const selected = historyRowsToPrune(existing, SYNC_HISTORY_LIMIT);
    const warnings = [];
    if (retentionShortfall(existing, selected) > 0) warnings.push('部分历史缺少可比较的时间戳，未删除以免误删可恢复版本');
    let deleted = 0;
    for (const row of selected) {
      if (!isStrongEtag(row.etag)) { warnings.push('旧历史缺少强 ETag，未安全删除'); continue; }
      try {
        await s3(source, 'DELETE', null, { sync: true, historySlot: row.slot, etag: row.etag });
        deleted++;
      } catch (error) {
        warnings.push(error && error.code === 'conflict' ? '旧历史已被其他客户端更改，未删除' : (error && error.message) || '删除旧历史失败');
      }
    }
    return { warning: warnings.length ? '新同步文件已验证，但历史清理未完全完成：' + [...new Set(warnings)].join('；') : '', deleted };
  }
  async function readRotated(source, verify) {
    validate(source);
    const { rows } = await scanRotation(source, verify);
    const valid = orderedVersions(rows);
    if (valid.length) return { text: valid[0].text, fallback: rows.some(x => x.exists && !x.valid) };
    throw new Error(rows.some(x => x.exists) ? '没有可验证的配置备份：文件可能损坏或备份密码不匹配；未删除任何文件' : '没有找到配置备份文件');
  }
  // Internal primitive for main sync: callers must authenticate candidates
  // before treating the visible sequence as authoritative.
  async function readSyncRows(source, options) {
    validate(source);
    if (!source.mainSync) throw new Error('不是主同步存储源');
    const forceReplace = !!(options && options.forceReplace);
    if (source.type === 's3' || source.type === 'r2') {
      const slots = Array.from({ length: SYNC_HISTORY_SLOT_COUNT }, (_, index) => index + 1);
      const rows = await Promise.all(slots.map(async slot => {
        try {
          const file = await s3(source, 'GET', null, { sync: true, historySlot: slot });
          return { slot, url: String(slot), ...file, createdAt: extractCreatedAtHint(file.text), sequenceHint: extractSequenceHint(file.text) };
        } catch (error) {
          if (forceReplace || (error && (error.code === 'invalid-utf8' || error.code === 'too-large'))) {
            return { slot, url: String(slot), exists: true, text: '', valid: false, unreadable: true,
              etag: error && error.etag, lastModified: error && error.lastModified, sequenceHint: null };
          }
          throw error;
        }
      }));
      const legacy = rows.some(row => row.exists) || forceReplace
        ? { exists: false } : await s3(source, 'GET', null, { sync: true });
      return { rows, legacy };
    }
    const scan = await scanRotation(source, async () => { throw new Error('not verified'); }, { forceReplace });
    // Once any rotation slot exists, the old file is not a candidate: it may
    // be stale, and even an unreadable slot must not silently fall back to it.
    // Avoid an unnecessary GET of that potentially large or slow file on
    // every later sync. Normal reads still stop on slot errors; only an
    // explicitly confirmed local replacement may treat them as overwriteable.
    const legacy = forceReplace || scan.rows.some(row => row.exists)
      ? { exists: false }
      : await davGet(scan.paths.base, scan.auth, 32 * 1024 * 1024);
    return { rows: scan.rows, legacy };
  }
  function unsupportedCondition(message) {
    const error = new Error(message); error.code = 'unsupported-condition'; return error;
  }
  const conditionProbeCompatibilityStatuses = new Set([400, 401, 403, 404, 405, 409, 412, 501]);
  function conditionProbeFailure(message, status) {
    // These responses can mean the endpoint rejects the temporary probe path,
    // a conditional header, or the method combination, rather than the actual
    // vault-slot write. Main sync may retry through its version-checked
    // compatibility path; real write/auth/network errors still fail closed.
    if ((status >= 200 && status < 300) || conditionProbeCompatibilityStatuses.has(status)) {
      return unsupportedCondition(message);
    }
    return new Error(message);
  }
  async function beforeRemoteWrite(options) {
    if (options && typeof options.beforeWrite === 'function') await options.beforeWrite();
  }
  function unprotectedWarning() {
    return '服务器条件操作不可用，本次已直接覆盖最新版本；多设备并发可能丢失数据，网络中断可能损坏该版本';
  }
  async function writeRotatedUnconditionally(source, verify, makeText, options) {
    if (source && source.mainSync) throw unsupportedCondition('主同步必须追加创建新文件并进行条件校验；条件操作不可用时不会覆盖任何历史版本');
    const opts = options || {}, auth = davAuth(source), paths = rotationUrls(source);
    const requireNoLiveLock = async () => {
      let current = await davGet(paths.lock, auth);
      if (current.exists) {
        await waitForSyncLockRecovery({
          initial: current,
          identity: paths.lock,
          intervalMs: opts.lockMonitorIntervalMs,
          read: () => davGet(paths.lock, auth),
          remove: async () => {
            const removed = await davFetch(paths.lock, { method: 'DELETE', headers: { Authorization: auth } });
            if (!removed.ok && removed.status !== 404) throw new Error('过期锁无法自动清除：' + davHttp('删除锁', removed.status));
          },
        });
        current = await davGet(paths.lock, auth);
      }
      if (current.exists) throw new Error('检测到同步或备份锁，不能直接覆盖；请等待当前操作结束');
    };
    // Do not bypass a live lock. Expired/unchanged locks are removed
    // unconditionally after the shared lease policy says they are stale.
    await requireNoLiveLock();
    const { rows } = await scanRotation(source, verify);
    const valid = orderedVersions(rows, !!source.mainSync);
    if (!valid.length && rows.some(row => row.exists)) throw new Error('所有历史文件均无法验证，已停止覆盖并保留所有文件');
    if (source.mainSync) {
      if (!Object.prototype.hasOwnProperty.call(opts, 'expectedText')) throw new Error('缺少同步版本比较条件，已停止写入');
      if (opts.checkRows) await opts.checkRows(rows, valid);
      let current = valid[0] ? valid[0].text : null;
      if (current === null) {
        const legacy = await davGet(paths.base, auth, 32 * 1024 * 1024);
        current = legacy.exists ? legacy.text : null;
      }
      if (current !== opts.expectedText) {
        const error = new Error('远端同步版本已变更，请重新读取并合并'); error.code = 'conflict'; throw error;
      }
    }
    const candidate = valid[0] || rows.find(row => !row.exists);
    if (!candidate) throw new Error('没有可覆盖的历史槽位');
    const sequence = (valid[0] ? valid[0].sequence : 0) + 1;
    if (!Number.isSafeInteger(sequence)) throw new Error('备份序号已用尽');
    const body = await makeText(sequence, { rows, valid, candidate });
    if (typeof body !== 'string' || encoder.encode(body).length > (source.mainSync ? 32 * 1024 * 1024 : limit)) throw new Error('备份文件无效或超过大小限制');
    const prepared = await (opts.verifyNew || verify)(body);
    if (!prepared || prepared.sequence !== sequence) throw new Error('新版本写入前校验失败，未更改历史文件');
    await requireNoLiveLock();
    await beforeRemoteWrite(opts);
    const response = await davFetch(candidate.url, { method: 'PUT', headers: { Authorization: auth, 'Content-Type': 'application/json' }, body }, '直接覆盖历史槽');
    if (!response.ok) throw new Error(davHttp('直接覆盖历史槽', response.status) + '；写入结果未确认');
    const readback = await davGet(candidate.url, auth, source.mainSync ? 32 * 1024 * 1024 : undefined, '直接覆盖后回读');
    if (!readback.exists || readback.text !== body) throw new Error('直接覆盖后回读不一致，最新版本可能损坏；请保留其他历史文件');
    const checked = await (opts.verifyNew || verify)(readback.text);
    if (!checked || checked.sequence !== sequence) throw new Error('直接覆盖后校验失败，最新版本可能损坏；请保留其他历史文件');
    return { warning: unprotectedWarning(), unsafe: true };
  }
  async function writeObjectSyncRotated(source, verify, makeText, options) {
    validate(source);
    const opts = options || {};
    if (!Object.prototype.hasOwnProperty.call(opts, 'expectedText')) throw new Error('缺少同步版本比较条件');
    const token = crypto.randomUUID(), probe = '.probe-' + token, lock = '.lock';
    const strong = value => typeof value === 'string' && /^"[\x21\x23-\x7e\x80-\xff]*"$/.test(value);
    const getLock = suffix => s3(source, 'GET', null, { sync: true, syncLock: suffix });
    const putLock = (suffix, body) => s3(source, 'PUT', body, { sync: true, syncLock: suffix, createOnly: true });
    const deleteLock = (suffix, etag) => s3(source, 'DELETE', null, { sync: true, syncLock: suffix, ...(etag ? { etag } : {}) });
    let body = createSyncLockBody('pwdmg-object-lock-v1', token);
    const lockIdentity = JSON.stringify(['object-sync', source.type, endpoint(source).href, source.bucket, source.prefix || '']);
    let probeCreated = false, mayOwn = false, warning = '', retentionWarning = '', failure, lockHeartbeat = null;
    // Probe conditional creation and deletion on an isolated, unique object;
    // never test a server's behaviour by overwriting the shared lock.
    try {
      probeCreated = true; await putLock(probe, body);
      let rejected = false;
      try { await putLock(probe, body); } catch (error) { if (error.code === 'conflict') rejected = true; else throw error; }
      if (!rejected) throw unsupportedCondition('对象存储未可靠执行条件创建');
      const item = await getLock(probe);
      if (!item.exists || item.text !== body) throw new Error('无法验证对象存储条件探测结果');
      if (!strong(item.etag)) throw unsupportedCondition('对象存储未提供强 ETag');
      rejected = false;
      try { await s3(source, 'PUT', body, { sync: true, syncLock: probe, etag: '"pwdmg-invalid-' + token + '"' }); } catch (error) { if (error.code === 'conflict') rejected = true; else throw error; }
      if (!rejected) throw unsupportedCondition('对象存储未可靠执行条件写入');
      try { await s3(source, 'PUT', body, { sync: true, syncLock: probe, etag: item.etag }); }
      catch (error) { if (error.code === 'conflict') throw unsupportedCondition('对象存储拒绝有效条件写入'); throw error; }
      const updatedProbe = await getLock(probe);
      if (!updatedProbe.exists || updatedProbe.text !== body || !strong(updatedProbe.etag)) throw new Error('对象条件写入回读失败');
      rejected = false;
      try { await deleteLock(probe, '"pwdmg-invalid-' + token + '"'); } catch (error) { if (error.code === 'conflict') rejected = true; else throw error; }
      if (!rejected) throw unsupportedCondition('对象存储未可靠执行条件删除');
      try { await deleteLock(probe, updatedProbe.etag); }
      catch (error) { if (error.code === 'conflict') throw unsupportedCondition('对象存储拒绝有效条件删除'); throw error; }
      probeCreated = false;
    } finally {
      if (probeCreated) {
        try {
          const item = await getLock(probe);
          if (item.exists && item.text === body) {
            if (strong(item.etag)) await deleteLock(probe, item.etag);
            else await s3(source, 'DELETE', null, { sync: true, syncLock: probe, conditional: false });
          }
        } catch (_) { /* only an isolated, uniquely named probe can remain */ }
      }
    }
    try {
      for (let attempt = 0; attempt < 3; attempt++) {
        body = createSyncLockBody('pwdmg-object-lock-v1', token);
        try { mayOwn = true; await putLock(lock, body); break; }
        catch (error) {
          if (error.code !== 'conflict') throw error;
          mayOwn = false;
          const current = await getLock(lock);
          if (!current.exists) continue;
          // New devices observe the same lock for five heartbeat intervals.
          // Expired or unchanged locks are deleted without format/ETag checks.
          await waitForSyncLockRecovery({
            initial: current,
            identity: lockIdentity,
            intervalMs: opts.lockMonitorIntervalMs,
            read: () => getLock(lock),
            remove: () => deleteLock(lock),
          });
          continue;
        }
      }
      const held = await getLock(lock);
      if (!mayOwn || !held.exists || held.text !== body || !strong(held.etag)) throw new Error('无法验证对象同步锁，已停止写入');
      lockHeartbeat = createSyncLockHeartbeat({
        token,
        isStrong: strong,
        read: () => getLock(lock),
        write: (text, etag) => s3(source, 'PUT', text, { sync: true, syncLock: lock, etag }),
      });
      lockHeartbeat.start();
      const forceReplace = source.mainSync && opts.forceReplace === true;
      const scan = await readSyncRows(source, { forceReplace });
      const rows = scan.rows;
      for (const row of rows) {
        if (!row.exists) continue;
        try {
          row.verified = await verify(row.text);
          row.sequence = row.verified.sequence;
          row.sequenceHint = row.verified.sequence;
          row.createdAt = row.verified.createdAt || row.createdAt;
          row.valid = true;
        } catch (_) { row.valid = false; }
      }
      const valid = forceReplace
        ? rows.filter(row => row.valid).sort(newestHistoryFirst)
        : orderedVersions(rows, true);
      const sequenceConflicts = forceReplace ? conflictingSequenceRows(valid) : [];
      if (!forceReplace) {
        if (!valid.length && rows.some(row => row.exists)) throw new Error('对象同步历史均无法验证，已保留全部文件');
        if (opts.checkRows) await opts.checkRows(rows, valid);
        const current = valid.length ? valid[0].text : scan.legacy.exists ? scan.legacy.text : null;
        if (current !== opts.expectedText) { const error = new Error('对象同步版本已变化，请重新读取并合并'); error.code = 'conflict'; throw error; }
      }
      const empty = rows.find(row => !row.exists);
      let candidate = empty;
      if (forceReplace) {
        const invalid = rows.find(row => row.exists && !row.valid && strong(row.etag)) ||
          rows.find(row => row.exists && !row.valid);
        const oldestValid = valid.slice().reverse();
        candidate = invalid || empty || oldestValid.find(row => strong(row.etag)) || oldestValid[0] || rows.find(row => row.exists);
      }
      if (!candidate) throw new Error(forceReplace
        ? '没有可覆盖的同步槽'
        : '对象同步历史文件池已满；为避免在新版本验证前删除历史，未更改任何文件');

      const highestSequence = rows.reduce((max, row) => Math.max(max,
        Number.isSafeInteger(row.sequence) ? row.sequence : 0,
        forceReplace && Number.isSafeInteger(row.sequenceHint) ? row.sequenceHint : 0), 0);
      let targets = [candidate];
      if (forceReplace) {
        for (const row of rows) {
          if (row.exists && row !== candidate && (!row.valid || sequenceConflicts.includes(row))) targets.push(row);
        }
      }
      const rebase = forceReplace && highestSequence + targets.length > Number.MAX_SAFE_INTEGER;
      if (rebase) targets = [candidate, ...rows.filter(row => row.exists && row !== candidate)];
      let sequence = rebase ? 0 : highestSequence;
      for (const row of targets) {
        sequence += 1;
        if (!Number.isSafeInteger(sequence)) throw new Error('同步序号已用尽');
        const createdAt = forceReplace ? nextForceHistoryTimestamp(rows) : nextHistoryTimestamp(rows);
        const text = await makeText(sequence, { rows, valid: rows.filter(item => item.valid), candidate: row, createdAt });
        const verifyNew = opts.verifyNew || verify;
        const prepared = await verifyNew(text);
        if (!prepared || prepared.sequence !== sequence || prepared.createdAt !== createdAt) throw new Error('新同步版本校验失败，未更改历史文件');
        await lockHeartbeat.assertOwned();
        const writeOptions = {
          sync: true,
          historySlot: row.slot,
          beforeWrite: async () => {
            await beforeRemoteWrite(opts);
            await lockHeartbeat.assertOwned();
          },
        };
        if (!row.exists) writeOptions.createOnly = true;
        else if (strong(row.etag)) writeOptions.etag = row.etag;
        else if (forceReplace) writeOptions.conditional = false;
        const put = await s3(source, 'PUT', text, writeOptions);
        const readback = await s3(source, 'GET', null, { sync: true, historySlot: row.slot });
        if (!readback.exists || readback.text !== text) throw new Error('对象同步写入后回读不一致，结果未确认');
        const checked = await verifyNew(readback.text);
        if (!checked || checked.sequence !== sequence || checked.createdAt !== createdAt) throw new Error('对象同步写入后校验失败');
        Object.assign(row, {
          exists: true, valid: true, text: readback.text, etag: readback.etag || put.etag,
          lastModified: readback.lastModified, sequence, sequenceHint: sequence, createdAt, verified: checked,
        });
      }
      const cleanup = await pruneObjectHistory(source, rows.filter(row => row.exists));
      if (cleanup.warning) retentionWarning = cleanup.warning;
    } catch (error) { failure = error; }
    finally {
      if (lockHeartbeat) await lockHeartbeat.stop();
      if (mayOwn) {
        try {
          const item = await getLock(lock), lease = item.exists && lockLease(item.text);
          if (item.exists && lease && lease.token === token && strong(item.etag)) await deleteLock(lock, item.etag);
          else if (item.exists && lease && lease.token === token) throw new Error('锁缺少强 ETag');
        } catch (error) { warning = '对象同步锁未能自动清除；后续同步会在首次心跳后 5 分钟到期或连续 5 次观察未见心跳变化时无条件回收；' + (error.message || '未知错误'); }
      }
    }
    if (failure) { if (warning) failure.message += '；' + warning; throw failure; }
    return { warning: [retentionWarning, warning].filter(Boolean).join('；') };
  }
  async function writeObjectSyncUnconditionally(source, verify, makeText, options) {
    if (source && source.mainSync) throw unsupportedCondition('对象主同步必须追加创建新文件并进行条件校验；条件操作不可用时不会覆盖任何历史版本');
    const opts = options || {};
    if (!Object.prototype.hasOwnProperty.call(opts, 'expectedText')) throw new Error('缺少同步版本比较条件');
    const lock = () => s3(source, 'GET', null, { sync: true, syncLock: '.lock' });
    const lockIdentity = JSON.stringify(['object-sync', source.type, endpoint(source).href, source.bucket, source.prefix || '']);
    const requireNoLiveLock = async message => {
      let current = await lock();
      if (current.exists) {
        await waitForSyncLockRecovery({
          initial: current,
          identity: lockIdentity,
          intervalMs: opts.lockMonitorIntervalMs,
          read: lock,
          remove: () => s3(source, 'DELETE', null, { sync: true, syncLock: '.lock' }),
        });
        current = await lock();
      }
      if (current.exists) throw new Error(message);
    };
    await requireNoLiveLock('检测到对象同步锁，不能直接覆盖，请等待当前操作结束');
    const scan = await readSyncRows(source), rows = scan.rows;
    for (const row of rows) {
      if (!row.exists) continue;
      try { row.verified = await verify(row.text); row.sequence = row.verified.sequence; row.valid = true; }
      catch (_) { row.valid = false; }
    }
    const valid = orderedVersions(rows, true);
    if (!valid.length && rows.some(row => row.exists)) throw new Error('对象同步历史均无法验证，已保留全部文件');
    if (opts.checkRows) await opts.checkRows(rows, valid);
    const current = valid.length ? valid[0].text : scan.legacy.exists ? scan.legacy.text : null;
    if (current !== opts.expectedText) { const error = new Error('对象同步版本已变化，请重新读取并合并'); error.code = 'conflict'; throw error; }
    const candidate = valid[0] || rows.find(row => !row.exists);
    if (!candidate) throw new Error('没有可覆盖的对象同步历史槽');
    const sequence = (valid[0] ? valid[0].sequence : 0) + 1;
    if (!Number.isSafeInteger(sequence)) throw new Error('同步序号已用尽');
    const text = await makeText(sequence, { rows, valid, candidate });
    const checked = await (opts.verifyNew || verify)(text);
    if (!checked || checked.sequence !== sequence) throw new Error('新同步版本校验失败');
    // Re-read all slots and the shared lock before an authorized unsafe
    // overwrite. This narrows but cannot eliminate cross-device races.
    const fresh = await readSyncRows(source);
    if (rows.some((row, i) => row.exists !== fresh.rows[i].exists || (row.exists && row.text !== fresh.rows[i].text)) || scan.legacy.exists !== fresh.legacy.exists || (scan.legacy.exists && scan.legacy.text !== fresh.legacy.text)) {
      const error = new Error('对象同步历史已变化，请重新读取并合并'); error.code = 'conflict'; throw error;
    }
    await requireNoLiveLock('检测到对象同步锁，不能直接覆盖');
    await s3(source, 'PUT', text, { sync: true, historySlot: candidate.slot, conditional: false, beforeWrite: opts.beforeWrite });
    const result = await s3(source, 'GET', null, { sync: true, historySlot: candidate.slot });
    if (!result.exists || result.text !== text) throw new Error('对象同步直接覆盖后回读不一致，结果未确认');
    const verified = await (opts.verifyNew || verify)(result.text);
    if (!verified || verified.sequence !== sequence) throw new Error('对象同步直接覆盖后校验失败');
    return { warning: '对象存储条件操作不可用，已直接覆盖最新有效版本；并发可能丢失更新，网络中断可能损坏最新版本', unsafe: true };
  }
  async function appendMainSyncVersionWithoutConditionalCreate(source, verify, makeText, options) {
    const opts = options || {};
    validate(source);
    if (!source.mainSync || source.type === 's3' || source.type === 'r2') {
      throw new Error('无条件追加仅适用于 WebDAV 主同步');
    }
    const auth = davAuth(source);
    const forceReplace = opts.forceReplace === true;
    const allowEmptyInitialCreate = opts.allowEmptyInitialCreate === true;
    if (!forceReplace && !allowEmptyInitialCreate) throw new Error('无条件追加仅允许在明确确认以本地为准后使用');
    if (forceReplace && allowEmptyInitialCreate) throw new Error('初次创建兼容模式不能与强制替换同时使用');
    if (allowEmptyInitialCreate && opts.expectedText != null) throw new Error('远端版本已变化，不能按空远端初次创建');
    const scan = await readSyncRows(source, { forceReplace });
    const rows = scan.rows;
    for (const row of rows) {
      if (!row.exists) continue;
      try {
        row.verified = await verify(row.text);
        if (!row.verified || !Number.isSafeInteger(row.verified.sequence) || row.verified.sequence < 0) throw new Error('无效同步版本');
        row.sequence = row.verified.sequence;
        row.sequenceHint = row.verified.sequence;
        row.createdAt = row.verified.createdAt || row.createdAt;
        row.valid = true;
      } catch (_) { row.valid = false; }
    }
    if (allowEmptyInitialCreate && (rows.some(row => row.exists) || scan.legacy.exists)) {
      throw new Error('服务器不支持条件创建，但远端已有同步文件；为保留已有数据，本次未写入');
    }
    const valid = forceReplace
      ? rows.filter(row => row.valid).sort(newestHistoryFirst)
      : orderedVersions(rows, true);
    if (!forceReplace) {
      if (!valid.length && rows.some(row => row.exists)) throw new Error('远端历史无法验证，普通同步不会覆盖已有文件');
      if (opts.checkRows) await opts.checkRows(rows, valid);
      const current = valid.length ? valid[0].text : scan.legacy.exists ? scan.legacy.text : null;
      if (current !== opts.expectedText) { const error = new Error('远端同步版本已变化，请重新读取并合并'); error.code = 'conflict'; throw error; }
    }

    // This compatibility path is deliberately append-only: it never targets an
    // existing slot and never prunes history. If the endpoint cannot enforce
    // create-only semantics, a GET-before-PUT still has a cross-device race;
    // use an empty slot and report that limitation instead of overwriting data.
    const empty = rows.filter(row => !row.exists);
    if (!empty.length) throw new Error('服务器不支持条件创建，且没有空同步历史槽；为保留已有文件，本次未写入');
    const randomSlot = Number.parseInt(crypto.randomUUID().slice(0, 8), 16) % empty.length;
    const candidate = empty[randomSlot];
    const highestSequence = rows.reduce((max, row) => Math.max(max,
      Number.isSafeInteger(row.sequence) ? row.sequence : 0,
      forceReplace && Number.isSafeInteger(row.sequenceHint) ? row.sequenceHint : 0), 0);
    const sequence = highestSequence + 1;
    if (!Number.isSafeInteger(sequence)) throw new Error('同步序号已用尽；为保留已有文件，本次未写入');
    const createdAt = forceReplace ? nextForceHistoryTimestamp(rows) : nextHistoryTimestamp(rows);
    const scanForWrite = { rows, valid, candidate, createdAt };
    const text = await makeText(sequence, scanForWrite);
    const verifyNew = opts.verifyNew || verify;
    const prepared = await verifyNew(text);
    if (!prepared || prepared.sequence !== sequence || prepared.createdAt !== createdAt) throw new Error('新同步版本写入前校验失败，未更改历史文件');

    const currentSlot = await davGet(candidate.url, auth, 32 * 1024 * 1024, '确认空同步槽');
    if (currentSlot.exists) { const error = new Error('所选同步槽在写入前已被占用；没有覆盖该文件，请重试'); error.code = 'conflict'; throw error; }
    await beforeRemoteWrite(opts);
    const put = await davFetch(candidate.url, {
      method: 'PUT',
      headers: { Authorization: auth, 'Content-Type': 'application/json' },
      body: text,
    }, '追加新同步历史');
    if (put.status === 412) { const error = new Error(davHttp('追加新同步历史', put.status)); error.code = 'conflict'; throw error; }
    if (!put.ok) throw new Error(davHttp('追加新同步历史', put.status) + '；已有历史文件未修改');
    const readback = await davGet(candidate.url, auth, 32 * 1024 * 1024, '追加后回读新同步历史');
    if (!readback.exists || readback.text !== text) throw new Error('新同步文件回读不一致；已有历史文件未修改，写入结果未确认');
    const checked = await verifyNew(readback.text);
    if (!checked || checked.sequence !== sequence || checked.createdAt !== createdAt) throw new Error('新同步文件回读校验失败；已有历史文件未修改');
    return {
      warning: allowEmptyInitialCreate
        ? '服务器未可靠执行条件创建；仅因远端主同步文件与历史槽均为空，本次在空槽创建了首个同步版本并回读校验，未覆盖已有文件。此模式没有跨设备写入锁，请避免其他设备同时初始化。'
        : '服务器未可靠执行条件创建；本次已追加到空历史槽并回读校验，未覆盖或清理已有历史。此模式没有跨设备写入锁，请避免多设备同时写入；空槽用尽后会停止。',
      unsafe: true,
    };
  }
  async function writeRotated(source, verify, makeText, options) {
    if (source.mainSync && (source.type === 's3' || source.type === 'r2')) {
      try { return await writeObjectSyncRotated(source, verify, makeText, options); }
      catch (error) {
        if (!options || !options.allowUnsafeFallback || !error || error.code !== 'unsupported-condition') throw error;
        return writeObjectSyncUnconditionally(source, verify, makeText, options);
      }
    }
    try { return await writeRotatedSafely(source, verify, makeText, options); }
    catch (error) {
      if (options && options.allowUnsafeAppend && options.forceReplace === true && source && source.mainSync && error && error.code === 'unsupported-condition') {
        return appendMainSyncVersionWithoutConditionalCreate(source, verify, makeText, options);
      }
      if (options && options.allowUnsafeInitialCreate === true && options.createOnly === true && options.remoteExists === false &&
          !options.forceReplace && source && source.mainSync && error && error.code === 'unsupported-condition') {
        return appendMainSyncVersionWithoutConditionalCreate(source, verify, makeText, Object.assign({}, options, { allowEmptyInitialCreate: true }));
      }
      if (!options || !options.allowUnsafeFallback || !error || error.code !== 'unsupported-condition') throw error;
      return writeRotatedUnconditionally(source, verify, makeText, options);
    }
  }
  async function writeRotatedSafely(source, verify, makeText, options) {
    const opts = options || {};
    validate(source);
    const auth = davAuth(source), paths = rotationUrls(source), token = crypto.randomUUID();
    const common = { Authorization: auth };
    let lockBody = createSyncLockBody('pwdmg-lock-v1', token);
    // Probe on an isolated, slot-shaped JSON name *before* touching the shared
    // lock. Some WebDAV endpoints restrict filename suffixes or ignore
    // If-None-Match; probing the lock itself could clobber another device's lock.
    const probeUrl = rotationProbeUrl(paths, token);
    let probeOwned = false;
    try {
      const headers = { ...common, 'If-None-Match': '*', 'Content-Type': 'application/json' };
      const first = await davFetch(probeUrl, { method: 'PUT', headers, body: lockBody });
      if (!first.ok) throw conditionProbeFailure('无法验证条件创建：' + davHttp('条件请求探测', first.status), first.status);
      probeOwned = true;
      const second = await davFetch(probeUrl, { method: 'PUT', headers, body: lockBody });
      if (second.status !== 412) {
        const message = '服务器未可靠执行条件创建（条件创建探测返回 HTTP ' + second.status + '，预期 412）';
        throw conditionProbeFailure(message, second.status);
      }
      const check = await davGet(probeUrl, auth);
      if (!check.exists || check.text !== lockBody) throw new Error('无法验证条件创建，已停止备份');
      if (!check.etag || /^W\//i.test(check.etag)) throw unsupportedCondition('服务器未提供条件操作所需的强 ETag');
      const wrong = '"pwdmg-invalid-' + token + '"';
      const wrongPut = await davFetch(probeUrl, { method: 'PUT', headers: { ...common, 'If-Match': wrong, 'Content-Type': 'application/json' }, body: lockBody });
      if (wrongPut.status !== 412) {
        const message = '服务器未可靠执行 If-Match（无效条件写入探测返回 HTTP ' + wrongPut.status + '，预期 412）';
        throw conditionProbeFailure(message, wrongPut.status);
      }
      const wrongDelete = await davFetch(probeUrl, { method: 'DELETE', headers: { ...common, 'If-Match': wrong } });
      if (wrongDelete.status !== 412) {
        const message = '服务器不支持安全的条件删除（无效条件删除探测返回 HTTP ' + wrongDelete.status + '，预期 412）';
        throw conditionProbeFailure(message, wrongDelete.status);
      }
      const after = await davGet(probeUrl, auth);
      if (!after.exists || after.text !== lockBody || after.etag !== check.etag) throw new Error('条件写入校验失败，已停止备份');
      // Reject servers that reject every If-Match, not just incorrect ones.
      const correctPut = await davFetch(probeUrl, { method: 'PUT', headers: { ...common, 'If-Match': after.etag, 'Content-Type': 'application/json' }, body: lockBody });
      if (!correctPut.ok) {
        const message = '服务器不支持有效的 If-Match：' + davHttp('条件写入探测', correctPut.status);
        throw conditionProbeFailure(message, correctPut.status);
      }
      const rewritten = await davGet(probeUrl, auth);
      if (!rewritten.exists || rewritten.text !== lockBody || !rewritten.etag || /^W\//i.test(rewritten.etag)) throw new Error('条件写入回读失败，已停止备份');
      const correctDelete = await davFetch(probeUrl, { method: 'DELETE', headers: { ...common, 'If-Match': rewritten.etag } });
      if (!correctDelete.ok) {
        const message = '服务器不支持有效的条件删除：' + davHttp('条件删除探测', correctDelete.status);
        // This is our isolated, freshly read probe, not a real shared object
        // conflict. A rejected correct ETag proves the safety protocol cannot
        // be used; ordinary 412 responses on real slots remain conflicts.
        throw conditionProbeFailure(message, correctDelete.status);
      }
      if ((await davGet(probeUrl, auth)).exists) throw new Error('条件删除探测后文件仍存在，已停止备份');
      probeOwned = false;
    } finally {
      if (probeOwned) { try { await davFetch(probeUrl, { method: 'DELETE', headers: common }); } catch (_) { /* best effort */ } }
    }
    lockBody = createSyncLockBody('pwdmg-lock-v1', token);
    let mayOwnLock = false, completed = false, releaseWarning = '', retentionWarning = '', failure = null, lockHeartbeat = null;
    try {
      let putLock;
      for (let attempt = 0; attempt < 4; attempt++) {
        lockBody = createSyncLockBody('pwdmg-lock-v1', token);
        // A lost PUT response may still mean the server created our lock.
        mayOwnLock = true;
        putLock = await davFetch(paths.lock, { method: 'PUT', headers: { ...common, 'If-None-Match': '*', 'Content-Type': 'application/json' }, body: lockBody });
        if (putLock.status !== 412) break;
        mayOwnLock = false;
        if (attempt === 3) break;
        const existing = await davGet(paths.lock, auth);
        if (!existing.exists) continue; // owner released it after the 412
        await waitForSyncLockRecovery({
          initial: existing,
          identity: paths.lock,
          intervalMs: opts.lockMonitorIntervalMs,
          read: () => davGet(paths.lock, auth),
          remove: async () => {
            const removed = await davFetch(paths.lock, { method: 'DELETE', headers: common });
            if (removed.status !== 404 && !removed.ok) throw new Error('过期锁无法自动清除：' + davHttp('删除锁', removed.status));
          },
        });
        continue;
      }
      if (putLock.status === 412) throw new Error('同步或备份锁在等待期内仍被占用，请稍后重试');
      if (!putLock.ok) throw new Error('无法安全创建 WebDAV 锁：' + davHttp('创建安全锁', putLock.status));
      // A server which ignores If-None-Match is unsafe for multiple writers.
      const probe = await davFetch(paths.lock, { method: 'PUT', headers: { ...common, 'If-None-Match': '*', 'Content-Type': 'application/json' }, body: lockBody });
      if (probe.status !== 412) throw new Error('服务器未可靠执行条件创建（安全锁探测返回 HTTP ' + probe.status + '，预期 412），已停止备份以避免并发覆盖');
      const lock = await davGet(paths.lock, auth);
      if (!lock.exists || lock.text !== lockBody || !lock.etag || /^W\//i.test(lock.etag)) throw new Error('无法验证备份锁及强 ETag，已停止备份');
      const strongEtag = value => typeof value === 'string' && /^"[\x21\x23-\x7e\x80-\xff]*"$/.test(value);
      lockHeartbeat = createSyncLockHeartbeat({
        token,
        isStrong: strongEtag,
        read: () => davGet(paths.lock, auth),
        write: async (text, etag) => {
          const response = await davFetch(paths.lock, {
            method: 'PUT',
            headers: { ...common, 'If-Match': etag, 'Content-Type': 'application/json' },
            body: text,
          });
          if (response.status === 412) { const error = new Error('同步或备份锁已被其他设备更改'); error.code = 'conflict'; throw error; }
          if (!response.ok) throw new Error('同步或备份锁心跳续期失败：' + davHttp('续期锁', response.status));
        },
      });
      lockHeartbeat.start();
      const forceReplace = source.mainSync && opts.forceReplace === true;
      const { rows } = await scanRotation(source, verify, { forceReplace });
      const valid = forceReplace
        ? rows.filter(row => row.valid).sort(newestHistoryFirst)
        : orderedVersions(rows, !!source.mainSync);
      const sequenceConflicts = forceReplace ? conflictingSequenceRows(valid) : [];
      if (source.mainSync && !forceReplace) {
        // A normal sync must compare the merged version with the one observed
        // under the lock. An explicitly confirmed local replacement does not
        // decrypt or compare old history; it replaces unreadable rows instead.
        if (!Object.prototype.hasOwnProperty.call(opts, 'expectedText')) throw new Error('缺少同步版本比较条件，已停止写入');
        if (!valid.length && rows.some(x => x.exists)) throw new Error('同步历史均无法验证，已停止写入并保留所有文件');
        if (opts.checkRows) await opts.checkRows(rows, valid);
        let current = valid[0] ? valid[0].text : null;
        if (current === null) {
          const legacy = await davGet(paths.base, auth, 32 * 1024 * 1024);
          current = legacy.exists ? legacy.text : null;
        }
        if (current !== opts.expectedText) {
          const err = new Error('远端同步版本已变更，请重新读取并合并');
          err.code = 'conflict';
          throw err;
        }
      }
      if (!forceReplace && !valid.length && rows.some(x => x.exists)) {
        if (!source.mainSync) throw new Error('配置备份历史均无法验证，已停止备份并保留所有文件');
        // A main-vault sync may still read its original file while adopting
        // the dedicated sync history. Config backups have no legacy fallback.
        const legacy = await davGet(paths.base, auth, 32 * 1024 * 1024);
        if (!legacy.exists) throw new Error('同步历史均无法验证，已停止写入并保留所有文件');
        try { await verify(legacy.text); } catch (_) { throw new Error('同步历史和主密码库文件均无法验证，已停止写入'); }
      }
      let candidate;
      if (source.mainSync && forceReplace) {
        const invalid = rows.find(row => row.exists && !row.valid && isStrongEtag(row.etag)) ||
          rows.find(row => row.exists && !row.valid);
        const oldestValid = valid.slice().reverse();
        candidate = invalid || rows.find(row => !row.exists) ||
          oldestValid.find(row => isStrongEtag(row.etag)) || oldestValid[0] || rows.find(row => row.exists);
        if (!candidate) throw new Error('没有可覆盖的同步槽');
      } else if (source.mainSync) {
        candidate = rows.find(row => !row.exists);
        if (!candidate) throw new Error('同步历史文件池已满；为避免在新版本验证前删除历史，未更改任何文件');
      } else {
        // Connection-config backups retain their existing three-file rotation.
        candidate = rows.find(row => !row.exists);
        let blockedByEtag = false;
        if (!candidate && valid.length >= 2) {
          const older = valid.slice(1).reverse();
          candidate = older.find(row => isStrongEtag(row.etag));
          blockedByEtag = !candidate && older.length > 0;
        }
        if (!candidate && blockedByEtag) throw unsupportedCondition('可安全轮换的历史文件未返回有效的强 ETag，已保留全部文件并停止写入；请检查服务器 ETag 和 If-Match 支持');
        if (!candidate) throw new Error('没有可安全覆盖的历史槽位；损坏或无法解密的文件已保留');
      }
      const highestSequence = source.mainSync
        ? rows.reduce((max, row) => Math.max(max,
          Number.isSafeInteger(row.sequence) ? row.sequence : 0,
          forceReplace && Number.isSafeInteger(row.sequenceHint) ? row.sequenceHint : 0), 0)
        : valid.reduce((max, row) => Math.max(max, row.sequence), 0);
      let targets = [candidate];
      if (forceReplace) {
        for (const row of rows) {
          if (row.exists && row !== candidate && (!row.valid || sequenceConflicts.includes(row))) targets.push(row);
        }
      }
      const rebase = forceReplace && highestSequence + targets.length > Number.MAX_SAFE_INTEGER;
      if (rebase) targets = [candidate, ...rows.filter(row => row.exists && row !== candidate)];
      let sequence = rebase ? 0 : highestSequence;
      for (const row of targets) {
        sequence += 1;
        if (!Number.isSafeInteger(sequence)) throw new Error('备份序号已用尽');
        const createdAt = forceReplace ? nextForceHistoryTimestamp(rows) : source.mainSync ? nextHistoryTimestamp(rows) : null;
        const body = await makeText(sequence, { rows, valid: rows.filter(item => item.valid), candidate: row, createdAt });
        if (typeof body !== 'string' || encoder.encode(body).length > (source.mainSync ? 32 * 1024 * 1024 : limit)) throw new Error('备份文件无效或超过大小限制');
        const verifyNew = opts.verifyNew || verify;
        const prepared = await verifyNew(body);
        if (!prepared || prepared.sequence !== sequence || (createdAt && prepared.createdAt !== createdAt)) throw new Error('新版本写入前校验失败，未更改历史文件');
        await lockHeartbeat.assertOwned();
        const headers = { ...common, 'Content-Type': 'application/json' };
        if (!row.exists) headers['If-None-Match'] = '*';
        else if (!forceReplace || isStrongEtag(row.etag)) headers['If-Match'] = row.etag;
        await beforeRemoteWrite(opts);
        await lockHeartbeat.assertOwned();
        const put = await davFetch(row.url, { method: 'PUT', headers, body }, forceReplace ? '覆盖同步槽' : undefined);
        if (put.status === 412) { const error = new Error(davHttp(forceReplace ? '覆盖同步槽' : '写入同步文件', put.status)); error.code = 'conflict'; throw error; }
        if (!put.ok) throw new Error(davHttp(forceReplace ? '覆盖同步槽' : source.mainSync ? '写入新同步文件' : '写入历史槽', put.status) + '，其他版本未更改');
        const readback = await davGet(row.url, auth, source.mainSync ? 32 * 1024 * 1024 : undefined, forceReplace ? '覆盖后回读同步槽' : source.mainSync ? '写入后回读新同步文件' : '写入后回读历史槽');
        if (!readback.exists || readback.text !== body) throw new Error('新备份回读不一致，其他版本已保留');
        const checked = await verifyNew(readback.text);
        if (!checked || checked.sequence !== sequence || (createdAt && checked.createdAt !== createdAt)) throw new Error('新备份验证失败，其他版本已保留');
        Object.assign(row, {
          exists: true, valid: true, text: readback.text, etag: readback.etag || null,
          lastModified: readback.lastModified, sequence, sequenceHint: sequence,
          createdAt: checked.createdAt || createdAt || row.createdAt, verified: checked,
        });
      }
      if (source.mainSync) {
        const cleanup = await pruneWebDavHistory(auth, rows.filter(row => row.exists));
        if (cleanup.warning) retentionWarning = cleanup.warning;
      }
      completed = true;
    } catch (error) { failure = error; } finally {
      if (lockHeartbeat) await lockHeartbeat.stop();
      if (mayOwnLock) {
        try {
          const current = await davGet(paths.lock, auth);
          const lease = current.exists && lockLease(current.text);
          const stillOurs = lease && lease.token === token;
          if (current.exists && stillOurs && current.etag && /^"[\x21\x23-\x7e\x80-\xff]*"$/.test(current.etag)) {
            const del = await davFetch(paths.lock, { method: 'DELETE', headers: { ...common, 'If-Match': current.etag } });
            if (!del.ok && del.status !== 404) throw new Error('无法移除锁 (HTTP ' + del.status + ')');
          } else if (current.exists && stillOurs) throw new Error('锁缺少强 ETag');
        } catch (err) { releaseWarning = '锁未能自动清除（' + ((err && err.message) || '未知错误') + '）；后续操作会在首次心跳后 5 分钟到期或连续 5 次心跳无变化时无条件回收'; }
      }
    }
    if (failure) {
      if (releaseWarning) failure.message += '；' + releaseWarning;
      throw failure;
    }
    return { warning: completed ? [retentionWarning, releaseWarning].filter(Boolean).join('；') : '' };
  }
  function webdavTransferHttpFailure(method, status) {
    const label = method === 'HEAD' ? '检查配置备份路径' : method === 'GET' ? '读取配置备份' : '访问配置备份';
    let reason;
    if (status === 401) reason = 'WebDAV 用户名或应用专用密码未通过认证；请检查 WebDAV 凭据，这不是密码库主密码错误';
    else if (status === 403) reason = 'WebDAV 服务拒绝访问；请检查目录/文件权限和账号授权，这不是密码库主密码错误';
    else if ((status === 405 || status === 501) && method === 'HEAD') reason = '服务器不支持 HEAD 文件检查，无法判断配置备份文件是否存在；这不代表密码库主密码错误';
    else if (status === 404 && method === 'GET') reason = '未找到独立的 -config 配置备份文件；这与密码库同步文件分开存放，请先执行配置备份';
    else if (status === 404) reason = '目标路径不存在，请检查 WebDAV 文件地址及父目录';
    else if (status === 409) reason = '父目录可能不存在或服务器报告路径冲突';
    else if (status >= 500) reason = 'WebDAV 服务暂时出错，请检查服务状态后重试';
    else reason = '请检查 WebDAV 文件地址、账号权限和服务器响应';
    return new Error('WebDAV ' + label + '失败（HTTP ' + status + '）：' + reason);
  }
  function webdavTransferNetworkFailure(method, cause) {
    const label = method === 'HEAD' ? '检查配置备份路径' : '读取配置备份';
    const reason = cause && (cause.name === 'AbortError' || cause.name === 'TimeoutError')
      ? '请求超过 15 秒仍未完成，请检查网络及服务状态'
      : '网络/TLS 连接失败，或浏览器扩展访问权限、服务器重定向受到阻止；请核对 HTTPS 地址和扩展站点访问权限';
    return new Error('WebDAV ' + label + '网络请求失败：' + reason + '；本次未能确认目标文件状态');
  }
  async function transfer(source, action, body, options) {
    validate(source);
    if (!['test', 'backup', 'restore'].includes(action)) throw new Error('不支持的操作');
    if (action === 'backup' && (typeof body !== 'string' || encoder.encode(body).length > limit)) throw new Error('备份内容无效或超过 10 MB，已停止上传');
    if (source.type === 'telegram') return telegram(source, action, body, options);
    const method = action === 'test' ? 'HEAD' : action === 'backup' ? 'PUT' : 'GET';
    if (source.type === 's3' || source.type === 'r2') {
      if (action === 'backup') throw new Error('对象备份必须验证已有文件后写入');
      return s3(source, method, body);
    }
    const auth = btoa(String.fromCharCode(...encoder.encode((source.username || '') + ':' + (source.secret || ''))));
    const url = configUrl(source.url);
    if (action === 'backup') throw new Error('WebDAV 备份必须使用安全历史轮换');
    let response;
    try {
      response = await fetchSafe(url, { method, headers: { Authorization: 'Basic ' + auth, ...(body != null ? { 'Content-Type': 'application/json' } : {}) }, body: body == null ? undefined : body }, undefined, true);
    } catch (error) {
      if (error && (error.name === 'AbortError' || error.name === 'TimeoutError' || error instanceof TypeError)) throw webdavTransferNetworkFailure(method, error);
      throw error;
    }
    if (!response.ok && !(method === 'HEAD' && response.status === 404)) throw webdavTransferHttpFailure(method, response.status);
    if (method === 'HEAD') return { exists: response.status !== 404 };
    return method === 'GET' ? { text: await readLimited(response) } : {};
  }
  function createSyncClient(source) {
    validate(source);
    if (!source.sharedSync || !['s3', 'r2'].includes(source.type)) throw new Error('此存储源不支持对象存储同步');
    return {
      read: () => s3(source, 'GET', null, { sync: true }),
      write: (body, options) => {
        if (options && options.conditional !== false && /^W\//i.test(options.etag || '')) throw new Error('对象存储返回弱 ETag，无法安全条件写入');
        return s3(source, 'PUT', body, { ...options, sync: true });
      },
      async testConnection() {
        const result = await this.read();
        return { ok: true, exists: result.exists, bytes: new TextEncoder().encode(result.text).length, etag: result.etag, etagWeak: result.etagWeak, message: result.exists ? '连接成功，已找到远端文件' : '连接成功，远端文件尚不存在' };
      },
    };
  }
  return { validate, endpoint, transfer, configUrl, createSyncClient, rotationUrls, readRotated, writeRotated, readSyncRows, readObjectRotated, writeObjectRotated };
});
