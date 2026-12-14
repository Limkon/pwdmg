/* Independent encrypted backup transports. The payload supplied here must already be encrypted. */
(function (root, factory) {
  const value = factory();
  if (typeof module === 'object' && module.exports) module.exports = value;
  if (root) root.PwdmgBackupProviders = value;
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  'use strict';
  const encoder = new TextEncoder();
  const limit = 10 * 1024 * 1024;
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
  function endpoint(source) {
    if (source.type === 'telegram') return new URL('https://api.telegram.org');
    if (!source.type || source.type === 'webdav') return https(source.url);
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
    if (source.mainSync) {
      const u = new URL(source.url);
      if (!['https:', 'http:'].includes(u.protocol) || u.username || u.password || u.hash) throw new Error('WebDAV 地址无效');
    } else endpoint(source);
    return source;
  }
  async function fetchSafe(url, options, timeoutMs) {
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
    return fetch(url, { ...options, redirect: 'error', signal });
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
    const result = new Error('WebDAV' + stage + '超时（60 秒）；远端可能已收到写入，本地未确认同步。请保留所有远端文件，检查网络或服务端后重试');
    result.code = 'network';
    throw result;
  }
  function davHttp(stage, status) {
    let hint = '';
    if (status === 401) hint = '，请检查用户名和密码';
    else if (status === 403) hint = '，账号可能没有操作权限';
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
    if (path.includes('.probe-')) return '条件请求探测';
    if (/-history\.lock$/.test(path)) return method === 'DELETE' ? '释放安全锁' : '访问安全锁';
    if (/-history-\d+\.[^/]+$/.test(path)) return method === 'PUT' ? '写入历史槽' : '读取历史槽';
    return '读取旧文件';
  }
  async function davFetch(url, options, stage) {
    try { return await fetchSafe(url, options, DAV_TIMEOUT_MS); }
    catch (error) { return davTimeout(error, stage || davStage(url, options.method)); }
  }
  async function readLimited(response, maxBytes) {
    const readLimit = maxBytes || limit;
    if (Number(response.headers.get('content-length')) > readLimit) throw new Error('备份文件过大');
    if (!response.body || !response.body.getReader) {
      if (typeof response.arrayBuffer !== 'function') throw new Error('无法安全读取备份字节');
      const bytes = await response.arrayBuffer();
      if (bytes.byteLength > readLimit) throw new Error('备份文件过大');
      try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
      catch (_) { const err = new Error('备份文件不是有效 UTF-8'); err.code = 'invalid-utf8'; throw err; }
    }
    const reader = response.body.getReader(), chunks = [];
    let size = 0;
    while (true) {
      const { done, value } = await reader.read(); if (done) break;
      size += value.byteLength;
      if (size > readLimit) { await reader.cancel(); throw new Error('备份文件过大'); }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size); let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
    try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
    catch (_) { const err = new Error('备份文件不是有效 UTF-8'); err.code = 'invalid-utf8'; throw err; }
  }
  // Shared sources use distinct objects; legacy backup sources keep their old path.
  function backupUrl(url) {
    const u = https(url);
    const path = u.pathname;
    if (!path || path.endsWith('/')) throw new Error('请输入主密码库文件地址');
    const slash = path.lastIndexOf('/'), dot = path.lastIndexOf('.');
    if (dot <= slash + 1 || dot === path.length - 1) throw new Error('共享 WebDAV 同步地址必须是带扩展名的文件，例如 vault.json');
    u.pathname = path.slice(0, dot) + '-bak' + path.slice(dot);
    return u.href;
  }
  async function s3(source, method, body, options) {
    if (method === 'PUT' && (typeof body !== 'string' || encoder.encode(body).length > limit)) throw new Error('对象内容无效或超过 10 MB，已停止写入');
    const base = endpoint(source);
    const virtual = source.type === 's3' && !source.endpoint;
    const key = [String(source.prefix || '').replace(/^\/+|\/+$/g, ''), (source.sharedSync ? ((options && options.sync) ? 'pwdmg.json' : (source.backupGeneration === 'master' ? 'pwdmg-bak-master.json' : 'pwdmg-bak.json')) : (source.backupGeneration === 'master' ? 'pwdmg-backup-master.json' : 'pwdmg-backup.json'))].filter(Boolean).join('/');
    const encode = str => encodeURIComponent(str).replace(/[!'()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase());
    const path = base.pathname.replace(/\/$/, '') + '/' + (virtual ? '' : encode(source.bucket) + '/') + key.split('/').map(encode).join('/');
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
    const response = await fetchSafe(url.href, { method, headers, body: body == null ? undefined : body });
    if (options && (options.sync || options.backupObject) && method === 'GET' && response.status === 404) return { exists: false, text: '', etag: null };
    if (response.status === 412 || (options && (options.sync || options.backupObject) && response.status === 409)) {
      const err = new Error('对象已被其他设备修改（HTTP ' + response.status + '）'); err.code = 'conflict'; throw err;
    }
    if (!response.ok && !(method === 'HEAD' && response.status === 404)) throw new Error('S3 请求失败（HTTP ' + response.status + '）');
    const etag = response.headers.get('etag');
    if (options && (options.sync || options.backupObject)) return method === 'GET' ? { exists: true, text: await readLimited(response), etag, etagWeak: /^W\//i.test(etag || '') } : { etag };
    return method === 'GET' ? { text: await readLimited(response) } : {};
  }
  async function writeObjectBackup(source, body, verify) {
    validate(source);
    if (!['s3', 'r2'].includes(source.type) || typeof verify !== 'function') throw new Error('对象备份缺少验证器');
    if (typeof body !== 'string' || encoder.encode(body).length > limit) throw new Error('备份内容无效或超过 10 MB，已停止上传');
    try { await verify(body); } catch (_) { throw new Error('新对象备份无法验证，未写入远端'); }
    const current = await s3(source, 'GET', null, { backupObject: true });
    if (current.exists) {
      try { await verify(current.text); }
      catch (_) { throw new Error('已有对象备份无法验证，已停止覆盖并保留原文件'); }
    }
    const strong = typeof current.etag === 'string' && /^"[\x21\x23-\x7e\x80-\xff]*"$/.test(current.etag);
    const unsafe = current.exists && !strong;
    await s3(source, 'PUT', body, {
      backupObject: true,
      conditional: !unsafe,
      etag: strong ? current.etag : null,
      createOnly: !current.exists,
    });
    const readback = await s3(source, 'GET', null, { backupObject: true });
    if (!readback.exists || readback.text !== body) throw new Error('对象备份回读不一致，写入结果未确认；请保留其他备份');
    await verify(readback.text);
    return { warning: unsafe ? '备份对象未提供强 ETag，本次已无条件覆盖；并发可能丢失数据，中断可能损坏备份' : '' };
  }
  async function telegramCall(source, method, init) {
    const response = await fetchSafe('https://api.telegram.org/bot' + source.botToken + '/' + method, init);
    const result = await response.json().catch(() => null);
    if (!response.ok || !result || !result.ok) {
      const error = new Error('Telegram ' + method + ' 失败（HTTP ' + response.status + '）');
      error.status = response.status;
      throw error;
    }
    return result.result;
  }
  function form(source, body) {
    const f = new FormData(); f.append('chat_id', source.chatId); f.append('document', new Blob([body], { type: 'application/json' }), 'pwdmg-backup.json'); return f;
  }
  async function telegram(source, action, body) {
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
    const sent = await telegramCall(source, 'sendDocument', { method: 'POST', body: form(source, body) });
    if (!sent.document || !sent.document.file_id) throw new Error('Telegram 未返回文件 ID');
    const result = { remoteRef: { fileId: sent.document.file_id, messageId: sent.message_id, chatId: String((sent.chat && sent.chat.id) || source.chatId) } };
    if (old && old.messageId && old.chatId) result.warning = '旧 Telegram 备份消息已保留；新备份可能产生额外消息';
    return result;
  }
  // Fixed names make history discoverable without directory listing or MOVE.
  // The old single-file backup is never modified by this protocol.
  function rotationUrls(source) {
    const base = source.mainSync ? new URL(source.url).href : source.sharedSync ? backupUrl(source.url) : https(source.url).href;
    const u = new URL(base), dot = u.pathname.lastIndexOf('.'), slash = u.pathname.lastIndexOf('/');
    const stem = dot > slash ? u.pathname.slice(0, dot) : u.pathname;
    const ext = dot > slash ? u.pathname.slice(dot) : '.json';
    // Sync and backup must never share a slot or a lock, even when the same
    // account and original file are used for both purposes.
    const suffix = source.mainSync ? '-sync-history' : source.backupGeneration === 'master' ? '-master-history' : '-history';
    const urls = [1, 2, 3].map(n => { const v = new URL(u); v.pathname = stem + suffix + '-' + n + ext; return v.href; });
    const lock = new URL(u); lock.pathname = stem + suffix + '.lock';
    return { base, slots: urls, lock: lock.href };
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
    try { return { exists: true, text: await readLimited(res, maxBytes), etag: res.headers.get('etag') }; }
    catch (error) { return davTimeout(error, operation); }
  }
  async function scanRotation(source, verify) {
    const auth = davAuth(source), paths = rotationUrls(source), rows = [];
    for (const url of paths.slots) {
      let file;
      try { file = await davGet(url, auth, source.mainSync ? 32 * 1024 * 1024 : undefined); }
      catch (err) {
        if (err && err.code === 'invalid-utf8') { rows.push({ url, exists: true, valid: false }); continue; }
        throw err;
      }
      if (!file.exists) { rows.push({ url, exists: false }); continue; }
      try {
        const verified = await verify(file.text);
        if (!verified || !Number.isSafeInteger(verified.sequence) || verified.sequence < 0) throw new Error('无效备份');
        rows.push({ url, exists: true, valid: true, text: file.text, etag: file.etag, sequence: verified.sequence, verified });
      } catch (_) { rows.push({ url, exists: true, valid: false, text: file.text, etag: file.etag }); }
    }
    return { auth, paths, rows };
  }
  function orderedVersions(rows) {
    const valid = rows.filter(x => x.valid).sort((a, b) => b.sequence - a.sequence);
    for (let i = 1; i < valid.length; i++) {
      if (valid[i].sequence === valid[i - 1].sequence && valid[i].text !== valid[i - 1].text) {
        throw new Error('备份版本序号冲突，已停止自动选择，请保留所有文件并检查');
      }
    }
    return valid;
  }
  async function readRotated(source, verify) {
    validate(source);
    const { auth, paths, rows } = await scanRotation(source, verify);
    const valid = orderedVersions(rows);
    if (valid.length) return { text: valid[0].text, fallback: rows.some(x => x.exists && !x.valid) };
    // Current-generation backups start afresh; never silently restore the
    // pre-unification single-file backup when the new slots are missing.
    if (source.backupGeneration !== 'master') {
      const old = await davGet(paths.base, auth);
      if (old.exists) { await verify(old.text); return { text: old.text, legacy: true, fallback: rows.some(x => x.exists && !x.valid) }; }
    }
    throw new Error(rows.some(x => x.exists) ? '无可验证的备份：文件可能损坏或备份密码不匹配；未删除任何文件' : '没有找到备份文件');
  }
  // Internal primitive for main sync: callers must authenticate candidates
  // before treating the visible sequence as authoritative.
  async function readSyncRows(source) {
    validate(source);
    if (!source.mainSync) throw new Error('不是主同步存储源');
    const scan = await scanRotation(source, async () => { throw new Error('not verified'); });
    // Once any rotation slot exists, the old file is not a candidate: it may
    // be stale, and even an unreadable slot must not silently fall back to it.
    // Avoid an unnecessary GET of that potentially large or slow file on
    // every later sync. Read errors on the slots still stop the operation.
    const legacy = scan.rows.some(row => row.exists)
      ? { exists: false }
      : await davGet(scan.paths.base, scan.auth, 32 * 1024 * 1024);
    return { rows: scan.rows, legacy };
  }
  function unsupportedCondition(message) {
    const error = new Error(message); error.code = 'unsupported-condition'; return error;
  }
  function unprotectedWarning() {
    return '服务器条件操作不可用，本次已直接覆盖最新版本；多设备并发可能丢失数据，网络中断可能损坏该版本';
  }
  async function writeRotatedUnconditionally(source, verify, makeText, options) {
    const opts = options || {}, auth = davAuth(source), paths = rotationUrls(source);
    // Do not bypass a lock held by a compatible writer. This check cannot
    // prevent a new lock or another unsafe writer racing after the read.
    if ((await davGet(paths.lock, auth)).exists) throw new Error('检测到同步或备份锁，不能直接覆盖；请等待当前操作结束');
    const { rows } = await scanRotation(source, verify);
    const valid = orderedVersions(rows);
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
    if ((await davGet(paths.lock, auth)).exists) throw new Error('检测到同步或备份锁，不能直接覆盖；请等待当前操作结束');
    const response = await davFetch(candidate.url, { method: 'PUT', headers: { Authorization: auth, 'Content-Type': 'application/json' }, body }, '直接覆盖历史槽');
    if (!response.ok) throw new Error(davHttp('直接覆盖历史槽', response.status) + '；写入结果未确认');
    const readback = await davGet(candidate.url, auth, source.mainSync ? 32 * 1024 * 1024 : undefined, '直接覆盖后回读');
    if (!readback.exists || readback.text !== body) throw new Error('直接覆盖后回读不一致，最新版本可能损坏；请保留其他历史文件');
    const checked = await (opts.verifyNew || verify)(readback.text);
    if (!checked || checked.sequence !== sequence) throw new Error('直接覆盖后校验失败，最新版本可能损坏；请保留其他历史文件');
    return { warning: unprotectedWarning(), unsafe: true };
  }
  async function writeRotated(source, verify, makeText, options) {
    try { return await writeRotatedSafely(source, verify, makeText, options); }
    catch (error) {
      if (!options || !options.allowUnsafeFallback || !error || error.code !== 'unsupported-condition') throw error;
      return writeRotatedUnconditionally(source, verify, makeText, options);
    }
  }
  async function writeRotatedSafely(source, verify, makeText, options) {
    const opts = options || {};
    validate(source);
    const auth = davAuth(source), paths = rotationUrls(source), token = crypto.randomUUID();
    const common = { Authorization: auth }, lockBody = JSON.stringify({ format: 'pwdmg-lock-v1', token, expiresAt: Date.now() + 30 * 60 * 1000 });
    // Probe on an isolated name *before* touching the shared lock. Some servers ignore
    // If-None-Match; probing the lock itself could clobber another device's lock.
    const probe = new URL(paths.lock); probe.pathname += '.probe-' + token;
    const probeUrl = probe.href;
    let probeOwned = false;
    try {
      const headers = { ...common, 'If-None-Match': '*', 'Content-Type': 'application/json' };
      const first = await davFetch(probeUrl, { method: 'PUT', headers, body: lockBody });
      if (!first.ok) throw new Error('无法验证条件创建：' + davHttp('条件请求探测', first.status));
      probeOwned = true;
      const second = await davFetch(probeUrl, { method: 'PUT', headers, body: lockBody });
      if (second.status !== 412) { const message = '服务器未可靠执行条件创建（条件创建探测返回 HTTP ' + second.status + '，预期 412）'; if (second.ok) throw unsupportedCondition(message); throw new Error(message); }
      const check = await davGet(probeUrl, auth);
      if (!check.exists || check.text !== lockBody) throw new Error('无法验证条件创建，已停止备份');
      if (!check.etag || /^W\//i.test(check.etag)) throw unsupportedCondition('服务器未提供条件操作所需的强 ETag');
      const wrong = '"pwdmg-invalid-' + token + '"';
      const wrongPut = await davFetch(probeUrl, { method: 'PUT', headers: { ...common, 'If-Match': wrong, 'Content-Type': 'application/json' }, body: lockBody });
      if (wrongPut.status !== 412) { const message = '服务器未可靠执行 If-Match（无效条件写入探测返回 HTTP ' + wrongPut.status + '，预期 412）'; if (wrongPut.ok) throw unsupportedCondition(message); throw new Error(message); }
      const wrongDelete = await davFetch(probeUrl, { method: 'DELETE', headers: { ...common, 'If-Match': wrong } });
      if (wrongDelete.status !== 412) { const message = '服务器不支持安全的条件删除（无效条件删除探测返回 HTTP ' + wrongDelete.status + '，预期 412）'; if (wrongDelete.ok || wrongDelete.status === 404) throw unsupportedCondition(message); throw new Error(message); }
      const after = await davGet(probeUrl, auth);
      if (!after.exists || after.text !== lockBody || after.etag !== check.etag) throw new Error('条件写入校验失败，已停止备份');
      // Reject servers that reject every If-Match, not just incorrect ones.
      const correctPut = await davFetch(probeUrl, { method: 'PUT', headers: { ...common, 'If-Match': after.etag, 'Content-Type': 'application/json' }, body: lockBody });
      if (!correctPut.ok) { const message = '服务器不支持有效的 If-Match：' + davHttp('条件写入探测', correctPut.status); if (correctPut.status === 412) throw unsupportedCondition(message); throw new Error(message); }
      const rewritten = await davGet(probeUrl, auth);
      if (!rewritten.exists || rewritten.text !== lockBody || !rewritten.etag || /^W\//i.test(rewritten.etag)) throw new Error('条件写入回读失败，已停止备份');
      const correctDelete = await davFetch(probeUrl, { method: 'DELETE', headers: { ...common, 'If-Match': rewritten.etag } });
      if (!correctDelete.ok) {
        const message = '服务器不支持有效的条件删除：' + davHttp('条件删除探测', correctDelete.status);
        // This is our isolated, freshly read probe, not a real shared object
        // conflict. A rejected correct ETag proves the safety protocol cannot
        // be used; ordinary 412 responses on real slots remain conflicts.
        if (correctDelete.status === 412) throw unsupportedCondition(message);
        throw new Error(message);
      }
      if ((await davGet(probeUrl, auth)).exists) throw new Error('条件删除探测后文件仍存在，已停止备份');
      probeOwned = false;
    } finally {
      if (probeOwned) { try { await davFetch(probeUrl, { method: 'DELETE', headers: common }); } catch (_) { /* best effort */ } }
    }
    let lockEtag = null, mayOwnLock = false, completed = false, releaseWarning = '', failure = null;
    try {
      let putLock;
      for (let attempt = 0; attempt < 2; attempt++) {
        // A lost PUT response may still mean the server created our lock.
        mayOwnLock = true;
        putLock = await davFetch(paths.lock, { method: 'PUT', headers: { ...common, 'If-None-Match': '*', 'Content-Type': 'application/json' }, body: lockBody });
        if (putLock.status !== 412) break;
        mayOwnLock = false;
        if (attempt) break;
        const existing = await davGet(paths.lock, auth);
        let lease;
        try { lease = JSON.parse(existing.text); } catch (_) { /* old or unknown lock */ }
        // Never infer expiry for legacy/unknown locks. The ETag makes takeover
        // conditional on the exact object inspected, not a subsequent owner.
        const strong = existing.etag && /^"[\x21\x23-\x7e\x80-\xff]*"$/.test(existing.etag);
        if (!existing.exists || !strong || !lease || lease.format !== 'pwdmg-lock-v1' || typeof lease.token !== 'string' ||
            !Number.isSafeInteger(lease.expiresAt) || lease.expiresAt > Date.now()) break;
        const removed = await davFetch(paths.lock, { method: 'DELETE', headers: { ...common, 'If-Match': existing.etag } });
        if (removed.status === 412 || removed.status === 404) continue;
        if (!removed.ok) throw new Error('过期锁无法自动清除：' + davHttp('条件删除锁', removed.status));
      }
      if (putLock.status === 412) throw new Error(source.mainSync ? '同步锁已存在：可能正在同步或是无法自动判断的旧锁。请稍后重试；确认所有设备已停止同步后才能处理 -sync-history.lock 文件，不要删除历史文件' : '备份锁已存在：可能正在备份或是无法自动判断的旧锁。请稍后重试；确认所有设备已停止备份后才能处理 -history.lock 文件，不要删除历史文件');
      if (!putLock.ok) throw new Error('无法安全创建 WebDAV 锁：' + davHttp('创建安全锁', putLock.status));
      // A server which ignores If-None-Match is unsafe for multiple writers.
      const probe = await davFetch(paths.lock, { method: 'PUT', headers: { ...common, 'If-None-Match': '*', 'Content-Type': 'application/json' }, body: lockBody });
      if (probe.status !== 412) throw new Error('服务器未可靠执行条件创建（安全锁探测返回 HTTP ' + probe.status + '，预期 412），已停止备份以避免并发覆盖');
      const lock = await davGet(paths.lock, auth);
      if (!lock.exists || lock.text !== lockBody || !lock.etag || /^W\//i.test(lock.etag)) throw new Error('无法验证备份锁及强 ETag，已停止备份');
      lockEtag = lock.etag;
      const { rows } = await scanRotation(source, verify);
      const valid = orderedVersions(rows);
      if (source.mainSync) {
        // A main-sync writer must compare the version it merged with the one
        // observed under the lock. Otherwise a concurrent device's changes
        // could be lost even though the individual slot PUT is conditional.
        if (!Object.prototype.hasOwnProperty.call(opts, 'expectedText')) throw new Error('缺少同步版本比较条件，已停止写入');
        if (!valid.length && rows.some(x => x.exists)) throw new Error('同步历史均无法验证，已停止写入并保留所有文件');
        if (opts.checkRows) await opts.checkRows(rows, valid);
        let current = valid[0] ? valid[0].text : null;
        if (current === null) {
          const legacy = await davGet(paths.base, auth, source.mainSync ? 32 * 1024 * 1024 : undefined);
          current = legacy.exists ? legacy.text : null;
        }
        if (current !== opts.expectedText) {
          const err = new Error('远端同步版本已变更，请重新读取并合并');
          err.code = 'conflict';
          throw err;
        }
      }
      if (!valid.length && rows.some(x => x.exists)) {
        // A wrong key is indistinguishable from corruption; do not start a new
        // sequence beside unverifiable history unless the legacy file is valid.
        if (source.backupGeneration === 'master' && !source.mainSync) throw new Error('历史文件均无法验证，已停止备份；请检查密码或保留文件排查');
        const legacy = await davGet(paths.base, auth, source.mainSync ? 32 * 1024 * 1024 : undefined);
        if (!legacy.exists) throw new Error('历史文件均无法验证，已停止备份；请检查密码或保留文件排查');
        try { await verify(legacy.text); } catch (_) { throw new Error('历史文件和旧备份均无法验证，已停止备份'); }
      }
      // Never replace the newest verified version. A server may omit or
      // weaken ETags for individual slots, so try another verified older slot
      // instead of failing on the oldest one. Every replacement still uses
      // If-Match; unknown/corrupt versions remain untouched.
      const hasStrongEtag = row => typeof row.etag === 'string' && /^"[\x21\x23-\x7e\x80-\xff]*"$/.test(row.etag);
      let candidate = rows.find(x => !x.exists);
      let blockedByEtag = false;
      if (!candidate && valid.length >= 2) {
        const older = valid.slice(1).reverse();
        candidate = older.find(hasStrongEtag);
        blockedByEtag = !candidate && older.length > 0;
      }
      if (!candidate && source.mainSync && valid.length && opts.canReplace) {
        for (const row of rows) {
          if (row.exists && !row.valid && row.text && await opts.canReplace(row, valid)) {
            if (hasStrongEtag(row)) { candidate = row; break; }
            blockedByEtag = true;
          }
        }
      }
      if (!candidate && blockedByEtag) throw unsupportedCondition('可安全轮换的历史文件未返回有效的强 ETag，已保留全部文件并停止写入；请检查服务器 ETag 和 If-Match 支持');
      if (!candidate) throw new Error('没有可安全覆盖的历史槽位；损坏或无法解密的文件已保留');
      const sequence = (valid[0] ? valid[0].sequence : 0) + 1;
      if (!Number.isSafeInteger(sequence)) throw new Error('备份序号已用尽');
      const body = await makeText(sequence, { rows, valid, candidate });
      if (typeof body !== 'string' || encoder.encode(body).length > (source.mainSync ? 32 * 1024 * 1024 : limit)) throw new Error('备份文件无效或超过 10 MB');
      const prepared = await (opts.verifyNew || verify)(body);
      if (!prepared || prepared.sequence !== sequence) throw new Error('新版本写入前校验失败，未更改历史文件');
      if (Date.now() >= JSON.parse(lockBody).expiresAt) throw new Error('操作超过锁有效期，已停止写入，请重试');
      const stillLocked = await davGet(paths.lock, auth);
      if (!stillLocked.exists || stillLocked.text !== lockBody || stillLocked.etag !== lockEtag || Date.now() >= JSON.parse(lockBody).expiresAt) throw new Error('备份锁已变化或过期，已停止写入');
      const headers = { ...common, 'Content-Type': 'application/json' };
      if (candidate.exists) headers['If-Match'] = candidate.etag;
      else headers['If-None-Match'] = '*';
      const put = await davFetch(candidate.url, { method: 'PUT', headers, body });
      if (!put.ok) throw new Error(davHttp('写入历史槽', put.status) + '，其他版本未更改');
      const readback = await davGet(candidate.url, auth, source.mainSync ? 32 * 1024 * 1024 : undefined, '写入后回读历史槽');
      if (!readback.exists || readback.text !== body) throw new Error('新备份回读不一致，其他版本已保留');
      const checked = await (opts.verifyNew || verify)(readback.text);
      if (!checked || checked.sequence !== sequence) throw new Error('新备份验证失败，其他版本已保留');
      completed = true;
    } catch (error) { failure = error; } finally {
      if (mayOwnLock) {
        try {
          const current = await davGet(paths.lock, auth);
          if (current.exists && current.text === lockBody && current.etag && /^"[\x21\x23-\x7e\x80-\xff]*"$/.test(current.etag)) {
            const del = await davFetch(paths.lock, { method: 'DELETE', headers: { ...common, 'If-Match': current.etag } });
            if (!del.ok && del.status !== 404) throw new Error('无法移除锁 (HTTP ' + del.status + ')');
          } else if (current.exists && current.text === lockBody) throw new Error('锁缺少强 ETag');
        } catch (err) { releaseWarning = '锁未能自动清除（' + ((err && err.message) || '未知错误') + '）；请稍后重试，旧格式锁需确认所有设备停止后手动处理'; }
      }
    }
    if (failure) {
      if (releaseWarning) failure.message += '；' + releaseWarning;
      throw failure;
    }
    return { warning: completed ? releaseWarning : '' };
  }
  async function transfer(source, action, body) {
    validate(source);
    if (!['test', 'backup', 'restore'].includes(action)) throw new Error('不支持的操作');
    if (action === 'backup' && (typeof body !== 'string' || encoder.encode(body).length > limit)) throw new Error('备份内容无效或超过 10 MB，已停止上传');
    if (source.type === 'telegram') return telegram(source, action, body);
    const method = action === 'test' ? 'HEAD' : action === 'backup' ? 'PUT' : 'GET';
    if (source.type === 's3' || source.type === 'r2') {
      if (action === 'backup') throw new Error('对象备份必须验证已有文件后写入');
      return s3(source, method, body);
    }
    const auth = btoa(String.fromCharCode(...encoder.encode((source.username || '') + ':' + (source.secret || ''))));
    const url = source.sharedSync ? backupUrl(source.url) : source.url;
    if (action === 'backup') throw new Error('WebDAV 备份必须使用安全历史轮换');
    const response = await fetchSafe(url, { method, headers: { Authorization: 'Basic ' + auth, ...(body != null ? { 'Content-Type': 'application/json' } : {}) }, body: body == null ? undefined : body });
    if (!response.ok && !(method === 'HEAD' && response.status === 404)) throw new Error('WebDAV 请求失败（HTTP ' + response.status + '）');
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
  return { validate, endpoint, transfer, backupUrl, createSyncClient, rotationUrls, readRotated, writeRotated, readSyncRows, writeObjectBackup };
});
