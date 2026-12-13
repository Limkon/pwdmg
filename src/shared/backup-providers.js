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
    endpoint(source);
    return source;
  }
  async function fetchSafe(url, options) {
    return fetch(url, { ...options, redirect: 'error', signal: AbortSignal.timeout(15000) });
  }
  async function readLimited(response) {
    if (Number(response.headers.get('content-length')) > limit) throw new Error('备份文件过大');
    if (!response.body || !response.body.getReader) {
      const text = await response.text();
      if (encoder.encode(text).length > limit) throw new Error('备份文件过大');
      return text;
    }
    const reader = response.body.getReader(), chunks = [];
    let size = 0;
    while (true) {
      const { done, value } = await reader.read(); if (done) break;
      size += value.byteLength;
      if (size > limit) { await reader.cancel(); throw new Error('备份文件过大'); }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size); let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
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
    const base = endpoint(source);
    const virtual = source.type === 's3' && !source.endpoint;
    const key = [String(source.prefix || '').replace(/^\/+|\/+$/g, ''), (source.sharedSync ? ((options && options.sync) ? 'pwdmg.json' : 'pwdmg-bak.json') : 'pwdmg-backup.json')].filter(Boolean).join('/');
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
    if (options && options.sync && method === 'GET' && response.status === 404) return { exists: false, text: '', etag: null };
    if (response.status === 412 || (options && options.sync && response.status === 409)) {
      const err = new Error('对象已被其他设备修改（HTTP ' + response.status + '）'); err.code = 'conflict'; throw err;
    }
    if (!response.ok && !(method === 'HEAD' && response.status === 404)) throw new Error('S3 请求失败（HTTP ' + response.status + '）');
    const etag = response.headers.get('etag');
    if (options && options.sync) return method === 'GET' ? { exists: true, text: await readLimited(response), etag, etagWeak: /^W\//i.test(etag || '') } : { etag };
    return method === 'GET' ? { text: await readLimited(response) } : {};
  }
  async function telegramCall(source, method, init) {
    const response = await fetchSafe('https://api.telegram.org/bot' + source.botToken + '/' + method, init);
    const result = await response.json().catch(() => null);
    if (!response.ok || !result || !result.ok) throw new Error('Telegram ' + method + ' 失败（HTTP ' + response.status + '）');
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
    const old = source.remoteRef;
    if (old && old.messageId && old.chatId) {
      try {
        const f = new FormData(); f.append('chat_id', String(old.chatId)); f.append('message_id', String(old.messageId));
        f.append('media', JSON.stringify({ type: 'document', media: 'attach://backup', caption: 'pwdmg 加密备份' }));
        f.append('backup', new Blob([body], { type: 'application/json' }), 'pwdmg-backup.json');
        const result = await telegramCall(source, 'editMessageMedia', { method: 'POST', body: f });
        if (!result.document || !result.document.file_id) throw new Error('Telegram 未返回文件 ID');
        return { remoteRef: { fileId: result.document.file_id, messageId: old.messageId, chatId: old.chatId } };
      } catch (_) { /* Message may be too old to edit. Send a new file instead. */ }
    }
    const sent = await telegramCall(source, 'sendDocument', { method: 'POST', body: form(source, body) });
    if (!sent.document || !sent.document.file_id) throw new Error('Telegram 未返回文件 ID');
    const result = { remoteRef: { fileId: sent.document.file_id, messageId: sent.message_id, chatId: String((sent.chat && sent.chat.id) || source.chatId) } };
    if (old && old.messageId && old.chatId) {
      try { await telegramCall(source, 'deleteMessage', { method: 'POST', body: new URLSearchParams({ chat_id: String(old.chatId), message_id: String(old.messageId) }) }); }
      catch (_) { result.warning = '旧 Telegram 备份消息无法删除，仍然保留'; }
    }
    return result;
  }
  async function transfer(source, action, body) {
    validate(source);
    if (!['test', 'backup', 'restore'].includes(action)) throw new Error('不支持的操作');
    if (source.type === 'telegram') return telegram(source, action, body);
    const method = action === 'test' ? 'HEAD' : action === 'backup' ? 'PUT' : 'GET';
    if (source.type === 's3' || source.type === 'r2') return s3(source, method, body);
    const auth = btoa(String.fromCharCode(...encoder.encode((source.username || '') + ':' + (source.secret || ''))));
    const response = await fetchSafe(source.sharedSync ? backupUrl(source.url) : source.url, { method, headers: { Authorization: 'Basic ' + auth, ...(body != null ? { 'Content-Type': 'application/json' } : {}) }, body: body == null ? undefined : body });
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
  return { validate, endpoint, transfer, backupUrl, createSyncClient };
});
