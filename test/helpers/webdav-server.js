'use strict';

/**
 * 测试用的极简 WebDAV 服务器（内存存储）。
 * 支持 GET / PUT / MKCOL / PROPFIND，可选 Basic 认证、If-Match 乐观锁。
 *
 * 还能模拟几种「ETag 不好用」的真实服务器：
 *  - weakEtag：返回 W/"..."，但接受去掉 W/ 的强形式（Apache 做 gzip 时的常见行为）
 *  - rotatingEtag：每次请求 ETag 都变（ETag 不是稳定校验符）
 *  - rejectIfMatch：只要带 If-Match 就 412；ignoreIfMatch：忽略 If-Match 条件头
 *  - ignoreIfNoneMatch：忽略 create-only 条件；rejectIfNoneMatch：拒绝该条件头但允许普通 PUT
 *  - return201OnOverwrite 可模拟重复 PUT 仍返回 201 的端点
 */
const http = require('node:http');
const crypto = require('node:crypto');

async function startWebDavServer(options) {
  const opts = options || {};
  const auth = opts.auth || null;
  const putDelayMs = opts.putDelayMs || 0;
  const weakEtag = !!opts.weakEtag;
  const omitEtag = !!opts.omitEtag;
  const rotatingEtag = !!opts.rotatingEtag;
  const rejectIfMatch = !!opts.rejectIfMatch;
  const ignoreIfMatch = !!opts.ignoreIfMatch;
  const ignoreIfNoneMatch = !!opts.ignoreIfNoneMatch;
  const rejectIfNoneMatch = !!opts.rejectIfNoneMatch;
  const return201OnOverwrite = !!opts.return201OnOverwrite;
  let etagNonce = 0;

  function etagOf(file) {
    const base = '"' + file.version + (rotatingEtag ? '-' + (etagNonce += 1) : '') + '"';
    return weakEtag ? 'W/' + base : base;
  }
  // 某些路径返回 200 + HTML（模拟「地址指向目录 / 登录页」的真实情况）
  const htmlPages = opts.htmlPages || null;
  const files = new Map();
  const dirs = new Set(['/']);
  const calls = [];
  let version = 0;

  const server = http.createServer((req, res) => {
    const parsed = new URL(req.url, 'http://127.0.0.1');
    const method = req.method;
    const pathname = decodeURIComponent(parsed.pathname);
    calls.push({
      method,
      path: pathname,
      ifMatch: req.headers['if-match'] || null,
      ifNoneMatch: req.headers['if-none-match'] || null,
    });

    if (auth) {
      const expected =
        'Basic ' + Buffer.from(auth.username + ':' + auth.password, 'utf8').toString('base64');
      if (req.headers.authorization !== expected) {
        res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="pwdmg-test"' });
        res.end('unauthorized');
        return;
      }
    }

    if (method === 'GET') {
      if (htmlPages && Object.prototype.hasOwnProperty.call(htmlPages, pathname)) {
        const body = htmlPages[pathname];
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Length': Buffer.byteLength(body),
        });
        res.end(body);
        return;
      }
      const file = files.get(pathname);
      if (!file) {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('not found');
        return;
      }
      res.writeHead(200, {
        'Content-Type': 'application/json',
        ...(omitEtag ? {} : { ETag: etagOf(file) }),
        'Last-Modified': new Date(file.modifiedAt || Date.now()).toUTCString(),
        'Content-Length': Buffer.byteLength(file.content),
      });
      res.end(file.content);
      return;
    }

    if (method === 'PUT') {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      const commit = () => {
        const current = files.get(pathname);
        const ifMatch = req.headers['if-match'];
        if (rejectIfNoneMatch && req.headers['if-none-match'] === '*') {
          res.writeHead(opts.rejectIfNoneMatchStatus || 405); res.end('conditional creation unsupported'); return;
        }
        if (!ignoreIfNoneMatch && req.headers['if-none-match'] === '*' && current) {
          res.writeHead(412); res.end('precondition failed'); return;
        }
        if (ifMatch && !ignoreIfMatch) {
          let matched = false;
          if (!rejectIfMatch && current) {
            const expected = etagOf(current);
            matched = ifMatch === expected || ifMatch === expected.replace(/^W\//i, '');
          }
          if (!matched) {
            res.writeHead(412, { 'Content-Type': 'text/plain' });
            res.end('precondition failed');
            return;
          }
        }
        const parent = pathname.replace(/[^/]+\/?$/, '');
        if (!dirs.has(parent)) {
          res.writeHead(409, { 'Content-Type': 'text/plain' });
          res.end('conflict');
          return;
        }
        version += 1;
        files.set(pathname, { content: body, version, modifiedAt: Date.now() });
        res.writeHead(current && !return201OnOverwrite ? 204 : 201, { ETag: etagOf(files.get(pathname)) });
        res.end();
      };

      req.on('end', () => {
        if (putDelayMs > 0) setTimeout(commit, putDelayMs);
        else commit();
      });
      return;
    }

    if (method === 'DELETE') {
      const current = files.get(pathname);
      if (!current) { res.writeHead(404); res.end(); return; }
      if (req.headers['if-match'] && !ignoreIfMatch &&
          (rejectIfMatch || req.headers['if-match'] !== etagOf(current))) {
        res.writeHead(412); res.end(); return;
      }
      files.delete(pathname); res.writeHead(204); res.end(); return;
    }

    if (method === 'MKCOL') {
      const dir = pathname.endsWith('/') ? pathname : pathname + '/';
      if (dirs.has(dir)) {
        res.writeHead(405);
        res.end();
        return;
      }
      const parent = dir.replace(/[^/]+\/$/, '');
      if (!dirs.has(parent)) {
        res.writeHead(409);
        res.end();
        return;
      }
      dirs.add(dir);
      res.writeHead(201);
      res.end();
      return;
    }

    if (method === 'PROPFIND') {
      const file = files.get(pathname);
      const requestedDir = pathname.endsWith('/') ? pathname : pathname + '/';
      const isDirectory = dirs.has(requestedDir);
      if (!file && !isDirectory) {
        res.writeHead(404);
        res.end();
        return;
      }
      const xmlEscape = value => String(value).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
      const href = value => value.split('/').map((part, index) => index === 0 ? '' : encodeURIComponent(part)).join('/');
      const responseFor = (path, entry, directory) => {
        const contentLength = entry ? Buffer.byteLength(entry.content) : 0;
        const props = '<d:resourcetype>' + (directory ? '<d:collection/>' : '') + '</d:resourcetype>' +
          '<d:getcontentlength>' + contentLength + '</d:getcontentlength>' +
          (entry ? '<d:getlastmodified>' + new Date(entry.modifiedAt || Date.now()).toUTCString() + '</d:getlastmodified>' +
            '<d:getetag>' + etagOf(entry) + '</d:getetag>' : '');
        return '<d:response><d:href>' + xmlEscape(href(path)) + '</d:href><d:propstat><d:prop>' + props +
          '</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>';
      };
      let responses;
      if (!isDirectory) responses = responseFor(pathname, file, false);
      else {
        responses = responseFor(requestedDir, null, true);
        for (const [childPath, child] of files) {
          const slash = childPath.lastIndexOf('/');
          const parent = childPath.slice(0, slash + 1) || '/';
          if (parent === requestedDir) responses += responseFor(childPath, child, false);
        }
        for (const childDir of dirs) {
          if (childDir === requestedDir || childDir === '/') continue;
          const trimmed = childDir.endsWith('/') ? childDir.slice(0, -1) : childDir;
          const slash = trimmed.lastIndexOf('/');
          const parent = trimmed.slice(0, slash + 1) || '/';
          if (parent === requestedDir) responses += responseFor(childDir, null, true);
        }
      }
      const xml = '<?xml version="1.0" encoding="utf-8"?><d:multistatus xmlns:d="DAV:">' + responses + '</d:multistatus>';
      res.writeHead(207, { 'Content-Type': 'application/xml' });
      res.end(xml);
      return;
    }

    res.writeHead(405);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;

  return {
    baseUrl: 'http://127.0.0.1:' + port,
    files,
    dirs,
    calls,
    // Inspect actual slot files without changing how HTTP requests are served.
    latestSlot(base = '/pwdmg/vault.json') {
      const dot = base.lastIndexOf('.');
      const stem = dot > base.lastIndexOf('/') ? base.slice(0, dot) : base;
      const ext = dot > base.lastIndexOf('/') ? base.slice(dot) : '.json';
      const rows = Array.from({ length: 12 }, (_, index) => index + 1)
        .map(n => files.get(stem + '-sync-history-' + n + ext)).filter(Boolean)
        .map(file => { try { return { file, slot: JSON.parse(file.content) }; } catch (_) { return null; } })
        .filter(x => x && x.slot.format === 'pwdmg-sync-slot' && Number.isSafeInteger(x.slot.sequence))
        .sort((a, b) => b.slot.sequence - a.slot.sequence);
      return rows.length ? rows[0].file : null;
    },
    immutableVersions(base = '/pwdmg/vault.json') {
      const dot = base.lastIndexOf('.');
      const stem = dot > base.lastIndexOf('/') ? base.slice(0, dot) : base;
      const ext = dot > base.lastIndexOf('/') ? base.slice(dot) : '.json';
      const prefix = stem + '-sync-v2-';
      return Array.from(files.entries()).flatMap(([path, file]) => {
        if (!path.startsWith(prefix) || !path.endsWith(ext)) return [];
        const id = path.slice(prefix.length, -ext.length);
        if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id)) return [];
        return [Object.assign({ path }, file)];
      });
    },
    latestImmutableVersion(base = '/pwdmg/vault.json') {
      const rows = this.immutableVersions(base).map(file => {
        try { return { file, slot: JSON.parse(file.content) }; } catch (_) { return null; }
      }).filter(row => row && row.slot.format === 'pwdmg-sync-slot' && Number.isSafeInteger(row.slot.sequence));
      rows.sort((a, b) => Date.parse(b.slot.createdAt || '') - Date.parse(a.slot.createdAt || '') || b.file.modifiedAt - a.file.modifiedAt);
      return rows.length ? rows[0].file : null;
    },
    latestPlain(base = '/pwdmg/vault.json') {
      const file = this.latestSlot(base);
      if (!file) return null;
      const slot = JSON.parse(file.content);
      if (slot.encrypted) return null;
      const checksum = crypto.createHash('sha256').update(slot.payload).digest('base64');
      if (checksum !== slot.checksum) throw new Error('同步槽校验失败');
      const payload = JSON.parse(slot.payload);
      if (payload.sequence !== slot.sequence || payload.format !== slot.format) throw new Error('同步槽序号无效');
      return { ...file, content: payload.vault };
    },
    /** 测试里直接放一个文件，模拟“远端已有数据” */
    seed(filePath, content, options) {
      version += 1;
      const modifiedAt = options && Number.isFinite(options.modifiedAt) ? options.modifiedAt : Date.now();
      files.set(filePath, { content, version, modifiedAt });
    },
    close() {
      return new Promise((resolve) => server.close(resolve));
    },
  };
}

module.exports = { startWebDavServer };
