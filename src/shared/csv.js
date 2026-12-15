/*!
 * pwdmg · 密码 CSV 解析（Chrome / Edge / Firefox / Bitwarden / LastPass）
 *
 * 只做纯函数解析，不接触存储：把文件文本变成密码库条目，交给 background 合并。
 * 挂载为 globalThis.PwdmgCsv，同时支持 Node require（用于单元测试）。
 */
(function (root, factory) {
  'use strict';
  const mod = factory();
  if (typeof module === 'object' && module && module.exports) module.exports = mod;
  if (root) root.PwdmgCsv = mod;
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  'use strict';

  /** 表头别名（全部小写，去空格） */
  const COLUMNS = {
    url: ['url', 'login_uri', 'uri', 'website', 'site', 'link'],
    username: ['username', 'login_username', 'user', 'login', 'account', 'email'],
    password: ['password', 'login_password', 'pass', 'secret'],
    title: ['name', 'title', 'title_hint', 'label'],
    notes: ['note', 'notes', 'extra', 'comment', 'comments'],
  };

  /** Chrome / Edge 默认列序：name,url,username,password,note */
  const CHROME_ORDER = ['title', 'url', 'username', 'password', 'notes'];

  const MAX_INPUT_CHARS = 32 * 1024 * 1024;
  const MAX_ROWS = 100000;
  const MAX_COLUMNS = 256;
  const MAX_CELLS = 1000000;

  /**
   * 解析 CSV 文本为二维数组（RFC 4180：引号内的逗号、换行、"" 转义）。
   */
  function parseRows(text, strict) {
    const src = String(text == null ? '' : text).replace(/^\uFEFF/, '');
    if (src.length > MAX_INPUT_CHARS) throw new Error('CSV 输入超过安全解析上限，已停止导入');
    const rows = [];
    let row = [];
    let field = '';
    let inQuotes = false;
    let justClosed = false;
    let cellCount = 0;
    const pushField = () => {
      if (row.length >= MAX_COLUMNS) throw new Error('CSV 列数过多（超过 256），已停止导入');
      if (cellCount >= MAX_CELLS) throw new Error('CSV 字段总数过多（超过 1000000），已停止导入');
      row.push(field);
      field = '';
      cellCount++;
    };
    const pushRow = () => {
      if (row.some(cell => String(cell).trim() !== '')) {
        if (rows.length >= MAX_ROWS) throw new Error('CSV 行数过多（超过 100000），请拆分后导入');
        rows.push(row);
      }
      row = [];
    };

    for (let i = 0; i < src.length; i++) {
      const ch = src[i];
      if (inQuotes) {
        if (ch === '"') {
          if (src[i + 1] === '"') {
            field += '"';
            i++;
          } else {
            inQuotes = false;
            justClosed = true;
          }
        } else {
          field += ch;
        }
        continue;
      }
      if (strict && justClosed && ch !== ',' && ch !== '\r' && ch !== '\n') {
        throw new Error('CSV 引号后的字符无效，已停止导入');
      }
      if (ch === '"') {
        if (strict && (field !== '' || justClosed)) throw new Error('CSV 引号位置无效，已停止导入');
        inQuotes = true;
        justClosed = false;
      } else if (ch === ',') {
        pushField();
        justClosed = false;
      } else if (ch === '\r') {
        if (src[i + 1] === '\n') i++;
        pushField();
        pushRow();
        justClosed = false;
      } else if (ch === '\n') {
        pushField();
        pushRow();
        justClosed = false;
      } else {
        field += ch;
      }
    }
    if (strict && inQuotes) throw new Error('CSV 引号未闭合，文件可能被截断');
    pushField();
    pushRow();

    // 丢掉完全空白的行
    return rows.filter((cells) => cells.some((cell) => String(cell).trim() !== ''));
  }

  function normalizeKey(value) {
    return String(value == null ? '' : value)
      .trim()
      .toLowerCase()
      .replace(/^\uFEFF/, '');
  }

  function looksLikeHeader(cells) {
    const keys = cells.map(normalizeKey);
    const known = Object.keys(COLUMNS);
    return known.some((name) => keys.some((key) => COLUMNS[name].includes(key)));
  }

  /** 根据表头建立「字段 → 列下标」映射；没有表头就按 Chrome 的列序 */
  function buildMapping(headerCells) {
    const keys = headerCells.map(normalizeKey);
    const index = {};
    for (const name of Object.keys(COLUMNS)) {
      const aliases = COLUMNS[name];
      const at = keys.findIndex((key) => aliases.includes(key));
      if (at >= 0) index[name] = at;
    }
    return index;
  }

  function positionalMapping() {
    const index = {};
    CHROME_ORDER.forEach((name, at) => {
      index[name] = at;
    });
    return index;
  }

  /** 从 URL 里取出主机名 / origin；非 http(s) 返回 null */
  function locationOf(rawUrl) {
    const value = String(rawUrl == null ? '' : rawUrl).trim();
    if (!value) return null;
    let url;
    try {
      url = new URL(value);
    } catch (err) {
      if (/^[a-z0-9.-]+\.[a-z]{2,}(?:[/:?#].*)?$/i.test(value)) {
        try {
          url = new URL('https://' + value);
        } catch (err2) {
          return null;
        }
      } else {
        return null;
      }
    }
    if ((url.protocol !== 'http:' && url.protocol !== 'https:') || url.username || url.password) return null;
    const host = url.hostname.toLowerCase().replace(/\.$/, '');
    if (!host) return null;
    const port = url.port ? ':' + url.port : '';
    return { host, origin: url.protocol + '//' + host + port, url: url.toString() };
  }

  function normalizeHost(host) {
    return String(host || '')
      .trim()
      .toLowerCase()
      .replace(/^www\./, '')
      .replace(/\.$/, '');
  }

  /**
   * 解析密码 CSV。
   * @param {string} text 文件内容
   * @returns {{ ok: boolean, entries: Array<object>, stats: object, format: string }}
   */
  function parse(text) {
    let rows;
    try { rows = parseRows(text, true); }
    catch (err) { return { ok: false, entries: [], stats: {}, format: 'unknown', error: err.message }; }
    const stats = {
      rows: 0,
      usable: 0,
      merged: 0,
      skippedAndroid: 0,
      skippedOther: 0,
      skippedNoPassword: 0,
      skippedNoHost: 0,
    };
    const entries = [];
    if (!rows.length) {
      return { ok: false, entries, stats, format: 'unknown', error: '文件是空的' };
    }

    const hasHeader = looksLikeHeader(rows[0]);
    const index = hasHeader ? buildMapping(rows[0]) : positionalMapping();
    const body = hasHeader ? rows.slice(1) : rows;
    if (hasHeader) {
      const keys = rows[0].map(normalizeKey);
      for (const name of Object.keys(COLUMNS)) {
        if (keys.filter(key => COLUMNS[name].includes(key)).length > 1) {
          return { ok: false, entries, stats, format: 'unknown', error: 'CSV 含多个 ' + name + ' 列，无法确定应导入哪一列' };
        }
      }
    }
    const maxColumns = hasHeader ? rows[0].length : CHROME_ORDER.length;
    if (body.some(cells => cells.length > maxColumns)) {
      return { ok: false, entries, stats, format: 'unknown', error: 'CSV 行的列数超过表头，可能存在未加引号的逗号；已停止导入' };
    }

    if (index.url === undefined || index.password === undefined) {
      return {
        ok: false,
        entries,
        stats,
        format: 'unknown',
        error: '没有找到 url / password 列，可能不是密码 CSV',
      };
    }

    const format = hasHeader ? headerFormat(rows[0]) : 'chrome';
    const seen = new Map();

    for (const cells of body) {
      stats.rows += 1;
      const pick = (name) => (index[name] === undefined ? '' : String(cells[index[name]] == null ? '' : cells[index[name]]));
      const rawUrl = pick('url').trim();
      const password = pick('password');
      const username = pick('username').trim();
      const title = pick('title').trim();
      const notes = pick('notes');

      if (/^android:\/\//i.test(rawUrl)) {
        stats.skippedAndroid += 1;
        continue;
      }
      if (!password) {
        stats.skippedNoPassword += 1;
        continue;
      }
      const location = locationOf(rawUrl);
      if (!location) {
        if (/^[a-z][a-z0-9+.-]*:\/\//i.test(rawUrl)) stats.skippedOther += 1;
        else stats.skippedNoHost += 1;
        continue;
      }

      const entry = {
        url: location.url,
        host: normalizeHost(location.host),
        origin: location.origin,
        username,
        password,
        title: title || normalizeHost(location.host),
        notes,
      };

      // 同一站点同一非空用户名出现多次：保留最后一条。空用户名无法
      // 区分账号，静默合并会丢密码，因此拒绝歧义文件而不是猜测。
      const key = entry.host + '\u0000' + username.toLowerCase();
      if (seen.has(key)) {
        if (!username) return { ok: false, entries: [], stats, format, error: '同一站点存在多个空用户名账号，无法安全合并；请先整理 CSV' };
        stats.merged += 1;
        entries[seen.get(key)] = entry;
      } else {
        seen.set(key, entries.length);
        entries.push(entry);
      }
    }

    stats.usable = entries.length;
    if (!entries.length) {
      return {
        ok: false,
        entries,
        stats,
        format,
        error: '没有解析出可用的账号（可能不是密码 CSV，或缺少 url / password 列）',
      };
    }
    return { ok: true, entries, stats, format };
  }

  function headerFormat(headerCells) {
    const keys = headerCells.map(normalizeKey);
    if (keys.includes('login_uri') || keys.includes('login_password')) return 'bitwarden';
    if (keys.includes('httprealm') || keys.includes('formactionorigin')) return 'firefox';
    if (keys.includes('grouping') || keys.includes('totp')) return 'lastpass';
    if (keys.includes('name') && keys.includes('url')) return 'chrome';
    return 'csv';
  }

  return { parse, parseRows, looksLikeHeader, locationOf, normalizeHost, COLUMNS };
});
