/*!
 * pwdmg · 密码库数据模型
 *
 * 数据结构（以明文 JSON 保存到 WebDAV）：
 * {
 *   "version": 1,
 *   "updatedAt": "2025-01-01T00:00:00.000Z",
 *   "entries": [ { id, host, origin, url, username, password, title, notes,
 *                  createdAt, updatedAt, useCount, lastUsedAt } ],
 *   "tombstones": { "<entryId>": "<删除时间 ISO>" }
 * }
 *
 * tombstones 用于让“删除”操作能在多设备之间同步，避免删除后又被其他设备同步回来。
 * 挂载为 globalThis.PwdmgVault，同时支持 Node require（用于单元测试）。
 */
(function (root, factory) {
  'use strict';
  const mod = factory();
  if (typeof module === 'object' && module && module.exports) module.exports = mod;
  if (root) root.PwdmgVault = mod;
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  'use strict';

  const U =
    typeof require === 'function' && typeof module === 'object' && module && module.exports
      ? require('./util.js')
      : (typeof globalThis !== 'undefined' ? globalThis : self).PwdmgUtil;

  const VERSION = 1;
  const TOMBSTONE_MAX_AGE = 180 * U.DAY;
  const MAX_TIMESTAMP_MS = 8640000000000000;
  const MAX_EXTERNAL_BYTES = 32 * 1024 * 1024;
  const MAX_EXTERNAL_RECORDS = 100000;

  function withinUtf8Limit(text, limit) {
    let bytes = 0;
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      if (code <= 0x7f) bytes++;
      else if (code <= 0x7ff) bytes += 2;
      else if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length && text.charCodeAt(i + 1) >= 0xdc00 && text.charCodeAt(i + 1) <= 0xdfff) {
        bytes += 4; i++;
      } else bytes += 3;
      if (bytes > limit) return false;
    }
    return true;
  }
  const ISO_TIMESTAMP_RE = /^([0-9]{4}|[+-][0-9]{6})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|([+-])(\d{2}):(\d{2}))$/i;

  function isValidTimestamp(value) {
    if (typeof value !== 'string') return false;
    const match = ISO_TIMESTAMP_RE.exec(value);
    if (!match) return false;
    const year = Number(match[1]), month = Number(match[2]), day = Number(match[3]);
    const hour = Number(match[4]), minute = Number(match[5]), second = Number(match[6]);
    if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) return false;
    if (match[7] && (Number(match[8]) > 23 || Number(match[9]) > 59)) return false;
    const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
    const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if (day < 1 || day > days[month - 1]) return false;
    const ms = Date.parse(value);
    return Number.isFinite(ms) && Math.abs(ms) <= MAX_TIMESTAMP_MS;
  }

  function empty() {
    return { version: VERSION, updatedAt: U.nowIso(), entries: [], tombstones: {} };
  }

  // A local write must sort after the record or tombstone it replaces even
  // when both operations happen in one millisecond or clocks have drifted.
  function nextTimestamp(...previous) {
    let time = Date.now();
    for (const value of previous) {
      const ms = U.toMs(value);
      if (ms >= time) time = ms + 1;
    }
    if (!Number.isFinite(time) || time > 8640000000000000) throw new Error('记录时间超出范围，请检查设备时钟及密码库数据');
    return new Date(time).toISOString();
  }

  function sanitizeEntry(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const url = String(raw.url == null ? '' : raw.url);
    const host = U.normalizeHost(raw.host || U.hostOf(url));
    if (!host) return null;
    const createdAt = raw.createdAt || U.nowIso();
    const username = String(raw.username == null ? '' : raw.username).trim();
    return {
      id: typeof raw.id === 'string' && raw.id ? raw.id : U.uid(),
      host,
      origin: String(raw.origin || U.originOf(url) || 'https://' + host),
      url,
      username,
      password: String(raw.password == null ? '' : raw.password),
      title: String(raw.title || U.prettyHost(host)),
      notes: String(raw.notes == null ? '' : raw.notes),
      createdAt,
      updatedAt: raw.updatedAt || createdAt,
      useCount: Number.isFinite(Number(raw.useCount)) ? Math.max(0, Math.floor(Number(raw.useCount))) : 0,
      lastUsedAt: raw.lastUsedAt || null,
    };
  }

  function sanitizeTombstones(raw) {
    const out = {};
    if (!raw || typeof raw !== 'object') return out;
    for (const [id, ts] of Object.entries(raw)) {
      if (!id || id === '__proto__' || ts == null || ts === '') continue;
      let ms;
      if (typeof ts === 'string') {
        if (!isValidTimestamp(ts)) continue;
        ms = Date.parse(ts);
      } else if (typeof ts === 'number' && Number.isFinite(ts)) ms = ts;
      else continue;
      if (!Number.isFinite(ms) || Math.abs(ms) > MAX_TIMESTAMP_MS) continue;
      out[id] = new Date(ms).toISOString();
    }
    return out;
  }

  function sortEntries(entries) {
    return entries.slice().sort((a, b) => {
      if (a.host !== b.host) return a.host < b.host ? -1 : 1;
      const ua = a.username.toLowerCase();
      const ub = b.username.toLowerCase();
      if (ua !== ub) return ua < ub ? -1 : 1;
      return U.toMs(a.updatedAt) - U.toMs(b.updatedAt);
    });
  }

  function pruneTombstones(tombstones, nowMs) {
    const cutoff = (nowMs || Date.now()) - TOMBSTONE_MAX_AGE;
    const out = {};
    for (const [id, ts] of Object.entries(tombstones || {})) {
      if (U.toMs(ts) >= cutoff) out[id] = ts;
    }
    return out;
  }

  /**
   * 规范化：字段清洗 + 去重（同一 host + username 只保留最新的）+ 清理过期墓碑。
   * 返回新对象，不修改入参。
   */
  function normalize(vault) {
    const src = vault && typeof vault === 'object' ? vault : {};
    const tombstones = pruneTombstones(sanitizeTombstones(src.tombstones));
    const list = Array.isArray(src.entries) ? src.entries : [];
    const byId = new Map();
    for (const raw of list) {
      const entry = sanitizeEntry(raw);
      if (!entry) continue;
      const prev = byId.get(entry.id);
      if (!prev || U.toMs(entry.updatedAt) >= U.toMs(prev.updatedAt)) byId.set(entry.id, entry);
    }

    // 去掉已被删除的条目
    for (const [id, entry] of byId) {
      const ts = tombstones[id];
      if (ts && U.toMs(ts) >= U.toMs(entry.updatedAt)) byId.delete(id);
    }

    // 同一站点 + 同一用户名 视为同一条记录。
    // 用 >=（而不是 >）判断新旧：两次写入发生在同一毫秒内时间戳会相等
    // （自动记录和手工在设置页改同一账号几乎总是前后脚发生，测试里更是
    // 常见），这种情况下应该认后写入的那条（在数组里排在后面）生效，
    // 否则谁赢纯粹看 Map 的历史迭代顺序，结果就会随机抖动。
    const deduped = new Map();
    for (const entry of byId.values()) {
      const key = entry.host + '\u0000' + entry.username.trim().toLowerCase();
      const prev = deduped.get(key);
      if (!prev) {
        deduped.set(key, entry);
        continue;
      }
      const keep = U.toMs(entry.updatedAt) >= U.toMs(prev.updatedAt) ? entry : prev;
      const drop = keep === entry ? prev : entry;
      keep.useCount = Math.max(keep.useCount, drop.useCount);
      tombstones[drop.id] = nextTimestamp(drop.updatedAt, tombstones[drop.id]);
      deduped.set(key, keep);
    }

    const entries = sortEntries(Array.from(deduped.values()));
    return {
      version: VERSION,
      updatedAt: src.updatedAt || U.nowIso(),
      entries,
      tombstones: pruneTombstones(tombstones),
    };
  }

  /** 解析远端 / 导入的 JSON 文本，失败时抛出带中文说明的错误 */
  function parse(text, strict) {
    const raw = String(text == null ? '' : text).trim();
    if (!raw) return empty();
    let data;
    try {
      data = JSON.parse(raw);
    } catch (err) {
      throw new Error('JSON 解析失败：' + err.message);
    }
    if (Array.isArray(data)) data = { entries: data };
    if (!data || typeof data !== 'object') throw new Error('密码库格式不正确（不是对象）');
    if (!Array.isArray(data.entries)) throw new Error('密码库格式不正确（缺少 entries 数组）');
    if (strict) {
      if (data.version !== undefined && (!Number.isSafeInteger(data.version) || data.version > VERSION || data.version < 1)) throw new Error('密码库版本不受支持，已停止操作');
      if (data.updatedAt !== undefined && !isValidTimestamp(data.updatedAt)) throw new Error('密码库包含无效更新时间，已停止操作');
      if (data.entries.length > MAX_EXTERNAL_RECORDS) throw new Error('密码库账号数量超过 100000 条安全上限，已停止操作');
      if (data.tombstones && typeof data.tombstones === 'object' && Object.keys(data.tombstones).length > MAX_EXTERNAL_RECORDS) throw new Error('密码库删除标记超过 100000 条安全上限，已停止操作');
      if (data.entries.some(entry => !entry || typeof entry !== 'object' || Array.isArray(entry) || !sanitizeEntry(entry))) {
        throw new Error('密码库包含无效账号，已停止操作以避免丢失数据');
      }
      if (data.tombstones !== undefined) {
        if (!data.tombstones || typeof data.tombstones !== 'object' || Array.isArray(data.tombstones) ||
            Object.entries(data.tombstones).some(([id, value]) => !id || id === '__proto__' || !isValidTimestamp(value))) {
          throw new Error('密码库包含无效删除标记，已停止操作以避免丢失数据');
        }
      }
      if (data.entries.some(entry => entry.id === '__proto__')) throw new Error('密码库包含不受支持的账号标识，已停止操作');
      const ids = new Map();
      for (const entry of data.entries) {
        // Do not stringify damaged objects, numbers or null into a different
        // credential while importing or accepting a remote snapshot.
        for (const field of ['host', 'origin', 'url', 'username', 'password', 'title', 'notes']) {
          if (entry[field] !== undefined && typeof entry[field] !== 'string') throw new Error('密码库包含无效账号字段，已停止操作以避免丢失数据');
        }
        if (entry.useCount !== undefined && (!Number.isSafeInteger(entry.useCount) || entry.useCount < 0)) throw new Error('密码库包含无效账号使用次数，已停止操作');
        if (entry.lastUsedAt !== undefined && entry.lastUsedAt !== null && !isValidTimestamp(entry.lastUsedAt)) throw new Error('密码库包含无效账号时间，已停止操作');
        if (entry.id !== undefined && (typeof entry.id !== 'string' || !entry.id)) throw new Error('密码库包含无效账号标识，已停止操作');
        for (const field of ['createdAt', 'updatedAt']) {
          if (entry[field] !== undefined && !isValidTimestamp(entry[field])) throw new Error('密码库包含无效账号时间，已停止操作');
        }
        if (entry.id) {
          const representation = JSON.stringify(entry);
          if (ids.has(entry.id) && ids.get(entry.id) !== representation) throw new Error('密码库包含冲突的重复账号标识，已停止操作');
          ids.set(entry.id, representation);
        }
      }
    }
    return normalize(data);
  }

  // Empty content is useful as an in-memory default, but is never a valid
  // persisted vault or backup. Reject it at all external data boundaries.
  function parseStrict(text) {
    if (typeof text !== 'string' || !text.trim()) throw new Error('密码库内容为空，已停止操作');
    if (text.length > MAX_EXTERNAL_BYTES || !withinUtf8Limit(text, MAX_EXTERNAL_BYTES)) throw new Error('密码库文件超过 32 MiB 安全上限，已停止操作');
    return parse(text, true);
  }

  /** 序列化为稳定的 JSON 文本（便于比较差异） */
  function serialize(vault) {
    const normalized = normalize(vault);
    const payload = {
      version: VERSION,
      updatedAt: normalized.updatedAt,
      entries: normalized.entries,
      tombstones: normalized.tombstones,
    };
    return JSON.stringify(payload, null, 2) + '\n';
  }

  /**
   * 查找与「站点 + 用户名」对应的已存条目（与 upsert 的匹配规则一致）。
   * 先精确匹配主机名，再退化为子域匹配。
   */
  function lookup(vault, input, options) {
    const base = normalize(vault);
    const url = String((input && input.url) || '');
    const host = U.normalizeHost((input && input.host) || U.hostOf(url));
    if (!host) return null;
    const username = String((input && input.username) || '').trim();
    const lower = username.toLowerCase();

    const exact = base.entries.find((e) => e.host === host && e.username === username);
    if (exact) return exact;
    return (
      base.entries.find(
        (e) => U.hostMatches(e.host, host, options && options.allowSubdomains) && e.username.toLowerCase() === lower && lower !== ''
      ) || null
    );
  }

  /**
   * 记录/更新一条凭据。
   * @returns {{vault:object, entry:object, action:'created'|'updated'|'unchanged'}}
   */
  /** 只按「完全相同的主机名 + 用户名」查找（导入时用，避免子域被并到主域） */
  function findExact(vault, host, username) {
    const base = normalize(vault);
    const key = String(host || '').trim().toLowerCase();
    const user = String(username == null ? '' : username).trim();
    return base.entries.find((e) => e.host === key && e.username === user) || null;
  }

  /**
   * @param {object} vault
   * @param {object} input
   * @param {{exact?: boolean}} [options] exact=true 时只匹配同名主机（批量导入用）
   */
  function upsert(vault, input, options) {
    const base = normalize(vault);
    const url = String((input && input.url) || '');
    const host = U.normalizeHost((input && input.host) || U.hostOf(url));
    if (!host) throw new Error('无效的网站地址');
    const username = String((input && input.username) || '').trim();
    const password = String((input && input.password) || '');
    if (!password) throw new Error('密码为空');
    const opts = options || {};
    const existing = opts.exact
      ? findExact(base, host, username)
      : lookup(base, { url, host, username }, opts);

    const entries = base.entries.slice();
    const now = nextTimestamp(existing && existing.updatedAt);
    if (existing) {
      const idx = entries.findIndex((e) => e.id === existing.id);
      if (existing.password === password) {
        return { vault: base, entry: existing, action: 'unchanged' };
      }
      const notes = String(input && input.notes != null ? input.notes : '');
      const updated = Object.assign({}, existing, {
        host,
        origin: U.originOf(url) || existing.origin,
        url: url || existing.url,
        password,
        // 已有备注优先保留，空的时候才用新传入的
        notes: existing.notes || notes,
        updatedAt: now,
      });
      entries[idx] = updated;
      return {
        vault: { version: VERSION, updatedAt: now, entries, tombstones: base.tombstones },
        entry: updated,
        action: 'updated',
      };
    }

    const entry = sanitizeEntry({
      id: U.uid(),
      host,
      origin: U.originOf(url) || 'https://' + host,
      url,
      username,
      password,
      title: (input && input.title) || U.prettyHost(host),
      notes: String(input && input.notes != null ? input.notes : ''),
      createdAt: now,
      updatedAt: now,
    });
    entries.push(entry);
    return {
      vault: { version: VERSION, updatedAt: now, entries, tombstones: base.tombstones },
      entry,
      action: 'created',
    };
  }

  /**
   * 批量写入（导入用）。
   *
   * 逐条调用 upsert 时每条都要 normalize 一次（O(n log n)），
   * 导入 5000 行会退化成几十秒；这里只做一次 normalize + 一个索引表。
   *
   * @param {object} vault
   * @param {Array} inputs
   * @param {{exact?: boolean, overwrite?: boolean}} [options]
   *        exact=true 只匹配完全相同的主机名；overwrite=false 时密码不同只记冲突、不改动
   * @returns {{vault: object, stats: {added:number, updated:number, conflicts:number, unchanged:number, invalid:number}}}
   */
  function upsertMany(vault, inputs, options) {
    const opts = options || {};
    const exact = !!opts.exact;
    const overwrite = opts.overwrite !== false;
    const list = Array.isArray(inputs) ? inputs : [];

    const base = normalize(vault);
    const entries = base.entries.slice();
    const index = new Map();
    entries.forEach((entry, i) => index.set(entry.host + '\u0000' + entry.username.toLowerCase(), i));

    const stats = { added: 0, updated: 0, conflicts: 0, unchanged: 0, invalid: 0 };
    const startedAt = Date.now();
    let seq = 0;
    // 每次写入把时间戳推进 1ms：同一个文件里重复出现的账号，最后一条必须“更新”
    const stamp = () => new Date(startedAt + seq++).toISOString();

    // 先按“主机名 + 用户名”折叠文件内的重复行（保留最后一条），
    // 否则同一账号会在导入过程中被反复覆盖，统计里也会多出虚假的 updated。
    const ordered = [];
    const seen = new Map();
    for (const input of list) {
      const url = String((input && input.url) || '');
      const host = U.normalizeHost((input && input.host) || U.hostOf(url));
      const username = String((input && input.username) || '').trim();
      if (!host) {
        ordered.push(input); // 无效行原样保留，交给下面的校验去计数
        continue;
      }
      const key = host + '\u0000' + username.toLowerCase();
      const at = seen.get(key);
      if (at === undefined) {
        seen.set(key, ordered.length);
        ordered.push(input);
      } else {
        ordered[at] = input; // 同一账号：保留最后一条，位置不变
      }
    }

    for (const input of ordered) {
      const url = String((input && input.url) || '');
      const host = U.normalizeHost((input && input.host) || U.hostOf(url));
      const username = String((input && input.username) || '').trim();
      const password = String((input && input.password) || '');
      if (!host || !password) {
        stats.invalid += 1;
        continue;
      }

      const key = host + '\u0000' + username.toLowerCase();
      let idx = index.has(key) ? index.get(key) : -1;
      if (idx < 0 && !exact && username) {
        const lower = username.toLowerCase();
        idx = entries.findIndex((e) => U.hostMatches(e.host, host, opts.allowSubdomains) && e.username.toLowerCase() === lower);
      }

      if (idx >= 0) {
        const existing = entries[idx];
        if (existing.password === password) {
          stats.unchanged += 1;
          continue;
        }
        if (!overwrite) {
          stats.conflicts += 1;
          continue;
        }
        const notes = String(input && input.notes != null ? input.notes : '');
        const updatedEntry = Object.assign({}, existing, {
          host,
          origin: U.originOf(url) || existing.origin,
          url: url || existing.url,
          password,
          notes: existing.notes || notes,
          updatedAt: nextTimestamp(existing.updatedAt, stamp()),
        });
        entries[idx] = updatedEntry;
        index.delete(key);
        index.set(updatedEntry.host + '\u0000' + updatedEntry.username.toLowerCase(), idx);
        stats.updated += 1;
        continue;
      }

      const now = stamp();
      const entry = sanitizeEntry({
        id: U.uid(),
        host,
        origin: U.originOf(url) || 'https://' + host,
        url,
        username,
        password,
        title: (input && input.title) || U.prettyHost(host),
        notes: String(input && input.notes != null ? input.notes : ''),
        createdAt: now,
        updatedAt: now,
      });
      if (!entry) {
        stats.invalid += 1;
        continue;
      }
      entries.push(entry);
      index.set(key, entries.length - 1);
      stats.added += 1;
    }

    if (!stats.added && !stats.updated) return { vault: base, stats };
    const next = normalize({
      version: VERSION,
      updatedAt: new Date(startedAt + seq).toISOString(),
      entries,
      tombstones: base.tombstones,
    });
    return { vault: next, stats };
  }

  /** 保存来自设置页 / 弹窗的完整条目（含编辑），不修改入参 */
  function put(vault, raw) {
    const base = normalize(vault);
    const entries = base.entries.slice();
    const existing = raw && typeof raw.id === 'string' ? entries.find(e => e.id === raw.id) : null;
    const input = Object.assign({}, existing || {}, raw || {});
    // An edited URL must update its security origin; preserving the old origin
    // could make an HTTPS credential eligible for a cleartext HTTP page.
    if (existing && input.url !== existing.url) input.origin = U.originOf(input.url) || input.origin;
    const clean = sanitizeEntry(input);
    if (!clean) throw new Error('条目缺少网站地址');
    const now = nextTimestamp(existing && existing.updatedAt, base.tombstones[clean.id]);
    const idx = entries.findIndex((e) => e.id === clean.id);
    const tombstones = Object.assign({}, base.tombstones);
    delete tombstones[clean.id];

    if (idx >= 0) {
      entries[idx] = Object.assign({}, entries[idx], clean, {
        updatedAt: now,
        createdAt: entries[idx].createdAt,
        useCount: Math.max(entries[idx].useCount, clean.useCount),
      });
      return {
        vault: { version: VERSION, updatedAt: now, entries, tombstones },
        entry: entries[idx],
        action: 'updated',
      };
    }
    const entry = Object.assign({}, clean, { createdAt: clean.createdAt || now, updatedAt: now });
    entries.push(entry);
    return { vault: { version: VERSION, updatedAt: now, entries, tombstones }, entry, action: 'created' };
  }

  /** 删除条目（写入墓碑，避免被其他设备同步回来） */
  function remove(vault, id) {
    const base = normalize(vault);
    const existing = base.entries.find(e => e.id === id);
    const now = nextTimestamp(existing && existing.updatedAt, base.tombstones[id]);
    const entries = base.entries.filter((e) => e.id !== id);
    const tombstones = Object.assign({}, base.tombstones, { [id]: now });
    return { version: VERSION, updatedAt: now, entries, tombstones };
  }

  /** 记一次使用（不改变 updatedAt，避免同步抖动） */
  function markUsed(vault, id) {
    const base = normalize(vault);
    let changed = false;
    const entries = base.entries.map((e) => {
      if (e.id !== id) return e;
      changed = true;
      return Object.assign({}, e, { useCount: e.useCount + 1, lastUsedAt: U.nowIso() });
    });
    if (!changed) return base;
    return { version: VERSION, updatedAt: base.updatedAt, entries, tombstones: base.tombstones };
  }

  /** 查找与某个页面匹配的条目，最可能的排在前面 */
  function find(vault, url, options) {
    const host = U.hostOf(url);
    if (!host) return [];
    const base = normalize(vault);
    const page = U.tryParseUrl(url);
    if (!page || (page.protocol !== 'http:' && page.protocol !== 'https:')) return [];
    return base.entries
      .filter((e) => {
        if (!U.hostMatches(e.host, host, options && options.allowSubdomains)) return false;
        // Never disclose an HTTPS credential to a cleartext page with the same
        // hostname. HTTP credentials may still be used on upgraded HTTPS sites.
        // Imported or damaged records may contain inconsistent origin and URL
        // fields. Either HTTPS value must prevent disclosure on HTTP.
        const origin = U.tryParseUrl(e.origin);
        const url = U.tryParseUrl(e.url);
        if ((e.origin && (!origin || !['http:', 'https:'].includes(origin.protocol))) ||
            (e.url && (!url || !['http:', 'https:'].includes(url.protocol)))) return false;
        // Treat all saved host-bearing fields as authorization constraints.
        // A damaged or inconsistent host must not redirect another site's
        // credential to a page merely because one field matches it.
        for (const saved of [origin, url]) {
          if (saved && (saved.protocol === 'http:' || saved.protocol === 'https:') &&
              !U.hostMatches(saved.hostname, host, options && options.allowSubdomains)) return false;
        }
        return page.protocol !== 'http:' || ![origin, url].some(saved => saved && saved.protocol === 'https:');
      })
      .sort((a, b) => {
        const aExact = U.stripWww(a.host) === U.stripWww(host) ? 1 : 0;
        const bExact = U.stripWww(b.host) === U.stripWww(host) ? 1 : 0;
        if (aExact !== bExact) return bExact - aExact;
        const aUsed = U.toMs(a.lastUsedAt);
        const bUsed = U.toMs(b.lastUsedAt);
        if (aUsed !== bUsed) return bUsed - aUsed;
        const aUpd = U.toMs(a.updatedAt);
        const bUpd = U.toMs(b.updatedAt);
        if (aUpd !== bUpd) return bUpd - aUpd;
        return a.username < b.username ? -1 : a.username > b.username ? 1 : 0;
      });
  }

  /**
   * 合并两份密码库（用于多设备同步）。
   * 同一条目按 updatedAt 取新；时间相同则偏向 b（本地）。
   * @param {object} a 远端
   * @param {object} b 本地
   */
  function merge(a, b) {
    const left = normalize(a);
    const right = normalize(b);
    const tombstones = Object.assign({}, left.tombstones);
    for (const [id, ts] of Object.entries(right.tombstones)) {
      if (U.toMs(ts) > U.toMs(tombstones[id])) tombstones[id] = ts;
    }

    const byId = new Map();
    for (const entry of left.entries.concat(right.entries)) {
      const prev = byId.get(entry.id);
      if (!prev) {
        byId.set(entry.id, entry);
        continue;
      }
      const newer = U.toMs(entry.updatedAt) >= U.toMs(prev.updatedAt) ? entry : prev;
      const older = newer === entry ? prev : entry;
      byId.set(entry.id, Object.assign({}, newer, { useCount: Math.max(newer.useCount, older.useCount) }));
    }

    for (const [id, entry] of byId) {
      const ts = tombstones[id];
      if (ts && U.toMs(ts) >= U.toMs(entry.updatedAt)) byId.delete(id);
    }

    return normalize({
      version: VERSION,
      updatedAt: U.toMs(right.updatedAt) > U.toMs(left.updatedAt) ? right.updatedAt : left.updatedAt,
      entries: Array.from(byId.values()),
      tombstones,
    });
  }

  // Preserve the selected replacement while generating deletion markers for
  // every entry observed on a remote, including entries unknown locally. A
  // later conditional-write conflict must be re-read and processed again.
  function replacementForSync(target, observed) {
    const desired = normalize(target), remote = normalize(observed);
    const desiredIds = new Set(desired.entries.map(entry => entry.id));
    const remoteById = new Map(remote.entries.map(entry => [entry.id, entry]));
    const tombstones = Object.assign({}, desired.tombstones);
    for (const [id, timestamp] of Object.entries(remote.tombstones)) {
      if (U.toMs(timestamp) > U.toMs(tombstones[id])) tombstones[id] = timestamp;
    }
    let needsStamp = false, maximum = Date.now();
    const note = value => { const time = U.toMs(value); if (time > maximum) maximum = time; };
    for (const entry of desired.entries) {
      const previous = remoteById.get(entry.id);
      if ((previous && U.toMs(previous.updatedAt) >= U.toMs(entry.updatedAt) && JSON.stringify(previous) !== JSON.stringify(entry)) ||
          U.toMs(remote.tombstones[entry.id]) >= U.toMs(entry.updatedAt)) {
        needsStamp = true; note(entry.updatedAt); if (previous) note(previous.updatedAt); note(remote.tombstones[entry.id]);
      }
    }
    for (const entry of remote.entries) {
      if (!desiredIds.has(entry.id) && U.toMs(tombstones[entry.id]) < U.toMs(entry.updatedAt)) {
        needsStamp = true; note(entry.updatedAt); note(tombstones[entry.id]);
      }
    }
    if (needsStamp && maximum >= 8640000000000000) throw new Error('记录时间超出范围，已停止替换恢复');
    const stamp = new Date(needsStamp ? maximum + 1 : Date.now()).toISOString();
    const entries = desired.entries.map(entry => {
      const previous = remoteById.get(entry.id);
      const mustAdvance = (previous && U.toMs(previous.updatedAt) >= U.toMs(entry.updatedAt) && JSON.stringify(previous) !== JSON.stringify(entry)) ||
        U.toMs(remote.tombstones[entry.id]) >= U.toMs(entry.updatedAt);
      delete tombstones[entry.id];
      return mustAdvance ? Object.assign({}, entry, { updatedAt: stamp }) : entry;
    });
    for (const entry of remote.entries) {
      if (!desiredIds.has(entry.id) && U.toMs(tombstones[entry.id]) < U.toMs(entry.updatedAt)) tombstones[entry.id] = stamp;
    }
    return normalize({ version: VERSION, updatedAt: needsStamp ? stamp : desired.updatedAt, entries, tombstones });
  }

  /** 供 UI 使用：按站点聚合统计 */
  function stats(vault) {
    const base = normalize(vault);
    const hosts = new Set(base.entries.map((e) => e.host));
    return { entries: base.entries.length, hosts: hosts.size };
  }

  return {
    VERSION,
    TOMBSTONE_MAX_AGE,
    empty,
    normalize,
    parse,
    parseStrict,
    serialize,
    upsert,
    upsertMany,
    lookup,
    findExact,
    put,
    remove,
    markUsed,
    find,
    merge,
    replacementForSync,
    stats,
    sanitizeEntry,
  };
});
