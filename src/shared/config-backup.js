/*!
 * pwdmg · 连接配置备份格式
 *
 * 此格式只保存连接与同步配置，不接收或序列化密码库条目。
 */
(function (root, factory) {
  'use strict';
  const mod = factory();
  if (typeof module === 'object' && module && module.exports) module.exports = mod;
  if (root) root.PwdmgConfigBackup = mod;
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  'use strict';

  const FORMAT = 'pwdmg-config';
  const ENCRYPTED_FORMAT = 'pwdmg-config-backup';
  const VERSION = 1;
  const MAX_SOURCES = 500;
  const SOURCE_FIELDS = [
    'id', 'name', 'type', 'enabled', 'sharedSync',
    'url', 'username', 'secret', 'endpoint', 'accountId', 'bucket', 'region', 'prefix',
    'accessKeyId', 'secretAccessKey', 'botToken', 'chatId',
    'syncMember', 'syncConsent', 'remoteRef',
  ];
  const SYNC_SOURCE_FIELDS = [
    'name', 'type', 'sharedSync', 'syncConsent', 'endpoint', 'accountId',
    'bucket', 'region', 'prefix', 'accessKeyId', 'secretAccessKey',
  ];
  const SYNC_SETTINGS_FIELDS = [
    'syncSourceId', 'syncSourceName', 'syncGroupEnabled', 'syncSource',
    'webdavUrl', 'webdavRotationConsent', 'authType', 'username', 'password',
    'token', 'createDirs', 'noIfMatch',
  ];
  const TYPES = new Set(['webdav', 's3', 'r2', 'telegram']);
  const own = (value, key) => Object.prototype.hasOwnProperty.call(value, key);
  const text = (value, fallback) => typeof value === 'string' ? value : fallback || '';
  const bool = (value, fallback) => value === undefined ? !!fallback : !!value;

  function object(value, label) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(label + '格式无效');
    return value;
  }

  function cleanRemoteRef(value) {
    if (value == null) return undefined;
    object(value, 'Telegram 文件引用');
    const ref = {};
    for (const key of ['fileId', 'messageId', 'chatId']) {
      if (value[key] != null && String(value[key])) ref[key] = String(value[key]);
    }
    if (!ref.fileId) throw new Error('Telegram 文件引用缺少文件 ID');
    if (value.purpose !== 'pwdmg-config-backup') throw new Error('Telegram 文件引用不是连接配置备份');
    ref.purpose = 'pwdmg-config-backup';
    return ref;
  }

  function cleanSource(value) {
    const source = object(value, '存储来源');
    const type = text(source.type, 'webdav');
    if (!TYPES.has(type)) throw new Error('存储来源类型无效');
    const id = text(source.id);
    const name = text(source.name).trim();
    if (!id || id.length > 200 || !name || name.length > 100) throw new Error('存储来源名称或标识无效');

    const out = { id, name, type, enabled: bool(source.enabled, true) };
    if (type !== 'telegram') out.sharedSync = bool(source.sharedSync, false);
    for (const key of SOURCE_FIELDS) {
      if (['id', 'name', 'type', 'enabled', 'sharedSync', 'remoteRef'].includes(key)) continue;
      if (own(source, key)) out[key] = typeof source[key] === 'string' ? source[key] : (typeof source[key] === 'boolean' ? source[key] : String(source[key] == null ? '' : source[key]));
    }
    if (own(source, 'syncMember')) out.syncMember = !!source.syncMember;
    if (own(source, 'syncConsent')) out.syncConsent = !!source.syncConsent;
    if (source.remoteRef != null) out.remoteRef = cleanRemoteRef(source.remoteRef);
    return out;
  }

  function cleanSyncSource(value) {
    if (value == null) return null;
    object(value, '主同步连接');
    if (!['s3', 'r2'].includes(value.type) || value.sharedSync !== true) throw new Error('主同步连接格式无效');
    const out = { type: value.type, sharedSync: true };
    for (const key of SYNC_SOURCE_FIELDS) {
      if (key === 'type' || key === 'sharedSync') continue;
      if (key === 'syncConsent') out.syncConsent = !!value.syncConsent;
      else out[key] = text(value[key]);
    }
    return out;
  }

  function cleanSync(value) {
    const sync = object(value, '同步连接设置');
    const authType = text(sync.authType, 'basic');
    if (!['basic', 'bearer', 'none'].includes(authType)) throw new Error('同步认证方式无效');
    return {
      syncSourceId: text(sync.syncSourceId),
      syncSourceName: text(sync.syncSourceName),
      syncGroupEnabled: !!sync.syncGroupEnabled,
      syncSource: cleanSyncSource(sync.syncSource),
      webdavUrl: text(sync.webdavUrl),
      webdavRotationConsent: text(sync.webdavRotationConsent),
      authType,
      username: text(sync.username),
      password: text(sync.password),
      token: text(sync.token),
      createDirs: sync.createDirs !== false,
      noIfMatch: !!sync.noIfMatch,
    };
  }

  function create(input) {
    const data = object(input || {}, '连接配置备份');
    const sources = Array.isArray(data.sources) ? data.sources : [];
    if (sources.length > MAX_SOURCES) throw new Error('存储来源过多');
    const cleanSources = sources.map(cleanSource);
    const ids = new Set();
    for (const source of cleanSources) {
      if (ids.has(source.id)) throw new Error('存储来源标识重复');
      ids.add(source.id);
    }
    const now = text(data.createdAt, new Date().toISOString());
    if (!Number.isFinite(Date.parse(now))) throw new Error('连接配置备份时间无效');
    const sequence = data.sequence === undefined ? 0 : Number(data.sequence);
    if (!Number.isSafeInteger(sequence) || sequence < 0) throw new Error('连接配置备份序号无效');

    const rawSettings = object(data.sync || {}, '同步连接设置');
    const sync = {};
    for (const key of SYNC_SETTINGS_FIELDS) {
      if (key === 'syncSource') sync.syncSource = cleanSyncSource(rawSettings.syncSource);
      else if (key === 'syncGroupEnabled' || key === 'createDirs' || key === 'noIfMatch') sync[key] = !!rawSettings[key];
      else sync[key] = text(rawSettings[key], key === 'authType' ? 'basic' : '');
    }
    const normalizedSync = cleanSync(sync);
    return {
      format: FORMAT,
      version: VERSION,
      sequence,
      createdAt: now,
      connections: { sources: cleanSources, sync: normalizedSync },
      automation: { automaticBackupEnabled: !!data.automaticBackupEnabled },
    };
  }

  function parseStrict(value) {
    let parsed;
    try { parsed = typeof value === 'string' ? JSON.parse(value) : value; }
    catch (_) { throw new Error('连接配置备份不是有效 JSON'); }
    const data = object(parsed, '连接配置备份');
    const expected = ['format', 'version', 'sequence', 'createdAt', 'connections', 'automation'];
    if (Object.keys(data).length !== expected.length || expected.some(key => !own(data, key))) throw new Error('连接配置备份结构无效');
    if (data.format !== FORMAT || data.version !== VERSION) throw new Error('不是受支持的连接配置备份文件');
    const connections = object(data.connections, '连接信息');
    if (Object.keys(connections).length !== 2 || !own(connections, 'sources') || !own(connections, 'sync')) throw new Error('连接信息结构无效');
    const automation = object(data.automation, '自动备份设置');
    if (Object.keys(automation).length !== 1 || typeof automation.automaticBackupEnabled !== 'boolean') throw new Error('自动备份设置无效');
    const normalized = create({
      sources: connections.sources,
      sync: connections.sync,
      automaticBackupEnabled: automation.automaticBackupEnabled,
      sequence: data.sequence,
      createdAt: data.createdAt,
    });
    if (typeof data.createdAt !== 'string' || !Number.isFinite(Date.parse(data.createdAt))) throw new Error('连接配置备份时间无效');
    return normalized;
  }

  function syncSettings(settings) {
    const current = object(settings || {}, '同步设置');
    const out = {};
    for (const key of SYNC_SETTINGS_FIELDS) {
      if (key === 'syncSource') out.syncSource = current.syncSource || null;
      else out[key] = current[key];
    }
    return cleanSync(out);
  }

  function withSequence(config, sequence) {
    const parsed = parseStrict(config);
    return create({
      sources: parsed.connections.sources,
      sync: parsed.connections.sync,
      automaticBackupEnabled: parsed.automation.automaticBackupEnabled,
      sequence,
      createdAt: new Date().toISOString(),
    });
  }

  return { FORMAT, ENCRYPTED_FORMAT, VERSION, MAX_SOURCES, SOURCE_FIELDS, SYNC_SETTINGS_FIELDS, create, parseStrict, syncSettings, withSequence };
});
