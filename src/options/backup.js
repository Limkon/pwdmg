/* Independent, password-encrypted backup settings and recovery. */
(function () {
  'use strict';
  const { api, sendMessage } = window.PwdmgApi;
  const C = window.PwdmgCrypto, P = window.PwdmgBackupProviders, V = window.PwdmgVault;
  const $ = id => document.getElementById(id);
  const storageKey = 'encryptedBackupSources';
  let sources = null, editing = -1, unlockedPassword = '', configKdf = null, configKey = '';
  const status = text => { $('backup-status').textContent = text; };
  const password = () => {
    const p = $('backup-password').value;
    if (p.length < 12) throw new Error('备份密码至少需要 12 位');
    return p;
  };
  async function seal(text, pass) {
    const kdf = C.createKdf();
    return C.encryptText(text, await C.deriveKey(pass, kdf), kdf);
  }
  async function unseal(value, pass) {
    const envelope = C.parseEnvelope(JSON.stringify(value));
    if (!envelope) throw new Error('不是有效的加密备份');
    return C.decryptText(envelope, await C.deriveKey(pass, envelope.kdf));
  }
  async function run(fn) { try { await fn(); } catch (err) { status('操作失败：' + (err.message || err)); } }
  function requireUnlocked() {
    if (!sources || password() !== unlockedPassword) throw new Error('请先使用备份密码解锁存储源设置');
  }
  async function saveSources() {
    requireUnlocked();
    const result = await sendMessage({ type: 'backup:saveSources', sources, key: configKey, kdf: configKdf });
    if (!result || !result.ok) throw new Error((result && result.error) || '保存失败');
    sources = result.sources;
    render();
  }
  async function reloadSources() {
    const data = await api.storage.local.get(storageKey);
    if (data[storageKey]) sources = JSON.parse(await C.decryptText(data[storageKey], await C.importKey(configKey)));
    render();
  }
  function render() {
    const list = $('backup-sources'), select = $('backup-source');
    const selected = select.value;
    list.replaceChildren(); select.replaceChildren(new Option('请选择存储源', ''));
    if (!sources) return;
    sources.forEach((source, i) => {
      const li = document.createElement('li'), label = document.createElement('span');
      const types = { webdav: 'WebDAV', s3: 'S3', r2: 'Cloudflare R2', telegram: 'Telegram' };
      label.textContent = source.name + ' · ' + (types[source.type || 'webdav'] || '') + ' · ' + (source.enabled ? '启用' : '停用') + (source.url ? ' · ' + source.url : '');
      li.append(label);
      for (const [title, action] of [
        ['编辑', () => run(async () => edit(i))],
        ['测试', () => run(async () => { requireUnlocked(); await P.transfer(source, 'test'); status(source.name + '：连接成功'); })],
        [source.enabled ? '停用' : '启用', () => run(async () => { requireUnlocked(); source.enabled = !source.enabled; await saveSources(); })],
        ['删除', () => run(async () => { requireUnlocked(); if (confirm('删除此存储源设置？不会删除远端文件。')) { sources.splice(i, 1); await saveSources(); } })]
      ]) {
        const button = document.createElement('button'); button.type = 'button'; button.className = 'btn ghost'; button.textContent = title; button.onclick = action; li.append(button);
      }
      list.append(li); select.add(new Option(source.name, String(i)));
    });
    select.value = selected;
  }
  const fields = { name: 'name', url: 'url', user: 'username', secret: 'secret', endpoint: 'endpoint', account: 'accountId', bucket: 'bucket', region: 'region', prefix: 'prefix', access: 'accessKeyId', 'access-secret': 'secretAccessKey', bot: 'botToken', chat: 'chatId' };
  function updateType() {
    const type = $('backup-type').value;
    document.querySelectorAll('[data-backup-type]').forEach(node => { node.hidden = !node.dataset.backupType.split(' ').includes(type); });
  }
  function clearSecrets() {
    ['secret', 'access-secret', 'bot'].forEach(id => { $('backup-' + id).value = ''; });
  }
  function edit(i) {
    requireUnlocked(); editing = i;
    const source = sources[i] || {};
    $('backup-type').value = source.type || 'webdav';
    for (const [field, key] of Object.entries(fields)) $('backup-' + field).value = source[key] || '';
    $('backup-file-id').value = (source.remoteRef && source.remoteRef.fileId) || '';
    updateType(); $('backup-editor').hidden = false;
  }
  async function backupText() {
    const p = password();
    const result = await sendMessage({ type: 'vault:export' });
    if (!result || !result.ok) throw new Error((result && result.error) || '无法读取密码库，请先解锁');
    return JSON.stringify(await seal(result.text, p));
  }
  async function decode(text) {
    if (new TextEncoder().encode(text).length > 10 * 1024 * 1024) throw new Error('备份文件过大');
    const plain = await unseal(JSON.parse(text), password());
    if (!plain.trim()) throw new Error('备份内容为空');
    return V.parse(plain);
  }
  async function restore(text) {
    const vault = await decode(text);
    if (!confirm('将用备份替换当前密码库，并覆盖主 WebDAV 密码库（如已配置）。当前内容会先保存本地快照。继续？')) return;
    const result = await sendMessage({ type: 'vault:restoreBackup', text: V.serialize(vault) });
    if (!result || !result.ok) throw new Error((result && result.error) || '恢复失败');
    window.dispatchEvent(new Event('pwdmg-backup-restored'));
    status('已恢复 ' + result.entries + ' 个账号' + (result.sync && result.sync.ok ? '，已同步主 WebDAV' : '；主 WebDAV 未同步，请检查连接'));
  }
  $('backup-unlock').onclick = () => run(async () => {
    const p = password(), data = await api.storage.local.get([storageKey, 'backupAutoKey', 'backupLastStatus']);
    const existing = data[storageKey];
    const decoded = existing ? JSON.parse(await unseal(existing, p)) : [];
    if (!Array.isArray(decoded)) throw new Error('存储源设置格式无效');
    configKdf = existing ? existing.kdf : C.createKdf();
    configKey = await C.exportKey(await C.deriveKey(p, configKdf));
    sources = decoded.map(item => ({ ...item, id: item.id || crypto.randomUUID(), type: item.type || 'webdav' }));
    unlockedPassword = p; $('backup-auto').checked = !!data.backupAutoKey;
    render(); status('存储源设置已解锁' + (data.backupLastStatus ? '；上次备份：' + data.backupLastStatus.at + ' ' + data.backupLastStatus.text : ''));
  });
  $('backup-lock').onclick = () => { sources = null; configKey = ''; configKdf = null; unlockedPassword = ''; $('backup-password').value = ''; clearSecrets(); $('backup-editor').hidden = true; render(); status('存储源设置已锁定；自动备份开关不受影响'); };
  $('backup-add').onclick = () => run(async () => edit(-1));
  $('backup-type').onchange = updateType;
  $('backup-cancel').onclick = () => { clearSecrets(); $('backup-editor').hidden = true; };
  $('backup-save-source').onclick = () => run(async () => {
    requireUnlocked();
    const previous = sources[editing] || {};
    const source = { id: previous.id || crypto.randomUUID(), type: $('backup-type').value, enabled: editing < 0 ? true : previous.enabled };
    for (const [field, key] of Object.entries(fields)) source[key] = $('backup-' + field).value.trim();
    if (source.type === 'r2' && !source.region) source.region = 'auto';
    const fileId = $('backup-file-id').value.trim();
    const oldFileId = previous.remoteRef && previous.remoteRef.fileId || '';
    source.resetRef = fileId !== oldFileId || source.botToken !== previous.botToken || source.chatId !== previous.chatId;
    if (fileId) source.remoteRef = source.resetRef ? { fileId } : previous.remoteRef;
    P.validate(source);
    // Must be requested directly from the click gesture, before any asynchronous work.
    const permission = await api.permissions.request({ origins: [P.endpoint(source).origin + '/*'] });
    if (!permission) throw new Error('未授予存储源访问权限');
    if (source.type === 'webdav') {
      const settings = await window.PwdmgStore.getSettings();
      if (settings.webdavUrl) {
        let mainUrl = ''; try { mainUrl = window.PwdmgWebdav.normalizeUrl(settings.webdavUrl); } catch (_) { /* invalid main URL */ }
        if (mainUrl === window.PwdmgWebdav.normalizeUrl(source.url)) throw new Error('备份地址不能与主密码库地址相同');
      }
    }
    if (editing < 0) sources.push(source); else sources[editing] = source;
    await saveSources(); clearSecrets(); $('backup-editor').hidden = true; status('存储源已加密保存');
  });
  $('backup-auto').onchange = () => run(async () => {
    if (!$('backup-auto').checked) { await api.storage.local.remove('backupAutoKey'); status('自动备份已关闭，本机派生密钥已清除'); return; }
    try {
      requireUnlocked();
      if ((await window.PwdmgStore.getSettings()).sharedMode) throw new Error('共享电脑模式下不能开启自动备份');
      if (!confirm('启用后会在本机保存可解密备份和存储源凭据的派生密钥。继续？')) { $('backup-auto').checked = false; return; }
      await saveSources(); await api.storage.local.set({ backupAutoKey: configKey });
      status('自动备份已开启；账号变化后会自动上传');
    } catch (err) { $('backup-auto').checked = false; throw err; }
  });
  $('backup-upload').onclick = () => run(async () => {
    requireUnlocked(); const result = await sendMessage({ type: 'backup:run', key: configKey });
    if (!result || !result.ok) throw new Error((result && result.error) || '备份失败');
    await reloadSources(); status(result.report);
  });
  $('backup-restore').onclick = () => run(async () => { requireUnlocked(); const index = $('backup-source').value; if (index === '' || !sources[Number(index)]) throw new Error('请选择存储源'); await reloadSources(); await restore((await P.transfer(sources[Number(index)], 'restore')).text); });
  $('backup-merge').onclick = () => run(async () => {
    requireUnlocked(); await reloadSources();
    const scanSources = sources; if (!scanSources.length) throw new Error('没有存储源');
    const current = await sendMessage({ type: 'vault:export' });
    if (!current || !current.ok) throw new Error((current && current.error) || '请先解锁密码库');
    let merged = V.parse(current.text), remoteMerged = V.empty(), successes = 0;
    const reports = [];
    for (const source of scanSources) {
      try { const remote = await decode((await P.transfer(source, 'restore')).text); merged = V.merge(merged, remote); remoteMerged = V.merge(remoteMerged, remote); successes++; reports.push(source.name + '：' + remote.entries.length + ' 个账号'); }
      catch (err) { reports.push(source.name + '：失败（' + err.message + '）'); }
    }
    if (!successes) throw new Error('所有来源均无法读取：' + reports.join('；'));
    const summary = reports.join('\n') + '\n\n合并后共 ' + merged.entries.length + ' 个账号。按更新时间及删除标记合并；将合并到当前密码库并同步主 WebDAV，失败的来源未纳入。继续？';
    if (!confirm(summary)) { status('已取消智能合并；' + reports.join('；')); return; }
    const result = await sendMessage({ type: 'vault:import', text: V.serialize(remoteMerged) });
    if (!result || !result.ok) throw new Error((result && result.error) || '合并失败');
    window.dispatchEvent(new Event('pwdmg-backup-restored'));
    status('已合并来源数据；' + reports.join('；') + (result.sync && result.sync.ok ? '；主 WebDAV 已同步' : '；主 WebDAV 未同步'));
  });
  $('backup-download').onclick = () => run(async () => { const text = await backupText(); const url = URL.createObjectURL(new Blob([text], { type: 'application/json' })); const a = document.createElement('a'); a.href = url; a.download = 'pwdmg-backup-' + new Date().toISOString().slice(0, 10) + '.json'; a.click(); setTimeout(() => URL.revokeObjectURL(url), 5000); status('加密备份已下载'); });
  $('backup-file').onchange = e => run(async () => { const file = e.target.files[0]; e.target.value = ''; if (!file) return; if (file.size > 10 * 1024 * 1024) throw new Error('备份文件过大'); await restore(await file.text()); });
  api.storage.local.get('backupAutoKey').then(data => { $('backup-auto').checked = !!data.backupAutoKey; }).catch(() => undefined);
})();
