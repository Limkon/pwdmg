/* Independent, password-encrypted backup settings and recovery. */
(function () {
  'use strict';
  const { api, sendMessage } = window.PwdmgApi;
  const C = window.PwdmgCrypto, P = window.PwdmgBackupProviders, V = window.PwdmgVault;
  const $ = id => document.getElementById(id);
  let sources = null, editing = -1, configKdf = null, configKey = '', configRevision = null, openEpoch = 0, autoRequest = 0, editorEpoch = 0, editingSource = null, editingRevision = null;
  const status = text => { $('backup-status').textContent = text; };
  function requestOldPassword(message) {
    return new Promise(resolve => {
      const dialog = document.createElement('dialog');
      dialog.setAttribute('aria-label', message);
      const form = document.createElement('form'); form.method = 'dialog';
      const label = document.createElement('label');
      const title = document.createElement('span'); title.textContent = message;
      const input = document.createElement('input'); input.type = 'password'; input.autocomplete = 'off';
      label.append(title, input);
      const actions = document.createElement('div'); actions.className = 'row';
      const cancel = document.createElement('button'); cancel.type = 'button'; cancel.className = 'btn ghost'; cancel.textContent = '取消';
      const ok = document.createElement('button'); ok.type = 'submit'; ok.className = 'btn primary'; ok.textContent = '确定';
      actions.append(cancel, ok); form.append(label, actions); dialog.append(form); document.body.append(dialog);
      let answer = null;
      form.addEventListener('submit', event => { event.preventDefault(); answer = input.value; dialog.close(); });
      cancel.addEventListener('click', () => dialog.close());
      dialog.addEventListener('close', () => { input.value = ''; dialog.remove(); resolve(answer); }, { once: true });
      dialog.showModal(); input.focus();
    });
  }

  async function run(fn) { try { await fn(); } catch (err) { status('操作失败：' + (err.message || err)); } }
  function requireUnlocked() {
    if (!sources || !configKey) throw new Error('请先解锁主密码并打开存储源设置');
  }
  async function saveSources() {
    requireUnlocked();
    const epoch = openEpoch;
    const result = await sendMessage({ type: 'backup:saveSources', sources, key: configKey, kdf: configKdf, revision: configRevision });
    if (epoch !== openEpoch) throw new Error('存储源已关闭，请重新解锁');
    if (!result || !result.ok) {
      const error = (result && result.error) || '保存失败';
      // Discard failed local edits instead of accidentally replaying them on a
      // later action. If refresh also fails, close the sensitive editor.
      try { await reloadSources(); } catch (_) { if (epoch === openEpoch) closeSources(); }
      throw new Error(error);
    }
    sources = result.sources; configRevision = result.revision || null;
    render();
    window.dispatchEvent(new Event('pwdmg-sync-settings-changed'));
  }
  async function reloadSources() {
    const epoch = openEpoch;
    const result = await sendMessage({ type: 'backup:session' });
    if (epoch !== openEpoch) throw new Error('存储源已关闭，请重新解锁');
    if (!result || !result.ok) throw new Error((result && result.error) || '无法解锁存储源');
    configKey = result.key; configKdf = result.kdf; configRevision = result.revision || null; sources = result.sources;
    render();
  }
  function render() {
    window.dispatchEvent(new CustomEvent('pwdmg-backup-sources-updated', {
      detail: sources ? sources.map(source => ({ id: source.id, name: source.name })) : null,
    }));
    const list = $('backup-sources'), select = $('backup-source');
    const selected = select.value;
    list.replaceChildren(); select.replaceChildren(new Option('请选择存储源', ''));
    if (!sources || !sources.length) {
      const row = document.createElement('tr'), cell = document.createElement('td');
      cell.colSpan = 4; cell.className = 'storage-empty';
      cell.textContent = sources ? '尚未添加存储源' : '解锁后查看存储源';
      row.append(cell); list.append(row); return;
    }
    sources.forEach((source, i) => {
      const row = document.createElement('tr');
      const types = { webdav: 'WebDAV', s3: 'S3', r2: 'Cloudflare R2', telegram: 'Telegram' };
      for (const text of [source.name, types[source.type || 'webdav'] || '', source.enabled ? '已启用' : '已停用']) {
        const cell = document.createElement('td'); cell.textContent = text; row.append(cell);
      }
      const actionsCell = document.createElement('td'), actions = document.createElement('div');
      actions.className = 'storage-row-actions'; actionsCell.append(actions); row.append(actionsCell);
      if (source.sharedSync && source.type !== 'telegram') {
        const button = document.createElement('button'); button.type = 'button'; button.className = 'btn ghost'; button.textContent = '设为同步源';
        button.onclick = () => run(async () => {
          requireUnlocked();
          if (!confirm('将此存储源设为同步源？同步凭据会保存在本机扩展设置中（不受主密码保护），已有同步源将被替换。同步会合并远端和本地数据。')) return;
          P.validate(source);
          if (source.type === 'webdav') {
            const syncUrl = window.PwdmgWebdav.normalizeUrl(source.url);
            for (const other of sources) {
              if (other.id === source.id || (other.type && other.type !== 'webdav')) continue;
              const otherUrl = other.sharedSync ? P.backupUrl(other.url) : other.url;
              if (window.PwdmgWebdav.normalizeUrl(otherUrl) === syncUrl) throw new Error('同步文件与已有备份地址相同，为保护旧备份已阻止操作');
            }
          }
          const result = await sendMessage({ type: 'sync:activateSource', source, key: configKey });
          if (!result || !result.ok) throw new Error((result && result.error) || '设置同步源失败');
          window.dispatchEvent(new Event('pwdmg-sync-settings-changed'));
          status('已设置同步源：' + source.name + '；备份与同步文件分开保存。');
        });
        actions.append(button);
      }
      for (const [title, action] of [
        ['编辑', () => run(async () => edit(i))],
        ['测试', () => run(async () => { requireUnlocked(); await P.transfer(source, 'test'); status(source.name + '：连接成功'); })],
        [source.enabled ? '停用备份' : '启用备份', () => run(async () => { requireUnlocked(); source.enabled = !source.enabled; await saveSources(); })],
        ['删除', () => run(async () => { requireUnlocked(); if (confirm('删除此存储源设置？如果正在用于同步，也会停止使用并删除本机同步凭据；不会删除远端文件。')) { sources.splice(i, 1); await saveSources(); } })]
      ]) {
        const button = document.createElement('button'); button.type = 'button'; button.className = 'btn ghost'; button.textContent = title; button.onclick = action; actions.append(button);
      }
      list.append(row); select.add(new Option(source.name, String(i)));
    });
    select.value = selected;
  }
  const fields = { name: 'name', url: 'url', user: 'username', secret: 'secret', endpoint: 'endpoint', account: 'accountId', bucket: 'bucket', region: 'region', prefix: 'prefix', access: 'accessKeyId', 'access-secret': 'secretAccessKey', bot: 'botToken', chat: 'chatId' };
  function updateType() {
    const type = $('backup-type').value;
    $('backup-shared-row').hidden = type === 'telegram';
    document.querySelectorAll('[data-backup-type]').forEach(node => { node.hidden = !node.dataset.backupType.split(' ').includes(type); });
  }
  function clearSecrets() {
    ['secret', 'access-secret', 'bot'].forEach(id => { $('backup-' + id).value = ''; });
  }
  function edit(i) {
    requireUnlocked(); editing = i; editorEpoch++;
    const source = sources[i] || {};
    editingSource = i >= 0 ? { ...source } : null;
    editingRevision = configRevision;
    $('backup-type').value = source.type || 'webdav';
    $('backup-type').disabled = i >= 0;
    $('backup-shared').checked = i < 0 ? true : !!source.sharedSync;
    $('backup-shared').disabled = i >= 0;
    for (const [field, key] of Object.entries(fields)) $('backup-' + field).value = source[key] || '';
    $('backup-file-id').value = (source.remoteRef && source.remoteRef.fileId) || '';
    updateType(); $('backup-editor').hidden = false;
  }
  async function backupText() {
    requireUnlocked();
    const result = await sendMessage({ type: 'vault:export' });
    if (!result || !result.ok) throw new Error((result && result.error) || '无法读取密码库，请先解锁');
    const sealed = await sendMessage({ type: 'backup:encode', text: result.text });
    if (!sealed || !sealed.ok) throw new Error((sealed && sealed.error) || '加密备份失败');
    return sealed.text;
  }
  async function inspectBackup(text) {
    if (new TextEncoder().encode(text).length > 10 * 1024 * 1024) throw new Error('备份文件过大');
    const result = await sendMessage({ type: 'backup:decode', text });
    if (!result || !result.ok) throw new Error((result && result.error) || '无法解密备份');
    const plain = result.text;
    if (!plain.trim()) throw new Error('备份内容为空');
    const vault = V.parse(plain), data = JSON.parse(plain), meta = data._pwdmgBackup;
    const sequence = meta ? meta.sequence : 0;
    if (!Number.isSafeInteger(sequence) || sequence < 0) throw new Error('无效备份序号');
    return { vault, sequence };
  }
  async function decode(text) { return (await inspectBackup(text)).vault; }
  async function readBackup(source) {
    return (!source.type || source.type === 'webdav')
      ? P.readRotated(source, inspectBackup) : P.transfer(source, 'restore');
  }
  async function restore(text, fallback) {
    const vault = await decode(text);
    const warning = fallback ? '部分历史备份无法验证，可能因损坏或密码不同而被跳过；所选版本不一定是最新版本。\n\n' : '';
    if (!confirm(warning + '将用备份替换当前密码库，并覆盖同步源密码库（如已配置）。当前内容会先保存本地快照。继续？')) return;
    const result = await sendMessage({ type: 'vault:restoreBackup', text: V.serialize(vault) });
    if (!result || !result.ok) throw new Error((result && result.error) || '恢复失败');
    window.dispatchEvent(new Event('pwdmg-backup-restored'));
    status('已恢复 ' + result.entries + ' 个账号' + (result.sync && result.sync.ok ? '，已同步同步源' : '；同步源 未同步，请检查连接'));
  }
  async function openSources(allowPasswordPrompt) {
    const epoch = ++openEpoch;
    let result = await sendMessage({ type: 'backup:session' });
    if (result && result.code === 'backup-migration') {
      if (!allowPasswordPrompt) throw new Error('检测到旧存储源设置，请点击「使用已解锁的主密码打开存储源」并按提示输入原密码。');
      const legacyPassword = await requestOldPassword('请输入原存储源设置使用的密码');
      if (epoch !== openEpoch) return;
      if (!legacyPassword) throw new Error('已取消打开旧存储源设置，原有数据未更改');
      result = await sendMessage({ type: 'backup:unify', legacyPassword });
    }
    if (epoch !== openEpoch) return;
    if (!result || !result.ok) throw new Error((result && result.error) || '请先启用并解锁主密码');
    configKdf = result.kdf; configKey = result.key; configRevision = result.revision || null;
    sources = result.sources.map(item => ({ ...item, id: item.id || crypto.randomUUID(), type: item.type || 'webdav' }));
    const autoVersion = autoRequest;
    const data = await api.storage.local.get(['backupAutoKey', 'backupLastStatus']);
    if (epoch !== openEpoch) return;
    if (autoVersion === autoRequest) $('backup-auto').checked = !!data.backupAutoKey;
    render(); status('存储源设置已通过主密码解锁' + (data.backupLastStatus ? '；上次备份：' + data.backupLastStatus.at + ' ' + data.backupLastStatus.text : ''));
  }
  $('backup-unlock').onclick = () => run(() => openSources(true));
  function closeSources() { openEpoch++; editorEpoch++; editingSource = null; sources = null; configKey = ''; configKdf = null; configRevision = null; clearSecrets(); $('backup-editor').hidden = true; render(); }
  $('backup-lock').onclick = () => { closeSources(); status('存储源设置已关闭；自动备份开关不受影响'); };
  window.addEventListener('pwdmg-master-state-changed', event => {
    if (!event.detail.encrypted || event.detail.locked) { closeSources(); return; }
    if (!sources) run(() => openSources(false));
  });
  $('backup-add').onclick = () => run(async () => edit(-1));
  $('backup-type').onchange = updateType;
  $('backup-cancel').onclick = () => { editorEpoch++; editingSource = null; clearSecrets(); $('backup-editor').hidden = true; };
  $('backup-save-source').onclick = () => run(async () => {
    requireUnlocked();
    const epoch = openEpoch, editVersion = editorEpoch, startingRevision = editingRevision;
    const previous = editingSource || {};
    const source = { id: previous.id || crypto.randomUUID(), backupGeneration: previous.backupGeneration || 'master', type: $('backup-type').value, enabled: editingSource ? previous.enabled : true, sharedSync: $('backup-type').value !== 'telegram' && $('backup-shared').checked };
    for (const [field, key] of Object.entries(fields)) source[key] = $('backup-' + field).value.trim();
    if (source.type === 'r2' && !source.region) source.region = 'auto';
    const fileId = $('backup-file-id').value.trim();
    const oldFileId = previous.remoteRef && previous.remoteRef.fileId || '';
    source.resetRef = fileId !== oldFileId || source.botToken !== previous.botToken || source.chatId !== previous.chatId;
    if (fileId) source.remoteRef = source.resetRef ? { fileId } : previous.remoteRef;
    P.validate(source);
    if (source.sharedSync && source.type === 'webdav') {
      const nextBackup = window.PwdmgWebdav.normalizeUrl(P.backupUrl(source.url));
      for (const other of sources) {
        if (other.id === source.id || (other.type && other.type !== 'webdav')) continue;
        const otherUrl = other.sharedSync ? P.backupUrl(other.url) : other.url;
        if (window.PwdmgWebdav.normalizeUrl(otherUrl) === nextBackup) throw new Error('新备份地址与已有备份地址相同，请选择其他同步文件地址');
        if (window.PwdmgWebdav.normalizeUrl(otherUrl) === window.PwdmgWebdav.normalizeUrl(source.url)) throw new Error('同步地址与已有备份地址相同，请选择其他文件地址');
      }
    }
    // Must be requested directly from the click gesture, before any asynchronous work.
    const permission = await api.permissions.request({ origins: [P.endpoint(source).origin + '/*'] });
    if (!permission) throw new Error('未授予存储源访问权限');
    if (source.type === 'webdav') {
      const settings = await window.PwdmgStore.getSettings();
      if (settings.webdavUrl) {
        let mainUrl = ''; try { mainUrl = window.PwdmgWebdav.normalizeUrl(settings.webdavUrl); } catch (_) { /* invalid main URL */ }
        if (mainUrl === window.PwdmgWebdav.normalizeUrl(source.sharedSync ? P.backupUrl(source.url) : source.url)) throw new Error('备份地址不能与主密码库地址相同');
      }
    }
    if (epoch !== openEpoch || editVersion !== editorEpoch || !sources) throw new Error('编辑已关闭或切换，请重新操作');
    if (startingRevision !== configRevision) throw new Error('存储源已变化，请重新打开编辑');
    if (editingSource) {
      const index = sources.findIndex(item => item.id === editingSource.id);
      if (index < 0) throw new Error('存储源已被删除，请重新打开设置');
      sources[index] = source;
    } else sources.push(source);
    await saveSources();
    if (editVersion !== editorEpoch || epoch !== openEpoch) return;
    editingSource = null; editorEpoch++; clearSecrets(); $('backup-editor').hidden = true; status('存储源已加密保存' + (source.sharedSync ? '；点击「设为同步源」启用同步。' : ''));
  });
  $('backup-auto').onchange = () => run(async () => {
    const enabled = $('backup-auto').checked, request = ++autoRequest;
    if (enabled) {
      try { requireUnlocked(); }
      catch (err) { $('backup-auto').checked = false; throw err; }
      if (!confirm('启用后会在本机保存可解密备份和存储源凭据的派生密钥。继续？')) { $('backup-auto').checked = false; return; }
    }
    const result = await sendMessage({ type: 'backup:setAuto', enabled, key: enabled ? configKey : '' });
    // A later toggle owns the visible state; responses may arrive out of order.
    if (request !== autoRequest) return;
    if (!result || !result.ok) {
      const current = await api.storage.local.get('backupAutoKey');
      if (request === autoRequest) $('backup-auto').checked = !!current.backupAutoKey;
      throw new Error((result && result.error) || '无法更改自动备份');
    }
    status(enabled ? '自动备份已开启；账号变化后会自动上传' : '自动备份已关闭，本机派生密钥已清除');
  });
  $('backup-upload').onclick = () => run(async () => {
    requireUnlocked(); const result = await sendMessage({ type: 'backup:run', key: configKey });
    if (!result || !result.ok) throw new Error((result && (result.report || result.error)) || '备份失败：后台没有返回具体原因');
    await reloadSources(); status(result.report);
  });
  $('backup-restore').onclick = () => run(async () => {
    requireUnlocked();
    const index = $('backup-source').value, selected = index === '' ? null : sources[Number(index)];
    if (!selected || !selected.id) throw new Error('请选择存储源');
    const id = selected.id;
    await reloadSources();
    const source = sources.find(item => item.id === id);
    if (!source) throw new Error('所选存储源已被删除，请重新选择');
    const result = await readBackup(source);
    await restore(result.text, result.fallback);
  });
  $('backup-merge').onclick = () => run(async () => {
    requireUnlocked(); await reloadSources();
    const scanSources = sources; if (!scanSources.length) throw new Error('没有存储源');
    const current = await sendMessage({ type: 'vault:export' });
    if (!current || !current.ok) throw new Error((current && current.error) || '请先解锁密码库');
    let merged = V.parse(current.text), remoteMerged = V.empty(), successes = 0;
    const reports = [];
    for (const source of scanSources) {
      try { const selected = await readBackup(source); const remote = await decode(selected.text); merged = V.merge(merged, remote); remoteMerged = V.merge(remoteMerged, remote); successes++; reports.push(source.name + '：' + remote.entries.length + ' 个账号' + (selected.fallback ? '（部分历史备份无法验证，可能不是最新）' : '')); }
      catch (err) { reports.push(source.name + '：失败（' + err.message + '）'); }
    }
    if (!successes) throw new Error('所有来源均无法读取：' + reports.join('；'));
    const summary = reports.join('\n') + '\n\n合并后共 ' + merged.entries.length + ' 个账号。按更新时间及删除标记合并；将合并到当前密码库并同步同步源，失败的来源未纳入。继续？';
    if (!confirm(summary)) { status('已取消智能合并；' + reports.join('；')); return; }
    const result = await sendMessage({ type: 'vault:import', text: V.serialize(remoteMerged) });
    if (!result || !result.ok) throw new Error((result && result.error) || '合并失败');
    window.dispatchEvent(new Event('pwdmg-backup-restored'));
    status('已合并来源数据；' + reports.join('；') + (result.sync && result.sync.ok ? '；同步源 已同步' : '；同步源 未同步'));
  });
  $('backup-download').onclick = () => run(async () => { const text = await backupText(); const url = URL.createObjectURL(new Blob([text], { type: 'application/json' })); const a = document.createElement('a'); a.href = url; a.download = 'pwdmg-backup-' + new Date().toISOString().slice(0, 10) + '.json'; a.click(); setTimeout(() => URL.revokeObjectURL(url), 5000); status('加密备份已下载'); });
  $('backup-file').onchange = e => run(async () => { const file = e.target.files[0]; e.target.value = ''; if (!file) return; if (file.size > 10 * 1024 * 1024) throw new Error('备份文件过大'); const bytes = await file.arrayBuffer(); if (bytes.byteLength > 10 * 1024 * 1024) throw new Error('备份文件过大'); let text; try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch (_) { throw new Error('备份文件不是有效 UTF-8'); } await restore(text); });
  api.storage.local.get('backupAutoKey').then(data => { if (autoRequest === 0) $('backup-auto').checked = !!data.backupAutoKey; }).catch(() => undefined);
})();
