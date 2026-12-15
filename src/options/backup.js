/* Independent, password-encrypted backup settings and recovery. */
(function () {
  'use strict';
  const { api, sendMessage } = window.PwdmgApi;
  const C = window.PwdmgCrypto, P = window.PwdmgBackupProviders, V = window.PwdmgVault;
  const $ = id => document.getElementById(id);
  let sources = null, editing = -1, configKdf = null, configKey = '', configRevision = null, openEpoch = 0, autoRequest = 0, editorEpoch = 0, editingSource = null, editingRevision = null;
  let masterStateEpoch = 0, lastMasterState = null;
  function assertMasterState(epoch) {
    if (epoch !== masterStateEpoch) {
      const error = new Error('主密码状态已变化，已停止当前恢复操作');
      error.code = 'backup-master-state-changed';
      throw error;
    }
  }
  const status = text => { $('backup-status').textContent = text; };
  const passwordDialogs = new Set();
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
      dialog.addEventListener('close', () => { passwordDialogs.delete(dialog); input.value = ''; dialog.remove(); resolve(answer); }, { once: true });
      passwordDialogs.add(dialog);
      dialog.showModal(); input.focus();
    });
  }

  const activeActions = new Set();
  async function run(fn, key, onError) {
    // Deduplicate repeated clicks on the same action without blocking unrelated
    // follow-up actions (for example, activating a source and then joining it).
    const actionKey = key || Symbol('backup-action');
    if (activeActions.has(actionKey)) return;
    activeActions.add(actionKey);
    try { await fn(); }
    catch (err) {
      if (onError) onError(err);
      else status('操作失败：' + (err && err.message ? err.message : err));
    }
    finally { activeActions.delete(actionKey); }
  }
  function requireUnlocked() {
    if (!sources || !configKey) throw new Error('请先解锁主密码并打开存储源设置');
  }
  function assertOpen(epoch) {
    if (epoch !== openEpoch || !sources || !configKey) {
      const error = new Error('存储源设置已关闭或密码库已锁定，已停止当前操作');
      error.code = 'backup-session-closed';
      throw error;
    }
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
      detail: sources ? sources.map(source => ({ id: source.id, name: source.name, syncMember: !!source.syncMember })) : null,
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
      if (['s3', 'r2'].includes(source.type) && !source.backupHistoryConsent) {
        const history = document.createElement('button'); history.type = 'button'; history.className = 'btn ghost'; history.textContent = '确认备份历史';
        history.onclick = () => run(async () => {
          requireUnlocked();
          if (!confirm('启用对象备份历史后，已有单对象备份保留但不再更新。请确认所有使用旧版扩展备份的设备已升级或停止备份。继续？')) return;
          const epoch = openEpoch;
          const result = await sendMessage({ type: 'backup:approveObjectHistory', id: source.id, consent: true, key: configKey, revision: configRevision });
          if (epoch !== openEpoch) return;
          if (!result || !result.ok) { await reloadSources(); throw new Error((result && result.error) || '无法确认备份历史'); }
          sources = result.sources; configRevision = result.revision; render();
          status('已确认对象备份历史，旧对象保留。');
        }, 'backup-history-approve-' + source.id);
        actions.append(history);
      }
      if (source.sharedSync && source.type !== 'telegram') {
        const button = document.createElement('button'); button.type = 'button'; button.className = 'btn ghost'; button.textContent = '设为同步源';
        button.onclick = () => run(async () => {
          requireUnlocked();
          if (!confirm('将此存储源设为同步源？主同步源的凭据会保存在本机扩展设置中（不受主密码保护）。如果已启用同步组，其他成员仍会参与同步。同步会合并远端和本地数据。WebDAV、S3/R2 会改用新的多槽同步历史；旧同步文件或对象会保留但不再更新。请先确认所有旧版设备已升级或停止同步。')) return;
          P.validate(source);
          if (source.type === 'webdav') {
            const syncUrl = window.PwdmgWebdav.normalizeUrl(source.url);
            for (const other of sources) {
              if (other.id === source.id || (other.type && other.type !== 'webdav')) continue;
              const otherUrl = other.sharedSync ? P.backupUrl(other.url) : other.url;
              if (window.PwdmgWebdav.normalizeUrl(otherUrl) === syncUrl) throw new Error('同步文件与已有备份地址相同，为保护旧备份已阻止操作');
            }
          }
          const result = await sendMessage({ type: 'sync:activateSource', source, key: configKey, revision: configRevision, rotationConsent: true });
          if (!result || !result.ok) throw new Error((result && result.error) || '设置同步源失败');
          if (result.sources) { sources = result.sources; configRevision = result.revision || null; render(); }
          window.dispatchEvent(new Event('pwdmg-sync-settings-changed'));
          status('已设置同步源：' + source.name + '；备份与同步文件分开保存。');
        }, 'sync-activate-' + source.id);
        actions.append(button);
        const groupButton = document.createElement('button'); groupButton.type = 'button'; groupButton.className = 'btn ghost';
        groupButton.textContent = source.syncMember ? '移出同步组' : '加入同步组';
        groupButton.onclick = () => run(async () => {
          requireUnlocked();
          const enabled = !source.syncMember;
          const message = enabled
            ? '加入同步组后会自动读取、合并并写入此来源。请确认所有使用旧版扩展的设备已升级或停止同步。无条件写入时可能发生并发丢失或中断损坏。继续？'
            : '将此来源移出同步组？不会删除远端文件或备份。';
          if (!confirm(message)) return;
          const epoch = openEpoch;
          const result = await sendMessage({ type: 'sync:setMember', id: source.id, enabled, consent: enabled, key: configKey, revision: configRevision });
          if (epoch !== openEpoch) return;
          if (!result || !result.ok) { await reloadSources(); throw new Error((result && result.error) || '无法更新同步组'); }
          sources = result.sources; configRevision = result.revision; render();
          window.dispatchEvent(new Event('pwdmg-sync-settings-changed'));
          status(enabled ? '已加入同步组；将自动合并并重试失败来源。' : '已移出同步组，远端文件保留。');
        }, 'sync-member-' + source.id);
        actions.append(groupButton);
        if (source.syncMember && ['s3', 'r2'].includes(source.type) && !source.syncConsent) {
          const historyButton = document.createElement('button'); historyButton.type = 'button'; historyButton.className = 'btn ghost'; historyButton.textContent = '启用同步历史';
          historyButton.onclick = () => run(async () => {
            requireUnlocked();
            if (!confirm('启用对象同步历史后，旧单对象不再更新。请确认所有旧版设备已升级或停止同步；无条件写入时可能丢失并发更新。继续？')) return;
            const epoch = openEpoch;
            const result = await sendMessage({ type: 'sync:setMember', id: source.id, enabled: true, consent: true, key: configKey, revision: configRevision });
            if (epoch !== openEpoch) return;
            if (!result || !result.ok) { await reloadSources(); throw new Error((result && result.error) || '无法启用同步历史'); }
            sources = result.sources; configRevision = result.revision; render();
            window.dispatchEvent(new Event('pwdmg-sync-settings-changed'));
            status('已启用同步历史，旧单对象保留。');
          }, 'sync-history-' + source.id);
          actions.append(historyButton);
        }
        if (source.syncMember) {
          const keyButton = document.createElement('button'); keyButton.type = 'button'; keyButton.className = 'btn ghost'; keyButton.textContent = '验证同步密码';
          keyButton.onclick = () => run(async () => {
            requireUnlocked();
            const epoch = openEpoch;
            const password = await requestOldPassword('请输入此来源原先的主密码，用于验证并合并已有加密数据');
            if (epoch !== openEpoch || !password) return;
            const result = await sendMessage({ type: 'sync:authorizeMember', id: source.id, password, key: configKey, revision: configRevision });
            if (epoch !== openEpoch) return;
            if (!result || !result.ok) throw new Error((result && result.error) || '无法验证来源密码');
            sources = result.sources; configRevision = result.revision; render();
            status('来源密码验证成功，将自动读取并合并；原密码不会保存。');
          }, 'sync-authorize-' + source.id);
          actions.append(keyButton);
        }
      }
      for (const [title, action] of [
        ['编辑', () => { try { edit(i); } catch (err) { status('操作失败：' + (err && err.message ? err.message : err)); } }],
        ['测试', () => run(async () => { requireUnlocked(); await P.transfer(source, 'test'); status(source.name + '：连接成功'); }, 'source-test-' + source.id)],
        [source.enabled ? '停用备份' : '启用备份', () => run(async () => { requireUnlocked(); source.enabled = !source.enabled; await saveSources(); }, 'source-toggle-' + source.id)],
        ['删除', () => run(async () => { requireUnlocked(); if (confirm('删除此存储源设置？如果正在用于同步，也会停止使用并删除本机同步凭据；不会删除远端文件。')) { sources.splice(i, 1); await saveSources(); } }, 'source-delete-' + source.id)]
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
    if (result.warning) throw new Error(result.warning + ' 已停止加密备份，请重启扩展并核对数据。');
    const sealed = await sendMessage({ type: 'backup:encode', text: result.text });
    if (!sealed || !sealed.ok || typeof sealed.text !== 'string') throw new Error((sealed && sealed.error) || '加密备份失败');
    if (new TextEncoder().encode(sealed.text).length > 10 * 1024 * 1024) throw new Error('加密备份超过 10 MB，无法用于远端备份或本地恢复；请分批缩减密码库后重试');
    return sealed.text;
  }
  async function inspectBackup(text, epoch, stateGuard) {
    const assertCurrent = () => {
      if (stateGuard) stateGuard();
      else if (epoch !== undefined) assertOpen(epoch);
    };
    assertCurrent();
    if (new TextEncoder().encode(text).length > 10 * 1024 * 1024) throw new Error('备份文件过大');
    const result = await sendMessage({ type: 'backup:decode', text });
    assertCurrent();
    if (!result || !result.ok) throw new Error((result && result.error) || '无法解密备份');
    const plain = result.text;
    if (!plain.trim()) throw new Error('备份内容为空');
    const vault = V.parse(plain), data = JSON.parse(plain), meta = data._pwdmgBackup;
    const sequence = meta ? meta.sequence : 0;
    if (!Number.isSafeInteger(sequence) || sequence < 0) throw new Error('无效备份序号');
    return { vault, sequence };
  }
  async function decode(text, epoch, stateGuard) { return (await inspectBackup(text, epoch, stateGuard)).vault; }
  async function readBackup(source, epoch) {
    assertOpen(epoch);
    const verify = text => inspectBackup(text, epoch);
    try {
      const result = (!source.type || source.type === 'webdav')
        ? await P.readRotated(source, verify) : (source.type === 's3' || source.type === 'r2')
          ? await P.readObjectRotated(source, verify) : await P.transfer(source, 'restore');
      assertOpen(epoch);
      return result;
    } catch (error) {
      assertOpen(epoch);
      throw error;
    }
  }
  async function restore(text, fallback, epoch, stateGuard) {
    const guarded = epoch !== undefined;
    const assertCurrent = () => {
      if (stateGuard) stateGuard();
      else if (guarded) assertOpen(epoch);
    };
    assertCurrent();
    const vault = await decode(text, epoch, stateGuard);
    assertCurrent();
    const warning = fallback ? '部分历史备份无法验证，可能因损坏或密码不同而被跳过；所选版本不一定是最新版本。\n\n' : '';
    if (!confirm(warning + '将用备份替换当前密码库，并覆盖同步源密码库（如已配置）。当前内容会先保存本地快照。继续？')) return;
    assertCurrent();
    const result = await sendMessage({ type: 'vault:restoreBackup', text: V.serialize(vault) });
    if (stateGuard) {
      try { stateGuard(); }
      catch (error) { if (result && result.ok) return; throw error; }
    } else if (guarded && epoch !== openEpoch) return;
    if (!result || !result.ok) throw new Error((result && result.error) || '恢复失败');
    window.dispatchEvent(new Event('pwdmg-backup-restored'));
    status('已恢复 ' + result.entries + ' 个账号' + (result.sync && result.sync.pending ? '；部分来源待恢复，将自动重试' : result.sync && result.sync.ok ? '，已同步所有来源' : '；远端尚未完成恢复，将重试并保留数据'));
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
  $('backup-unlock').onclick = () => run(() => openSources(true), 'backup-open');
  function closeSources() { openEpoch++; editorEpoch++; for (const dialog of passwordDialogs) dialog.close(); editingSource = null; sources = null; configKey = ''; configKdf = null; configRevision = null; clearSecrets(); $('backup-editor').hidden = true; render(); }
  $('backup-lock').onclick = () => { closeSources(); status('存储源设置已关闭；自动备份开关不受影响'); };
  window.addEventListener('pwdmg-master-state-changed', event => {
    const detail = event.detail || {};
    const nextState = String(!!detail.encrypted) + ':' + String(!!detail.locked);
    if (nextState !== lastMasterState) {
      lastMasterState = nextState;
      masterStateEpoch++;
    }
    if (!detail.encrypted || detail.locked) { closeSources(); return; }
    if (!sources) run(() => openSources(false), 'backup-open');
  });
  $('backup-add').onclick = () => {
    try { edit(-1); }
    catch (err) { status('操作失败：' + (err && err.message ? err.message : err)); }
  };
  $('backup-type').onchange = updateType;
  $('backup-cancel').onclick = () => { editorEpoch++; editingSource = null; clearSecrets(); $('backup-editor').hidden = true; };
  $('backup-save-source').onclick = () => run(async () => {
    requireUnlocked();
    const epoch = openEpoch, editVersion = editorEpoch, startingRevision = editingRevision;
    const previous = editingSource || {};
    if (!editingSource && ['s3', 'r2'].includes($('backup-type').value) && !confirm('此来源的备份使用新历史槽。请确认所有使用旧版扩展备份该位置的设备已升级或停止备份；旧单对象保留但不再更新。继续？')) return;
    const source = { syncMember: !!previous.syncMember, syncConsent: !!previous.syncConsent, backupHistoryConsent: !editingSource && ['s3', 'r2'].includes($('backup-type').value) ? true : !!previous.backupHistoryConsent, id: previous.id || crypto.randomUUID(), backupGeneration: previous.backupGeneration || 'master', type: $('backup-type').value, enabled: editingSource ? previous.enabled : true, sharedSync: $('backup-type').value !== 'telegram' && $('backup-shared').checked };
    for (const [field, key] of Object.entries(fields)) source[key] = $('backup-' + field).value.trim();
    if (previous.syncReadKey) source.syncReadKey = previous.syncReadKey;
    if (source.type === 'webdav' && previous.url && source.url !== previous.url) source.syncConsent = false;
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
  }, 'backup-save-source');
  $('backup-auto').onchange = () => {
    const request = ++autoRequest;
    return run(async () => {
      const enabled = $('backup-auto').checked;
      if (enabled) {
        try { requireUnlocked(); }
        catch (err) { if (request === autoRequest) $('backup-auto').checked = false; throw err; }
        if (!confirm('启用后会在本机保存可解密备份和存储源凭据的派生密钥。继续？')) {
          if (request === autoRequest) $('backup-auto').checked = false;
          return;
        }
      }
      const result = await sendMessage({ type: 'backup:setAuto', enabled, key: enabled ? configKey : '' });
      // A later toggle owns the visible state; responses may arrive out of order.
      if (request !== autoRequest) return;
      if (!result || !result.ok) {
        let current;
        try { current = await api.storage.local.get('backupAutoKey'); } catch (_) { current = null; }
        if (request === autoRequest) $('backup-auto').checked = current ? !!current.backupAutoKey : !enabled;
        throw new Error((result && result.error) || '无法更改自动备份');
      }
      status(enabled ? '自动备份已开启；账号变化后会自动上传' : '自动备份已关闭，本机派生密钥已清除');
    }, 'backup-auto-' + request, error => {
      if (request === autoRequest) status('操作失败：' + (error && error.message ? error.message : error));
    });
  };
  $('backup-upload').onclick = () => run(async () => {
    requireUnlocked(); const result = await sendMessage({ type: 'backup:run', key: configKey });
    if (!result || !result.ok) throw new Error((result && (result.report || result.error)) || '备份失败：后台没有返回具体原因');
    await reloadSources(); status(result.report);
  }, 'backup-upload');
  $('backup-restore').onclick = () => run(async () => {
    requireUnlocked();
    const epoch = openEpoch;
    const index = $('backup-source').value, selected = index === '' ? null : sources[Number(index)];
    if (!selected || !selected.id) throw new Error('请选择存储源');
    const id = selected.id;
    await reloadSources(); assertOpen(epoch);
    const source = sources.find(item => item.id === id);
    if (!source) throw new Error('所选存储源已被删除，请重新选择');
    const result = await readBackup(source, epoch);
    await restore(result.text, result.fallback, epoch);
  }, 'backup-restore');
  $('backup-merge').onclick = () => run(async () => {
    requireUnlocked();
    const epoch = openEpoch;
    await reloadSources(); assertOpen(epoch);
    const scanSources = sources; if (!scanSources.length) throw new Error('没有存储源');
    const current = await sendMessage({ type: 'vault:export' }); assertOpen(epoch);
    if (!current || !current.ok) throw new Error((current && current.error) || '请先解锁密码库');
    if (current.warning) throw new Error(current.warning + ' 已停止智能合并，请重启扩展并核对数据。');
    let merged = V.parse(current.text), remoteMerged = V.empty(), successes = 0;
    const reports = [];
    for (const source of scanSources) {
      try {
        const selected = await readBackup(source, epoch);
        const remote = await decode(selected.text, epoch);
        assertOpen(epoch);
        merged = V.merge(merged, remote); remoteMerged = V.merge(remoteMerged, remote); successes++;
        reports.push(source.name + '：' + remote.entries.length + ' 个账号' + (selected.fallback ? '（部分历史备份无法验证，可能不是最新）' : ''));
      } catch (err) {
        if (err && err.code === 'backup-session-closed') throw err;
        reports.push(source.name + '：失败（' + err.message + '）');
      }
    }
    assertOpen(epoch);
    if (!successes) throw new Error('所有来源均无法读取：' + reports.join('；'));
    const summary = reports.join('\n') + '\n\n合并后共 ' + merged.entries.length + ' 个账号。按更新时间及删除标记合并；将合并到当前密码库并同步同步源，失败的来源未纳入。继续？';
    if (!confirm(summary)) { status('已取消智能合并；' + reports.join('；')); return; }
    assertOpen(epoch);
    const result = await sendMessage({ type: 'vault:import', text: V.serialize(remoteMerged) });
    if (epoch !== openEpoch) return;
    if (!result || !result.ok) throw new Error((result && result.error) || '合并失败');
    window.dispatchEvent(new Event('pwdmg-backup-restored'));
    status('已合并来源数据；' + reports.join('；') + (result.sync && result.sync.ok ? '；同步源 已同步' : '；同步源 未同步'));
  }, 'backup-merge');
  $('backup-download').onclick = () => run(async () => { const text = await backupText(); const url = URL.createObjectURL(new Blob([text], { type: 'application/json' })); const a = document.createElement('a'); a.href = url; a.download = 'pwdmg-backup-' + new Date().toISOString().slice(0, 10) + '.json'; a.click(); setTimeout(() => URL.revokeObjectURL(url), 5000); status('加密备份已下载'); }, 'backup-download');
  $('backup-file').onchange = e => run(async () => {
    const file = e.target.files && e.target.files[0]; e.target.value = '';
    if (!file) return;
    const masterEpoch = masterStateEpoch;
    const assertCurrent = () => assertMasterState(masterEpoch);
    assertCurrent();
    if (file.size > 10 * 1024 * 1024) throw new Error('备份文件过大');
    const bytes = await file.arrayBuffer();
    assertCurrent();
    if (bytes.byteLength > 10 * 1024 * 1024) throw new Error('备份文件过大');
    let text; try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch (_) { throw new Error('备份文件不是有效 UTF-8'); }
    await restore(text, undefined, undefined, assertCurrent);
  }, 'backup-file-import');
  api.storage.local.get('backupAutoKey').then(data => { if (autoRequest === 0) $('backup-auto').checked = !!data.backupAutoKey; }).catch(() => undefined);
})();
