/* Independent, password-encrypted backup settings and recovery. */
(function () {
  'use strict';
  const { api, sendMessage } = window.PwdmgApi;
  const P = window.PwdmgBackupProviders;
  const Store = window.PwdmgStore;
  const $ = id => document.getElementById(id);
  let sources = null, editing = -1, configKdf = null, configKey = '', configRevision = null, openEpoch = 0, autoRequest = 0, editorEpoch = 0, editingSource = null, editingRevision = null;
  let activeSyncSourceId = null, syncGroupEnabled = null, syncRoleRequest = 0;
  let masterStateEpoch = 0, lastMasterState = null;
  function assertMasterState(epoch) {
    if (epoch !== masterStateEpoch) {
      const error = new Error('主密码状态已变化，已停止当前恢复操作');
      error.code = 'backup-master-state-changed';
      throw error;
    }
  }
  const status = (text, state) => {
    const node = $('backup-status');
    node.textContent = text;
    if (state) node.dataset.state = state;
    else delete node.dataset.state;
  };
  function actionStatus(node, text, state) {
    node.textContent = text;
    node.hidden = !text;
    if (state) node.dataset.state = state;
    else delete node.dataset.state;
  }
  const passwordDialogs = new Set();
  function requestPassword(message) {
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
      else status('操作失败：' + (err && err.message ? err.message : err), 'error');
    }
    finally { activeActions.delete(actionKey); }
  }
  function requireUnlocked() {
    if (!sources || !configKey) throw new Error('请先解锁主密码并打开连接来源设置');
  }
  function assertOpen(epoch) {
    if (epoch !== openEpoch || !sources || !configKey) {
      const error = new Error('连接来源设置已关闭或主密码已锁定，已停止当前操作');
      error.code = 'backup-session-closed';
      throw error;
    }
  }
  async function refreshSyncRole() {
    const request = ++syncRoleRequest;
    try {
      const settings = await Store.getSettings();
      if (request !== syncRoleRequest) return;
      activeSyncSourceId = String(settings.syncSourceId || '');
      syncGroupEnabled = !!settings.syncGroupEnabled;
    } catch (_) {
      if (request !== syncRoleRequest) return;
      activeSyncSourceId = null;
      syncGroupEnabled = null;
    }
  }
  async function saveSources() {
    requireUnlocked();
    const epoch = openEpoch;
    const result = await sendMessage({ type: 'configBackup:saveSources', sources, key: configKey, kdf: configKdf, revision: configRevision });
    if (epoch !== openEpoch) throw new Error('存储源已关闭，请重新解锁');
    if (!result || !result.ok) {
      const error = (result && result.error) || '保存失败';
      // Discard failed local edits instead of accidentally replaying them on a
      // later action. If refresh also fails, close the sensitive editor.
      try { await reloadSources(); } catch (_) { if (epoch === openEpoch) closeSources(); }
      throw new Error(error);
    }
    sources = result.sources; configRevision = result.revision || null;
    await refreshSyncRole();
    render();
    window.dispatchEvent(new Event('pwdmg-sync-settings-changed'));
  }
  async function reloadSources() {
    const epoch = openEpoch;
    const result = await sendMessage({ type: 'configBackup:session' });
    if (epoch !== openEpoch) throw new Error('存储源已关闭，请重新解锁');
    if (!result || !result.ok) throw new Error((result && result.error) || '无法解锁存储源');
    configKey = result.key; configKdf = result.kdf; configRevision = result.revision || null; sources = result.sources;
    await refreshSyncRole();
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
      row.dataset.sourceId = source.id || '';
      const types = { webdav: 'WebDAV', s3: 'S3', r2: 'Cloudflare R2', telegram: 'Telegram' };
      const nameCell = document.createElement('td'); nameCell.textContent = source.name; row.append(nameCell);
      const typeCell = document.createElement('td'); typeCell.textContent = types[source.type || 'webdav'] || ''; row.append(typeCell);
      const stateCell = document.createElement('td'); stateCell.className = 'source-status';
      const backupState = document.createElement('span');
      backupState.className = 'source-status-tag ' + (source.enabled ? 'is-enabled' : 'is-disabled');
      backupState.textContent = '配置备份：' + (source.enabled ? '已启用' : '已停用');
      const syncRole = document.createElement('span');
      syncRole.className = 'source-status-tag ' + (source.sharedSync ? 'is-sync' : 'is-muted');
      const isPrimary = activeSyncSourceId !== null && source.id && source.id === activeSyncSourceId;
      syncRole.textContent = !source.sharedSync
        ? '不用于密码库同步'
        : activeSyncSourceId === null || syncGroupEnabled === null
          ? '同步状态暂不可用'
          : isPrimary
            ? '当前主同步源'
            : source.syncMember
              ? (syncGroupEnabled ? '同步组成员' : '已加入 · 同步组关闭')
              : '可设为主同步源';
      stateCell.append(backupState, syncRole); row.append(stateCell);
      const actionsCell = document.createElement('td'), actions = document.createElement('div');
      actions.className = 'storage-row-actions';
      const syncActions = document.createElement('div'); syncActions.className = 'source-sync-actions';
      const more = document.createElement('details'); more.className = 'source-more-actions';
      const moreSummary = document.createElement('summary'); moreSummary.textContent = '其他操作';
      const otherActions = document.createElement('div'); otherActions.className = 'source-other-actions';
      more.append(moreSummary, otherActions);
      actions.append(syncActions, more); actionsCell.append(actions); row.append(actionsCell);
      if (source.sharedSync && source.type !== 'telegram') {
        const button = document.createElement('button'); button.type = 'button'; button.className = 'btn ghost';
        button.textContent = isPrimary ? '当前主同步源' : '设为主同步源'; button.disabled = isPrimary;
        button.onclick = () => run(async () => {
          requireUnlocked();
          const protocolNote = ['s3', 'r2'].includes(source.type)
            ? '请确认旧版对象客户端已停止写入旧对象。'
            : 'WebDAV 会使用独立的多槽同步历史。';
          if (!confirm('设为主同步源后，密码库会在该来源与本机之间合并；主同步凭据保存在扩展本机设置中，不受主密码加密保护。若已启用同步组，其他成员仍会参与同步。' + protocolNote + '继续？')) return;
          P.validate(source);
          if (source.type === 'webdav') {
            const normalize = window.PwdmgWebdav.normalizeUrl;
            const syncPaths = P.rotationUrls({ ...source, mainSync: true });
            const syncSet = new Set([syncPaths.base, syncPaths.lock, ...syncPaths.slots].map(normalize));
            for (const other of sources) {
              if (other.id === source.id || (other.type && other.type !== 'webdav')) continue;
              const paths = P.rotationUrls(other);
              if ([paths.base, paths.lock, ...paths.slots].some(url => syncSet.has(normalize(url)))) {
                throw new Error('密码库同步文件与配置备份历史路径冲突，已阻止操作');
              }
            }
          }
          const result = await sendMessage({ type: 'sync:activateSource', source, key: configKey, revision: configRevision, rotationConsent: ['s3', 'r2'].includes(source.type) });
          if (!result || !result.ok) throw new Error((result && result.error) || '设置同步源失败');
          if (result.sources) { sources = result.sources; configRevision = result.revision || null; await refreshSyncRole(); render(); }
          window.dispatchEvent(new Event('pwdmg-sync-settings-changed'));
          status('已设置主同步源：' + source.name + '。');
        }, 'sync-activate-' + source.id);
        syncActions.append(button);
        const groupButton = document.createElement('button'); groupButton.type = 'button'; groupButton.className = 'btn ghost';
        groupButton.textContent = source.syncMember ? '移出同步组' : '加入同步组';
        groupButton.onclick = () => run(async () => {
          requireUnlocked();
          const enabled = !source.syncMember;
          const message = enabled
            ? ['s3', 'r2'].includes(source.type) && !source.syncConsent
              ? '加入同步组后会自动读取、合并并写入此来源。请确认旧版对象客户端已停止写入旧对象。继续？'
              : '加入同步组后会自动读取、合并并写入此来源。继续？'
            : '将此来源移出同步组？不会删除远端文件或备份。';
          if (!confirm(message)) return;
          const epoch = openEpoch;
          const result = await sendMessage({ type: 'sync:setMember', id: source.id, enabled, consent: enabled && ['s3', 'r2'].includes(source.type), key: configKey, revision: configRevision });
          if (epoch !== openEpoch) return;
          if (!result || !result.ok) { await reloadSources(); throw new Error((result && result.error) || '无法更新同步组'); }
          sources = result.sources; configRevision = result.revision; await refreshSyncRole(); render();
          window.dispatchEvent(new Event('pwdmg-sync-settings-changed'));
          status(enabled ? '已加入同步组；远端数据将自动合并。' : '已移出同步组，远端文件保留。');
        }, 'sync-member-' + source.id);
        syncActions.append(groupButton);
        if (source.syncMember && ['s3', 'r2'].includes(source.type) && !source.syncConsent) {
          const historyButton = document.createElement('button'); historyButton.type = 'button'; historyButton.className = 'btn ghost'; historyButton.textContent = '确认并启用同步历史';
          historyButton.onclick = () => run(async () => {
            requireUnlocked();
            if (!confirm('启用对象同步历史后将写入独立同步文件，并按时间保留最近 10 份。请确认旧版对象客户端已停止写入旧对象；若服务器不支持可靠条件创建/删除或回读校验，同步会停止且不会覆盖旧历史。继续？')) return;
            const epoch = openEpoch;
            const result = await sendMessage({ type: 'sync:setMember', id: source.id, enabled: true, consent: true, key: configKey, revision: configRevision });
            if (epoch !== openEpoch) return;
            if (!result || !result.ok) { await reloadSources(); throw new Error((result && result.error) || '无法启用同步历史'); }
            sources = result.sources; configRevision = result.revision; await refreshSyncRole(); render();
            window.dispatchEvent(new Event('pwdmg-sync-settings-changed'));
            status('同步历史已启用；旧单文件仍保留。');
          }, 'sync-history-' + source.id);
          syncActions.append(historyButton);
        }
        if (source.syncMember) {
          const keyButton = document.createElement('button'); keyButton.type = 'button'; keyButton.className = 'btn ghost'; keyButton.textContent = '验证密码库密码';
          const keyStatus = document.createElement('span');
          keyStatus.className = 'backup-action-status';
          keyStatus.setAttribute('role', 'status');
          keyStatus.setAttribute('aria-live', 'polite');
          keyStatus.hidden = true;
          const showVerificationPending = (message, code) => {
            const summary = code === 'source-not-found'
              ? '未找到此来源地址对应的密码库文件或同步历史槽；当前没有文件可供密码校验。'
              : code === 'bad-key'
                ? '输入未能通过远端密文校验；可能是远端密钥/版本不同或文件损坏，不能据此判断密码错误。'
                : code === 'source-unencrypted'
                  ? '远端文件不是加密密码库，因此无法验证来源主密码。'
                  : '目前无法验证此来源密码；这不等于密码错误。';
            const detail = String(message || '').replace(/^读取并验证[^：]*失败：/, '');
            actionStatus(keyStatus, summary + (detail ? ' 详情：' + detail : ''), 'warn');
            status('来源“' + source.name + '”密码库密码尚未验证。本次没有执行同步或改写远端数据；只有密码库同步实际失败时才会显示同步错误。', 'warn');
          };
          keyButton.onclick = () => {
            if (keyButton.disabled) return;
            keyButton.disabled = true;
            keyButton.textContent = '验证中…';
            return run(async () => {
              requireUnlocked();
              const epoch = openEpoch;
              actionStatus(keyStatus, '等待输入来源密码…', 'pending');
              status('请输入“' + source.name + '”加密密码库时使用的主密码。', 'pending');
              const password = await requestPassword('输入此来源加密密码库时使用的主密码；只保存派生密钥，不保存原密码');
              if (epoch !== openEpoch) return;
              if (password === null) {
                actionStatus(keyStatus, '已取消密码验证');
                status('已取消“' + source.name + '”的同步密码验证。');
                return;
              }
              if (!password) throw new Error('密码不能为空');
              const validationTarget = source.type === 'webdav' ? 'WebDAV 密码库同步文件' : 'S3/R2 密码库对象';
              actionStatus(keyStatus, '正在读取' + validationTarget + '并校验输入的来源主密码…', 'pending');
              status('正在读取“' + source.name + '”的' + validationTarget + '并验证主密码…', 'pending');
              const result = await sendMessage({ type: 'sync:authorizeMember', id: source.id, password, key: configKey, revision: configRevision });
              if (epoch !== openEpoch) return;
              if (!result || !result.ok) {
                showVerificationPending((result && result.error) || '无法验证来源密码', result && result.code);
                return;
              }
              sources = result.sources; configRevision = result.revision; render();
              const updatedRow = Array.from($('backup-sources').querySelectorAll('tr')).find(row => row.dataset.sourceId === source.id);
              const updatedStatus = updatedRow && updatedRow.querySelector('.backup-action-status');
              if (updatedStatus) actionStatus(updatedStatus, '来源密码验证成功，将自动读取并合并；原密码不会保存。', 'ok');
              status('来源密码验证成功，将自动读取并合并；原密码不会保存。', 'ok');
            }, 'sync-authorize-' + source.id, error => {
              showVerificationPending(error && error.message ? error.message : String(error), error && error.code);
            }).finally(() => {
              if (keyButton.isConnected) {
                keyButton.disabled = false;
                keyButton.textContent = '验证密码库密码';
              }
            });
          };
          syncActions.append(keyButton, keyStatus);
        }
      }
      for (const [title, action] of [
        ['编辑来源', () => { try { edit(i); } catch (err) { status('操作失败：' + (err && err.message ? err.message : err)); } }],
        ['检查配置备份位置', () => run(async () => {
          requireUnlocked();
          const result = await P.transfer(source, 'test');
          if (source.type === 'telegram') {
            status(source.name + '：Bot 连接成功；Telegram 接口无法检查旧备份文件是否存在。', 'warn');
          } else if (result && result.exists === true) {
            status(source.name + '：配置备份路径上有文件；未验证文件内容或密码库密码。', 'ok');
          } else if (result && result.exists === false) {
            status(source.name + '：未找到配置备份路径上的文件（HTTP 404；部分服务可能用 404 隐藏权限问题）。', 'warn');
          } else {
            status(source.name + '：连接请求成功，但目标文件状态未确认。', 'warn');
          }
        }, 'source-test-' + source.id)],
        [source.enabled ? '停用配置备份' : '启用配置备份', () => run(async () => { requireUnlocked(); source.enabled = !source.enabled; await saveSources(); }, 'source-toggle-' + source.id)],
        ['删除来源', () => run(async () => { requireUnlocked(); if (confirm('删除此存储源设置？如果正在用于同步，也会停止使用并删除本机同步凭据；不会删除远端文件。')) { sources.splice(i, 1); await saveSources(); } }, 'source-delete-' + source.id)]
      ]) {
        const button = document.createElement('button'); button.type = 'button'; button.className = 'btn ghost'; button.textContent = title; button.onclick = action; otherActions.append(button);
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
    const result = await sendMessage({ type: 'configBackup:export' });
    if (!result || !result.ok || typeof result.text !== 'string') throw new Error((result && result.error) || '无法导出连接配置');
    if (new TextEncoder().encode(result.text).length > 10 * 1024 * 1024) throw new Error('配置备份文件超过 10 MB');
    return result;
  }
  async function inspectBackup(text, epoch, stateGuard, knownMasterPassword) {
    const assertCurrent = () => {
      if (stateGuard) stateGuard();
      else if (epoch !== undefined) assertOpen(epoch);
    };
    assertCurrent();
    if (new TextEncoder().encode(text).length > 10 * 1024 * 1024) throw new Error('配置备份文件过大');
    let masterPassword = String(knownMasterPassword || '');
    let result = await sendMessage({ type: 'configBackup:decode', text, masterPassword });
    assertCurrent();
    if (!result || !result.ok) {
      const errorText = (result && result.error) || '无法解密配置备份';
      if (!masterPassword && /请输入创建备份时的主密码/.test(errorText)) {
        masterPassword = await requestPassword('请输入创建该配置备份时的主密码');
        assertCurrent();
        if (!masterPassword) throw new Error('已取消恢复，当前配置未更改');
        result = await sendMessage({ type: 'configBackup:decode', text, masterPassword });
        assertCurrent();
      }
    }
    if (!result || !result.ok || !result.summary) throw new Error((result && result.error) || '无法解密配置备份');
    return { summary: result.summary, masterPassword };
  }
  async function readBackup(source, epoch) {
    assertOpen(epoch);
    let masterPassword = '';
    const verify = async text => {
      const inspected = await inspectBackup(text, epoch, () => assertOpen(epoch), masterPassword);
      masterPassword = inspected.masterPassword;
      return { sequence: inspected.summary.sequence };
    };
    try {
      const result = (!source.type || source.type === 'webdav')
        ? await P.readRotated(source, verify) : (source.type === 's3' || source.type === 'r2')
          ? await P.readObjectRotated(source, verify) : await P.transfer(source, 'restore');
      assertOpen(epoch);
      return Object.assign({}, result, { masterPassword });
    } catch (error) {
      assertOpen(epoch);
      throw error;
    }
  }
  async function restore(text, fallback, epoch, stateGuard, knownMasterPassword) {
    const guarded = epoch !== undefined;
    const assertCurrent = () => {
      if (stateGuard) stateGuard();
      else if (guarded) assertOpen(epoch);
    };
    assertCurrent();
    const inspected = await inspectBackup(text, epoch, stateGuard, knownMasterPassword);
    assertCurrent();
    const summary = inspected.summary;
    const warning = fallback ? '部分历史文件无法验证，所选版本可能不是最新版本。\n\n' : '';
    const details = '将恢复 ' + summary.sourceCount + ' 个连接来源（其中 ' + summary.enabledSourceCount + ' 个启用），并' +
      (summary.automaticBackupEnabled ? '开启' : '关闭') + '自动配置备份。\n\n此操作只更改连接和同步设置，不导入、不覆盖密码库内容。密码库以后仍只通过同步功能传输。继续？';
    if (!confirm(warning + details)) return;
    assertCurrent();
    const result = await sendMessage({ type: 'configBackup:restore', text, masterPassword: inspected.masterPassword });
    if (stateGuard) {
      try { stateGuard(); }
      catch (error) { if (result && result.ok) return; throw error; }
    } else if (guarded && epoch !== openEpoch) return;
    if (!result || !result.ok) throw new Error((result && result.error) || '配置恢复失败');
    if (epoch === undefined || epoch === openEpoch) await reloadSources();
    window.dispatchEvent(new Event('pwdmg-sync-settings-changed'));
    status('已恢复 ' + result.sourceCount + ' 个连接来源；密码库内容未读取或更改' +
      (result.automaticBackupEnabled ? '；自动配置备份已开启' : '；自动配置备份已关闭') +
      (result.syncConfigured ? '；后续同步将使用恢复后的连接' : ''));
  }
  async function openSources(allowPasswordPrompt) {
    const epoch = ++openEpoch;
    let result = await sendMessage({ type: 'configBackup:session' });
    if (result && result.code === 'config-migration') {
      if (!allowPasswordPrompt) throw new Error('本机连接来源设置需要迁移，请点击「使用已解锁的主密码打开存储源」并按提示输入原密码。');
      const masterPassword = await requestPassword('请输入原存储来源配置使用的密码');
      if (epoch !== openEpoch) return;
      if (!masterPassword) throw new Error('已取消迁移连接来源设置，原有数据未更改');
      result = await sendMessage({ type: 'configBackup:migrateSources', masterPassword });
    }
    if (epoch !== openEpoch) return;
    if (!result || !result.ok) throw new Error((result && result.error) || '请先启用并解锁主密码');
    configKdf = result.kdf; configKey = result.key; configRevision = result.revision || null;
    sources = result.sources.map(item => ({ ...item, id: item.id || crypto.randomUUID(), type: item.type || 'webdav' }));
    await refreshSyncRole();
    const autoVersion = autoRequest;
    const data = await api.storage.local.get(['backupAutoKey', 'configBackupLastStatus']);
    if (epoch !== openEpoch) return;
    if (autoVersion === autoRequest) $('backup-auto').checked = !!data.backupAutoKey;
    render(); status('存储源设置已通过主密码解锁' + (data.configBackupLastStatus ? '；上次配置备份：' + data.configBackupLastStatus.at + ' ' + data.configBackupLastStatus.text : ''));
  }
  $('backup-unlock').onclick = () => run(() => openSources(true), 'backup-open');
  function closeSources() { openEpoch++; editorEpoch++; syncRoleRequest++; for (const dialog of passwordDialogs) dialog.close(); editingSource = null; sources = null; configKey = ''; configKdf = null; configRevision = null; activeSyncSourceId = null; syncGroupEnabled = null; clearSecrets(); $('backup-editor').hidden = true; render(); }
  $('backup-lock').onclick = () => { closeSources(); status('连接来源设置已关闭；自动配置备份开关不受影响'); };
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
    const source = { syncMember: !!previous.syncMember, id: previous.id || crypto.randomUUID(), type: $('backup-type').value, enabled: editingSource ? previous.enabled : true, sharedSync: $('backup-type').value !== 'telegram' && $('backup-shared').checked };
    if (['s3', 'r2'].includes(previous.type)) source.syncConsent = !!previous.syncConsent;
    for (const [field, key] of Object.entries(fields)) source[key] = $('backup-' + field).value.trim();
    if (previous.syncReadKey) source.syncReadKey = previous.syncReadKey;
    if (source.type === 'r2' && !source.region) source.region = 'auto';
    const fileId = $('backup-file-id').value.trim();
    const oldFileId = previous.remoteRef && previous.remoteRef.fileId || '';
    source.resetRef = fileId !== oldFileId || source.botToken !== previous.botToken || source.chatId !== previous.chatId;
    if (fileId) source.remoteRef = source.resetRef ? { fileId } : previous.remoteRef;
    P.validate(source);
    if (source.type === 'webdav') {
      const normalize = window.PwdmgWebdav.normalizeUrl;
      const next = P.rotationUrls(source);
      const nextPaths = new Set([next.base, next.lock, ...next.slots].map(normalize));
      for (const other of sources) {
        if (other.id === source.id || (other.type && other.type !== 'webdav')) continue;
        const otherPaths = P.rotationUrls(other);
        if ([otherPaths.base, otherPaths.lock, ...otherPaths.slots].some(url => nextPaths.has(normalize(url)))) {
          throw new Error('配置备份与其他来源的历史路径冲突，请更换 WebDAV 文件名');
        }
      }
      const settings = await window.PwdmgStore.getSettings();
      const syncUrls = new Set();
      if (settings.webdavUrl) syncUrls.add(normalize(settings.webdavUrl));
      for (const other of sources) {
        if (other.id !== source.id && (other.type || 'webdav') === 'webdav' && other.sharedSync &&
            (other.syncMember || other.id === settings.syncSourceId)) syncUrls.add(normalize(other.url));
      }
      for (const syncUrl of syncUrls) {
        const syncPaths = P.rotationUrls({ mainSync: true, url: syncUrl });
        if ([syncPaths.base, syncPaths.lock, ...syncPaths.slots].some(url => nextPaths.has(normalize(url)))) {
          throw new Error('配置备份文件与密码库同步历史路径冲突，请更换 WebDAV 文件名');
        }
      }
    }
    // Must be requested directly from the click gesture, before any asynchronous work.
    const permission = await api.permissions.request({ origins: [P.endpoint(source).origin + '/*'] });
    if (!permission) throw new Error('未授予存储源访问权限');
    if (epoch !== openEpoch || editVersion !== editorEpoch || !sources) throw new Error('编辑已关闭或切换，请重新操作');
    if (startingRevision !== configRevision) throw new Error('存储源已变化，请重新打开编辑');
    if (editingSource) {
      const index = sources.findIndex(item => item.id === editingSource.id);
      if (index < 0) throw new Error('存储源已被删除，请重新打开设置');
      sources[index] = source;
    } else sources.push(source);
    await saveSources();
    if (editVersion !== editorEpoch || epoch !== openEpoch) return;
    editingSource = null; editorEpoch++; clearSecrets(); $('backup-editor').hidden = true; status('连接来源已加密保存' + (source.sharedSync ? '；如需同步密码库，可点击「设为主同步源」。' : ''));
  }, 'backup-save-source');
  $('backup-auto').onchange = () => {
    const request = ++autoRequest;
    return run(async () => {
      const enabled = $('backup-auto').checked;
      if (enabled) {
        try { requireUnlocked(); }
        catch (err) { if (request === autoRequest) $('backup-auto').checked = false; throw err; }
        if (!confirm('启用后，连接配置变更时会自动上传加密配置备份。浏览器本机将保存可解密来源凭据的派生密钥；不包含密码库内容。继续？')) {
          if (request === autoRequest) $('backup-auto').checked = false;
          return;
        }
      }
      const result = await sendMessage({ type: 'configBackup:setAuto', enabled, key: enabled ? configKey : '' });
      if (request !== autoRequest) return;
      if (!result || !result.ok) {
        let current;
        try { current = await api.storage.local.get('backupAutoKey'); } catch (_) { current = null; }
        if (request === autoRequest) $('backup-auto').checked = current ? !!current.backupAutoKey : !enabled;
        throw new Error((result && result.error) || '无法更改自动配置备份');
      }
      status(enabled ? '自动配置备份已开启；连接设置变更后会自动上传' : '自动配置备份已关闭，本机派生密钥已清除');
    }, 'config-auto-' + request, error => {
      if (request === autoRequest) status('操作失败：' + (error && error.message ? error.message : error));
    });
  };
  $('backup-upload').onclick = () => run(async () => {
    requireUnlocked();
    const result = await sendMessage({ type: 'configBackup:run', key: configKey });
    if (!result || !result.ok) throw new Error((result && (result.report || result.error)) || '配置备份失败：后台没有返回具体原因');
    await reloadSources();
    status('配置备份完成：' + result.report + '。密码库内容未上传。');
  }, 'config-backup-upload');
  $('backup-restore').onclick = () => run(async () => {
    requireUnlocked();
    const epoch = openEpoch;
    const index = $('backup-source').value, selected = index === '' ? null : sources[Number(index)];
    if (!selected || !selected.id) throw new Error('请选择配置备份来源');
    const id = selected.id;
    await reloadSources(); assertOpen(epoch);
    const source = sources.find(item => item.id === id);
    if (!source) throw new Error('所选来源已被删除，请重新选择');
    const result = await readBackup(source, epoch);
    await restore(result.text, result.fallback, epoch, null, result.masterPassword);
  }, 'config-backup-restore');
  $('backup-download').onclick = () => run(async () => {
    const result = await backupText();
    const url = URL.createObjectURL(new Blob([result.text], { type: 'application/json' }));
    const a = document.createElement('a'); a.href = url;
    a.download = 'pwdmg-config-' + new Date().toISOString().slice(0, 10) + '.json';
    a.click(); setTimeout(() => URL.revokeObjectURL(url), 5000);
    status('加密连接配置已下载；文件不包含密码库账号或密码');
  }, 'config-backup-download');
  $('backup-file').onchange = e => run(async () => {
    const file = e.target.files && e.target.files[0]; e.target.value = '';
    if (!file) return;
    const masterEpoch = masterStateEpoch;
    const assertCurrent = () => assertMasterState(masterEpoch);
    assertCurrent();
    if (file.size > 10 * 1024 * 1024) throw new Error('配置备份文件过大');
    const bytes = await file.arrayBuffer();
    assertCurrent();
    if (bytes.byteLength > 10 * 1024 * 1024) throw new Error('配置备份文件过大');
    let text; try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch (_) { throw new Error('配置备份文件不是有效 UTF-8'); }
    await restore(text, false, undefined, assertCurrent);
  }, 'config-backup-import');
  const storageChanges = api.storage && api.storage.onChanged;
  if (storageChanges && typeof storageChanges.addListener === 'function') {
    storageChanges.addListener((changes, area) => {
      if (area !== 'local' || !changes || !changes.settings || !sources) return;
      const before = changes.settings.oldValue || {}, after = changes.settings.newValue || {};
      if (String(before.syncSourceId || '') === String(after.syncSourceId || '') &&
          !!before.syncGroupEnabled === !!after.syncGroupEnabled) return;
      const epoch = openEpoch;
      refreshSyncRole().then(() => {
        if (epoch === openEpoch && sources) render();
      });
    });
  }
  api.storage.local.get('backupAutoKey').then(data => { if (autoRequest === 0) $('backup-auto').checked = !!data.backupAutoKey; }).catch(() => undefined);
})();
