/*!
 * pwdmg · 设置页
 */
(function () {
  'use strict';

  const { sendMessage } = window.PwdmgApi;
  const U = window.PwdmgUtil;
  const Csv = window.PwdmgCsv;
  const Vault = window.PwdmgVault;
  const Store = window.PwdmgStore;

  const el = (id) => document.getElementById(id);

  const state = {
    vault: Vault.empty(),
    settings: null,
    filter: '',
    editingId: null,
    syncSourceNames: null,
  };

  /* ------------------------------ 工具 ------------------------------ */

  function setResult(node, text, stateName) {
    node.textContent = text || '';
    if (stateName) node.dataset.state = stateName;
    else delete node.dataset.state;
  }

  function syncFailureText(error) {
    const text = String(error || '未知错误');
    return /^(多源|单源)同步结果/.test(text) ? text : '同步失败：' + text;
  }

  const activeActions = new Set();
  function runAction(key, target, handler, event) {
    if (activeActions.has(key) || (target && 'disabled' in target && target.disabled)) return Promise.resolve();
    activeActions.add(key);
    const wasDisabled = target && 'disabled' in target ? target.disabled : null;
    if (wasDisabled !== null) target.disabled = true;
    let result;
    try { result = handler(event); }
    catch (error) { result = Promise.reject(error); }
    return Promise.resolve(result).catch(error => {
      const id = target && target.id || '';
      const output = id.startsWith('enc-') ? el('sync-status') : id.startsWith('opt-') ? el('behavior-hint') : el('sync-status');
      setResult(output, '操作失败：' + (error && error.message ? error.message : error), 'error');
    }).finally(() => {
      activeActions.delete(key);
      if (wasDisabled !== null && target && target.isConnected) target.disabled = wasDisabled;
    });
  }
  function bindAction(node, type, key, handler) {
    node.addEventListener(type, event => { runAction(key, event.currentTarget, handler, event); });
  }

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / 1024 / 1024).toFixed(1) + ' MB';
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (err) {
      /* 回退 */
    }
    let ta;
    try {
      ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.top = '-1000px';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      return document.execCommand('copy');
    } catch (err) {
      return false;
    } finally {
      if (ta) { ta.value = ''; ta.remove(); }
    }
  }

  /* ------------------------------ 行为设置 ------------------------------ */

  function updateSharedUi(settings) {
    const shared = !!(settings && settings.sharedMode);
    const minutes = settings && Number(settings.autoLockMinutes) ? Math.min(Math.max(Math.round(Number(settings.autoLockMinutes)), 1), 60) : 5;
    const chkShared = el('opt-shared');
    const inputLock = el('opt-autolock');
    const hint = el('shared-hint');
    if (chkShared) chkShared.checked = shared;
    if (inputLock) {
      inputLock.value = String(minutes);
      inputLock.disabled = !shared;
    }
    // 本机记住也强制关闭
    const rChk = el('enc-remember-chk');
    const rDays = el('enc-remember-days');
    if (shared && rChk) {
      rChk.checked = false;
      rChk.disabled = true;
      if (rDays) rDays.disabled = true;
    } else if (!shared && rChk) {
      rChk.disabled = false;
      if (rDays) rDays.disabled = !rChk.checked;
    }
    if (hint) {
      if (shared) {
        hint.textContent = '已开启：本机记住已关闭，闲置 ' + minutes + ' 分钟后自动锁定（仅加密已启用时生效）。';
        hint.dataset.state = 'ok';
      } else {
        hint.textContent = '';
        delete hint.dataset.state;
      }
    }
  }

  function fillBehavior(settings) {
    el('opt-autosave').checked = !!settings.autoSave;
    el('opt-autoprompt').checked = !!settings.autoPrompt;
    el('opt-autoopen').checked = !!settings.autoOpenPanel;
    el('opt-autofill').checked = !!settings.autoFillSingle;
    el('opt-subdomains').checked = !!settings.allowSubdomains;
    el('opt-confirm-change').checked = !!settings.confirmPasswordChange;
    el('opt-interval').value = settings.syncIntervalMin || 15;
    el('opt-noifmatch').checked = !!settings.noIfMatch;
    el('enc-remember-chk').checked = !!settings.rememberDevice;
    const rememberDays = Number(settings.rememberDeviceDays);
    el('enc-remember-days').value = String(Number.isFinite(rememberDays) ? rememberDays : 7);
    el('enc-remember-days').disabled = !settings.rememberDevice;
    updateSharedUi(settings);
  }

  function collectBehavior() {
    const shared = !!(el('opt-shared') && el('opt-shared').checked);
    const rawLock = Number(el('opt-autolock') && el('opt-autolock').value);
    return {
      autoSave: el('opt-autosave').checked,
      autoPrompt: el('opt-autoprompt').checked,
      autoOpenPanel: el('opt-autoopen').checked,
      autoFillSingle: el('opt-autofill').checked,
      confirmPasswordChange: el('opt-confirm-change').checked,
      allowSubdomains: el('opt-subdomains').checked,
      syncIntervalMin: Number(el('opt-interval').value) || 15,
      noIfMatch: el('opt-noifmatch').checked,
      sharedMode: shared,
      autoLockMinutes: Number.isFinite(rawLock) ? Math.min(Math.max(Math.round(rawLock), 1), 60) : 5,
    };
  }

  let behaviorEpoch = 0;
  const saveBehavior = async (event) => {
    const request = ++behaviorEpoch;
    const all = collectBehavior();
    const keys = {
      'opt-autosave': 'autoSave', 'opt-autoprompt': 'autoPrompt', 'opt-autoopen': 'autoOpenPanel',
      'opt-autofill': 'autoFillSingle', 'opt-confirm-change': 'confirmPasswordChange',
      'opt-subdomains': 'allowSubdomains', 'opt-interval': 'syncIntervalMin', 'opt-noifmatch': 'noIfMatch',
      'opt-shared': 'sharedMode', 'opt-autolock': 'autoLockMinutes',
    };
    const key = event && event.target && keys[event.target.id];
    const patch = key ? { [key]: all[key] } : all;
    // 实时更新本地 UI 的禁用态，手感更直观
    updateSharedUi(Object.assign({}, state.settings || {}, patch));
    let saved, failure;
    try { saved = await sendMessage({ type: 'settings:saveBehavior', patch }); }
    catch (error) { failure = error; }
    if (request !== behaviorEpoch) return;
    if (failure || !saved || !saved.ok || !saved.settings) {
      setResult(el('behavior-hint'), failure ? '设置保存失败：' + (failure.message || failure) : (saved && saved.error) || '设置保存失败', 'error');
      try {
        state.settings = await Store.getSettings();
        if (request === behaviorEpoch) fillBehavior(state.settings);
      } catch (_) { /* Keep the current controls if storage is temporarily unavailable. */ }
      return;
    }
    state.settings = saved.settings;
    // 显示保存后的设置与互斥状态
    fillBehavior(state.settings);
    const hint = el('behavior-hint');
    hint.textContent = '已保存 · ' + new Date().toLocaleTimeString();
    // 刷新“本机记住”一行的真实状态（共享模式下已强制关闭）
    const status = await sendMessage({ type: 'vault:rememberStatus' }).catch(() => null);
    if (request === behaviorEpoch && status && status.ok) renderRemember(status.remember);
  };

  /* ------------------------------ 主密码加密 ------------------------------ */

  /** 后台发现加密参数丢失之类的严重问题时会留一条提示 */
  function renderNotice(text) {
    const bar = el('notice-bar');
    if (!text) {
      bar.hidden = true;
      el('notice-text').textContent = '';
      return;
    }
    el('notice-text').textContent = text;
    bar.dataset.state = 'error';
    bar.hidden = false;
  }

  async function dismissNotice() {
    const res = await sendMessage({ type: 'vault:clearNotice' });
    if (res && res.ok) renderNotice('');
  }

  /**
   * 「在本机记住」的真实状态：不是只看开关，而是看现在到底有没有可用的密钥、还剩几天。
   * 浏览器重启后免输入主密码时，这里会明确显示「已生效 · 还剩 N 天」。
   */
  function renderRemember(remember) {
    const node = el('enc-remember-status');
    if (!node) return;
    const r = remember || {};
    if (!r.on) {
      setResult(node, '状态：未开启 · 浏览器重启后需要重新输入主密码', '');
      return;
    }
    if (!r.active && r.expired) {
      setResult(node, '状态：已过期 · 下次解锁需要输入主密码（解锁后会重新计时）', 'warn');
      return;
    }
    if (!r.active) {
      // 开关开着，但当前是锁定态且本机没有有效密钥：解锁一次就会写入
      setResult(node, '状态：已开启 · 尚未写入本机（解锁一次后生效）', 'warn');
      return;
    }
    if (!r.expiresAt) {
      setResult(node, '状态：已生效 · 永久（直到手动锁定或关闭开关）', 'ok');
      return;
    }
    const left = U.formatRemaining(r.remainingMs);
    const leftDays = Number(r.remainingDays) || 0;
    const tail = r.savedAt ? '（写入于 ' + U.formatRelativeTime(r.savedAt) + '）' : '';
    setResult(node, '状态：已生效 · 还剩 ' + left + '（共 ' + (Number(r.days) || leftDays) + ' 天）' + tail, 'ok');
  }

  function renderEncryption(status) {
    const encrypted = !!status.encrypted;
    const locked = !!status.locked;
    const remoteVerify = encrypted && !locked && !!status.remoteKeyConflict;
    const node = el('enc-status');

    el('enc-enable').hidden = encrypted;
    el('enc-unlock').hidden = !(encrypted && (locked || remoteVerify));
    el('enc-manage').hidden = !(encrypted && !locked);
    el('enc-remember').hidden = !encrypted;
    el('enc-verify-hint').hidden = !remoteVerify;
    el('enc-unlock-label').textContent = remoteVerify ? '主密码（验证远端）' : '主密码';
    el('enc-unlock-pass').placeholder = remoteVerify ? '输入当前主密码以验证远端' : '输入主密码解锁';
    el('enc-unlock-btn').textContent = remoteVerify ? '验证远端并恢复同步' : '解锁';
    renderRemember(status && status.remember);

    if (!encrypted) {
      setResult(node, '当前未启用加密：密码库以明文 JSON 保存。', 'warn');
    } else if (locked) {
      setResult(node, '已启用加密，当前处于锁定状态。解锁后才能填充与同步。', 'ok');
    } else if (remoteVerify) {
      setResult(node, '本地密码库仍保持解锁，但远端需要主密码验证；验证时不会锁定本机。', 'warn');
    } else {
      const bits = ['已启用加密（PBKDF2 ' + (status.kdfIterations || 0) + ' 次 + AES-GCM）'];
      bits.push('会话内已解锁');
      setResult(node, bits.join(' · '), 'ok');
    }
  }

  function setMsg(id, text, stateName) {
    setResult(el(id), text || '', stateName);
  }

  async function enableEncryption() {
    const pass1 = el('enc-pass1').value;
    const pass2 = el('enc-pass2').value;
    if (pass1.length < 8) {
      setMsg('enc-enable-msg', '主密码至少 8 位', 'error');
      return;
    }
    if (pass1 !== pass2) {
      setMsg('enc-enable-msg', '两次输入的主密码不一致', 'error');
      return;
    }
    if (!window.confirm('启用后，同步源上的文件会立即被加密覆盖；主密码丢失将无法恢复。继续？')) return;

    const btn = el('enc-enable-btn');
    btn.disabled = true;
    setMsg('enc-enable-msg', '正在派生密钥并加密上传…');
    const res = await sendMessage({ type: 'vault:enableEncryption', password: pass1 });
    btn.disabled = false;
    el('enc-pass1').value = '';
    el('enc-pass2').value = '';
    if (res && res.ok) {
      setMsg('enc-enable-msg', '已启用加密 · ' + (res.entries || 0) + ' 个账号' + (res.warning ? '；' + res.warning : ''), res.warning ? 'warn' : 'ok');
      await refreshAll();
    } else {
      setMsg('enc-enable-msg', (res && res.error) || '启用失败', 'error');
      await refreshVault({ keepStatus: true });
    }
  }

  async function unlockEncryption() {
    const input = el('enc-unlock-pass');
    const password = input.value;
    if (!password) {
      setMsg('enc-unlock-msg', '请输入主密码', 'error');
      return;
    }
    const encryption = state.encryption || {};
    const verifyingRemote = !encryption.locked && !!encryption.remoteKeyConflict;
    const btn = el('enc-unlock-btn');
    btn.disabled = true;
    setMsg('enc-unlock-msg', verifyingRemote ? '正在验证远端…' : '正在解锁…');
    const res = await sendMessage({ type: verifyingRemote ? 'vault:verifyRemote' : 'vault:unlock', password });
    btn.disabled = false;
    input.value = '';

    if (verifyingRemote) {
      if (res && res.ok) {
        await refreshAll();
        setMsg('enc-unlock-msg', '远端已验证，正在恢复同步', 'ok');
      } else {
        await refreshVault({ keepStatus: true });
        setMsg('enc-unlock-msg', '本地仍保持解锁；远端验证未通过：' + ((res && res.error) || '请检查连接和密码库文件'), 'error');
      }
      return;
    }

    if (res && res.ok && res.remoteVerificationRequired && !res.remoteVerified) {
      await refreshAll();
      setMsg('enc-unlock-msg', '本地已解锁；远端验证未通过：' + (res.remoteVerificationError || '请检查连接和密码库文件'), 'error');
    } else if (res && res.ok) {
      await refreshAll();
      setMsg('enc-unlock-msg', '已解锁', 'ok');
    } else {
      setMsg('enc-unlock-msg', (res && res.error) || '解锁失败', 'error');
    }
  }

  async function lockEncryption() {
    const res = await sendMessage({ type: 'vault:lock' });
    if (res && res.ok) await refreshAll();
    else setResult(el('sync-status'), (res && res.error) || '锁定失败', 'error');
  }

  async function disableEncryption() {
    const ok = window.confirm(
      '关闭加密后，同步源上的密码库会变回明文 JSON，任何能访问该文件的人都能看到密码。多源模式将把同步成员的连接凭据明文保存在本机扩展设置中。关闭后无法编辑连接来源或手动创建、恢复加密配置备份；若此前已开启自动配置备份，它仍会使用本机保存的派生密钥运行。再次启用加密后，打开旧连接来源设置可能需要输入旧主密码重新关联。确定继续？'
    );
    if (!ok) return;
    const res = await sendMessage({ type: 'vault:disableEncryption' });
    if (res && res.ok) {
      setMsg('enc-status', '已关闭加密，密码库现在是明文。', 'warn');
      await refreshAll();
    } else {
      setResult(el('sync-status'), (res && res.error) || '关闭加密失败', 'error');
      await refreshVault({ keepStatus: true });
    }
  }

  async function changeMasterPassword() {
    const oldPassword = el('enc-old').value;
    const newPassword = el('enc-new').value;
    if (newPassword.length < 8) {
      setMsg('enc-change-msg', '新主密码至少 8 位', 'error');
      return;
    }
    const btn = el('enc-change-btn');
    btn.disabled = true;
    setMsg('enc-change-msg', '正在用新密钥重新加密上传…');
    const res = await sendMessage({ type: 'vault:changeMasterPassword', oldPassword, newPassword });
    btn.disabled = false;
    if (res && res.ok) {
      el('enc-old').value = '';
      el('enc-new').value = '';
      setMsg('enc-change-msg', '主密码已修改', 'ok');
      await refreshAll();
    } else {
      setMsg('enc-change-msg', (res && res.error) || '修改失败', 'error');
    }
  }

  /* ------------------------------ 同步 / 导入导出 ------------------------------ */

  async function syncNow() {
    const button = el('btn-sync');
    button.disabled = true;
    setResult(el('sync-status'), '正在同步…');
    const res = await sendMessage({ type: 'vault:sync' });
    button.disabled = false;
    if (!res) {
      setResult(el('sync-status'), '后台未响应，请重新加载扩展', 'error');
      return;
    }
    if (res.ok) {
      setResult(el('sync-status'), res.pending && res.error ? res.error + '；失败来源将自动重试。' : '同步完成 · 共 ' + (res.entries || 0) + ' 个账号' + (res.pending ? '；本地变更待同步' : ''), res.pending && res.error ? 'error' : 'ok');
    } else {
      const message = res.configured === false ? '尚未配置主同步源，请在「连接来源与配置备份」中选择共享存储源并设为主同步源。' : (res.error || '未知错误');
      const detail = syncFailureText(message);
      const recoveryHint = res.code === 'bad-key' || res.code === 'remote-kdf-mismatch'
        ? '本地仍保持解锁。请在上方输入主密码验证远端；无需手动锁定。'
        : '';
      setResult(el('sync-status'), recoveryHint + (recoveryHint ? ' ' : '') + detail, 'error');
    }
    await refreshVault({ keepStatus: true });
  }

  async function pullRemote() {
    const ok = window.confirm('将用主同步源上的文件替换本地缓存；若已启用同步组，还会将替换结果同步到其他来源。未上传的本地改动会丢失。继续？');
    if (!ok) return;
    setResult(el('sync-status'), '正在从同步源拉取…');
    const res = await sendMessage({ type: 'vault:pull' });
    if (res && res.ok) setResult(el('sync-status'), res.pending ? '已从主同步源拉取到本地；同步组尚未完全更新，将自动重试' + (res.error ? '：' + res.error : '') : '已从同步源重新拉取', res.pending ? 'warn' : 'ok');
    else setResult(el('sync-status'), '拉取失败：' + (res && res.error === '尚未配置 WebDAV 地址' ? '尚未配置主同步源，请在「连接来源与配置备份」中选择共享存储源并设为主同步源。' : ((res && res.error) || '未知错误')), 'error');
    await refreshVault({ keepStatus: true });
  }

  async function exportVault() {
    if (state.encryption && state.encryption.encrypted) {
      const ok = window.confirm('导出的备份是明文 JSON（包含全部密码），请存放在安全的地方。继续导出？');
      if (!ok) return;
    }
    const res = await sendMessage({ type: 'vault:export' });
    if (!res || !res.ok) {
      setResult(el('sync-status'), (res && res.error) || '导出失败', 'error');
      return;
    }
    if (res.warning) {
      const proceed = window.confirm('本地密码库写入结果无法确认。此导出取自当前内存，可能包含尚未落盘的变更，也可能与重新启动后的数据不同；它只能作为临时恢复副本，不能证明数据已保存。建议先重启扩展并核对。仍要导出？');
      if (!proceed) {
        setResult(el('sync-status'), '已取消不确定状态下的导出；请重启扩展并核对密码库。', 'warn');
        return;
      }
    }
    const blob = new Blob([res.text], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'pwdmg-vault-' + new Date().toISOString().slice(0, 10) + '.json';
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
    setResult(el('sync-status'), '已导出 ' + res.entries + ' 个账号' + (res.warning ? '；此文件含未确认状态，请重启扩展后核对，不应视为已保存版本' : ''), res.warning ? 'warn' : 'ok');
    state.settings = await Store.getSettings();
    renderExportHint();
  }

  function looksLikeCsv(file, text) {
    if (/\.csv$/i.test(file.name || '')) return true;
    const head = String(text || '').trimStart().slice(0, 200);
    if (head.startsWith('{') || head.startsWith('[')) return false;
    return !!(Csv && Csv.looksLikeHeader(Csv.parseRows(head)[0] || []));
  }

  async function importVault(file) {
    if (file.size > 32 * 1024 * 1024) {
      setResult(el('sync-status'), '导入失败：文件超过 32 MB', 'error');
      return;
    }
    if (state.encryption && state.encryption.locked) {
      setResult(el('sync-status'), '请先解锁再导入', 'error');
      return;
    }
    let text;
    try {
      const bytes = await file.arrayBuffer();
      if (bytes.byteLength > 32 * 1024 * 1024) throw new Error('文件超过 32 MB');
      text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch (err) {
      setResult(el('sync-status'), '读取文件失败：请确认文件未损坏且为 UTF-8 编码', 'error');
      return;
    }
    if (looksLikeCsv(file, text)) return importCsv(text, file.name);
    return importJson(text);
  }

  async function importCsv(text, fileName) {
    const parsed = Csv.parse(text);
    const stats = parsed.stats;
    if (!parsed.entries.length) {
      setResult(el('sync-status'), '没有解析出可导入的账号：' + (parsed.error || '格式不支持'), 'error');
      return;
    }
    const parts = [
      '从「' + (fileName || 'CSV') + '」识别出 ' + parsed.entries.length + ' 个账号',
      '（原文件 ' + stats.rows + ' 行',
    ];
    if (stats.merged) parts.push('，合并 ' + stats.merged + ' 条重复');
    if (stats.skippedAndroid) parts.push('，跳过 ' + stats.skippedAndroid + ' 条 Android 应用');
    if (stats.skippedNoPassword) parts.push('，跳过 ' + stats.skippedNoPassword + ' 条无密码');
    if (stats.skippedNoHost) parts.push('，跳过 ' + stats.skippedNoHost + ' 条无网址');
    if (stats.skippedOther) parts.push('，跳过 ' + stats.skippedOther + ' 条非网页地址');
    parts.push('）');
    const overwrite = el('import-overwrite').checked;
    const prompt =
      parts.join('') +
      '。\n\n' +
      (overwrite
        ? '已存在的账号：密码不同会被覆盖。'
        : '已存在的账号：会跳过，不覆盖（勾选「导入时覆盖已有密码」可以替换）。') +
      '\n\n导入后会立即同步到已配置的存储源，继续？';
    if (!window.confirm(prompt)) return;

    setResult(el('sync-status'), '正在导入 ' + parsed.entries.length + ' 个账号…');
    const res = await sendMessage({
      type: 'vault:importEntries',
      entries: parsed.entries,
      overwrite,
    });
    if (!res || !res.ok) {
      setResult(el('sync-status'), '导入失败：' + ((res && res.error) || '未知错误'), 'error');
      return;
    }
    const bits = ['新增 ' + res.added];
    if (res.updated) bits.push('覆盖 ' + res.updated);
    if (res.conflicts) bits.push('跳过已存在 ' + res.conflicts);
    if (res.unchanged) bits.push('未变 ' + res.unchanged);
    if (res.invalid) bits.push('无效 ' + res.invalid);
    const syncNote = res.sync ? (res.sync.ok ? ' · 已同步' : ' · 待同步') : '';
    const truncated = res.truncated
      ? ' · 本次只处理前 5000 条，还剩 ' + res.skipped + ' 条请分批导入'
      : '';
    setResult(
      el('sync-status'),
      '导入完成：' + bits.join(' · ') + syncNote + truncated,
      res.truncated ? 'warn' : 'ok'
    );
    await refreshVault({ keepStatus: true });
  }

  async function importJson(text) {
    let parsed;
    try {
      parsed = Vault.parse(text);
    } catch (err) {
      setResult(el('sync-status'), '导入失败：' + err.message, 'error');
      return;
    }
    const ok = window.confirm('将把 ' + parsed.entries.length + ' 个账号合并进当前密码库并同步到已配置的存储源，继续？');
    if (!ok) return;
    const res = await sendMessage({ type: 'vault:import', text });
    if (res && res.ok) {
      setResult(el('sync-status'), '已导入 ' + res.imported + ' 个账号', 'ok');
    } else {
      setResult(el('sync-status'), '导入失败：' + ((res && res.error) || '未知错误'), 'error');
    }
    await refreshVault({ keepStatus: true });
  }

  /* ---------------------------- 连接配置备份 ---------------------------- */

  const KIND_LABEL = {
    remote: '覆盖远端前的快照',
    'before-import': '导入前的本地快照',
    'before-delete': '删除前的本地快照',
    'before-pull': '覆盖本地前的快照',
    'before-restore': '恢复前的快照',
  };

  function renderExportHint() {
    const node = el('export-hint');
    const last = state.settings && state.settings.lastExportAt;
    if (!last) {
      setResult(node, '还没有导出过备份。建议定期「导出 JSON」存一份离线副本。', 'warn');
      return;
    }
    const days = Math.floor((Date.now() - new Date(last).getTime()) / 86400000);
    const when = '上次导出：' + U.formatRelativeTime(last);
    setResult(
      node,
      days >= 7 ? when + ' · 已经超过一周，建议再导出一份。' : when,
      days >= 7 ? 'warn' : 'ok'
    );
  }

  let historyEpoch = 0;
  async function refreshHistory() {
    const request = ++historyEpoch;
    const res = await sendMessage({ type: 'vault:history' });
    if (request !== historyEpoch) return;
    if (!res || !res.ok || !Array.isArray(res.items)) {
      setResult(el('sync-status'), (res && res.error) || '无法读取本地快照，请重试', 'error');
      return;
    }
    const items = res.items;
    const list = el('history-list');
    list.textContent = '';
    el('history-empty').hidden = items.length > 0;

    for (const item of items) {
      const li = document.createElement('li');
      const meta = document.createElement('span');
      meta.className = 'meta';

      const when = document.createElement('span');
      when.className = 'when';
      when.textContent = U.formatRelativeTime(item.at);

      const kind = document.createElement('span');
      kind.className = 'kind';
      const bits = [KIND_LABEL[item.kind] || item.kind];
      bits.push(formatBytes(item.bytes || 0));
      if (item.entries != null) bits.push(item.entries + ' 个账号');
      if (item.encrypted) bits.push('密文');
      kind.textContent = bits.join(' · ');

      meta.append(when, kind);

      const restore = document.createElement('button');
      restore.type = 'button';
      restore.className = 'btn ghost';
      restore.textContent = '恢复';
      bindAction(restore, 'click', 'vault-remote-operation', () => restoreHistory(item));

      li.append(meta, restore);
      list.appendChild(li);
    }
  }

  async function restoreHistory(item) {
    ++historyEpoch;
    const ok = window.confirm(
      '用这份快照覆盖当前密码库并同步到已配置的存储源？\n\n快照时间：' +
        U.formatRelativeTime(item.at) +
        '\n当前内容会先被自动留存一份，可以再恢复回来。'
    );
    if (!ok) return;
    setResult(el('sync-status'), '正在恢复快照…');
    const res = await sendMessage({ type: 'vault:restoreHistory', id: item.id || '', at: item.at });
    if (res && res.ok) {
      const syncNote = res.sync ? (res.sync.pending ? ' · 部分来源待恢复，将自动重试' : res.sync.ok ? ' · 已同步' : ' · 待同步') : '';
      setResult(el('sync-status'), '已恢复到 ' + res.entries + ' 个账号' + syncNote, res.sync && res.sync.pending ? 'warn' : 'ok');
      await refreshVault({ keepStatus: true });
      await refreshHistory();
    } else {
      setResult(el('sync-status'), '恢复失败：' + ((res && res.error) || '未知错误'), 'error');
    }
  }

  async function pushLocal() {
    const ok = window.confirm(state.settings && state.settings.syncGroupEnabled
      ? '把本地密码库作为替换恢复传播到整个同步组？远端独有账号会被删除，离线来源恢复后仍会继续处理。无法验证的来源不会被覆盖，不能用此操作修复无法验证的文件。请先保留独立备份。'
      : '把本地的密码库整体覆盖到已配置的同步源？\n\n远端当前的改动会被丢弃（覆盖前会自动留一份快照）。远端文件损坏时用这个按钮修复。'
    );
    if (!ok) return;
    ++historyEpoch;
    setResult(el('sync-status'), '正在上传本地密码库…');
    const res = await sendMessage({ type: 'vault:push' });
    if (res && res.ok) {
      setResult(el('sync-status'), '已用本地覆盖远端（' + res.entries + ' 个账号）' + (res.pending ? '；部分来源待更新，将自动重试' : ''), res.pending ? 'warn' : 'ok');
      await refreshVault({ keepStatus: true });
      await refreshHistory();
    } else {
      setResult(el('sync-status'), (res && res.pending ? '替换恢复尚未完成，将自动重试；请保留数据：' : '覆盖失败：') + ((res && res.error) || '未知错误'), 'error');
    }
  }

  async function clearHistory() {
    if (!window.confirm('清空所有本地快照？清空后就没法再用它们恢复旧版本了。')) return;
    ++historyEpoch;
    const res = await sendMessage({ type: 'vault:clearHistory' });
    if (res && res.ok) {
      setResult(el('sync-status'), '已清空本地快照', 'ok');
      await refreshHistory();
    } else {
      setResult(el('sync-status'), (res && res.error) || '清空快照失败', 'error');
    }
  }

  /* ------------------------------ 密码库列表 ------------------------------ */

  // Search runs on every keystroke over the whole vault; cache each entry's
  // lowercase haystack. Entries are replaced wholesale on refresh, so the
  // WeakMap entries for stale objects are collected automatically.
  const filterHaystacks = new WeakMap();
  function matchesFilter(entry, query) {
    if (!query) return true;
    let haystack = filterHaystacks.get(entry);
    if (haystack === undefined) {
      haystack = [entry.host, entry.username, entry.title, entry.notes].join(' ').toLowerCase();
      filterHaystacks.set(entry, haystack);
    }
    return haystack.includes(query);
  }

  function renderVault() {
    const list = el('vault-list');
    list.textContent = '';
    list.scrollTop = 0;
    const query = state.filter.trim().slice(0, 200).toLowerCase();
    const entries = state.vault.entries.filter(entry => matchesFilter(entry, query));
    const total = state.vault.entries.length;
    const locked = !!(state.encryption && state.encryption.locked);
    el('vault-count').textContent = locked ? '–' : String(total);
    el('vault-empty').hidden = locked ? false : entries.length > 0;
    el('vault-empty').textContent = locked
      ? '密码库已锁定，解锁后显示账号。'
      : total === 0 && !query
        ? '密码库里还没有账号。去网站上登录一次，或在弹窗里手动添加。'
        : '没有匹配「' + state.filter + '」的账号。';
    // Locked: do not present the empty placeholder vault as "0 accounts"
    // (and do not surface sync/dirty state); refreshAll fills the meta line
    // only when unlocked.
    if (locked) el('vault-meta').textContent = '密码库已锁定';

    for (const entry of entries) list.appendChild(renderRow(entry));
  }

  function renderRow(entry) {
    const li = document.createElement('li');

    const who = document.createElement('div');
    who.className = 'who';
    const host = document.createElement('div');
    host.className = 'host';
    host.textContent = U.prettyHost(entry.host);
    const user = document.createElement('div');
    user.className = 'user';
    user.textContent = entry.username || '(无用户名)';
    who.append(host, user);

    const acts = document.createElement('div');
    acts.className = 'acts';
    acts.append(
      miniButton('显示', (btn) => {
        const secret = li.querySelector('.secret');
        if (!secret) return;
        const show = secret.hidden;
        secret.hidden = !show;
        secret.textContent = show ? entry.password || '(空)' : '';
        btn.textContent = show ? '隐藏' : '显示';
      }),
      miniButton('复制', async () => {
        const ok = await copyText(entry.password || '');
        setResult(el('sync-status'), ok ? '密码已复制' : '复制失败', ok ? 'ok' : 'error');
      }),
      miniButton('编辑', () => beginEdit(li, entry)),
      miniButton('删除', (btn) => confirmDelete(btn, li, entry), 'danger')
    );

    const secret = document.createElement('div');
    secret.className = 'secret';
    secret.hidden = true;

    li.append(who, acts, secret);
    return li;
  }

  function miniButton(label, onClick, extra) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'mini' + (extra ? ' ' + extra : '');
    btn.textContent = label;
    btn.addEventListener('click', async ev => {
      ev.preventDefault();
      ev.stopPropagation();
      if (btn.disabled) return;
      btn.disabled = true;
      try { await onClick(btn); }
      catch (error) { setResult(el('sync-status'), '操作失败：' + (error && error.message ? error.message : error), 'error'); }
      finally { if (btn.isConnected) btn.disabled = false; }
    });
    return btn;
  }

  function confirmDelete(btn, li, entry) {
    if (btn.dataset.confirm !== '1') {
      btn.dataset.confirm = '1';
      btn.textContent = '确认删除';
      setTimeout(() => {
        if (!btn.isConnected) return;
        btn.dataset.confirm = '';
        btn.textContent = '删除';
      }, 3000);
      return;
    }
    return deleteEntry(entry);
  }

  async function deleteEntry(entry) {
    const res = await sendMessage({ type: 'vault:deleteEntry', id: entry.id, expectedUpdatedAt: entry.updatedAt });
    if (res && res.ok) {
      setResult(el('sync-status'), '已删除', 'ok');
      await refreshVault({ keepStatus: true });
    } else {
      setResult(el('sync-status'), '删除失败：' + ((res && res.error) || '未知错误'), 'error');
    }
  }

  function beginEdit(li, entry) {
    li.textContent = '';
    const panel = document.createElement('div');
    panel.className = 'editpanel';
    panel.style.flexBasis = '100%';
    panel.style.width = '100%';

    const urlLabel = document.createElement('label');
    urlLabel.className = 'span2';
    urlLabel.innerHTML = '<span>网站地址</span>';
    const urlInput = document.createElement('input');
    urlInput.type = 'text';
    urlInput.value = entry.url || 'https://' + entry.host;
    urlLabel.appendChild(urlInput);

    const userLabel = document.createElement('label');
    userLabel.innerHTML = '<span>用户名</span>';
    const userInput = document.createElement('input');
    userInput.type = 'text';
    userInput.value = entry.username || '';
    userLabel.appendChild(userInput);

    const passLabel = document.createElement('label');
    passLabel.innerHTML = '<span>密码</span>';
    const passInput = document.createElement('input');
    passInput.type = 'text';
    passInput.value = entry.password || '';
    passLabel.appendChild(passInput);

    const row = document.createElement('div');
    row.className = 'row';
    const cancel = document.createElement('button');
    cancel.type = 'button';
    cancel.className = 'btn ghost';
    cancel.textContent = '取消';
    bindAction(cancel, 'click', 'entry-cancel-' + entry.id, async () => refreshVault());
    const save = document.createElement('button');
    save.type = 'button';
    save.className = 'btn primary';
    save.textContent = '保存';
    bindAction(save, 'click', 'entry-save-' + entry.id, async () => {
      const controls = [urlInput, userInput, passInput, cancel];
      controls.forEach(node => { node.disabled = true; });
      try {
        const url = urlInput.value.trim();
        const host = U.normalizeHost(url);
        if (!host) {
          setResult(el('sync-status'), '网站地址不合法', 'error');
          return;
        }
        const payload = Object.assign({}, entry, {
          url: /^https?:\/\//i.test(url) ? url : 'https://' + host,
          host,
          username: userInput.value.trim(),
          password: passInput.value,
        });
        const res = await sendMessage({ type: 'vault:saveEntry', entry: payload, expectedUpdatedAt: entry.updatedAt });
        if (res && res.ok) {
          setResult(el('sync-status'), '已保存修改', 'ok');
          await refreshVault({ keepStatus: true });
        } else {
          setResult(el('sync-status'), '保存失败：' + ((res && res.error) || '未知错误'), 'error');
        }
      } finally { controls.forEach(node => { if (node.isConnected) node.disabled = false; }); }
    });
    row.append(cancel, save);

    panel.append(urlLabel, userLabel, passLabel, row);
    li.appendChild(panel);
    urlInput.focus();
  }

  /* ------------------------------ 加载 ------------------------------ */

  let vaultEpoch = 0;
  async function refreshVault(options) {
    const epoch = ++vaultEpoch;
    const res = await sendMessage({ type: 'vault:list' });
    if (epoch !== vaultEpoch) return;
    if (!res || !res.ok) {
      setResult(el('sync-status'), '后台未响应，请重新加载扩展', 'error');
      return;
    }
    // 后台返回的 settings 包含最新的共享电脑模式状态，同步到本地以驱动 UI 禁用态
    if (res.settings) {
      // vault:list intentionally returns only non-sensitive settings. Keep the
      // full settings loaded by this page (notably the WebDAV consent URL).
      state.settings = Object.assign({}, state.settings || {}, res.settings);
      updateSharedUi(state.settings);
      // 同时校正“本机记住”勾选框的禁用态
      const rChk = el('enc-remember-chk');
      const rDays = el('enc-remember-days');
      if (state.settings.sharedMode) {
        if (rChk) { rChk.checked = false; rChk.disabled = true; }
        if (rDays) rDays.disabled = true;
      }
    } else if (res.sharedMode !== undefined) {
      if (!state.settings) state.settings = await Store.getSettings();
      if (epoch !== vaultEpoch) return;
      state.settings.sharedMode = !!res.sharedMode;
      if (res.autoLockMinutes) state.settings.autoLockMinutes = res.autoLockMinutes;
      updateSharedUi(state.settings);
    }
    state.vault = Vault.normalize(res.vault);
    renderNotice(res.notice);
    state.encryption = {
      encrypted: !!res.encrypted,
      locked: !!res.locked,
      remoteKeyConflict: !!res.remoteKeyConflict,
      kdfIterations: res.kdfIterations,
      remember: res.remember || null,
    };
    renderEncryption(state.encryption);
    window.dispatchEvent(new CustomEvent('pwdmg-master-state-changed', { detail: { encrypted: !!res.encrypted, locked: !!res.locked } }));
    renderVault();
    renderExportHint();

    if (!res.locked) {
      const bits = ['共 ' + state.vault.entries.length + ' 个账号'];
      bits.push(res.lastSyncAt ? '上次同步 ' + U.formatRelativeTime(res.lastSyncAt) : '尚未同步');
      if (res.dirty) bits.push('有改动待上传');
      el('vault-meta').textContent = bits.join(' · ');
    }

    if (!options || !options.keepStatus) {
      if (res.locked) {
        setResult(el('sync-status'), '密码库已加密并处于锁定状态，解锁后才会同步。', 'error');
      } else if (!res.configured) {
        setResult(el('sync-status'), '尚未配置主同步源，请在「连接来源与配置备份」中选择一个来源。', 'error');
      } else if (res.lastError) {
        setResult(el('sync-status'), syncFailureText(res.lastError), 'error');
      } else {
        setResult(el('sync-status'), '同步正常', 'ok');
      }
    }
  }

  function renderSyncSource(settings) {
    const node = el('sync-source-status');
    const current = el('current-sync-source');
    const matched = state.syncSourceNames && state.syncSourceNames.find(item => item.id === settings.syncSourceId);
    if (settings.syncSourceId) {
      const name = (matched && matched.name) || settings.syncSourceName || (settings.syncSource && settings.syncSource.name);
      current.textContent = name ? '当前主同步源：' + name : '当前主同步源：已配置（解锁后显示名称）';
    } else if (settings.syncSource) {
      current.textContent = '当前主同步源：' + (settings.syncSource.name || (settings.syncSource.type || '').toUpperCase());
    } else if (settings.webdavUrl) {
      current.textContent = '当前主同步源：原 WebDAV 同步连接';
    } else {
      current.textContent = '当前主同步源：未配置';
    }
    if (settings.syncGroupEnabled) {
      const members = (state.syncSourceNames || []).filter(item => item.syncMember).map(item => item.name);
      node.textContent = members.length ? '多源同步已启用：' + members.join('、') + '；失败来源会自动重试。' : '多源同步已启用；解锁存储源后查看成员。';
    } else if (settings.syncSourceId || settings.syncSource) {
      node.textContent = '已配置主同步源；可在下方存储源列表管理或更换。';
    } else if (settings.webdavUrl) {
      node.textContent = '正在使用之前配置的 WebDAV 主同步连接；原配置继续生效。可在下方添加共享存储源并设为主同步源以更换。';
    } else {
      node.textContent = '尚未设置主同步源；请在“连接来源与配置备份”中添加共享来源并设为主同步源。';
    }
  }

  let settingsEpoch = 0;
  async function refreshAll() {
    const epoch = ++settingsEpoch;
    ++behaviorEpoch;
    ++vaultEpoch;
    const settings = await Store.getSettings();
    if (epoch !== settingsEpoch) return;
    state.settings = settings;
    renderSyncSource(state.settings);
    fillBehavior(state.settings);
    await refreshVault();
  }

  async function init() {
    await refreshAll();
    await refreshHistory();
  }

  /* ------------------------------ 事件 ------------------------------ */

  const refreshFromExternalState = () => refreshAll().catch(error => {
    setResult(el('sync-status'), '刷新状态失败：' + (error && error.message ? error.message : error), 'error');
  });
  window.addEventListener('pwdmg-backup-sources-updated', event => {
    state.syncSourceNames = event.detail;
    if (state.settings) renderSyncSource(state.settings);
  });
  window.addEventListener('pwdmg-sync-settings-changed', refreshFromExternalState);
  el('go-storage-section').addEventListener('click', () => {
    el('storage-section').scrollIntoView({ behavior: 'smooth', block: 'start' });
  });
  bindAction(el('notice-dismiss'), 'click', 'clear-notice', dismissNotice);
  bindAction(el('btn-push'), 'click', 'vault-remote-operation', pushLocal);
  bindAction(el('btn-history'), 'click', 'history-refresh', refreshHistory);
  bindAction(el('btn-clear-history'), 'click', 'history-clear', clearHistory);
  bindAction(el('enc-enable-btn'), 'click', 'vault-security', enableEncryption);
  bindAction(el('enc-unlock-btn'), 'click', 'vault-security', unlockEncryption);
  async function applyRememberDevice() {
    // 共享电脑模式下禁止操作本机记住
    if (state.settings && state.settings.sharedMode) {
      setMsg('enc-remember-msg', '共享电脑模式下已自动关闭“本机记住”', 'warn');
      el('enc-remember-chk').checked = false;
      el('enc-remember-chk').disabled = true;
      el('enc-remember-days').disabled = true;
      return;
    }
    const remember = !!el('enc-remember-chk').checked;
    const daysInput = el('enc-remember-days');
    const value = daysInput.value.trim();
    const days = Number(value);
    if (remember && (!value || !Number.isInteger(days) || days < 0 || days > 365)) {
      el('enc-remember-chk').checked = !!(state.settings && state.settings.rememberDevice);
      daysInput.disabled = !el('enc-remember-chk').checked;
      if (daysInput.disabled) {
        const saved = state.settings && Number(state.settings.rememberDeviceDays);
        daysInput.value = String(Number.isInteger(saved) && saved >= 0 && saved <= 365 ? saved : 7);
      }
      setMsg('enc-remember-msg', '请输入 0 至 365 的整数天数；0 表示永久', 'error');
      return;
    }
    daysInput.disabled = !remember;
    const res = await sendMessage({ type: 'vault:rememberDevice', remember, days });
    if (res && res.ok) {
      state.settings = res.settings;
      const d = Number(res.settings.rememberDeviceDays) || 0;
      const text = !remember
        ? '已关闭：下次打开就得重新输入主密码'
        : d === 0
          ? '已开启：本机永久记住（直到手动锁定）'
          : `已开启：本机 ${d} 天内免输入主密码`;
      setMsg('enc-remember-msg', text, 'ok');
      // 以后台的真实记录为准刷新「还剩几天」
      const status = await sendMessage({ type: 'vault:rememberStatus' });
      if (status && status.ok) renderRemember(status.remember);
    } else {
      setMsg('enc-remember-msg', (res && res.error) || '保存失败', 'error');
    }
  }
  bindAction(el('enc-remember-chk'), 'change', 'vault-security', applyRememberDevice);
  bindAction(el('enc-remember-days'), 'change', 'vault-security', applyRememberDevice);
  bindAction(el('enc-lock-btn'), 'click', 'vault-security', lockEncryption);
  bindAction(el('enc-disable-btn'), 'click', 'vault-security', disableEncryption);
  bindAction(el('enc-change-btn'), 'click', 'vault-security', changeMasterPassword);
  el('enc-unlock-pass').addEventListener('keydown', ev => {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      runAction('vault-security', el('enc-unlock-btn'), unlockEncryption, ev);
    }
  });
  bindAction(el('btn-sync'), 'click', 'vault-remote-operation', syncNow);
  bindAction(el('btn-pull'), 'click', 'vault-remote-operation', pullRemote);
  bindAction(el('btn-export'), 'click', 'vault-export', exportVault);
  bindAction(el('file-import'), 'change', 'vault-remote-operation', async ev => {
    const file = ev.target.files && ev.target.files[0];
    ev.target.value = '';
    if (file) await importVault(file);
  });

  ['opt-autosave', 'opt-autoprompt', 'opt-autoopen', 'opt-autofill', 'opt-subdomains', 'opt-confirm-change', 'opt-noifmatch', 'opt-shared', 'opt-autolock', 'opt-interval'].forEach(id => {
    const node = el(id);
    if (!node) return;
    // Settings writes are serialized in the shared store and the epoch above
    // discards stale responses. Do not suppress a quick second toggle: it must
    // enqueue the latest desired value rather than leave the first one saved.
    const onSave = event => {
      saveBehavior(event).catch(error => setResult(el('behavior-hint'), '设置保存失败：' + (error && error.message ? error.message : error), 'error'));
    };
    node.addEventListener('change', onSave);
    if (id === 'opt-autolock') node.addEventListener('blur', onSave);
  });

  const onSearch = U.debounce(() => {
    state.filter = el('search').value;
    renderVault();
  }, 120);
  el('search').addEventListener('input', onSearch);

  const runtime = window.PwdmgApi.api && window.PwdmgApi.api.runtime;
  if (runtime && runtime.onMessage && typeof runtime.onMessage.addListener === 'function') {
    runtime.onMessage.addListener(message => {
      if (!message) return;
      if (message.type === 'vault:state-changed') {
        refreshFromExternalState();
        return;
      }
      if (message.type !== 'vault:locked') return;
      ++vaultEpoch;
      state.vault = Vault.empty();
      state.encryption = { encrypted: true, locked: true };
      document.querySelectorAll('input[type="password"], #vault-list .editpanel input').forEach(input => { input.value = ''; });
      document.querySelectorAll('#vault-list .secret').forEach(node => { node.textContent = ''; });
      renderEncryption(state.encryption);
      renderVault();
      setResult(el('sync-status'), '密码库已锁定', 'error');
      window.dispatchEvent(new CustomEvent('pwdmg-master-state-changed', { detail: { encrypted: true, locked: true } }));
    });
  }
  const localStorageChanges = window.PwdmgApi.api && window.PwdmgApi.api.storage && window.PwdmgApi.api.storage.onChanged;
  if (localStorageChanges && typeof localStorageChanges.addListener === 'function') {
    localStorageChanges.addListener((changes, area) => {
      if (area === 'local' && changes && (changes.settings || changes.vaultCache)) refreshFromExternalState();
    });
  }
  window.addEventListener('pwdmg-backup-restored', refreshFromExternalState);

  init().catch((err) => {
    setResult(el('sync-source-status'), '初始化失败：' + (err && err.message ? err.message : err), 'error');
  });
})();
