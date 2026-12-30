/*!
 * pwdmg · 工具栏弹窗
 */
(function () {
  'use strict';

  const { api, sendMessage } = window.PwdmgApi;
  const U = window.PwdmgUtil;
  const Vault = window.PwdmgVault;

  const el = (id) => document.getElementById(id);

  const state = {
    tab: null,
    url: '',
    host: '',
    entries: [],
    filter: '',
    configured: true,
    syncGroupEnabled: false,
    encrypted: false,
    locked: false,
    editingId: null,
    editingUpdatedAt: null,
    lastStatus: '',
    statusTimer: null,
  };

  /* ------------------------------ 基础工具 ------------------------------ */

  function setStatus(text, options) {
    const target = el('status');
    target.textContent = text;
    target.dataset.state = options && options.error ? 'error' : 'ok';
    state.lastStatus = text;
    if (state.statusTimer) clearTimeout(state.statusTimer);
    state.statusTimer = null;
    if (options && options.transient) {
      state.statusTimer = setTimeout(() => {
        target.textContent = state.lastStatusPersistent || '';
        target.dataset.state = 'ok';
      }, 3000);
    }
  }

  function setPersistentStatus(text, isError) {
    state.lastStatusPersistent = text;
    setStatus(text, { error: isError });
  }

  function syncFailureText(error) {
    const text = String(error || '未知错误');
    return /^(多源|单源)同步结果/.test(text) ? text : '同步失败：' + text;
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (err) {
      /* 回退方案 */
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

  function normalizeUrlInput(value) {
    const raw = String(value || '').trim();
    if (!raw) return '';
    if (/^https?:\/\//i.test(raw)) return raw;
    if (/^[^\s/]+\.[^\s/]{2,}/.test(raw)) return 'https://' + raw;
    return raw;
  }

  async function getActiveTab() {
    try {
      const tabs = await api.tabs.query({ active: true, currentWindow: true });
      return tabs && tabs[0] ? tabs[0] : null;
    } catch (err) {
      return null;
    }
  }

  /* ------------------------------ 数据加载 ------------------------------ */

  let loadEpoch = 0;
  async function load() {
    const epoch = ++loadEpoch;
    const tab = await getActiveTab();
    if (epoch !== loadEpoch) return;
    state.tab = tab;
    state.url = (state.tab && state.tab.url) || '';
    state.host = U.hostOf(state.url);
    const isWeb = U.isWebUrl(state.url);

    el('site-host').textContent = isWeb ? U.prettyHost(state.host) : '当前页面不可用';
    el('site-sub').textContent = isWeb ? (state.tab && state.tab.title ? state.tab.title : '') : '浏览器内置页面无法自动填充';

    const res = await sendMessage({ type: 'vault:list' });
    if (epoch !== loadEpoch) return;
    if (!res || !res.ok) {
      setPersistentStatus('后台未响应，请重新加载扩展', true);
      return;
    }

    state.configured = !!res.configured;
    state.syncGroupEnabled = !!(res.settings && res.settings.syncGroupEnabled);
    state.encrypted = !!res.encrypted;
    state.locked = !!res.locked;
    state.entries = !state.locked && isWeb && res.vault ? Vault.find(res.vault, state.url, res.settings) : [];

    renderEncryption(res);
    renderEntries();
    renderBanner(res);
    renderStatus(res);
  }

  function renderEncryption(res) {
    const locked = !!res.locked;
    el('lock-box').hidden = !locked;
    el('lock-badge').hidden = !res.encrypted;
    el('lock-btn').hidden = !(res.encrypted && !locked);
    el('site-card').hidden = locked;
    if (locked) {
      el('add-form').hidden = true;
      el('add-toggle').hidden = true;
      el('lock-error').hidden = true;
      setTimeout(() => el('unlock-password').focus(), 30);
    } else {
      // 表单展开时按钮本来就该隐藏
      el('add-toggle').hidden = !el('add-form').hidden;
    }
  }


  function renderBanner(res) {
    const banner = el('banner');
    const text = el('banner-text');
    const action = el('banner-action');

    if (!res.configured) {
      banner.hidden = false;
      text.textContent = '尚未配置同步源，账号只保存在本机缓存里。';
      action.hidden = false;
      action.textContent = '前往设置';
      action.onclick = openOptions;
      return;
    }
    if (res.remoteKeyConflict) {
      banner.hidden = false;
      text.textContent = '本地仍保持解锁。请打开设置输入主密码验证远端；验证成功后恢复同步，无需手动锁定。';
      action.hidden = false;
      action.textContent = '验证远端';
      action.onclick = openOptions;
      return;
    }
    if (res.notice) {
      banner.hidden = false;
      text.textContent = res.notice;
      action.hidden = false;
      action.textContent = '打开设置';
      action.onclick = openOptions;
      return;
    }
    if (res.lastError) {
      banner.hidden = false;
      text.textContent = syncFailureText(res.lastError);
      action.hidden = false;
      action.textContent = '打开设置';
      action.onclick = openOptions;
      return;
    }
    banner.hidden = true;
  }

  /** 「在本机记住」的一句话状态：让用户知道现在是免密状态、还剩几天 */
  function rememberText(remember) {
    const r = remember || {};
    if (!r.on) return '';
    if (r.expired) return '本机记住已过期';
    if (!r.active) return '本机记住待生效';
    if (!r.expiresAt) return '本机已记住（永久）';
    return '本机已记住 · 还剩 ' + U.formatRemaining(r.remainingMs);
  }

  function renderStatus(res) {
    const remembered = rememberText(res.remember);
    const tail = remembered ? ' · ' + remembered : '';
    if (res.locked) {
      setPersistentStatus('已加密 · 未解锁' + tail, false);
      return;
    }
    if (!res.configured) {
      setPersistentStatus('未配置同步源 · 仅本机保存' + tail, false);
      return;
    }
    if (res.lastError) {
      setPersistentStatus(syncFailureText(res.lastError) + tail, true);
      return;
    }
    const parts = [];
    if (res.dirty) parts.push('有改动待上传');
    parts.push('上次同步 ' + U.formatRelativeTime(res.lastSyncAt));
    if (res.encrypted) parts.push('已加密');
    if (remembered) parts.push(remembered);
    setPersistentStatus(parts.join(' · '), false);
  }

  /** 按用户名做包含匹配（逐字母输入即时筛选），大小写不敏感 */
  function filterEntries(entries, query) {
    const q = String(query || '').trim().toLowerCase();
    if (!q) return entries;
    return entries.filter((entry) => (entry.username || '').toLowerCase().includes(q));
  }

  function renderEntries() {
    const list = el('entries');
    const count = el('count');
    const filterRow = el('filter-row');
    list.textContent = '';

    const hasEntries = !!state.entries.length && !state.locked;
    count.hidden = !hasEntries;
    count.textContent = hasEntries ? String(state.entries.length) : '';
    // 账号太多时才需要筛选框，单个站点只有 0~1 个账号时没必要显示
    filterRow.hidden = !hasEntries || state.entries.length < 2;

    const query = String(state.filter || '').slice(0, 200);
    const filtered = filterEntries(state.entries, query);
    const visible = filtered.slice(0, 200);
    const limit = el('entry-limit');
    limit.hidden = filtered.length <= visible.length;
    limit.textContent = limit.hidden ? '' : '匹配 ' + filtered.length + ' 个账号；仅显示前 ' + visible.length + ' 个，请缩小搜索范围。';
    list.hidden = !visible.length;
    el('empty').hidden = !!filtered.length || state.locked;

    if (!filtered.length) {
      const paras = el('empty').querySelectorAll('p');
      const trimmed = String(query || '').trim();
      if (!U.isWebUrl(state.url)) {
        paras[0].textContent = '当前页面无法使用自动填充。';
        if (paras[1]) paras[1].hidden = false;
      } else if (trimmed) {
        paras[0].textContent = '没有用户名包含“' + trimmed + '”的账号。';
        if (paras[1]) paras[1].hidden = true;
      } else {
        paras[0].textContent = '这个站点还没有保存的账号。';
        if (paras[1]) paras[1].hidden = false;
      }
      return;
    }
    for (const entry of visible) list.appendChild(renderEntry(entry));
  }

  function renderEntry(entry) {
    const li = document.createElement('li');
    li.className = 'entry';

    const avatar = document.createElement('div');
    avatar.className = 'avatar';
    avatar.textContent = U.firstLetter(entry.username || entry.title || '?');

    const meta = document.createElement('div');
    meta.className = 'meta';
    const uname = document.createElement('div');
    uname.className = 'uname';
    uname.textContent = entry.username || '(无用户名)';
    const sub = document.createElement('div');
    sub.className = 'sub';
    sub.textContent =
      U.prettyHost(entry.host) +
      ' · ' +
      (entry.useCount ? '已用 ' + entry.useCount + ' 次' : '更新于 ' + U.formatRelativeTime(entry.updatedAt));
    meta.append(uname, sub);

    const acts = document.createElement('div');
    acts.className = 'acts';
    acts.append(
      miniButton('填充', () => fillEntry(entry)),
      miniButton('显示', (btn) => togglePassword(btn, entry)),
      miniButton('复制', async () => {
        const ok = await copyText(entry.password || '');
        setStatus(ok ? '密码已复制' : '复制失败', { error: !ok, transient: true });
      }),
      miniButton('编辑', () => openEdit(entry)),
      miniButton('删除', (btn) => confirmDelete(btn, entry), 'danger')
    );

    const pwLine = document.createElement('div');
    pwLine.className = 'pw-line';
    pwLine.hidden = true;
    pwLine.textContent = '';

    li.append(avatar, meta, acts, pwLine);
    return li;
  }

  function miniButton(label, onClick, extraClass) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'mini' + (extraClass ? ' ' + extraClass : '');
    btn.textContent = label;
    btn.addEventListener('click', async ev => {
      ev.preventDefault();
      ev.stopPropagation();
      if (btn.disabled) return;
      btn.disabled = true;
      try { await onClick(btn); }
      catch (error) { setStatus('操作失败：' + (error && error.message ? error.message : error), { error: true, transient: true }); }
      finally { if (btn.isConnected) btn.disabled = false; }
    });
    return btn;
  }

  function togglePassword(btn, entry) {
    const pwLine = btn.closest('.entry').querySelector('.pw-line');
    const show = pwLine.hidden;
    pwLine.hidden = !show;
    pwLine.textContent = show ? entry.password || '(空)' : '';
    btn.textContent = show ? '隐藏' : '显示';
  }

  function confirmDelete(btn, entry) {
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
    btn.dataset.confirm = '';
    btn.textContent = '删除';
    return deleteEntry(entry);
  }

  /* ------------------------------ 操作 ------------------------------ */

  async function deleteEntry(entry) {
    const res = await sendMessage({ type: 'vault:deleteEntry', id: entry.id, expectedUpdatedAt: entry.updatedAt });
    if (res && res.ok) {
      await load();
      setStatus('已删除', { transient: true });
    } else {
      setStatus((res && res.error) || '删除失败', { error: true, transient: true });
    }
  }

  async function ensureContentScript(tabId) {
    const ping = await sendToTab(tabId, { type: 'content:ping' });
    if (ping && ping.ok) return true;
    try {
      await api.scripting.executeScript({
        target: { tabId },
        files: ['src/shared/api.js', 'src/shared/util.js', 'src/content/content.js'],
      });
      return true;
    } catch (err) {
      return false;
    }
  }

  async function sendToTab(tabId, message, options) {
    try {
      const result = await api.tabs.sendMessage(tabId, message, options);
      return result === undefined ? null : result;
    } catch (err) {
      return null;
    }
  }

  async function fillEntry(entry) {
    if (!state.tab || !U.isWebUrl(state.url)) {
      setStatus('当前页面不支持自动填充', { error: true, transient: true });
      return;
    }
    const ready = await ensureContentScript(state.tab.id);
    if (!ready) {
      setStatus('无法注入填充脚本，请刷新页面后重试', { error: true, transient: true });
      return;
    }
    // 带上 id，页面里填完后才会记账（useCount / 最近使用排序）
    const payload = {
      type: 'content:fill',
      entry: { id: entry.id },
    };
    // Do not send credentials to an arbitrary iframe; its origin may differ from the tab.
    const result = await sendToTab(state.tab.id, payload, { frameId: 0 });
    if (result && result.ok) {
      window.close();
      return;
    }
    setStatus((result && result.error) || '没有找到可填写的登录框', { error: true, transient: true });
  }

  function resetForm() {
    state.editingId = null;
    state.editingUpdatedAt = null;
    el('f-url').value = U.isWebUrl(state.url) ? state.url.replace(/[?#].*$/, '') : '';
    el('f-username').value = '';
    el('f-password').value = '';
    el('add-error').hidden = true;
    el('add-form').querySelector('button[type="submit"]').textContent = '保存';
  }

  function openAdd() {
    resetForm();
    el('add-form').hidden = false;
    el('add-toggle').hidden = true;
    el('f-username').focus();
  }

  function openEdit(entry) {
    state.editingId = entry.id;
    state.editingUpdatedAt = entry.updatedAt;
    el('f-url').value = entry.url || 'https://' + entry.host;
    el('f-username').value = entry.username || '';
    el('f-password').value = entry.password || '';
    el('add-error').hidden = true;
    el('add-form').querySelector('button[type="submit"]').textContent = '保存修改';
    el('add-form').hidden = false;
    el('add-toggle').hidden = true;
    el('f-username').focus();
  }

  function closeForm() {
    el('add-form').hidden = true;
    el('add-toggle').hidden = false;
    state.editingId = null;
    state.editingUpdatedAt = null;
    el('f-password').value = '';
    el('f-username').value = '';
    el('add-error').hidden = true;
  }

  let formBusy = false;
  async function saveForm(ev) {
    ev.preventDefault();
    if (formBusy) return;
    const errorEl = el('add-error');
    errorEl.hidden = true;

    const url = normalizeUrlInput(el('f-url').value);
    const username = el('f-username').value.trim();
    const password = el('f-password').value;
    const host = U.normalizeHost(url);

    if (!U.isWebUrl(url) || !host) {
      errorEl.textContent = '请输入合法的地址，例如 https://example.com';
      errorEl.hidden = false;
      return;
    }
    if (!password) {
      errorEl.textContent = '密码不能为空';
      errorEl.hidden = false;
      return;
    }

    const entry = {
      id: state.editingId || U.uid(),
      url,
      host,
      username,
      password,
      title: U.prettyHost(host),
    };
    const expectedUpdatedAt = state.editingUpdatedAt;
    const controls = [...el('add-form').querySelectorAll('input,button')];
    formBusy = true;
    controls.forEach(node => { node.disabled = true; });
    try {
      const res = await sendMessage({ type: 'vault:saveEntry', entry, expectedUpdatedAt });
      if (!res || !res.ok) {
        errorEl.textContent = (res && res.error) || '保存失败';
        errorEl.hidden = false;
        return;
      }
      closeForm();
      await load();
      if (!state.locked) setStatus('已保存', { transient: true });
    } catch (error) {
      errorEl.textContent = '保存失败：' + (error && error.message ? error.message : error);
      errorEl.hidden = false;
    } finally {
      formBusy = false;
      controls.forEach(node => { if (node.isConnected) node.disabled = false; });
    }
  }

  function setLockError(text) {
    const node = el('lock-error');
    node.textContent = text || '';
    node.hidden = !text;
  }

  let unlockBusy = false;
  async function unlockVault() {
    if (unlockBusy) return;
    const input = el('unlock-password');
    const password = input.value;
    if (!password) {
      setLockError('请输入主密码');
      return;
    }
    const btn = el('unlock-btn');
    unlockBusy = true;
    btn.disabled = true;
    btn.textContent = '解锁中…';
    setLockError('');
    try {
      const res = await sendMessage({ type: 'vault:unlock', password });
      if (res && res.ok) {
        input.value = '';
        await load();
        if (!state.locked) setStatus('已解锁 · ' + (res.entries || 0) + ' 个账号', { transient: true });
      } else {
        setLockError((res && res.error) || '解锁失败');
      }
    } catch (error) {
      setLockError('解锁失败：' + (error && error.message ? error.message : error));
    } finally {
      unlockBusy = false;
      btn.disabled = false;
      btn.textContent = '解锁';
    }
  }

  async function lockVault() {
    const btn = el('lock-btn');
    if (btn.disabled) return;
    btn.disabled = true;
    try {
      const res = await sendMessage({ type: 'vault:lock' });
      if (res && res.ok) {
        await load();
        setStatus('已锁定', { transient: true });
      } else {
        setStatus((res && res.error) || '锁定失败', { error: true, transient: true });
      }
    } catch (error) {
      setStatus('锁定失败：' + (error && error.message ? error.message : error), { error: true, transient: true });
    } finally { btn.disabled = false; }
  }

  async function syncNow() {
    if (!state.configured) {
      setStatus('请先在设置里配置同步源', { error: true, transient: true });
      return;
    }
    const confirmation = state.syncGroupEnabled
      ? '将当前本地密码库作为替换恢复传播到整个同步组？远端独有账号和改动可能被删除；离线来源恢复后仍会继续处理，无法验证的来源不会被覆盖。覆盖前会留存可验证快照，并继续执行条件写入和回读验证；不满足安全条件会停止。请确认本地数据正确并先另存备份。继续？'
      : '将用本地密码库替换主同步源内容？远端独有账号和改动可能被丢弃。有远端内容时会先留存本地快照，并追加、验证同步历史；若无法安全留存、条件写入或回读验证会停止，不会无条件覆盖。请确认本地数据正确并先导出独立备份。继续？';
    if (!window.confirm(confirmation)) return;
    const btn = el('sync-btn');
    if (btn.disabled) return;
    btn.disabled = true;
    setStatus('正在以本地为准替换远端…');
    try {
      const res = await sendMessage({ type: 'vault:push' });
      if (!res) {
        setStatus('后台未响应', { error: true });
        return;
      }
      if (res.ok) {
        setStatus(res.pending && res.error ? res.error + '；失败来源将自动重试。' : '已用本地覆盖远端 · ' + (res.entries || 0) + ' 个账号' + (res.pending ? '；替换尚有来源待完成' : ''), { transient: true });
        await load();
      } else if (res.pending) {
        setStatus('本地替换尚未完成，请保留数据并检查：' + (res.error || '部分来源仍待处理'), { error: true });
      } else {
        setStatus('覆盖失败：' + (res.error || '未知错误'), { error: true });
      }
    } catch (error) {
      setStatus('覆盖失败：' + (error && error.message ? error.message : error), { error: true });
    } finally { btn.disabled = false; }
  }

  async function openOptions() {
    const result = await sendMessage({ type: 'ui:openOptions' });
    if (!result || !result.ok) {
      setStatus((result && result.error) || '无法打开设置页，请从扩展菜单手动打开', { error: true, transient: true });
      return;
    }
    window.close();
  }

  /* ------------------------------ 事件绑定 ------------------------------ */

  el('sync-btn').addEventListener('click', syncNow);
  el('unlock-btn').addEventListener('click', unlockVault);
  el('lock-btn').addEventListener('click', lockVault);
  el('unlock-password').addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      unlockVault();
    }
  });
  el('options-btn').addEventListener('click', openOptions);
  el('filter-input').addEventListener('input', (ev) => {
    state.filter = ev.target.value;
    renderEntries();
  });
  el('add-toggle').addEventListener('click', openAdd);
  el('add-cancel').addEventListener('click', closeForm);
  el('add-form').addEventListener('submit', saveForm);

  if (api.runtime.onMessage && typeof api.runtime.onMessage.addListener === 'function') {
    api.runtime.onMessage.addListener(message => {
      if (!message) return;
      if (message.type === 'vault:state-changed') {
        load().catch(error => setPersistentStatus('刷新失败：' + (error && error.message ? error.message : error), true));
        return;
      }
      if (message.type !== 'vault:locked') return;
      ++loadEpoch;
      el('entries').querySelectorAll('.pw-line').forEach(node => { node.textContent = ''; });
      state.locked = true;
      state.encrypted = true;
      state.entries = [];
      state.editingId = null;
      state.editingUpdatedAt = null;
      el('f-password').value = '';
      el('f-username').value = '';
      el('unlock-password').value = '';
      el('add-form').hidden = true;
      renderEncryption({ encrypted: true, locked: true });
      renderEntries();
      setPersistentStatus('已加密 · 未解锁', false);
    });
  }

  const storageChanges = api.storage && api.storage.onChanged;
  if (storageChanges && typeof storageChanges.addListener === 'function') {
    storageChanges.addListener((changes, area) => {
      if (area === 'local' && changes && (changes.settings || changes.vaultCache)) {
        load().catch(error => setPersistentStatus('刷新失败：' + (error && error.message ? error.message : error), true));
      }
    });
  }

  load().catch((err) => {
    setPersistentStatus('加载失败：' + (err && err.message ? err.message : err), true);
  });
})();
