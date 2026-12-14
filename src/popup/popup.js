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

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (err) {
      /* 回退方案 */
    }
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.top = '-1000px';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      ta.remove();
      return ok;
    } catch (err) {
      return false;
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
      text.textContent = '同步失败：' + res.lastError;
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
      setPersistentStatus('同步失败：' + res.lastError + tail, true);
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

    const query = state.filter;
    const filtered = filterEntries(state.entries, query);
    list.hidden = !filtered.length;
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
    for (const entry of filtered) list.appendChild(renderEntry(entry));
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
    btn.addEventListener('click', (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      onClick(btn);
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
    deleteEntry(entry);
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
  }

  async function saveForm(ev) {
    ev.preventDefault();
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
    const res = await sendMessage({ type: 'vault:saveEntry', entry, expectedUpdatedAt: state.editingUpdatedAt });
    if (!res || !res.ok) {
      errorEl.textContent = (res && res.error) || '保存失败';
      errorEl.hidden = false;
      return;
    }
    closeForm();
    await load();
    setStatus('已保存', { transient: true });
  }

  function setLockError(text) {
    const node = el('lock-error');
    node.textContent = text || '';
    node.hidden = !text;
  }

  async function unlockVault() {
    const input = el('unlock-password');
    const password = input.value;
    if (!password) {
      setLockError('请输入主密码');
      return;
    }
    const btn = el('unlock-btn');
    btn.disabled = true;
    btn.textContent = '解锁中…';
    setLockError('');
    const res = await sendMessage({ type: 'vault:unlock', password });
    btn.disabled = false;
    btn.textContent = '解锁';
    if (res && res.ok) {
      input.value = '';
      await load();
      setStatus('已解锁 · ' + (res.entries || 0) + ' 个账号', { transient: true });
    } else {
      setLockError((res && res.error) || '解锁失败');
    }
  }

  async function lockVault() {
    const res = await sendMessage({ type: 'vault:lock' });
    if (res && res.ok) {
      await load();
      setStatus('已锁定', { transient: true });
    } else {
      setStatus((res && res.error) || '锁定失败', { error: true, transient: true });
    }
  }

  async function syncNow() {
    if (!state.configured) {
      setStatus('请先在设置里配置同步源', { error: true, transient: true });
      return;
    }
    const btn = el('sync-btn');
    btn.dataset.busy = '1';
    setStatus('正在同步…');
    const res = await sendMessage({ type: 'vault:sync' });
    btn.dataset.busy = '';
    if (!res) {
      setStatus('后台未响应', { error: true });
      return;
    }
    if (res.ok) {
      setStatus('同步完成 · ' + (res.entries || 0) + ' 个账号', { transient: true });
      await load();
    } else {
      setStatus('同步失败：' + (res.error || '未知错误'), { error: true });
    }
  }

  function openOptions() {
    sendMessage({ type: 'ui:openOptions' });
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
      if (!message || message.type !== 'vault:locked') return;
      ++loadEpoch;
      state.locked = true;
      state.encrypted = true;
      state.entries = [];
      state.editingId = null;
      state.editingUpdatedAt = null;
      el('f-password').value = '';
      el('unlock-password').value = '';
      el('add-form').hidden = true;
      renderEncryption({ encrypted: true, locked: true });
      renderEntries();
      setPersistentStatus('已加密 · 未解锁', false);
    });
  }

  load().catch((err) => {
    setPersistentStatus('加载失败：' + (err && err.message ? err.message : err), true);
  });
})();
