'use strict';

/**
 * 弹窗 / 设置页的冒烟测试（依赖 jsdom）。
 * 未安装 jsdom 时自动跳过：npm install --no-save jsdom
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

let JSDOM = null;
try {
  ({ JSDOM } = require('jsdom'));
} catch (err) {
  JSDOM = null;
}
const skip = JSDOM ? false : '未安装 jsdom，跳过页面测试';

const ROOT = path.resolve(__dirname, '..');
const read = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8');

const SHARED = {
  api: read('src/shared/api.js'),
  util: read('src/shared/util.js'),
  vault: read('src/shared/vault.js'),
  webdav: read('src/shared/webdav.js'),
  csv: read('src/shared/csv.js'),
  store: read('src/shared/store.js'),
};

const VAULT = {
  version: 1,
  updatedAt: new Date().toISOString(),
  entries: [
    {
      id: 'e1',
      host: 'example.com',
      origin: 'https://example.com',
      url: 'https://example.com/login',
      username: 'alice',
      password: 'pw-alice',
      title: 'example.com',
      notes: '',
      createdAt: '2025-01-01T00:00:00.000Z',
      updatedAt: '2025-01-02T00:00:00.000Z',
      useCount: 3,
      lastUsedAt: null,
    },
    {
      id: 'e2',
      host: 'example.com',
      origin: 'https://example.com',
      url: 'https://example.com/login',
      username: 'bob',
      password: 'pw-bob',
      title: 'example.com',
      notes: '',
      createdAt: '2025-01-01T00:00:00.000Z',
      updatedAt: '2025-01-03T00:00:00.000Z',
      useCount: 0,
      lastUsedAt: null,
    },
    {
      id: 'e3',
      host: 'other.org',
      origin: 'https://other.org',
      url: 'https://other.org/',
      username: 'carol',
      password: 'pw-carol',
      title: 'other.org',
      notes: '',
      createdAt: '2025-01-01T00:00:00.000Z',
      updatedAt: '2025-01-04T00:00:00.000Z',
      useCount: 0,
      lastUsedAt: null,
    },
  ],
  tombstones: {},
};

function makeChrome(overrides) {
  const calls = { messages: [], tabMessages: [], permissions: [], runtimeListeners: [], storageListeners: [] };
  const chrome = {
    runtime: {
      id: 'pwdmg-test',
      lastError: null,
      getManifest: () => ({ version: '1.0.0' }),
      sendMessage: async (message) => {
        calls.messages.push(message);
        if (message.type === 'settings:saveBehavior') {
          const map = overrides && overrides.storage || {};
          const settings = Object.assign({}, map.settings || {}, message.patch || {});
          if (settings.sharedMode) settings.rememberDevice = false;
          map.settings = settings;
          if (overrides && overrides.onSet) overrides.onSet({ settings });
          return { ok: true, settings };
        }
        if (overrides && overrides.sendMessage) return overrides.sendMessage(message);
        return { ok: true };
      },
      onMessage: { addListener: fn => calls.runtimeListeners.push(fn) },
      openOptionsPage: async () => undefined,
    },
    tabs: {
      query: async () => [
        { id: 42, url: 'https://example.com/login', title: 'Example Login' },
      ],
      sendMessage: async (tabId, message, options) => {
        calls.tabMessages.push({ tabId, message, options });
        return { ok: true };
      },
    },
    scripting: { executeScript: async () => [] },
    permissions: {
      contains: async () => false,
      request: async (request) => {
        calls.permissions.push(request);
        return true;
      },
    },
    storage: {
      local: {
        get: async (key) => {
          const map = (overrides && overrides.storage) || {};
          const out = {};
          const keys = typeof key === 'string' ? [key] : Array.isArray(key) ? key : Object.keys(key || {});
          for (const k of keys) if (k in map) out[k] = JSON.parse(JSON.stringify(map[k]));
          return out;
        },
        set: async (items) => {
          if (overrides && overrides.onSet) overrides.onSet(items);
        },
        remove: async () => undefined,
      },
      onChanged: { addListener: fn => calls.storageListeners.push(fn) },
    },
  };
  return { chrome, calls };
}

async function until(predicate, label, timeout) {
  const limit = timeout || 2000;
  const started = Date.now();
  while (Date.now() - started < limit) {
    if (predicate()) return true;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error('等待超时：' + (label || '条件未满足'));
}

test('弹窗：列出当前站点账号、显示密码、填充', { skip }, async () => {
  const vaultList = {
    ok: true,
    configured: true,
    dirty: false,
    lastSyncAt: new Date().toISOString(),
    lastError: null,
    vault: VAULT,
  };
  const { chrome, calls } = makeChrome({
    sendMessage: async (message) => {
      if (message.type === 'vault:list') return vaultList;
      return { ok: true };
    },
  });

  const dom = new JSDOM(read('src/popup/popup.html'), {
    url: 'https://localhost/popup.html',
    pretendToBeVisual: true,
    runScripts: 'outside-only',
  });
  const { window } = dom;
  window.chrome = chrome;
  window.browser = undefined;
  window.close = () => {
    calls.closed = true;
  };

  window.eval(SHARED.api);
  window.eval(SHARED.util);
  window.eval(SHARED.vault);
  window.eval(read('src/popup/popup.js'));

  await until(() => window.document.querySelectorAll('.entry').length === 2, '渲染 2 条当前站点账号');
  assert.equal(window.document.getElementById('site-host').textContent, 'example.com');
  assert.equal(window.document.getElementById('count').textContent, '2');

  // 列表按“最近使用 / 更新时间”排序：bob 更新更晚，排在前面
  const entries = Array.from(window.document.querySelectorAll('.entry'));
  assert.deepEqual(
    entries.map((e) => e.querySelector('.uname').textContent),
    ['bob', 'alice']
  );

  const aliceRow = entries.find((e) => e.querySelector('.uname').textContent === 'alice');
  // 密码默认不显示
  assert.equal(aliceRow.querySelector('.pw-line').hidden, true);
  assert.equal(aliceRow.querySelector('.pw-line').textContent, '');

  // 点击“显示”
  const buttons = Array.from(aliceRow.querySelectorAll('.mini'));
  const showBtn = buttons.find((b) => b.textContent === '显示');
  showBtn.click();
  assert.equal(aliceRow.querySelector('.pw-line').hidden, false);
  assert.equal(aliceRow.querySelector('.pw-line').textContent, 'pw-alice');

  // 点击“填充”
  const fillBtn = buttons.find((b) => b.textContent === '填充');
  fillBtn.click();
  await until(() => calls.tabMessages.some((m) => m.message.type === 'content:fill'), '发送填充消息');
  const fillCall = calls.tabMessages.find((m) => m.message.type === 'content:fill');
  assert.equal(fillCall.message.entry.username, undefined);
  assert.equal(fillCall.message.entry.password, undefined);
  // 带上条目 id，页面里填完才会记账（useCount / 最近使用）
  assert.equal(fillCall.message.entry.id, 'e1');
  await until(() => calls.closed === true, '填充成功后关闭弹窗');

  dom.window.close();
});

test('弹窗：按用户名筛选账号列表（逐字母匹配，大小写不敏感）', { skip }, async () => {
  const vaultList = {
    ok: true,
    configured: true,
    dirty: false,
    lastSyncAt: new Date().toISOString(),
    lastError: null,
    vault: VAULT,
  };
  const { chrome } = makeChrome({
    sendMessage: async (message) => {
      if (message.type === 'vault:list') return vaultList;
      return { ok: true };
    },
  });

  const dom = new JSDOM(read('src/popup/popup.html'), {
    url: 'https://localhost/popup.html',
    pretendToBeVisual: true,
    runScripts: 'outside-only',
  });
  const { window } = dom;
  window.chrome = chrome;
  window.browser = undefined;
  window.close = () => undefined;

  window.eval(SHARED.api);
  window.eval(SHARED.util);
  window.eval(SHARED.vault);
  window.eval(read('src/popup/popup.js'));

  await until(() => window.document.querySelectorAll('.entry').length === 2, '渲染 2 条当前站点账号');

  const filterRow = window.document.getElementById('filter-row');
  const filterInput = window.document.getElementById('filter-input');
  const uname = () => Array.from(window.document.querySelectorAll('.uname')).map((n) => n.textContent);

  // 有 2 个及以上账号时才显示筛选框
  assert.equal(filterRow.hidden, false);

  // 逐字母输入：大小写不敏感的包含匹配
  filterInput.value = 'AL';
  filterInput.dispatchEvent(new window.Event('input', { bubbles: true }));
  assert.deepEqual(uname(), ['alice']);
  assert.equal(window.document.getElementById('entries').hidden, false);
  assert.equal(window.document.getElementById('empty').hidden, true);
  // 总数角标仍显示全部账号数，不受筛选影响
  assert.equal(window.document.getElementById('count').textContent, '2');

  // 没有匹配项时显示提示文案，而不是空列表
  filterInput.value = 'zzz';
  filterInput.dispatchEvent(new window.Event('input', { bubbles: true }));
  assert.deepEqual(uname(), []);
  assert.equal(window.document.getElementById('entries').hidden, true);
  assert.equal(window.document.getElementById('empty').hidden, false);
  assert.match(window.document.getElementById('empty').querySelector('p').textContent, /没有用户名包含/);

  // 清空筛选框恢复完整列表
  filterInput.value = '';
  filterInput.dispatchEvent(new window.Event('input', { bubbles: true }));
  assert.deepEqual(uname(), ['bob', 'alice']);

  dom.window.close();
});

test('弹窗：未配置 WebDAV 时显示提示，可手动保存账号', { skip }, async () => {
  const vaultList = {
    ok: true,
    configured: false,
    dirty: true,
    lastSyncAt: null,
    lastError: null,
    vault: { version: 1, updatedAt: new Date().toISOString(), entries: [], tombstones: {} },
  };
  const saved = [];
  const { chrome } = makeChrome({
    sendMessage: async (message) => {
      if (message.type === 'vault:list') return vaultList;
      if (message.type === 'vault:saveEntry') saved.push(message.entry);
      return { ok: true };
    },
  });

  const dom = new JSDOM(read('src/popup/popup.html'), {
    url: 'https://localhost/popup.html',
    pretendToBeVisual: true,
    runScripts: 'outside-only',
  });
  const { window } = dom;
  window.chrome = chrome;
  window.browser = undefined;
  window.close = () => undefined;

  window.eval(SHARED.api);
  window.eval(SHARED.util);
  window.eval(SHARED.vault);
  window.eval(read('src/popup/popup.js'));

  await until(() => window.document.getElementById('banner').hidden === false, '显示未配置提示');
  assert.match(window.document.getElementById('banner-text').textContent, /尚未配置同步源/);

  // 打开手动添加表单
  window.document.getElementById('add-toggle').click();
  window.document.getElementById('f-url').value = 'manual.example';
  window.document.getElementById('f-username').value = 'me';
  window.document.getElementById('f-password').value = 'secret';
  window.document.getElementById('add-form').dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }));

  await until(() => saved.length === 1, '保存条目');
  assert.equal(saved[0].host, 'manual.example');
  assert.equal(saved[0].url, 'https://manual.example');
  assert.equal(saved[0].password, 'secret');

  dom.window.close();
});

test('弹窗：手动添加表单默认不显示（hidden 不被 CSS 的 display 覆盖）', { skip }, async () => {
  const vaultList = {
    ok: true,
    configured: true,
    dirty: false,
    lastSyncAt: new Date().toISOString(),
    lastError: null,
    vault: VAULT,
  };
  const { chrome } = makeChrome({
    sendMessage: async (message) => {
      if (message.type === 'vault:list') return vaultList;
      return { ok: true };
    },
  });

  const dom = new JSDOM(read('src/popup/popup.html'), {
    url: 'https://localhost/popup.html',
    pretendToBeVisual: true,
    runScripts: 'outside-only',
  });
  const { window } = dom;
  window.chrome = chrome;
  window.browser = undefined;
  window.close = () => undefined;

  // 注入真实样式表：回归用例必须验证 computed display，不能只看 hidden 属性
  const style = window.document.createElement('style');
  style.textContent = read('src/popup/popup.css');
  window.document.head.appendChild(style);

  window.eval(SHARED.api);
  window.eval(SHARED.util);
  window.eval(SHARED.vault);
  window.eval(read('src/popup/popup.js'));

  await until(() => window.document.querySelectorAll('.entry').length === 2, '渲染账号列表');

  const form = window.document.getElementById('add-form');
  const toggle = window.document.getElementById('add-toggle');
  const display = (node) => window.getComputedStyle(node).display;

  // .form { display: flex } 曾盖过 [hidden]，导致表单平时一直显示
  assert.equal(form.hidden, true);
  assert.equal(display(form), 'none', '表单默认应不可见');
  assert.equal(toggle.hidden, false);
  assert.notEqual(display(toggle), 'none', '「手动添加」按钮应可见');

  // 点击后展开，按钮隐藏
  toggle.click();
  assert.equal(form.hidden, false);
  assert.equal(display(form), 'flex');
  assert.equal(toggle.hidden, true);
  assert.equal(display(toggle), 'none');

  // 取消后收回
  window.document.getElementById('add-cancel').click();
  assert.equal(form.hidden, true);
  assert.equal(display(form), 'none', '取消后表单应收起');
  assert.equal(toggle.hidden, false);
  assert.notEqual(display(toggle), 'none');

  dom.window.close();
});

test('设置页：保留已有连接配置并渲染密码库', { skip }, async () => {
  const settings = {
    webdavUrl: 'https://dav.example.com/pwdmg/vault.json',
    username: 'me',
    password: 'secret',
    authType: 'basic',
    token: '',
    createDirs: true,
    autoSave: true,
    autoPrompt: true,
    autoOpenPanel: false,
    autoFillSingle: true,
    syncIntervalMin: 30,
  };

  let storedSettings = null;
  const { chrome, calls } = makeChrome({
    storage: { settings },
    onSet: (items) => {
      if (items.settings) storedSettings = items.settings;
    },
    sendMessage: async (message) => {
      if (message.type === 'vault:list') {
        return {
          ok: true,
          configured: true,
          dirty: false,
          lastSyncAt: new Date().toISOString(),
          lastError: null,
          vault: VAULT,
          settings,
        };
      }
      if (message.type === 'vault:test') {
        return { ok: true, exists: true, bytes: 2048, message: '连接成功，已找到远端文件' };
      }
      if (message.type === 'vault:pull') return { ok: false, error: '尚未配置 WebDAV 地址' };
      return { ok: true };
    },
  });

  const dom = new JSDOM(read('src/options/options.html'), {
    url: 'https://localhost/options.html',
    pretendToBeVisual: true,
    runScripts: 'outside-only',
  });
  const { window } = dom;
  window.chrome = chrome;
  window.browser = undefined;

  window.eval(SHARED.api);
  window.eval(SHARED.util);
  window.eval(SHARED.vault);
  window.eval(SHARED.webdav);
  window.eval(SHARED.csv);
  window.eval(SHARED.store);
  window.eval(read('src/options/options.js'));

  await until(() => window.document.querySelectorAll('#vault-list li').length === 3, '渲染密码库列表');
  assert.match(window.document.getElementById('sync-source-status').textContent, /之前配置的 WebDAV/);
  assert.equal(window.document.getElementById('wd-url'), null);
  assert.equal(window.document.getElementById('opt-autofill').checked, true);
  assert.equal(window.document.getElementById('opt-autoopen').checked, false);
  assert.equal(window.document.getElementById('opt-interval').value, '30');
  assert.equal(window.document.getElementById('vault-count').textContent, '3');

  assert.equal(storedSettings, null, '打开页面不会更改已有连接设置');

  window.confirm = () => true;
  window.document.getElementById('btn-pull').click();
  await until(() => /尚未配置主同步源/.test(window.document.getElementById('sync-status').textContent), '显示主同步配置提示');

  dom.window.close();
});

test('弹窗：手动立即同步确认后以本地为准替换整个同步组', { skip }, async () => {
  const { chrome, calls } = makeChrome({ sendMessage: async message => {
    if (message.type === 'vault:list') return {
      ok: true,
      configured: true,
      dirty: false,
      lastSyncAt: new Date().toISOString(),
      lastError: null,
      vault: VAULT,
      settings: { syncGroupEnabled: true },
    };
    if (message.type === 'vault:push') return { ok: true, entries: 3 };
    return { ok: true };
  } });
  const dom = new JSDOM(read('src/popup/popup.html'), {
    url: 'https://localhost/popup.html',
    pretendToBeVisual: true,
    runScripts: 'outside-only',
  });
  const w = dom.window;
  w.chrome = chrome;
  const prompts = [];
  w.confirm = message => { prompts.push(message); return prompts.length > 1; };
  w.eval(SHARED.api);
  w.eval(SHARED.util);
  w.eval(SHARED.vault);
  w.eval(read('src/popup/popup.js'));

  await until(() => w.document.querySelectorAll('.entry').length === 2, '弹窗加载');
  const syncButton = w.document.getElementById('sync-btn');
  assert.match(syncButton.getAttribute('aria-label'), /以本地为准/);

  syncButton.click();
  assert.equal(prompts.length, 1);
  assert.match(prompts[0], /整个同步组/);
  assert.match(prompts[0], /远端独有账号/);
  assert.match(prompts[0], /无法验证的来源不会被覆盖/);
  await new Promise(resolve => setTimeout(resolve, 10));
  assert.equal(calls.messages.some(message => message.type === 'vault:push'), false, '取消时不替换远端');

  syncButton.click();
  await until(() => calls.messages.some(message => message.type === 'vault:push'), '发送强制替换请求');
  await until(() => calls.messages.filter(message => message.type === 'vault:list').length > 1, '替换后刷新密码库');
  assert.equal(calls.messages.some(message => message.type === 'vault:sync'), false, '手动点击不触发合并同步');
  assert.equal(prompts.length, 2);
  w.close();
});

test('弹窗：加密未解锁时只显示解锁框，解锁后恢复账号列表', { skip }, async () => {
  const emptyVault = { version: 1, updatedAt: new Date().toISOString(), entries: [], tombstones: {} };
  const responses = [
    {
      ok: true,
      configured: true,
      dirty: false,
      lastSyncAt: null,
      lastError: null,
      encrypted: true,
      locked: true,
      vault: emptyVault,
    },
    {
      ok: true,
      configured: true,
      dirty: false,
      lastSyncAt: new Date().toISOString(),
      lastError: null,
      encrypted: true,
      locked: false,
      vault: VAULT,
    },
  ];
  let listCalls = 0;
  const unlocks = [];
  const { chrome } = makeChrome({
    sendMessage: async (message) => {
      if (message.type === 'vault:list') return responses[Math.min(listCalls++, 1)];
      if (message.type === 'vault:unlock') {
        unlocks.push(message.password);
        return { ok: true, entries: 3 };
      }
      return { ok: true };
    },
  });

  const dom = new JSDOM(read('src/popup/popup.html'), {
    url: 'https://localhost/popup.html',
    pretendToBeVisual: true,
    runScripts: 'outside-only',
  });
  const { window } = dom;
  window.chrome = chrome;
  window.browser = undefined;
  window.close = () => undefined;

  window.eval(SHARED.api);
  window.eval(SHARED.util);
  window.eval(SHARED.vault);
  window.eval(read('src/popup/popup.js'));

  await until(() => window.document.getElementById('lock-box').hidden === false, '显示解锁框');
  assert.equal(window.document.getElementById('site-card').hidden, true);
  assert.equal(window.document.getElementById('lock-btn').hidden, true);
  assert.equal(window.document.getElementById('add-toggle').hidden, true);
  assert.equal(window.document.getElementById('status').textContent, '已加密 · 未解锁');

  window.document.getElementById('unlock-password').value = 'master-pass';
  window.document.getElementById('unlock-btn').click();

  await until(() => unlocks.length === 1, '发送解锁请求');
  assert.equal(unlocks[0], 'master-pass');
  await until(() => window.document.querySelectorAll('.entry').length === 2, '解锁后显示账号');
  assert.equal(window.document.getElementById('lock-box').hidden, true);
  assert.equal(window.document.getElementById('lock-btn').hidden, false);
  dom.window.close();
});

test('设置页：加密状态下可以解锁，未启用时可以设置主密码', { skip }, async () => {
  const settingsLocked = {
    webdavUrl: 'https://dav.example.com/pwdmg/vault.json',
    username: 'me',
    password: 'secret',
    authType: 'basic',
    token: '',
    createDirs: true,
    encryptVault: true,
    autoSave: true,
    autoPrompt: true,
    autoOpenPanel: false,
    autoFillSingle: true,
    confirmPasswordChange: true,
    syncIntervalMin: 15,
  };

  let listResponse = {
    ok: true,
    configured: true,
    dirty: false,
    lastSyncAt: null,
    lastError: null,
    encrypted: true,
    locked: true,
    kdfIterations: 310000,
    vault: { version: 1, updatedAt: new Date().toISOString(), entries: [], tombstones: {} },
    settings: settingsLocked,
  };
  const unlocks = [];
  const enables = [];

  const { chrome } = makeChrome({
    storage: { settings: settingsLocked },
    sendMessage: async (message) => {
      if (message.type === 'vault:list') return listResponse;
      if (message.type === 'vault:unlock') {
        unlocks.push(message.password);
        listResponse = Object.assign({}, listResponse, { locked: false, vault: VAULT, encrypted: true });
        return { ok: true, entries: 3 };
      }
      if (message.type === 'vault:enableEncryption') {
        enables.push(message.password);
        return { ok: true, encrypted: true, entries: 0 };
      }
      return { ok: true };
    },
  });

  const dom = new JSDOM(read('src/options/options.html'), {
    url: 'https://localhost/options.html',
    pretendToBeVisual: true,
    runScripts: 'outside-only',
  });
  const { window } = dom;
  window.chrome = chrome;
  window.browser = undefined;
  window.confirm = () => true;

  window.eval(SHARED.api);
  window.eval(SHARED.util);
  window.eval(SHARED.vault);
  window.eval(SHARED.webdav);
  window.eval(SHARED.csv);
  window.eval(SHARED.store);
  window.eval(read('src/options/options.js'));

  await until(() => window.document.getElementById('enc-unlock').hidden === false, '显示解锁区');
  assert.equal(window.document.getElementById('enc-enable').hidden, true);
  assert.equal(window.document.getElementById('enc-manage').hidden, true);
  assert.match(window.document.getElementById('enc-status').textContent, /锁定/);

  window.document.getElementById('enc-unlock-pass').value = 'master-pass';
  window.document.getElementById('enc-unlock-btn').click();
  await until(() => unlocks.length === 1, '发送解锁请求');
  assert.equal(unlocks[0], 'master-pass');
  await until(() => window.document.getElementById('enc-manage').hidden === false, '解锁后显示管理区');
  assert.equal(window.document.getElementById('enc-unlock').hidden, true);
  assert.match(window.document.getElementById('enc-status').textContent, /已启用加密/);

  dom.window.close();
});

test('设置页：已解锁且远端冲突时可直接验证，不要求手动锁定', { skip }, async () => {
  const settings = { autoSave: true, autoPrompt: true, autoOpenPanel: false, autoFillSingle: true,
    allowSubdomains: true, confirmPasswordChange: true, syncIntervalMin: 15 };
  let listResponse = {
    ok: true, configured: true, dirty: true, lastSyncAt: null, lastError: '远端同步槽校验失败',
    encrypted: true, locked: false, remoteKeyConflict: true, kdfIterations: 310000,
    vault: VAULT, settings,
  };
  const verifications = [];
  const verificationError = '远端验证未通过：远端没有可验证的加密密码库。本地仍保持解锁，远端文件未修改。';
  let failVerification = true;
  let lockCalls = 0, unlockCalls = 0;
  const { chrome, calls } = makeChrome({
    storage: { settings },
    sendMessage: async message => {
      if (message.type === 'vault:list') return listResponse;
      if (message.type === 'vault:verifyRemote') {
        verifications.push(message.password);
        if (failVerification) {
          return { ok: false, code: 'remote-verify', localUnlocked: true, error: verificationError };
        }
        listResponse = Object.assign({}, listResponse, { remoteKeyConflict: false, lastError: null });
        return { ok: true, remoteVerificationRequired: true, remoteVerified: true };
      }
      if (message.type === 'vault:lock') { lockCalls += 1; return { ok: true }; }
      if (message.type === 'vault:unlock') { unlockCalls += 1; return { ok: true }; }
      return { ok: true };
    },
  });
  const dom = new JSDOM(read('src/options/options.html'), { url: 'https://localhost/options.html', pretendToBeVisual: true, runScripts: 'outside-only' });
  const w = dom.window; w.chrome = chrome; w.confirm = () => true;
  w.eval(SHARED.api); w.eval(SHARED.util); w.eval(SHARED.vault); w.eval(SHARED.webdav); w.eval(SHARED.csv); w.eval(SHARED.store);
  w.eval(read('src/options/options.js'));

  await until(() => w.document.getElementById('enc-unlock').hidden === false, '显示远端验证输入');
  assert.equal(w.document.getElementById('enc-manage').hidden, false);
  assert.equal(w.document.getElementById('enc-verify-hint').hidden, false);
  assert.match(w.document.getElementById('enc-unlock-btn').textContent, /验证远端/);
  w.document.getElementById('enc-unlock-pass').value = 'same-master-password';
  w.document.getElementById('enc-unlock-btn').click();
  await until(() => verifications.length === 1, '发送远端验证');
  await until(() => w.document.getElementById('enc-unlock-msg').textContent === verificationError, '显示远端验证原始错误');
  assert.equal(w.document.getElementById('enc-unlock-msg').textContent, verificationError, '页面不重复拼接后台已经返回的错误前缀');
  assert.equal(w.document.getElementById('enc-unlock').hidden, false, '失败后保留远端验证入口');

  failVerification = false;
  w.document.getElementById('enc-unlock-pass').value = 'same-master-password';
  w.document.getElementById('enc-unlock-btn').click();
  await until(() => verifications.length === 2, '再次发送远端验证');
  await until(() => w.document.getElementById('enc-unlock').hidden, '验证成功后隐藏输入');
  assert.deepEqual(verifications, ['same-master-password', 'same-master-password']);
  assert.equal(unlockCalls, 0);
  assert.equal(lockCalls, 0);
  assert.equal(calls.messages.some(message => message.type === 'vault:lock'), false);
  w.close();
});

test('设置页：未加密时可以设置主密码启用加密', { skip }, async () => {
  const settingsPlain = {
    webdavUrl: 'https://dav.example.com/pwdmg/vault.json',
    username: 'me',
    password: 'secret',
    authType: 'basic',
    token: '',
    createDirs: true,
    encryptVault: false,
    autoSave: true,
    autoPrompt: true,
    autoOpenPanel: false,
    autoFillSingle: true,
    confirmPasswordChange: true,
    syncIntervalMin: 15,
  };

  let listResponse = {
    ok: true,
    configured: true,
    dirty: false,
    lastSyncAt: new Date().toISOString(),
    lastError: null,
    encrypted: false,
    locked: false,
    vault: VAULT,
    settings: settingsPlain,
  };
  const enables = [];

  const { chrome } = makeChrome({
    storage: { settings: settingsPlain },
    sendMessage: async (message) => {
      if (message.type === 'vault:list') return listResponse;
      if (message.type === 'vault:enableEncryption') {
        enables.push(message.password);
        listResponse = Object.assign({}, listResponse, { encrypted: true, locked: false });
        return { ok: true, encrypted: true, entries: 3 };
      }
      return { ok: true };
    },
  });

  const dom = new JSDOM(read('src/options/options.html'), {
    url: 'https://localhost/options.html',
    pretendToBeVisual: true,
    runScripts: 'outside-only',
  });
  const { window } = dom;
  window.chrome = chrome;
  window.browser = undefined;
  window.confirm = () => true;

  window.eval(SHARED.api);
  window.eval(SHARED.util);
  window.eval(SHARED.vault);
  window.eval(SHARED.webdav);
  window.eval(SHARED.csv);
  window.eval(SHARED.store);
  window.eval(read('src/options/options.js'));

  await until(() => window.document.getElementById('enc-enable').hidden === false, '显示启用区');
  assert.match(window.document.getElementById('enc-status').textContent, /未启用加密/);

  window.document.getElementById('enc-pass1').value = 'master-pass';
  window.document.getElementById('enc-pass2').value = 'master-pass';
  window.document.getElementById('enc-enable-btn').click();

  await until(() => enables.length === 1, '发送启用请求');
  assert.equal(enables[0], 'master-pass');
  await until(() => window.document.getElementById('enc-manage').hidden === false, '启用后进入管理区');
  assert.equal(window.document.getElementById('enc-enable').hidden, true);
  dom.window.close();
});

test('设置页：导入 Chrome 密码 CSV（预览统计 + 跳过已存在）', { skip }, async () => {
  const settings = {
    webdavUrl: 'https://dav.example.com/pwdmg/vault.json',
    username: 'me',
    password: 'secret',
    authType: 'basic',
    token: '',
    createDirs: true,
    encryptVault: false,
    autoSave: true,
    autoPrompt: true,
    autoOpenPanel: true,
    autoFillSingle: true,
    confirmPasswordChange: true,
    syncIntervalMin: 15,
  };
  const sent = [];
  const { chrome } = makeChrome({
    storage: { settings },
    sendMessage: async (message) => {
      sent.push(message);
      if (message.type === 'vault:list') {
        return {
          ok: true,
          configured: true,
          dirty: false,
          lastSyncAt: null,
          lastError: null,
          encrypted: false,
          locked: false,
          vault: VAULT,
          settings,
        };
      }
      if (message.type === 'vault:importEntries') {
        return {
          ok: true,
          added: message.entries.length,
          updated: 0,
          conflicts: 0,
          unchanged: 0,
          invalid: 0,
          sync: { ok: true },
        };
      }
      return { ok: true };
    },
  });

  const dom = new JSDOM(read('src/options/options.html'), {
    url: 'https://localhost/options.html',
    pretendToBeVisual: true,
    runScripts: 'outside-only',
  });
  const { window } = dom;
  window.chrome = chrome;
  window.browser = undefined;
  window.confirm = () => true;

  window.eval(SHARED.api);
  window.eval(SHARED.util);
  window.eval(SHARED.vault);
  window.eval(SHARED.webdav);
  window.eval(SHARED.csv);
  window.eval(SHARED.store);
  window.eval(read('src/options/options.js'));

  await until(() => window.document.querySelectorAll('#vault-list li').length === 3, '渲染密码库列表');

  const csv = [
    'name,url,username,password,note',
    'GitHub,https://github.com/login,alice,pw-new,工作',
    'Mail,https://mail.example.com,bob,pw-bob,',
    'App,android://hash@com.example/,carol,pw-app,',
  ].join('\r\n');

  const input = window.document.getElementById('file-import');
  window.TextDecoder = TextDecoder;
  const file = { name: 'Chrome 密码.csv', arrayBuffer: async () => new TextEncoder().encode(csv).buffer };
  Object.defineProperty(input, 'files', { value: [file], configurable: true });
  input.dispatchEvent(new window.Event('change'));

  await until(() => /导入完成/.test(window.document.getElementById('sync-status').textContent), '显示导入结果');

  const importCall = sent.find((m) => m.type === 'vault:importEntries');
  assert.ok(importCall, '应该发送 vault:importEntries');
  assert.equal(importCall.entries.length, 2, 'android:// 条目应被跳过');
  assert.equal(importCall.overwrite, false, '默认不覆盖已有密码');
  // jsdom 里的数组属于另一个 realm，比较字符串更稳
  assert.equal(
    Array.from(importCall.entries, (e) => [e.host, e.username, e.password].join('|')).join(','),
    'github.com|alice|pw-new,mail.example.com|bob|pw-bob'
  );
  assert.match(window.document.getElementById('sync-status').textContent, /新增 2/);
  const callsBefore = sent.filter(m => m.type === 'vault:importEntries').length;
  const broken = new Uint8Array([0xff, 0xfe]);
  Object.defineProperty(input, 'files', { value: [{ name: 'bad.csv', arrayBuffer: async () => broken.buffer }], configurable: true });
  input.dispatchEvent(new window.Event('change'));
  await until(() => /UTF-8/.test(window.document.getElementById('sync-status').textContent), '拒绝无效 UTF-8');
  assert.equal(sent.filter(m => m.type === 'vault:importEntries').length, callsBefore);

  dom.window.close();
});

test('设置页：手动立即同步确认后以本地为准替换远端', { skip }, async () => {
  const old = new Date(Date.now() - 30 * 86400000).toISOString();
  const settings = {
    webdavUrl: 'https://dav.example.com/pwdmg/vault.json',
    username: 'me',
    password: 'secret',
    authType: 'basic',
    token: '',
    createDirs: true,
    autoSave: true,
    autoPrompt: true,
    autoOpenPanel: false,
    autoFillSingle: true,
    syncIntervalMin: 30,
    lastExportAt: old,
  };

  const { chrome, calls } = makeChrome({
    storage: { settings },
    sendMessage: async (message) => {
      if (message.type === 'vault:list') {
        return {
          ok: true,
          configured: true,
          dirty: false,
          lastSyncAt: new Date().toISOString(),
          lastError: null,
          vault: VAULT,
          settings,
        };
      }
      if (message.type === 'vault:history') {
        return {
          ok: true,
          items: [
            { at: new Date().toISOString(), kind: 'remote', bytes: 2048, entries: 2, encrypted: false },
            { at: old, kind: 'before-import', bytes: 4096, entries: 3, encrypted: true },
          ],
        };
      }
      if (message.type === 'vault:push') return { ok: true, entries: 3 };
      return { ok: true };
    },
  });

  const dom = new JSDOM(read('src/options/options.html'), {
    url: 'https://localhost/options.html',
    pretendToBeVisual: true,
    runScripts: 'outside-only',
  });
  const { window } = dom;
  window.chrome = chrome;
  window.browser = undefined;
  const confirmations = [];
  let acceptConfirmation = false;
  window.confirm = message => { confirmations.push(message); return acceptConfirmation; };

  window.eval(SHARED.api);
  window.eval(SHARED.util);
  window.eval(SHARED.vault);
  window.eval(SHARED.webdav);
  window.eval(SHARED.csv);
  window.eval(SHARED.store);
  window.eval(read('src/options/options.js'));

  await until(() => window.document.querySelectorAll('#history-list li').length === 2, '渲染快照列表');
  const rows = Array.from(window.document.querySelectorAll('#history-list li'));
  assert.equal(window.document.getElementById('history-empty').hidden, true);
  assert.equal(rows[0].querySelector('button').textContent, '恢复');
  assert.match(rows[0].querySelector('.kind').textContent, /2 个账号/);
  assert.match(rows[1].querySelector('.kind').textContent, /密文/);

  // 超过一周没导出要提醒
  const hint = window.document.getElementById('export-hint');
  assert.match(hint.textContent, /超过一周/);
  assert.equal(hint.dataset.state, 'warn');

  // 手动同步确认后使用强制本地替换；取消时不发请求。
  const syncButton = window.document.getElementById('btn-sync');
  assert.equal(syncButton.textContent, '立即同步（以本地为准）');
  assert.equal(window.document.getElementById('btn-push'), null, '移除重复的单独覆盖按钮');
  syncButton.click();
  assert.equal(confirmations.length, 1);
  assert.match(confirmations[0], /远端独有账号/);
  assert.match(confirmations[0], /条件创建/);
  await new Promise(resolve => setTimeout(resolve, 10));
  assert.equal(calls.messages.some(m => m.type === 'vault:push'), false, '取消确认后不触发替换');

  acceptConfirmation = true;
  syncButton.click();
  await until(() => calls.messages.some((m) => m.type === 'vault:push'), '发送 vault:push');
  await until(() => /已用本地覆盖远端/.test(window.document.getElementById('sync-status').textContent), '显示替换结果');
  assert.equal(confirmations.length, 2);
  assert.equal(calls.messages.some(m => m.type === 'vault:sync'), false, '手动点击不走合并同步');

  dom.window.close();
});

test('设置页：未确认本地写入状态下导出需明确二次确认并显示警告', { skip }, async () => {
  const settings = { autoSave: true, encryptVault: false };
  const { chrome } = makeChrome({
    storage: { settings },
    sendMessage: async message => {
      if (message.type === 'vault:list') return { ok: true, configured: false, dirty: true, encrypted: false, locked: false, vault: VAULT, settings };
      if (message.type === 'vault:export') return { ok: true, text: '{"entries":[]}', entries: 0, warning: '本地密码库写入结果无法确认；请重新启动扩展并核对数据。' };
      return { ok: true };
    },
  });
  const dom = new JSDOM(read('src/options/options.html'), { url: 'https://localhost/options.html', pretendToBeVisual: true, runScripts: 'outside-only' });
  const { window } = dom;
  window.chrome = chrome; window.browser = undefined;
  const prompts = []; let downloads = 0;
  window.confirm = message => { prompts.push(message); return !/仍要导出/.test(message); };
  window.URL.createObjectURL = () => 'blob:test'; window.URL.revokeObjectURL = () => undefined;
  window.HTMLAnchorElement.prototype.click = function () { downloads++; };
  window.eval(SHARED.api); window.eval(SHARED.util); window.eval(SHARED.vault); window.eval(SHARED.webdav); window.eval(SHARED.csv); window.eval(SHARED.store);
  window.eval(read('src/options/options.js'));
  await until(() => window.document.getElementById('vault-count').textContent === String(VAULT.entries.length), '设置页加载密码库');
  window.document.getElementById('btn-export').click();
  await until(() => /已取消不确定状态下的导出/.test(window.document.getElementById('sync-status').textContent), '警告取消结果');
  assert.equal(downloads, 0, '用户拒绝警告后不应下载');
  assert.ok(prompts.some(message => /可能包含尚未落盘的变更/.test(message)));
  window.confirm = message => { prompts.push(message); return true; };
  window.document.getElementById('btn-export').click();
  await until(() => downloads === 1, '确认后下载恢复副本');
  assert.equal(window.document.getElementById('sync-status').dataset.state, 'warn');
  assert.match(window.document.getElementById('sync-status').textContent, /不应视为已保存版本/);
  dom.window.close();
});

test('设置页：后台留下严重提示时显示横幅，点「知道了」可清除', { skip }, async () => {
  const settings = {
    webdavUrl: 'https://dav.example.com/pwdmg/vault.json',
    authType: 'basic',
    username: 'me',
    password: 'secret',
    token: '',
    createDirs: true,
  };
  const notice = '远端密码库是明文，本地也找不到主密码参数，主密码加密已失效。';

  const { chrome, calls } = makeChrome({
    storage: { settings },
    sendMessage: async (message) => {
      if (message.type === 'vault:list') {
        return {
          ok: true,
          configured: true,
          dirty: false,
          lastSyncAt: new Date().toISOString(),
          lastError: null,
          encrypted: false,
          locked: false,
          notice,
          vault: VAULT,
          settings,
        };
      }
      if (message.type === 'vault:clearNotice') return { ok: true };
      return { ok: true };
    },
  });

  const dom = new JSDOM(read('src/options/options.html'), {
    url: 'https://localhost/options.html',
    pretendToBeVisual: true,
    runScripts: 'outside-only',
  });
  const { window } = dom;
  window.chrome = chrome;
  window.browser = undefined;

  window.eval(SHARED.api);
  window.eval(SHARED.util);
  window.eval(SHARED.vault);
  window.eval(SHARED.webdav);
  window.eval(SHARED.csv);
  window.eval(SHARED.store);
  window.eval(read('src/options/options.js'));

  await until(() => window.document.getElementById('notice-bar').hidden === false, '显示提示横幅');
  assert.equal(window.document.getElementById('notice-text').textContent, notice);
  assert.equal(window.document.getElementById('notice-bar').dataset.state, 'error');

  window.document.getElementById('notice-dismiss').click();
  await until(() => calls.messages.some((m) => m.type === 'vault:clearNotice'), '发送清除提示请求');
  await until(() => window.document.getElementById('notice-bar').hidden === true, '横幅收起');

  dom.window.close();
});

test('设置页：同步状态与提示横幅不重复显示同一错误', { skip }, async () => {
  const error = '同步历史无法验证：当前主密码不匹配；远端文件未修改';
  const settings = { autoSave: true, autoPrompt: true, autoOpenPanel: false, autoFillSingle: true,
    allowSubdomains: true, confirmPasswordChange: true, syncIntervalMin: 15 };
  const { chrome } = makeChrome({
    storage: { settings },
    sendMessage: async message => {
      if (message.type === 'vault:list') return {
        ok: true, configured: true, lastError: error, notice: error, encrypted: false,
        locked: false, vault: VAULT, settings,
      };
      if (message.type === 'vault:history') return { ok: true, items: [] };
      return { ok: true };
    },
  });
  const dom = new JSDOM(read('src/options/options.html'), {
    url: 'https://localhost/options.html', pretendToBeVisual: true, runScripts: 'outside-only',
  });
  const w = dom.window; w.chrome = chrome;
  w.eval(SHARED.api); w.eval(SHARED.util); w.eval(SHARED.vault); w.eval(SHARED.webdav); w.eval(SHARED.csv); w.eval(SHARED.store);
  w.eval(read('src/options/options.js'));

  await until(() => w.document.getElementById('sync-status').textContent.includes(error), '显示同步错误');
  assert.equal(w.document.getElementById('notice-bar').hidden, true, '同一错误已在同步状态显示，不重复显示横幅');
  assert.equal(w.document.getElementById('notice-text').textContent, '');
  w.close();
});

test('弹窗：后台提示（如加密参数丢失）会在横幅里显示', { skip }, async () => {
  const notice = '远端密码库是明文，本地也找不到主密码参数，主密码加密已失效。';
  const { chrome } = makeChrome({
    sendMessage: async (message) => {
      if (message.type === 'vault:list') {
        return {
          ok: true,
          configured: true,
          dirty: false,
          lastSyncAt: new Date().toISOString(),
          lastError: null,
          locked: false,
          notice,
          vault: VAULT,
        };
      }
      return { ok: true };
    },
  });

  const dom = new JSDOM(read('src/popup/popup.html'), {
    url: 'https://localhost/popup.html',
    pretendToBeVisual: true,
    runScripts: 'outside-only',
  });
  const { window } = dom;
  window.chrome = chrome;
  window.browser = undefined;
  window.close = () => undefined;

  window.eval(SHARED.api);
  window.eval(SHARED.util);
  window.eval(SHARED.vault);
  window.eval(read('src/popup/popup.js'));

  await until(() => window.document.getElementById('banner').hidden === false, '显示提示横幅');
  assert.equal(window.document.getElementById('banner-text').textContent, notice);
  assert.equal(window.document.getElementById('banner-action').textContent, '打开设置');

  dom.window.close();
});

/* ------------------------------------------------------------------ *
 * 「在本机记住」的状态显示：必须能看出现在是什么状态、还剩几天
 * ------------------------------------------------------------------ */

function bootOptions(overrides) {
  const { chrome } = makeChrome(overrides);
  const dom = new JSDOM(read('src/options/options.html'), {
    url: 'https://localhost/options.html',
    pretendToBeVisual: true,
    runScripts: 'outside-only',
  });
  const { window } = dom;
  window.chrome = chrome;
  window.browser = undefined;
  window.eval(SHARED.api);
  window.eval(SHARED.util);
  window.eval(SHARED.vault);
  window.eval(SHARED.webdav);
  window.eval(SHARED.csv);
  window.eval(SHARED.store);
  window.eval(read('src/options/options.js'));
  return dom;
}

function bootBackupSettings(overrides) {
  const { chrome, calls } = makeChrome(overrides);
  const dom = new JSDOM(read('src/options/options.html'), {
    url: 'https://localhost/options.html',
    pretendToBeVisual: true,
    runScripts: 'outside-only',
  });
  const { window } = dom;
  window.chrome = chrome;
  window.browser = undefined;
  window.eval(SHARED.api);
  window.eval(SHARED.store);
  window.PwdmgBackupProviders = {};
  window.HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  window.HTMLDialogElement.prototype.close = function () {
    if (!this.open) return;
    this.open = false;
    this.dispatchEvent(new window.Event('close'));
  };
  window.eval(read('src/options/backup.js'));
  return { dom, calls };
}

function rememberStatus(overrides) {
  return Object.assign(
    {
      on: true,
      days: 7,
      active: true,
      expiresAt: new Date(Date.now() + 5 * 86400000).toISOString(),
      savedAt: new Date(Date.now() - 2 * 86400000).toISOString(),
      remainingMs: 5 * 86400000,
      remainingDays: 5,
      expired: false,
    },
    overrides || {}
  );
}

test('设置页：本机记住显示「已生效 · 还剩 N 天」', { skip }, async () => {
  const remember = rememberStatus();
  const dom = bootOptions({
    sendMessage: async (message) => {
      if (message.type === 'vault:list') {
        return {
          ok: true,
          configured: true,
          dirty: false,
          lastSyncAt: new Date().toISOString(),
          lastError: null,
          encrypted: true,
          locked: false,
          kdfIterations: 310000,
          remember,
          vault: VAULT,
          settings: { rememberDevice: true, rememberDeviceDays: 7 },
        };
      }
      return { ok: true };
    },
  });
  const { window } = dom;

  await until(() => window.document.querySelectorAll('#vault-list li').length === 3, '渲染密码库');
  const status = window.document.getElementById('enc-remember-status');
  assert.match(status.textContent, /已生效/);
  assert.match(status.textContent, /还剩 5 天/);
  assert.match(status.textContent, /共 7 天/);
  assert.equal(status.dataset.state, 'ok');
  assert.equal(window.document.getElementById('enc-remember').hidden, false);
  dom.window.close();
});

test('设置页：本机记住的过期 / 未开启 / 永久三种状态都有明确文案', { skip }, async () => {
  const cases = [
    { remember: rememberStatus({ active: false, expired: true, remainingMs: null, remainingDays: null }), re: /已过期/ },
    { remember: rememberStatus({ on: false, active: false, expiresAt: null }), re: /未开启/ },
    { remember: rememberStatus({ expiresAt: null, remainingMs: null, remainingDays: null, days: 0 }), re: /永久/ },
    { remember: rememberStatus({ active: false, expiresAt: null, remainingMs: null }), re: /尚未写入本机/ },
  ];

  for (const item of cases) {
    const dom = bootOptions({
      sendMessage: async (message) => {
        if (message.type === 'vault:list') {
          return {
            ok: true,
            configured: true,
            dirty: false,
            lastSyncAt: new Date().toISOString(),
            lastError: null,
            encrypted: true,
            locked: true,
            remember: item.remember,
            vault: { version: 1, updatedAt: new Date().toISOString(), entries: [], tombstones: {} },
            settings: { rememberDevice: !!item.remember.on, rememberDeviceDays: 7 },
          };
        }
        return { ok: true };
      },
    });
    const { window } = dom;
    await until(() => /状态：/.test(window.document.getElementById('enc-remember-status').textContent), '渲染状态');
    assert.match(window.document.getElementById('enc-remember-status').textContent, item.re);
    dom.window.close();
  }
});

test('弹窗：状态栏显示「本机已记住 · 还剩 N 天」', { skip }, async () => {
  const remember = rememberStatus({ remainingDays: 3, remainingMs: 3 * 86400000 });
  const vaultList = {
    ok: true,
    configured: true,
    dirty: false,
    lastSyncAt: new Date().toISOString(),
    lastError: null,
    encrypted: true,
    locked: true,
    remember,
    vault: VAULT,
  };
  const { chrome } = makeChrome({
    sendMessage: async (message) => {
      if (message.type === 'vault:list') return vaultList;
      return { ok: true };
    },
  });
  const dom = new JSDOM(read('src/popup/popup.html'), {
    url: 'https://localhost/popup.html',
    pretendToBeVisual: true,
    runScripts: 'outside-only',
  });
  const { window } = dom;
  window.chrome = chrome;
  window.browser = undefined;
  window.close = () => undefined;
  window.eval(SHARED.api);
  window.eval(SHARED.util);
  window.eval(SHARED.vault);
  window.eval(read('src/popup/popup.js'));

  await until(() => /本机已记住/.test(window.document.getElementById('status').textContent), '状态栏显示记住信息');
  const text = window.document.getElementById('status').textContent;
  assert.match(text, /已加密 · 未解锁/);
  assert.match(text, /还剩 3 天/);
  dom.window.close();
});

test('设置页：连接配置备份与密码库同步分区，且不再显示旧 WebDAV 表单或迁移入口', { skip }, () => {
  const dom = new JSDOM(read('src/options/options.html'));
  const document = dom.window.document;
  const cards = [...document.querySelectorAll('main > section.card')];
  assert.deepEqual(cards.map((card) => card.querySelector('h2').textContent.trim().replace(/\s+/g, ' ')), [
    '主密码与加密', '连接来源与配置备份', '自动记录与填充', '密码库同步与数据', '密码库',
  ]);
  assert.equal(document.querySelector('#wd-url'), null);
  assert.equal(document.querySelector('#main-webdav'), null);
  assert.ok(cards[1].querySelector('#backup-sources'));
  assert.ok(cards[1].querySelector('#sync-source-status'));
  assert.equal(document.querySelector('#backup-legacy-details'), null);
  assert.equal(document.querySelector('#backup-use-legacy'), null);
  assert.ok(cards[1].querySelector('#backup-upload'));
  assert.match(read('src/options/options.css'), /input:not\(\[type\]\)/);
  dom.window.close();
});

test('设置页：本机记住与有效期同一行，永久有效期显示为零', { skip }, async () => {
  const settings = { rememberDevice: true, rememberDeviceDays: 0 };
  const dom = bootOptions({
    storage: { settings },
    sendMessage: async message => message.type === 'vault:list'
      ? { ok: true, encrypted: true, locked: true, settings, remember: rememberStatus({ active: false, days: 0 }), vault: VAULT }
      : { ok: true },
  });
  const { window } = dom, { document } = window;
  const style = document.createElement('style'); style.textContent = read('src/options/options.css'); document.head.appendChild(style);
  await until(() => document.getElementById('enc-remember').hidden === false, '本机记住选项');
  const check = document.getElementById('enc-remember-chk');
  const days = document.getElementById('enc-remember-days');
  const row = document.querySelector('.remember-row');
  assert.ok(row.contains(check) && row.contains(days));
  assert.equal(window.getComputedStyle(row).display, 'flex');
  assert.equal(window.getComputedStyle(row).flexWrap, 'wrap');
  assert.equal(window.getComputedStyle(days.closest('label')).flexDirection, 'row');
  assert.equal(days.value, '0');
  assert.equal(days.disabled, false);
  assert.equal(days.closest('label').textContent.replace(/\s/g, ''), '有效期（天）');
  dom.window.close();
});

test('设置页：留空有效期不会误开启永久记住', { skip }, async () => {
  const messages = [], settings = { rememberDevice: false, rememberDeviceDays: 7 };
  const dom = bootOptions({ storage: { settings }, sendMessage: async message => {
    messages.push(message);
    if (message.type === 'vault:list') return { ok: true, encrypted: true, locked: true, settings, remember: { on: false }, vault: VAULT };
    return { ok: true };
  } });
  const w = dom.window, d = w.document;
  await until(() => d.getElementById('enc-remember').hidden === false, '本机记住选项');
  d.getElementById('enc-remember-days').value = '';
  const check = d.getElementById('enc-remember-chk'); check.checked = true;
  check.dispatchEvent(new w.Event('change'));
  assert.match(d.getElementById('enc-remember-msg').textContent, /0 至 365/);
  assert.equal(check.checked, false);
  assert.equal(d.getElementById('enc-remember-days').value, '7');
  assert.equal(messages.some(m => m.type === 'vault:rememberDevice'), false);
  dom.window.close();
});

test('设置页：存储源名称、类型和备份状态在行内纵向居中', { skip }, () => {
  const dom = new JSDOM(read('src/options/options.html'));
  const { window } = dom, { document } = window;
  const style = document.createElement('style'); style.textContent = read('src/options/options.css'); document.head.appendChild(style);
  const row = document.createElement('tr');
  for (const value of ['S1', 'WebDAV', '已启用', '操作']) {
    const cell = document.createElement('td'); cell.textContent = value; row.appendChild(cell);
  }
  document.getElementById('backup-sources').appendChild(row);
  for (const cell of [...row.cells].slice(0, 3)) assert.equal(window.getComputedStyle(cell).verticalAlign, 'middle');
  dom.window.close();
});

test('设置页：WebDAV 地址的说明不再把输入框挤低于用户名', { skip }, () => {
  const dom = new JSDOM(read('src/options/options.html'));
  const { window } = dom, { document } = window;
  const style = document.createElement('style'); style.textContent = read('src/options/options.css'); document.head.appendChild(style);
  const url = document.getElementById('backup-url');
  const urlLabel = url.parentElement;
  const userLabel = document.getElementById('backup-user').parentElement;
  const help = urlLabel.querySelector('.backup-field-hint');
  assert.equal(urlLabel.querySelector('span').textContent, 'WebDAV 文件 HTTPS 地址');
  assert.ok(help.textContent.includes('配置备份使用独立 -config 文件'));
  const children = Array.from(urlLabel.children);
  assert.ok(children.indexOf(url) < children.indexOf(help));
  assert.equal(window.getComputedStyle(help).fontSize, '11.5px');
  assert.equal(userLabel.querySelector('span').textContent, '用户名');
  dom.window.close();
});

test('共享电脑模式只禁用本机记住，自动提示、展开、填充可配置并保存', { skip }, async () => {
  const storage = { settings: { sharedMode: false, rememberDevice: true, rememberDeviceDays: 7, autoPrompt: true, autoOpenPanel: true, autoFillSingle: true } };
  const saved = [];
  const dom = bootOptions({ storage, onSet: data => { Object.assign(storage, data); saved.push(data); }, sendMessage: async message => {
    if (message.type === 'vault:list') return { ok: true, encrypted: true, locked: false, settings: storage.settings, remember: rememberStatus(), vault: VAULT };
    return { ok: true };
  } });
  const w = dom.window, d = w.document;
  await until(() => d.getElementById('enc-remember').hidden === false, '设置页加载');
  const shared = d.getElementById('opt-shared'); shared.checked = true; shared.dispatchEvent(new w.Event('change'));
  await until(() => saved.some(item => item.settings && item.settings.sharedMode), '保存共享模式');
  for (const id of ['opt-autoprompt', 'opt-autoopen', 'opt-autofill']) {
    assert.equal(d.getElementById(id).disabled, false, id);
    assert.equal(d.getElementById(id).checked, true, id);
  }
  assert.equal(d.getElementById('enc-remember-chk').disabled, true);
  assert.equal(d.getElementById('enc-remember-chk').checked, false);
  assert.equal(storage.settings.rememberDevice, false);
  assert.equal(storage.settings.autoPrompt, true);
  assert.equal(storage.settings.autoOpenPanel, true);
  assert.equal(storage.settings.autoFillSingle, true);
  const autoFill = d.getElementById('opt-autofill'); autoFill.checked = false; autoFill.dispatchEvent(new w.Event('change'));
  await until(() => storage.settings.autoFillSingle === false, '保存关闭自动填充');
  autoFill.checked = true; autoFill.dispatchEvent(new w.Event('change'));
  await until(() => storage.settings.autoFillSingle === true, '保存开启自动填充');
  assert.equal(storage.settings.sharedMode, true);
  dom.window.close();
});

test('同步与数据展示当前源名称，兼容原有源与未配置状态', { skip }, async () => {
  const storage = { settings: { syncSourceId: 'id-1', webdavUrl: 'https://example.com/vault.json' } };
  const dom = bootOptions({ storage, sendMessage: async message => message.type === 'vault:list'
    ? { ok: true, encrypted: true, locked: true, configured: true, vault: VAULT, settings: storage.settings }
    : { ok: true } });
  const w = dom.window, d = w.document;
  const label = d.getElementById('current-sync-source');
  await until(() => label.textContent.includes('解锁后显示名称'), '旧源名称提示');
  w.dispatchEvent(new w.CustomEvent('pwdmg-backup-sources-updated', { detail: [{ id: 'other', name: 'Other' }, { id: 'id-1', name: 'S1' }] }));
  assert.equal(label.textContent, '当前主同步源：S1');
  w.dispatchEvent(new w.CustomEvent('pwdmg-backup-sources-updated', { detail: [{ id: 'id-1', name: '<b>新名称</b>' }] }));
  assert.equal(label.textContent, '当前主同步源：<b>新名称</b>'); assert.equal(label.querySelector('b'), null);
  w.dispatchEvent(new w.CustomEvent('pwdmg-backup-sources-updated', { detail: null }));
  assert.match(label.textContent, /解锁后显示名称/);
  storage.settings = { syncSourceId: 'id-2', syncSourceName: '云端', webdavUrl: 'https://example.com/vault.json' };
  w.dispatchEvent(new w.Event('pwdmg-sync-settings-changed'));
  await until(() => label.textContent === '当前主同步源：云端', '新主同步源名称');
  storage.settings = { webdavUrl: 'https://example.com/vault.json' };
  w.dispatchEvent(new w.Event('pwdmg-sync-settings-changed'));
  await until(() => label.textContent === '当前主同步源：原 WebDAV 同步连接', '旧版 WebDAV');
  storage.settings = {};
  w.dispatchEvent(new w.Event('pwdmg-sync-settings-changed'));
  await until(() => label.textContent === '当前主同步源：未配置', '未配置');
  dom.window.close();
});

test('设置页：不再要求 WebDAV 多槽旧设备确认，行为设置可正常保存', { skip }, async () => {
  const url = 'https://dav.example/vault.json';
  const storage = { settings: { webdavUrl: url, webdavRotationConsent: url, autoPrompt: true } };
  const dom = bootOptions({ storage, onSet: data => Object.assign(storage, data), sendMessage: async message => {
    if (message.type === 'vault:list') return { ok: true, configured: true, encrypted: false, locked: false, settings: { autoPrompt: true, sharedMode: false }, vault: VAULT };
    return { ok: true };
  } });
  const w = dom.window, d = w.document;
  try {
    assert.equal(d.getElementById('opt-rotation-consent'), null);
    await until(() => d.getElementById('vault-meta').textContent.includes('账号'), '密码库加载');
    const prompt = d.getElementById('opt-autoprompt'); prompt.checked = false; prompt.dispatchEvent(new w.Event('change'));
    await until(() => storage.settings.autoPrompt === false, '行为设置保存');
    assert.equal(w.PwdmgStore.normalizeSettings(storage.settings).webdavRotationConsent, undefined);
  } finally { dom.window.close(); }
});

test('弹窗收到锁定通知立即清空密码及编辑框，旧加载响应不能恢复明文', { skip }, async () => {
  let listCalls = 0, release, arrived;
  const wait = new Promise(resolve => { arrived = resolve; }), gate = new Promise(resolve => { release = resolve; });
  const response = { ok: true, configured: true, encrypted: true, locked: false, vault: VAULT, settings: {} };
  const { chrome, calls } = makeChrome({ sendMessage: async message => {
    if (message.type === 'vault:list') { if (++listCalls === 2) { arrived(); await gate; } return response; }
    if (message.type === 'vault:push') return { ok: true, entries: 3 };
    return { ok: true };
  } });
  const dom = new JSDOM(read('src/popup/popup.html'), { url: 'https://localhost/popup.html', pretendToBeVisual: true, runScripts: 'outside-only' });
  const w = dom.window; w.chrome = chrome; w.confirm = () => true; w.eval(SHARED.api); w.eval(SHARED.util); w.eval(SHARED.vault); w.eval(read('src/popup/popup.js'));
  await until(() => w.document.querySelectorAll('.entry').length === 2, '弹窗加载');
  const row = w.document.querySelector('.entry');
  const pwLine = row.querySelector('.pw-line');
  [...row.querySelectorAll('button')].find(b => b.textContent === '显示').click();
  assert.notEqual(pwLine.textContent, '');
  [...row.querySelectorAll('button')].find(b => b.textContent === '编辑').click();
  assert.ok(w.document.getElementById('f-password').value);
  w.document.getElementById('sync-btn').click(); await wait;
  assert.equal(calls.messages.some(message => message.type === 'vault:push'), true);
  calls.runtimeListeners.forEach(fn => fn({ type: 'vault:locked' }));
  assert.equal(w.document.getElementById('f-password').value, '');
  assert.equal(pwLine.textContent, '');
  assert.equal(w.document.querySelectorAll('.entry').length, 0);
  assert.equal(w.document.getElementById('lock-box').hidden, false);
  release(); await new Promise(resolve => setTimeout(resolve, 20));
  assert.equal(w.document.querySelectorAll('.entry').length, 0);
  assert.equal(w.document.getElementById('lock-box').hidden, false);
  w.close();
});

test('设置页收到锁定通知清空显示和编辑中的密码，并拒绝过期的加载结果', { skip }, async () => {
  let listCalls = 0, release, arrived;
  const wait = new Promise(resolve => { arrived = resolve; }), gate = new Promise(resolve => { release = resolve; });
  const response = { ok: true, configured: true, encrypted: true, locked: false, vault: VAULT, settings: {} };
  const { chrome, calls } = makeChrome({ sendMessage: async message => {
    if (message.type === 'vault:list') { if (++listCalls === 2) { arrived(); await gate; } return response; }
    if (message.type === 'vault:history') return { ok: true, items: [] };
    return { ok: true };
  } });
  const dom = new JSDOM(read('src/options/options.html'), { url: 'https://localhost/options.html', pretendToBeVisual: true, runScripts: 'outside-only' });
  const w = dom.window; w.chrome = chrome; w.eval(SHARED.api); w.eval(SHARED.util); w.eval(SHARED.vault); w.eval(SHARED.webdav); w.eval(SHARED.csv); w.eval(SHARED.store); w.eval(read('src/options/options.js'));
  await until(() => w.document.querySelectorAll('#vault-list li').length === 3, '设置加载');
  const row = w.document.querySelector('#vault-list li');
  [...row.querySelectorAll('button')].find(b => b.textContent === '编辑').click();
  const editPassword = row.querySelector('.editpanel input[type="text"]:last-child');
  assert.ok(editPassword);
  assert.notEqual(editPassword.value, '');
  w.dispatchEvent(new w.Event('pwdmg-backup-restored')); await wait;
  let lockedEvent = false; w.addEventListener('pwdmg-master-state-changed', e => { if (e.detail.locked) lockedEvent = true; });
  calls.runtimeListeners.forEach(fn => fn({ type: 'vault:locked' }));
  assert.equal(editPassword.value, '');
  assert.equal(w.document.querySelectorAll('#vault-list li').length, 0); assert.equal(lockedEvent, true);
  release(); await new Promise(resolve => setTimeout(resolve, 20));
  assert.equal(w.document.querySelectorAll('#vault-list li').length, 0);
  assert.equal(w.document.getElementById('enc-unlock').hidden, false);
  w.close();
});

test('设置页收到密码库存储变更时重新读取其他页面的更新', { skip }, async () => {
  let vault = VAULT;
  const { chrome, calls } = makeChrome({ sendMessage: async message => {
    if (message.type === 'vault:list') return { ok: true, configured: true, encrypted: false, locked: false, vault, settings: {} };
    if (message.type === 'vault:history') return { ok: true, items: [] };
    return { ok: true };
  } });
  const dom = new JSDOM(read('src/options/options.html'), { url: 'https://localhost/options.html', pretendToBeVisual: true, runScripts: 'outside-only' });
  const w = dom.window; w.chrome = chrome; w.eval(SHARED.api); w.eval(SHARED.util); w.eval(SHARED.vault); w.eval(SHARED.webdav); w.eval(SHARED.csv); w.eval(SHARED.store); w.eval(read('src/options/options.js'));
  await until(() => w.document.querySelectorAll('#vault-list li').length === 3, '设置页初始列表');
  const extra = { ...VAULT.entries[0], id: 'e4', host: 'extra.example', origin: 'https://extra.example', url: 'https://extra.example/', username: 'dave' };
  vault = { ...VAULT, entries: [...VAULT.entries, extra] };
  calls.storageListeners.forEach(listener => listener({ vaultCache: { newValue: {} } }, 'local'));
  await until(() => w.document.querySelectorAll('#vault-list li').length === 4, '设置页响应缓存变更');
  w.close();
});

test('弹窗收到密码库存储变更时重新读取其他页面的更新', { skip }, async () => {
  let vault = VAULT;
  const { chrome, calls } = makeChrome({ sendMessage: async message => {
    if (message.type === 'vault:list') return { ok: true, configured: true, encrypted: false, locked: false, vault, settings: {} };
    return { ok: true };
  } });
  const dom = new JSDOM(read('src/popup/popup.html'), { url: 'https://localhost/popup.html', pretendToBeVisual: true, runScripts: 'outside-only' });
  const w = dom.window; w.chrome = chrome; w.eval(SHARED.api); w.eval(SHARED.util); w.eval(SHARED.vault); w.eval(read('src/popup/popup.js'));
  await until(() => w.document.querySelectorAll('.entry').length === 2, '弹窗初始列表');
  const extra = { ...VAULT.entries[0], id: 'e4', username: 'dave' };
  vault = { ...VAULT, entries: [...VAULT.entries, extra] };
  calls.storageListeners.forEach(listener => listener({ vaultCache: { newValue: {} } }, 'local'));
  await until(() => w.document.querySelectorAll('.entry').length === 3, '弹窗响应缓存变更');
  w.close();
});

test('设置页：验证密码库密码显示进行状态、错误原因和成功结果', { skip }, async () => {
  const source = {
    id: 'remote-source', name: '远端 WebDAV', type: 'webdav', enabled: true,
    sharedSync: true, syncMember: true, syncConsent: true,
    url: 'https://dav.example/vault.json', username: '', secret: '',
  };
  let authorizeCount = 0, releaseFirstAuthorization, markAuthorizationStarted;
  const firstAuthorizationStarted = new Promise(resolve => { markAuthorizationStarted = resolve; });
  const firstAuthorization = new Promise(resolve => { releaseFirstAuthorization = resolve; });
  const storage = { settings: { syncSourceId: 'another-source', syncGroupEnabled: true } };
  const { dom, calls } = bootBackupSettings({ storage, sendMessage: async message => {
    if (message.type === 'configBackup:session') {
      return { ok: true, key: 'config-key', kdf: {}, revision: 'rev-1', sources: [source] };
    }
    if (message.type === 'sync:authorizeMember') {
      authorizeCount++;
      if (authorizeCount === 1) {
        markAuthorizationStarted();
        return firstAuthorization;
      }
      if (authorizeCount === 2) return { ok: true, sources: [source], revision: 'rev-2' };
      return { ok: false, code: 'source-not-found', error: '读取并验证WebDAV 密码库同步文件失败：未找到密码库同步文件（来源地址对应的文件或 -sync-history 历史槽）' };
    }
    return { ok: true };
  } });
  const { window } = dom, { document } = window;
  const submitPassword = async value => {
    await until(() => document.querySelector('dialog input[type="password"]'), '显示同步密码输入框');
    const dialog = document.querySelector('dialog');
    dialog.querySelector('input').value = value;
    dialog.querySelector('form').dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }));
  };
  try {
    document.getElementById('backup-unlock').click();
    await until(() => Array.from(document.querySelectorAll('.storage-row-actions button')).some(button => button.textContent === '验证密码库密码'), '显示验证密码库密码按钮');
    await until(() => document.getElementById('backup-status').textContent.includes('通过主密码解锁'), '打开连接来源设置');
    let sourceRow = document.querySelector('[data-source-id="remote-source"]');
    assert.match(sourceRow.querySelector('.source-status').textContent, /配置备份：已启用/);
    assert.match(sourceRow.querySelector('.source-status').textContent, /同步组成员/);
    storage.settings = { syncSourceId: 'remote-source', syncGroupEnabled: true };
    for (const listener of calls.storageListeners) {
      listener({ settings: { oldValue: { syncSourceId: 'another-source' }, newValue: storage.settings } }, 'local');
    }
    await until(() => document.querySelector('[data-source-id="remote-source"] .source-status').textContent.includes('当前主同步源'), '外部同步设置变化后更新来源角色');
    sourceRow = document.querySelector('[data-source-id="remote-source"]');
    const otherActions = sourceRow.querySelector('.source-more-actions');
    assert.equal(otherActions.querySelector('summary').textContent, '其他操作');
    assert.equal(otherActions.open, false, '次要的配置管理操作默认折叠');
    assert.ok(sourceRow.querySelector('.source-sync-actions button'), '主同步操作应保持直接可见');
    assert.equal(sourceRow.querySelector('.source-sync-actions').textContent.includes('检查配置备份位置'), false);
    otherActions.open = true;
    for (const title of ['编辑来源', '检查配置备份位置', '停用配置备份', '删除来源']) {
      assert.ok(Array.from(otherActions.querySelectorAll('button')).some(button => button.textContent === title), '其他操作区应包含' + title);
    }
    const checkBackup = Array.from(otherActions.querySelectorAll('button')).find(button => button.textContent === '检查配置备份位置');
    assert.ok(checkBackup, '连接测试需明确标记检查的是配置备份位置');
    window.PwdmgBackupProviders.transfer = async () => ({ exists: false });
    checkBackup.click();
    await until(() => document.getElementById('backup-status').textContent.includes('未找到配置备份路径上的文件'), '区分连接可用与备份文件不存在');
    assert.equal(document.getElementById('backup-status').dataset.state, 'warn');

    let keyButton = Array.from(document.querySelectorAll('.storage-row-actions button')).find(button => button.textContent === '验证密码库密码');
    keyButton.click();
    await submitPassword('wrong-password');
    await firstAuthorizationStarted;
    assert.match(document.getElementById('backup-status').textContent, /正在读取“远端 WebDAV”的WebDAV 密码库同步文件并验证主密码/);
    assert.equal(keyButton.disabled, true, '验证期间按钮应禁用，避免重复提交');
    assert.match(document.querySelector('.backup-action-status').textContent, /正在读取WebDAV 密码库同步文件并校验输入的来源主密码/);

    releaseFirstAuthorization({ ok: false, code: 'bad-key', error: '读取并验证WebDAV 密码库同步文件失败：同步历史无法验证：1 个加密同步槽未能通过当前输入的密码校验（可能是密码不匹配、远端密钥不同或密文已损坏；仅凭此结果无法判断密码是否正确）。远端文件未修改；请核对来源密码和文件路径，并保留所有历史槽' });
    await until(() => document.getElementById('backup-status').textContent.includes('密码库密码尚未验证'), '显示非致命验证状态');
    assert.equal(document.getElementById('backup-status').dataset.state, 'warn');
    assert.match(document.getElementById('backup-status').textContent, /没有执行同步或改写远端数据/);
    assert.match(document.querySelector('.backup-action-status').textContent, /输入未能通过远端密文校验/);
    assert.match(document.querySelector('.backup-action-status').textContent, /无法判断密码是否正确/);
    assert.match(document.querySelector('.backup-action-status').textContent, /1 个加密同步槽未能通过当前输入的密码校验/);
    assert.equal(keyButton.disabled, false, '提示后应允许重试');

    keyButton.click();
    await submitPassword('correct-password');
    await until(() => document.getElementById('backup-status').textContent.includes('验证成功'), '显示验证成功');
    assert.equal(authorizeCount, 2);
    assert.match(document.getElementById('backup-status').textContent, /原密码不会保存/);
    assert.match(document.querySelector('.backup-action-status').textContent, /验证成功.*原密码不会保存/);

    keyButton = Array.from(document.querySelectorAll('.storage-row-actions button')).find(button => button.textContent === '验证密码库密码');
    keyButton.click();
    await submitPassword('unused-password');
    await until(() => document.getElementById('backup-status').textContent.includes('密码库密码尚未验证'), '未找到同步文件时显示非错误提示');
    assert.equal(document.getElementById('backup-status').dataset.state, 'warn');
    assert.match(document.querySelector('.backup-action-status').textContent, /未找到此来源地址对应的密码库文件或同步历史槽/);
    assert.doesNotMatch(document.getElementById('backup-status').textContent, /验证失败|密码不正确/);
    assert.equal(authorizeCount, 3);
  } finally { dom.window.close(); }
});

test('设置页锁定态：不把空占位库显示为 0 个账号，也不暴露同步状态', { skip }, async () => {
  const dom = bootOptions({ storage: {}, sendMessage: async message => message.type === 'vault:list'
    ? { ok: true, encrypted: true, locked: true, configured: true, dirty: true, lastSyncAt: Date.now(),
        vault: { version: 1, entries: [], tombstones: {} }, settings: {} }
    : { ok: true } });
  const d = dom.window.document;
  try {
    await until(() => d.getElementById('vault-meta').textContent === '密码库已锁定', '锁定态 meta');
    assert.equal(d.getElementById('vault-count').textContent, '–');
    assert.equal(d.getElementById('vault-empty').hidden, false);
    assert.match(d.getElementById('vault-empty').textContent, /已锁定/);
    assert.doesNotMatch(d.getElementById('vault-meta').textContent, /0 个账号|待上传/);
  } finally { dom.window.close(); }
});

test('设置页搜索：按用户名/站点过滤且重复搜索结果稳定', { skip }, async () => {
  const dom = bootOptions({ storage: {}, sendMessage: async message => message.type === 'vault:list'
    ? { ok: true, encrypted: false, locked: false, configured: false, vault: VAULT, settings: {} }
    : { ok: true } });
  const w = dom.window, d = w.document;
  try {
    await until(() => d.querySelectorAll('#vault-list li').length === 3, '设置页加载密码库');
    const search = d.getElementById('search');
    const type = async (value, rows, label) => {
      search.value = value;
      search.dispatchEvent(new w.Event('input'));
      await until(() => d.querySelectorAll('#vault-list li').length === rows, label);
    };
    await type('alice', 1, '按用户名过滤');
    assert.match(d.getElementById('vault-list').textContent, /alice/);
    await type('EXAMPLE', 2, '按站点过滤（大小写不敏感）');
    await type('alice', 1, '重复搜索命中缓存结果一致');
    await type('', 3, '清空搜索恢复全部');
    assert.equal(d.getElementById('vault-count').textContent, '3');
  } finally { dom.window.close(); }
});

test('设置页：长密码库完整显示在内部滚动区域；搜索可找到末尾账号', { skip }, async () => {
  const vault = {
    ...VAULT,
    entries: Array.from({ length: 1073 }, (_, index) => ({
      ...VAULT.entries[0],
      id: 'bulk-' + index,
      host: 'site-' + String(index).padStart(4, '0') + '.example',
      origin: 'https://site-' + String(index).padStart(4, '0') + '.example',
      url: 'https://site-' + String(index).padStart(4, '0') + '.example/',
      username: 'user-' + String(index).padStart(4, '0'),
      title: 'site-' + String(index).padStart(4, '0'),
      password: 'pw-' + index,
    })),
  };
  const dom = bootOptions({ storage: {}, sendMessage: async message => message.type === 'vault:list'
    ? { ok: true, encrypted: false, locked: false, configured: false, vault, settings: {} }
    : { ok: true } });
  const w = dom.window, d = w.document;
  try {
    await until(() => d.getElementById('vault-count').textContent === '1073' &&
      d.querySelectorAll('#vault-list li').length === 1073, '完整加载长密码库');
    assert.equal(d.getElementById('vault-list-limit'), null, '不截断长列表，也不显示上限提示');
    assert.match(d.querySelector('#vault-list li').textContent, /user-0000/);
    assert.match(d.querySelector('#vault-list li:last-child').textContent, /user-1072/);
    assert.match(read('src/options/options.css'), /\.vault\s*\{[^}]*max-height:\s*min\(65vh,\s*600px\);[^}]*overflow-y:\s*auto;/s,
      '长列表应在自身滚动区域内查看，不应撑长整个设置页');

    const search = d.getElementById('search');
    search.value = 'user-1072';
    search.dispatchEvent(new w.Event('input'));
    await until(() => d.querySelectorAll('#vault-list li').length === 1, '通过搜索找到原列表末尾的账号');
    assert.match(d.getElementById('vault-list').textContent, /user-1072/);
    assert.equal(d.getElementById('vault-count').textContent, '1073', '搜索不改变密码库总数');

    search.value = 'not-found';
    search.dispatchEvent(new w.Event('input'));
    await until(() => d.getElementById('vault-empty').hidden === false, '显示无匹配提示');
    assert.match(d.getElementById('vault-empty').textContent, /没有匹配/);
  } finally { dom.window.close(); }
});
