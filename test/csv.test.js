'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { parse, parseRows } = require('../src/shared/csv.js');

test('CSV：引号里的逗号、换行和 "" 转义', () => {
  const text = 'a,"b,c","d""e"\r\n"x\ny",z,\r\n';
  const rows = parseRows(text);
  assert.deepEqual(rows, [
    ['a', 'b,c', 'd"e'],
    ['x\ny', 'z', ''],
  ]);
});

test('CSV：BOM 与空行会被忽略', () => {
  const rows = parseRows('\uFEFFurl,password\r\n\r\nhttps://a.com,pw\r\n\r\n');
  assert.deepEqual(rows, [
    ['url', 'password'],
    ['https://a.com', 'pw'],
  ]);
});

test('Chrome / Edge：name,url,username,password,note', () => {
  const text = [
    'name,url,username,password,note',
    'GitHub,https://github.com/login,alice,s3cret,工作账号',
    'Mail,https://mail.example.com,bob,pw2,',
  ].join('\r\n');
  const out = parse(text);
  assert.equal(out.ok, true);
  assert.equal(out.format, 'chrome');
  assert.equal(out.stats.rows, 2);
  assert.equal(out.stats.usable, 2);
  assert.deepEqual(
    out.entries.map((e) => [e.host, e.username, e.password, e.title, e.notes]),
    [
      ['github.com', 'alice', 's3cret', 'GitHub', '工作账号'],
      ['mail.example.com', 'bob', 'pw2', 'Mail', ''],
    ]
  );
  assert.equal(out.entries[0].origin, 'https://github.com');
  assert.equal(out.entries[0].url, 'https://github.com/login');
});

test('Bitwarden 表头也能识别', () => {
  const text = [
    'folder,favorite,type,name,login_uri,login_username,login_password,login_totp',
    ',,login,Example,https://example.com,bob,pw-bob,',
  ].join('\n');
  const out = parse(text);
  assert.equal(out.ok, true);
  assert.equal(out.format, 'bitwarden');
  assert.equal(out.entries.length, 1);
  assert.equal(out.entries[0].username, 'bob');
  assert.equal(out.entries[0].password, 'pw-bob');
});

test('Firefox 导出的表头也能识别（url 在第 1 列）', () => {
  const text = [
    'url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged',
    'https://site.example,carol,pw-c,,,guid-1,1700000000,1700000000,1700000000',
  ].join('\n');
  const out = parse(text);
  assert.equal(out.format, 'firefox');
  assert.equal(out.entries.length, 1);
  assert.equal(out.entries[0].host, 'site.example');
  assert.equal(out.entries[0].password, 'pw-c');
});

test('没有表头时按 Chrome 的列序解析', () => {
  const out = parse('T,https://a.example,u,p,\n');
  assert.equal(out.ok, true);
  assert.equal(out.entries[0].host, 'a.example');
  assert.equal(out.entries[0].title, 'T');
});

test('跳过 android:// 与空密码，缺协议时补 https', () => {
  const text = [
    'name,url,username,password,note',
    'App,android://hash@com.example/,u,p,',
    'Empty,https://b.example,v,,',
    'Bare,b.example,w,pw,',
  ].join('\n');
  const out = parse(text);
  assert.equal(out.stats.skippedAndroid, 1);
  assert.equal(out.stats.skippedNoPassword, 1);
  assert.equal(out.entries.length, 1);
  assert.equal(out.entries[0].host, 'b.example');
  assert.equal(out.entries[0].origin, 'https://b.example');
});

test('同站点同用户名出现多次时保留最后一条', () => {
  const text = [
    'name,url,username,password,note',
    'Old,https://x.example,alice,old-pw,',
    'New,https://x.example,alice,new-pw,',
    'Other,https://x.example,bob,pw-bob,',
  ].join('\n');
  const out = parse(text);
  assert.equal(out.entries.length, 2);
  assert.equal(out.stats.merged, 1);
  const alice = out.entries.find((e) => e.username === 'alice');
  assert.equal(alice.password, 'new-pw');
});

test('缺 url / password 列时报告不支持的格式', () => {
  const out = parse('foo,bar\n1,2\n');
  assert.equal(out.ok, false);
  assert.match(out.error, /url|password/);
});

test('空文件不会崩', () => {
  const out = parse('');
  assert.equal(out.ok, false);
  assert.equal(out.entries.length, 0);
});

test('CSV 引号未闭合时拒绝部分导入，预览不会丢失后续条目', () => {
  const result = parse('url,username,password\nhttps://example.com,alice,pw\nhttps://bad.example,bob,"truncated');
  assert.equal(result.ok, false);
  assert.match(result.error, /引号未闭合/);
  assert.deepEqual(result.entries, []);
  // Header sniffing may intentionally inspect only a prefix of the file.
  assert.doesNotThrow(() => parseRows('url,password\n"partial'));
});

test('CSV 中间的裸引号或闭合引号后的字符不能被静默改写为密码', () => {
  for (const password of ['ab"cd"', '"secret"extra', '"a""b"tail']) {
    const result = parse('url,username,password\nhttps://example.com,alice,' + password + '\n');
    assert.equal(result.ok, false);
    assert.match(result.error, /引号/);
    assert.deepEqual(result.entries, []);
  }
  const valid = parse('url,username,password\nhttps://example.com,alice,"a""b"\n');
  assert.equal(valid.ok, true); assert.equal(valid.entries[0].password, 'a"b');
});

test('CSV 列数多于表头或语义列重复时拒绝，避免截断或选错账号字段', () => {
  for (const text of [
    'url,username,password\nhttps://example.com,alice,secret,tail\n',
    'url,username,password,login_password\nhttps://example.com,alice,p1,p2\n',
    'url,login_uri,username,password\nhttps://one.example,https://two.example,alice,p1\n',
    'url,username,login_username,password\nhttps://example.com,alice,bob,secret\n',
    'url,username,password,note,notes\nhttps://example.com,alice,secret,a,b\n',
    'Title,https://example.com,alice,secret,note,extra\n',
  ]) {
    const result = parse(text);
    assert.equal(result.ok, false); assert.deepEqual(result.entries, []);
  }
});

test('CSV 空用户名在同一站点重复时拒绝猜测并合并', () => {
  const one = parse('url,username,password\nhttps://example.com,,first\n');
  assert.equal(one.ok, true);
  const ambiguous = parse('url,username,password\nhttps://example.com,,first\nhttps://www.example.com,,second\n');
  assert.equal(ambiguous.ok, false);
  assert.deepEqual(ambiguous.entries, []);
  assert.match(ambiguous.error, /多个空用户名/);
});

test('CSV URL 中的用户名或密码不会被隐藏地保存为站点地址凭据', () => {
  const result = parse('url,username,password\nhttps://hidden:secret@example.com/login,alice,pw\n');
  assert.equal(result.ok, false);
  assert.equal(result.stats.skippedOther, 1);
  assert.deepEqual(result.entries, []);
});

test('CSV 解析限制输入尺寸、行数、列数和总字段数', () => {
  assert.throws(() => parseRows('x'.repeat(32 * 1024 * 1024 + 1)), /安全解析上限/);
  assert.equal(parseRows('x\n'.repeat(100000)).length, 100000);
  assert.throws(() => parseRows('x\n'.repeat(100001)), /行数过多/);
  assert.throws(() => parseRows(Array(257).fill('x').join(',')), /列数过多/);
  const row = Array(256).fill('').join(',');
  assert.throws(() => parseRows(Array(4000).fill(row).join('\n')), /字段总数过多/);
  const rejected = parse(Array(4000).fill(row).join('\n'));
  assert.equal(rejected.ok, false);
  assert.deepEqual(rejected.entries, []);
});

test('CSV 备注首尾空白及换行在解析与导入时保留', () => {
  const Vault = require('../src/shared/vault.js');
  const result = parse('url,username,password,notes\nhttps://example.com,alice,pw,"  first\nsecond  "\n');
  assert.equal(result.ok, true); assert.equal(result.entries[0].notes, '  first\nsecond  ');
  const imported = Vault.upsertMany(Vault.empty(), result.entries, { exact: true });
  assert.equal(imported.vault.entries[0].notes, '  first\nsecond  ');
});
