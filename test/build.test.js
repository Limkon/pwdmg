'use strict';

/**
 * 打包产物测试：scripts/lib/zip.mjs 写出来的 zip 必须能被标准工具正确解开，
 * 否则发版包就是坏的。
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');

const ROOT = path.resolve(__dirname, '..');

test('zipDirectory：嵌套目录、中文文件名、内容可还原', async () => {
  const { zipDirectory } = await import(path.join(ROOT, 'scripts/lib/zip.mjs'));

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pwdmg-zip-'));
  const src = path.join(tmp, 'src');
  fs.mkdirSync(path.join(src, 'shared'), { recursive: true });
  fs.writeFileSync(path.join(src, 'manifest.json'), JSON.stringify({ version: '1.1.0' }));
  fs.writeFileSync(path.join(src, 'shared', 'util.js'), 'console.log("你好 pwdmg");\n');
  // 随机内容，保证走 deflate 分支而不是 store
  fs.writeFileSync(path.join(src, 'shared', 'big.bin'), Buffer.alloc(4096, 'A'));

  const zipPath = path.join(tmp, 'out.zip');
  const result = zipDirectory(src, zipPath);
  assert.equal(result.files, 3);
  assert.equal(fs.existsSync(zipPath), true);

  const buffer = fs.readFileSync(zipPath);
  const entries = readZip(buffer);

  assert.deepEqual(
    entries.map((e) => e.name).sort(),
    ['manifest.json', 'shared/big.bin', 'shared/util.js']
  );

  const find = (name) => entries.find((e) => e.name === name);
  assert.equal(find('manifest.json').data.toString('utf8'), JSON.stringify({ version: '1.1.0' }));
  assert.equal(find('shared/util.js').data.toString('utf8'), 'console.log("你好 pwdmg");\n');
  assert.equal(find('shared/big.bin').data.toString('utf8'), 'A'.repeat(4096));
  assert.equal(find('shared/big.bin').method, 8, '可压缩内容应使用 deflate');

  fs.rmSync(tmp, { recursive: true, force: true });
});

test('zipDirectory：同样的输入产出同样的字节（可复现）', async () => {
  const { zipDirectory } = await import(path.join(ROOT, 'scripts/lib/zip.mjs'));

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pwdmg-zip2-'));
  const src = path.join(tmp, 'src');
  fs.mkdirSync(src, { recursive: true });
  fs.writeFileSync(path.join(src, 'a.txt'), 'hello');
  fs.writeFileSync(path.join(src, 'b.txt'), 'world'.repeat(100));

  const first = path.join(tmp, 'first.zip');
  const second = path.join(tmp, 'second.zip');
  zipDirectory(src, first);
  zipDirectory(src, second);
  assert.equal(fs.readFileSync(first).equals(fs.readFileSync(second)), true);

  fs.rmSync(tmp, { recursive: true, force: true });
});

test('构建产物里的 manifest 版本与 package.json 一致', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  for (const name of ['manifest.chrome.json', 'manifest.firefox.json']) {
    const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifests', name), 'utf8'));
    assert.equal(manifest.version, pkg.version, name + ' 版本号不一致');
  }
});

/* ------------------------------------------------------------------ *
 * 极简 ZIP 读取器：只解析本脚本需要的字段
 * ------------------------------------------------------------------ */

function crc32(buffer) {
  let c = 0xffffffff;
  for (let i = 0; i < buffer.length; i++) {
    c ^= buffer[i];
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  return (c ^ 0xffffffff) >>> 0;
}

function readZip(buffer) {
  // 从后往前找 EOCD（0x06054b50）
  let eocd = -1;
  for (let i = buffer.length - 22; i >= 0; i--) {
    if (buffer.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  assert.notEqual(eocd, -1, '找不到 zip 结尾记录');

  const total = buffer.readUInt16LE(eocd + 10);
  let offset = buffer.readUInt32LE(eocd + 16);
  const entries = [];

  for (let i = 0; i < total; i++) {
    assert.equal(buffer.readUInt32LE(offset), 0x02014b50, '中央目录签名不对');
    const method = buffer.readUInt16LE(offset + 10);
    const crc = buffer.readUInt32LE(offset + 16);
    const compSize = buffer.readUInt32LE(offset + 20);
    const size = buffer.readUInt32LE(offset + 24);
    const nameLen = buffer.readUInt16LE(offset + 28);
    const extraLen = buffer.readUInt16LE(offset + 30);
    const commentLen = buffer.readUInt16LE(offset + 32);
    const localOffset = buffer.readUInt32LE(offset + 42);
    const name = buffer.slice(offset + 46, offset + 46 + nameLen).toString('utf8');

    assert.equal(buffer.readUInt32LE(localOffset), 0x04034b50, '本地文件头签名不对');
    const localNameLen = buffer.readUInt16LE(localOffset + 26);
    const localExtraLen = buffer.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + localNameLen + localExtraLen;
    const raw = buffer.slice(dataStart, dataStart + compSize);
    const data = method === 8 ? zlib.inflateRawSync(raw) : raw;

    assert.equal(data.length, size, name + ' 解压后长度不对');
    assert.equal(crc32(data), crc, name + ' CRC 校验失败');

    entries.push({ name, method, data });
    offset += 46 + nameLen + extraLen + commentLen;
  }

  return entries;
}

test('发布参数不允许递增固定版本或在打 tag 时跳过测试', () => {
  const { spawnSync } = require('node:child_process');
  const versionFiles = ['package.json', 'package-lock.json', 'manifests/manifest.chrome.json', 'manifests/manifest.firefox.json'];
  const before = versionFiles.map(file => fs.readFileSync(path.join(ROOT, file), 'utf8'));
  for (const args of [['--bump', 'patch'], ['1.9.1'], ['--pack-only', '--tag'], ['--tag', '--skip-test']]) {
    const result = spawnSync(process.execPath, ['scripts/release.mjs', ...args], { cwd: ROOT, encoding: 'utf8' });
    assert.notEqual(result.status, 0, args.join(' '));
    assert.match(result.stderr, /版本固定|不能与|不允许跳过/);
  }
  assert.deepEqual(versionFiles.map(file => fs.readFileSync(path.join(ROOT, file), 'utf8')), before);
});

test('打 tag 必须使用干净工作区，不能用 --allow-dirty 生成与 tag 不一致的产物', () => {
  const { execFileSync, spawnSync } = require('node:child_process');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pwdmg-release-clean-'));
  try {
    fs.mkdirSync(path.join(tmp, 'scripts/lib'), { recursive: true });
    fs.mkdirSync(path.join(tmp, 'manifests'), { recursive: true });
    fs.copyFileSync(path.join(ROOT, 'scripts/release.mjs'), path.join(tmp, 'scripts/release.mjs'));
    fs.copyFileSync(path.join(ROOT, 'scripts/lib/version.mjs'), path.join(tmp, 'scripts/lib/version.mjs'));
    fs.writeFileSync(path.join(tmp, 'package.json'), JSON.stringify({ name: 'pwdmg', version: '1.9.0' }));
    fs.writeFileSync(path.join(tmp, 'package-lock.json'), JSON.stringify({ version: '1.9.0', packages: { '': { name: 'pwdmg', version: '1.9.0' } } }));
    for (const name of ['manifest.chrome.json', 'manifest.firefox.json']) {
      fs.writeFileSync(path.join(tmp, 'manifests', name), JSON.stringify({ version: '1.9.0' }));
    }
    execFileSync('git', ['init', '--quiet'], { cwd: tmp });
    execFileSync('git', ['add', '.'], { cwd: tmp });
    execFileSync('git', ['-c', 'user.name=Audit Test', '-c', 'user.email=audit@example.invalid', 'commit', '--quiet', '-m', 'baseline'], { cwd: tmp });
    const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: tmp, encoding: 'utf8' }).trim();
    fs.mkdirSync(path.join(tmp, 'src'));
    fs.writeFileSync(path.join(tmp, 'src', 'uncommitted.js'), '/* uncommitted release source */');

    const dirty = spawnSync(process.execPath, ['scripts/release.mjs', '--tag'], { cwd: tmp, encoding: 'utf8' });
    assert.notEqual(dirty.status, 0);
    assert.match(dirty.stderr, /干净/);
    const bypass = spawnSync(process.execPath, ['scripts/release.mjs', '--tag', '--allow-dirty'], { cwd: tmp, encoding: 'utf8' });
    assert.notEqual(bypass.status, 0);
    assert.match(bypass.stderr, /--allow-dirty 已移除/);
    assert.equal(execFileSync('git', ['rev-parse', 'HEAD'], { cwd: tmp, encoding: 'utf8' }).trim(), head);
    assert.equal(execFileSync('git', ['tag', '--list'], { cwd: tmp, encoding: 'utf8' }).trim(), '');
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test('版本检查包含锁文件根版本并拒绝不同于固定版本', () => {
  const { spawnSync } = require('node:child_process');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pwdmg-version-'));
  try {
    for (const dir of ['scripts/lib', 'manifests']) fs.mkdirSync(path.join(tmp, dir), { recursive: true });
    for (const file of ['scripts/check-version.mjs', 'scripts/lib/version.mjs', 'package.json', 'package-lock.json', 'manifests/manifest.chrome.json', 'manifests/manifest.firefox.json']) fs.copyFileSync(path.join(ROOT, file), path.join(tmp, file));
    const check = () => spawnSync(process.execPath, ['scripts/check-version.mjs'], { cwd: tmp, encoding: 'utf8' });
    assert.equal(check().status, 0);
    const lockPath = path.join(tmp, 'package-lock.json'), lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    lock.packages[''].version = '1.9.1'; fs.writeFileSync(lockPath, JSON.stringify(lock));
    assert.notEqual(check().status, 0); assert.match(check().stderr, /锁|lock/);
    for (const file of ['package.json', 'manifests/manifest.chrome.json', 'manifests/manifest.firefox.json']) {
      const full = path.join(tmp, file), json = JSON.parse(fs.readFileSync(full, 'utf8')); json.version = '2.0.0'; fs.writeFileSync(full, JSON.stringify(json));
    }
    lock.version = '2.0.0'; lock.packages[''].version = '2.0.0'; fs.writeFileSync(lockPath, JSON.stringify(lock));
    assert.notEqual(check().status, 0); assert.match(check().stderr, /固定/);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test('打包时拒绝符号链接，避免将目录外文件打入发布包', async t => {
  const { zipDirectory } = await import(path.join(ROOT, 'scripts/lib/zip.mjs'));
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pwdmg-link-'));
  try {
    const src = path.join(tmp, 'src'), secret = path.join(tmp, 'secret');
    fs.mkdirSync(src); fs.writeFileSync(secret, 'private');
    try { fs.symlinkSync(secret, path.join(src, 'external')); }
    catch (error) { if (['EPERM', 'EACCES'].includes(error.code)) return t.skip('无创建符号链接权限'); throw error; }
    assert.throws(() => zipDirectory(src, path.join(tmp, 'out.zip')), /符号链接/);
    assert.equal(fs.existsSync(path.join(tmp, 'out.zip')), false);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});
