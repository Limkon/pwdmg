'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { reconcile } = require('../src/shared/multi-sync.js');
const union = (a, b) => [...new Set([...a, ...b])].sort();

test('多源先读取合并并保存本地，再写入所有可验证来源', async () => {
  const calls = [];
  const result = await reconcile({ sources: [{id: 'a'}, {id: 'b'}], local: ['local'],
    read: async s => { calls.push('read ' + s.id); return { vault: [s.id], version: s.id }; }, merge: union,
    checkpoint: async vault => { calls.push('checkpoint'); return union(vault, ['concurrent']); },
    write: async (s, vault, remote) => { calls.push('write ' + s.id); assert.deepEqual(vault, ['a', 'b', 'concurrent', 'local']); assert.equal(remote.version, s.id); },
  });
  assert.equal(result.ok, true);
  assert.deepEqual(calls, ['read a', 'read b', 'checkpoint', 'write a', 'write b']);
});

test('不可读取或验证的来源不写入，其余来源仍处理并保持待重试', async () => {
  const writes = [];
  const result = await reconcile({ sources: [{id: 'a'}, {id: 'b'}, {id: 'c'}], local: ['local'],
    read: async s => { if (s.id === 'a') throw Error('offline'); return s.id === 'b' ? {} : { vault: ['remote'] }; },
    merge: union, checkpoint: async value => value, write: async s => writes.push(s.id),
  });
  assert.deepEqual(writes, ['c']); assert.equal(result.ok, true); assert.equal(result.pending, true);
  assert.deepEqual(result.vault, ['local', 'remote']);
});

test('本地检查点失败时不修改任何远端；全部来源失败时保留本地', async () => {
  let writes = 0;
  const common = { sources: [{id: 'a'}], local: ['local'], merge: union,
    checkpoint: async () => { throw Error('disk full'); }, write: async () => { writes++; } };
  await assert.rejects(reconcile({ ...common, read: async () => ({vault: ['r']}) }), /disk full/);
  const result = await reconcile({ ...common, read: async () => { throw Error('offline'); } });
  assert.equal(writes, 0); assert.deepEqual(result.vault, ['local']); assert.equal(result.pending, true);
});

test('写入结果不明时下次先读取并合并，不直接重复写入', async () => {
  let remote = ['remote'], fail = true, reads = 0;
  const options = { sources: [{id: 'a'}], local: ['local'], merge: union,
    read: async () => { reads++; return {vault: remote}; }, checkpoint: async value => value,
    write: async (s, value) => { remote = value; if (fail) throw Error('response lost'); } };
  const first = await reconcile(options); assert.equal(first.pending, true);
  remote = union(remote, ['other-device']); fail = false;
  const second = await reconcile({ ...options, local: first.vault });
  assert.equal(reads, 2); assert.deepEqual(second.vault, ['local', 'other-device', 'remote']); assert.equal(second.ok, true);
});

test('拒绝重复来源标识', async () => {
  await assert.rejects(reconcile({ sources: [{id: 'x'}, {id: 'x'}] }), /重复/);
});

test('真实同步协议：加密 WebDAV 来源合并、不可解密来源保持不变', async t => {
  require('../src/shared/util.js');
  const V = require('../src/shared/vault.js');
  const C = require('../src/shared/crypto.js');
  const P = require('../src/shared/backup-providers.js');
  const M = require('../src/shared/main-sync.js');
  const { startWebDavServer } = require('./helpers/webdav-server.js');
  const dav = await Promise.all([startWebDavServer(), startWebDavServer(), startWebDavServer()]);
  t.after(async () => { await Promise.all(dav.map(server => server.close())); });
  const sources = dav.map((server, index) => ({ id: String(index), name: 'dav' + index, type: 'webdav', mainSync: true, url: server.baseUrl + '/vault.json' }));
  const clients = sources.map(source => M.create(source, P, C, V));
  const kdf = C.createKdf(10000), otherKdf = C.createKdf(10000);
  const key = await C.deriveKey('shared-password', kdf), otherKey = await C.deriveKey('different-password', otherKdf);
  function entry(host, name) { return V.upsert(V.empty(), { url: 'https://' + host, username: name, password: 'secret' }).vault; }
  await clients[0].write(null, V.serialize(entry('one.example', 'one')), { encrypted: true, key, kdf }, null);
  await clients[1].write(null, V.serialize(entry('two.example', 'two')), { encrypted: true, key, kdf }, null);
  await clients[2].write(null, V.serialize(entry('other.example', 'other')), { encrypted: true, key: otherKey, kdf: otherKdf }, null);
  const protectedBefore = new Map([...dav[2].files].map(([path, file]) => [path, file.content]));
  let durable;
  const result = await reconcile({ sources, local: entry('local.example', 'local'), merge: V.merge,
    read: source => clients[Number(source.id)].read(key),
    checkpoint: async vault => { durable = V.serialize(vault); return V.parseStrict(durable); },
    write: (source, vault, remote) => clients[Number(source.id)].write(remote.etag, V.serialize(vault), { encrypted: true, key, kdf }, key),
  });
  assert.equal(result.pending, true);
  assert.equal(result.statuses.find(s => s.id === '2').phase, 'read');
  for (let i = 0; i < 2; i++) {
    const remote = await clients[i].read(key);
    assert.deepEqual(remote.vault.entries.map(e => e.username).sort(), ['local', 'one', 'two']);
  }
  assert.deepEqual(new Map([...dav[2].files].map(([path, file]) => [path, file.content])), protectedBefore);
  assert.deepEqual(V.parseStrict(durable).entries.map(e => e.username).sort(), ['local', 'one', 'two']);
});

test('真实同步协议：过期远端版本不能被合并结果覆盖', async t => {
  require('../src/shared/util.js');
  const V = require('../src/shared/vault.js');
  const C = require('../src/shared/crypto.js');
  const P = require('../src/shared/backup-providers.js');
  const M = require('../src/shared/main-sync.js');
  const { startWebDavServer } = require('./helpers/webdav-server.js');
  const dav = await startWebDavServer(); t.after(() => dav.close());
  const source = { id: 'a', name: 'dav', type: 'webdav', mainSync: true, url: dav.baseUrl + '/vault.json' };
  const client = M.create(source, P, C, V);
  const first = V.upsert(V.empty(), { url: 'https://one.example', username: 'one', password: 'pw' }).vault;
  const other = V.upsert(V.empty(), { url: 'https://other.example', username: 'other', password: 'pw' }).vault;
  await client.write(null, V.serialize(first), { encrypted: false }, null);
  const result = await reconcile({ sources: [source], local: V.empty(), merge: V.merge,
    read: () => client.read(),
    checkpoint: async vault => { const current = await client.read(); await client.write(current.etag, V.serialize(V.merge(current.vault, other)), { encrypted: false }, null); return vault; },
    write: (s, vault, remote) => client.write(remote.etag, V.serialize(vault), { encrypted: false }, null),
  });
  assert.equal(result.pending, true);
  assert.equal(result.statuses[0].error.code, 'conflict');
  assert.deepEqual((await client.read()).vault.entries.map(e => e.username).sort(), ['one', 'other']);
});

test('主来源离线时其他来源继续同步，恢复后自动合并并收敛', async t => {
  require('../src/shared/util.js');
  const V = require('../src/shared/vault.js');
  const C = require('../src/shared/crypto.js');
  const P = require('../src/shared/backup-providers.js');
  const M = require('../src/shared/main-sync.js');
  const { startWebDavServer } = require('./helpers/webdav-server.js');
  const dav = await Promise.all([startWebDavServer(), startWebDavServer()]);
  t.after(async () => { await Promise.all(dav.map(server => server.close())); });
  const sources = dav.map((server, index) => ({ id: String(index), name: 'dav' + index, type: 'webdav', mainSync: true, url: server.baseUrl + '/vault.json' }));
  const clients = sources.map(source => M.create(source, P, C, V));
  const base = V.upsert(V.empty(), { url: 'https://local.example', username: 'local', password: 'pw' }).vault;
  const offlineUpdate = V.upsert(V.empty(), { url: 'https://offline.example', username: 'offline', password: 'pw' }).vault;
  await clients[0].write(null, V.serialize(offlineUpdate), { encrypted: false }, null);
  let online = false, checkpoint;
  const options = { sources, local: base, merge: V.merge,
    read: source => { if (source.id === '0' && !online) throw Error('offline'); return clients[Number(source.id)].read(); },
    checkpoint: async vault => { checkpoint = V.serialize(vault); return V.parseStrict(checkpoint); },
    write: (source, vault, remote) => clients[Number(source.id)].write(remote.etag, V.serialize(vault), { encrypted: false }, null),
  };
  const first = await reconcile(options);
  assert.equal(first.ok, true); assert.equal(first.pending, true);
  assert.deepEqual((await clients[1].read()).vault.entries.map(e => e.username), ['local']);
  online = true;
  const second = await reconcile({ ...options, local: V.parseStrict(checkpoint) });
  assert.equal(second.ok, true); assert.equal(second.pending, false);
  for (const client of clients) assert.deepEqual((await client.read()).vault.entries.map(e => e.username).sort(), ['local', 'offline']);
});

test('慢来源未完成时先同步可用来源，之后重新读取并合并', async () => {
  let release;
  const gate = new Promise(resolve => { release = resolve; }), calls = [];
  const task = reconcile({ sources: [{id: 'slow'}, {id: 'fast'}], local: [], merge: union,
    read: async source => { calls.push('read ' + source.id); if (source.id === 'slow') await gate; return {vault: [source.id]}; },
    checkpoint: async value => value,
    write: async source => { calls.push('write ' + source.id); },
  });
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(calls, ['read slow', 'read fast', 'write fast']);
  release();
  const result = await task;
  assert.deepEqual(result.vault, ['fast', 'slow']);
  assert.deepEqual(calls.slice(3), ['read fast', 'write slow', 'write fast']);
});

test('慢写入不阻塞新返回的可用来源，慢来源需要重读后重试', async () => {
  let releaseRead, releaseWrite, slowStarted;
  const readGate = new Promise(resolve => { releaseRead = resolve; });
  const writeGate = new Promise(resolve => { releaseWrite = resolve; });
  const started = new Promise(resolve => { slowStarted = resolve; });
  const writes = [];
  const task = reconcile({sources: [{id: 'slow'}, {id: 'fast'}], local: [], merge: union,
    read: async source => { if (source.id === 'fast') await readGate; return {vault: [source.id]}; },
    checkpoint: async value => value,
    write: async (source, vault) => { writes.push([source.id, [...vault]]); if (source.id === 'slow') { slowStarted(); await writeGate; } },
  });
  await started;
  releaseRead();
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(writes, [['slow', ['slow']], ['fast', ['fast', 'slow']]]);
  releaseWrite();
  const result = await task;
  assert.equal(result.ok, true); assert.equal(result.pending, false);
  assert.equal(result.statuses.find(item => item.id === 'slow').ok, true);
  assert.deepEqual(writes.at(-1)[1], ['fast', 'slow']);
});

test('慢写入发生冲突时保留失败状态，不将其当作已同步', async () => {
  let releaseRead, releaseWrite, startedWrite;
  const gateRead = new Promise(resolve => { releaseRead = resolve; });
  const gateWrite = new Promise(resolve => { releaseWrite = resolve; });
  const started = new Promise(resolve => { startedWrite = resolve; });
  const task = reconcile({sources: [{id: 'slow'}, {id: 'fast'}], local: [], merge: union,
    read: async source => { if (source.id === 'fast') await gateRead; return {vault: [source.id]}; },
    checkpoint: async value => value,
    write: async source => { if (source.id === 'slow') { startedWrite(); await gateWrite; throw Error('conflict'); } },
  });
  await started; releaseRead(); await new Promise(resolve => setImmediate(resolve)); releaseWrite();
  const result = await task;
  assert.equal(result.ok, true); assert.equal(result.pending, true);
  assert.match(result.statuses.find(item => item.id === 'slow').error.message, /conflict/);
});

test('写入在新批次检查点期间结束时仍须重读旧快照', async () => {
  let releaseRead, releaseWrite, releaseCheckpoint, startedWrite, startedCheckpoint;
  const readGate = new Promise(resolve => { releaseRead = resolve; });
  const writeGate = new Promise(resolve => { releaseWrite = resolve; });
  const checkpointGate = new Promise(resolve => { releaseCheckpoint = resolve; });
  const writeStarted = new Promise(resolve => { startedWrite = resolve; });
  const checkpointStarted = new Promise(resolve => { startedCheckpoint = resolve; });
  let checkpoints = 0, slowWrites = 0;
  const task = reconcile({ sources: [{id: 'slow'}, {id: 'fast'}], local: [], merge: union,
    read: async source => { if (source.id === 'fast') await readGate; return {vault: [source.id]}; },
    checkpoint: async value => { if (++checkpoints === 2) { startedCheckpoint(); await checkpointGate; } return value; },
    write: async source => { if (source.id === 'slow' && ++slowWrites === 1) { startedWrite(); await writeGate; } },
  });
  await writeStarted; releaseRead(); await checkpointStarted;
  releaseWrite(); await new Promise(resolve => setImmediate(resolve)); releaseCheckpoint();
  const result = await task;
  assert.equal(result.pending, false); assert.ok(slowWrites >= 2);
});

test('旧来源刷新缓慢时新来源仍先写入，刷新后再次合并', async () => {
  let releaseNew, releaseRefresh, firstWritten, refreshed, newWritten;
  const newGate = new Promise(resolve => { releaseNew = resolve; });
  const refreshGate = new Promise(resolve => { releaseRefresh = resolve; });
  const firstDone = new Promise(resolve => { firstWritten = resolve; });
  const refreshStarted = new Promise(resolve => { refreshed = resolve; });
  const newDone = new Promise(resolve => { newWritten = resolve; });
  let firstReads = 0;
  const remote = {old: ['old'], fresh: ['fresh']};
  const task = reconcile({sources: [{id: 'old'}, {id: 'fresh'}], local: ['local'], merge: union,
    read: async source => {
      if (source.id === 'fresh') await newGate;
      if (source.id === 'old' && ++firstReads === 2) { refreshed(); await refreshGate; }
      return {vault: [...remote[source.id]]};
    }, checkpoint: async value => value,
    write: async (source, value) => {
      remote[source.id] = [...value];
      if (source.id === 'old') firstWritten(); else newWritten();
    },
  });
  await firstDone; releaseNew(); await refreshStarted;
  await Promise.race([newDone, new Promise((_, reject) => setTimeout(() => reject(Error('新来源被慢刷新阻塞')), 1000))]);
  remote.old = union(remote.old, ['concurrent']);
  releaseRefresh();
  const result = await task;
  assert.deepEqual(result.vault, ['concurrent', 'fresh', 'local', 'old']);
  assert.equal(result.pending, false);
  assert.deepEqual(remote.old, result.vault); assert.deepEqual(remote.fresh, result.vault);
});

test('后续检查点失败时等待已开始的远端写入结束后才返回错误', async () => {
  let releaseRead, releaseWrite, writeStarted;
  const readGate = new Promise(resolve => { releaseRead = resolve; });
  const writeGate = new Promise(resolve => { releaseWrite = resolve; });
  const started = new Promise(resolve => { writeStarted = resolve; });
  let checkpoints = 0, settled = false;
  const task = reconcile({sources: [{id: 'a'}, {id: 'b'}], local: [], merge: union,
    read: async source => { if (source.id === 'b') await readGate; return {vault: [source.id]}; },
    checkpoint: async value => { if (++checkpoints === 2) throw Error('disk full'); return value; },
    write: async source => { if (source.id === 'a') { writeStarted(); await writeGate; } },
  });
  task.catch(() => { settled = true; });
  await started; releaseRead(); await new Promise(resolve => setImmediate(resolve));
  assert.equal(settled, false);
  releaseWrite(); await assert.rejects(task, /disk full/);
});

test('多种读写完成顺序下，不会将未收敛的来源报告为全部完成', async () => {
  const sources = ['a', 'b', 'c'].map(id => ({id}));
  for (let seed = 0; seed < 18; seed++) {
    const remote = {a: ['a'], b: ['b'], c: ['c']}, versions = {a: 0, b: 0, c: 0};
    let reads = 0, writes = 0, local = ['local'];
    const pause = n => new Promise(resolve => setTimeout(resolve, n));
    const options = {sources, merge: union,
      read: async source => { await pause((seed + ++reads * 7 + source.id.charCodeAt(0)) % 4); return {vault: [...remote[source.id]], version: versions[source.id]}; },
      checkpoint: async value => { local = [...value]; return local; },
      write: async (source, value, observed) => {
        await pause((seed + ++writes * 5 + source.id.charCodeAt(0)) % 4);
        if (observed.version !== versions[source.id]) throw Error('conflict');
        remote[source.id] = [...value]; versions[source.id]++;
      },
    };
    let result;
    for (let attempt = 0; attempt < 5; attempt++) {
      result = await reconcile({...options, local}); local = result.vault;
      if (!result.pending) break;
    }
    assert.equal(result.pending, false, 'seed ' + seed);
    for (const source of sources) assert.deepEqual(remote[source.id], ['a', 'b', 'c', 'local'], 'seed ' + seed + ' / ' + source.id);
  }
});
