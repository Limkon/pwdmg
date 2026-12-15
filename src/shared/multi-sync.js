/* Multi-source coordination; storage and crypto are supplied by the caller. */
(function (root, factory) {
  'use strict';
  const mod = factory();
  if (typeof module === 'object' && module.exports) module.exports = mod;
  if (root) root.PwdmgMultiSync = mod;
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  'use strict';

  async function reconcile({ sources, local, read, merge, checkpoint, write, _staleRetry = false }) {
    if (!Array.isArray(sources) || !sources.length) throw new Error('未配置同步源');
    const ids = new Set();
    for (const source of sources) {
      if (!source || typeof source.id !== 'string' || !source.id || ids.has(source.id)) throw new Error('同步源标识无效或重复');
      ids.add(source.id);
    }
    function valid(remote) { return remote && !remote.locked && remote.vault && typeof remote.vault === 'object'; }
    async function fetch(source) {
      try {
        const remote = await read(source);
        return valid(remote) ? { source, remote } : { source, error: new Error('同步源数据无法验证') };
      } catch (error) { return { source, error: error || new Error('无法读取同步源') }; }
    }
    // Start all reads at once. Each completed wave is merged and durably
    // checkpointed before writes; a slow endpoint cannot delay the first
    // healthy endpoint. Later waves re-read previously written endpoints,
    // so their fresh conditional versions and concurrent edits are retained.
    const pending = new Map(), available = new Map(), statusById = new Map(), writes = new Map(), writtenSnapshots = new Map();
    let merged = local;
    for (const source of sources) {
      const state = { done: false, result: null, initial: true };
      state.promise = fetch(source).then(result => { state.done = true; state.result = result; });
      pending.set(source.id, state);
    }
    try {
    while (pending.size) {
      await Promise.race([...pending.values()].map(state => state.promise));
      const arrived = [];
      for (const source of sources) {
        const state = pending.get(source.id);
        if (state && state.done) { state.result.initial = state.initial; arrived.push(state.result); pending.delete(source.id); }
      }
      let newReadable = false;
      for (const result of arrived) {
        if (result.error) statusById.set(result.source.id, { id: result.source.id, phase: 'read', ok: false, error: result.error });
        else { available.set(result.source.id, result); newReadable = true; }
      }
      if (!newReadable) continue;
      const arrivedIds = new Set(arrived.filter(item => !item.error).map(item => item.source.id));
      // An earlier write may still be in flight when another source arrives.
      // Do not read or write that source concurrently: its outcome/version is
      // not known yet. Mark it for a fresh read on the next synchronization.
      const overlappingWrites = [...writes.entries()];
      // Refresh earlier successful sources in the same event queue as initial
      // reads, not in a Promise.all barrier. A slow refresh cannot hold back
      // newly arrived sources. At most one operation per source is in flight.
      if (arrived.some(item => item.initial && !item.error)) {
        for (const source of sources) {
          if (!available.has(source.id) || arrivedIds.has(source.id) || writes.has(source.id) || pending.has(source.id)) continue;
          const state = { done: false, result: null, initial: false };
          state.promise = fetch(source).then(result => { state.done = true; state.result = result; });
          pending.set(source.id, state);
        }
      }
      const usable = new Map();
      for (const result of arrived.filter(item => !item.error && !writes.has(item.source.id))) {
        if (result.error) statusById.set(result.source.id, { id: result.source.id, phase: 'read', ok: false, error: result.error });
        else usable.set(result.source.id, result);
      }
      for (const source of sources) {
        const result = usable.get(source.id);
        if (result) merged = merge(merged, result.remote.vault);
      }
      merged = await checkpoint(merged);
      // A write only needs another pass if the durable merged value changed
      // since that write started, not merely because another read finished.
      const mergedSnapshot = JSON.stringify(merged);
      for (const [id, snapshot] of writtenSnapshots) {
        const status = statusById.get(id);
        if (snapshot !== mergedSnapshot && status && status.ok) {
          statusById.set(id, { id, phase: 'write', ok: false, stale: true, error: new Error('收到其他来源的数据，需要重新读取并同步') });
        }
      }
      for (const [id, state] of overlappingWrites) {
        if (state.snapshot === mergedSnapshot) continue;
        state.stale = true;
        // A write can finish while the checkpoint itself is in flight.
        // Its completed status must not silently certify an older snapshot.
        if (state.status && state.status.ok) {
          state.status = { id, phase: 'write', ok: false, stale: true, error: new Error('写入期间收到其他来源的数据，需要重新读取并同步') };
          statusById.set(id, state.status);
        }
      }
      for (const source of sources.filter(source => usable.has(source.id))) {
        const remote = usable.get(source.id).remote;
        const state = { stale: false, snapshot: mergedSnapshot, promise: null };
        state.promise = (async () => {
          let status;
          try { await write(source, merged, remote); status = { id: source.id, phase: 'write', ok: true }; }
          catch (error) { status = { id: source.id, phase: 'write', ok: false, error: error || new Error('写入失败') }; }
          if (status.ok && state.stale) status = { id: source.id, phase: 'write', ok: false, stale: true, error: new Error('写入期间收到其他来源的数据，需要重新读取并同步') };
          state.status = status;
          if (status.ok) writtenSnapshots.set(source.id, state.snapshot);
          statusById.set(source.id, status);
          writes.delete(source.id);
        })();
        writes.set(source.id, state);
      }
      // A slow write must not prevent an already-started read of another
      // source from progressing. All writes still settle before returning.
      if (pending.size) await Promise.race([Promise.all([...writes.values()].map(state => state.promise)), ...[...pending.values()].map(state => state.promise)]);
      else await Promise.all([...writes.values()].map(state => state.promise));
    }
    } finally {
      // Never return an error while writes from earlier durable checkpoints
      // are still running invisibly in the background.
      await Promise.all([...writes.values()].map(state => state.promise));
    }
    // If a write overlapped a later read, perform one fresh full pass after
    // all in-flight writes settle. A bounded retry avoids an endless sync
    // when endpoints continually alternate between slow and fast.
    if (!_staleRetry && sources.some(source => {
      const status = statusById.get(source.id);
      return status && status.stale;
    })) return reconcile({ sources, local: merged, read, merge, checkpoint, write, _staleRetry: true });
    const statuses = sources.map(source => statusById.get(source.id)).filter(Boolean);
    const pendingWork = statuses.some(status => !status.ok);
    return { ok: statuses.some(status => status.phase === 'write' && status.ok), pending: pendingWork, vault: merged, statuses };
  }
  return { reconcile };
});
