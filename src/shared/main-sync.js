/* Main-vault append-only sync history; the legacy root file is read-only. */
(function (root, factory) {
  'use strict';
  const mod = factory();
  if (typeof module === 'object' && module.exports) module.exports = mod;
  if (root) root.PwdmgMainSync = mod;
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  'use strict';

  const VERSION_HEAD_TOKEN_PREFIX = 'pwdmg-sync-heads-v2:';
  const VERSION_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  const LEGACY_VERSION_ID_RE = /^v1-[A-Za-z0-9_-]{43}$/;

  function versionHeadsToken(ids) {
    const heads = [...new Set((ids || []).map(String))].sort();
    if (heads.length > 256 || heads.some(id => !VERSION_ID_RE.test(id) && !LEGACY_VERSION_ID_RE.test(id))) {
      throw new Error('同步分支比较标识无效或过多');
    }
    return VERSION_HEAD_TOKEN_PREFIX + encodeURIComponent(JSON.stringify(heads));
  }

  function parseVersionHeadsToken(value) {
    const text = String(value == null ? '' : value);
    if (!text.startsWith(VERSION_HEAD_TOKEN_PREFIX)) return null;
    let heads;
    try { heads = JSON.parse(decodeURIComponent(text.slice(VERSION_HEAD_TOKEN_PREFIX.length))); }
    catch (_) { throw new Error('同步分支比较标识无效；为保留远端文件，已停止写入'); }
    if (!Array.isArray(heads) || heads.length > 256 || heads.some(id =>
      typeof id !== 'string' || (!VERSION_ID_RE.test(id) && !LEGACY_VERSION_ID_RE.test(id))) || new Set(heads).size !== heads.length) {
      throw new Error('同步分支比较标识无效；为保留远端文件，已停止写入');
    }
    return heads.slice().sort();
  }

  function timestampMs(value) {
    if (Number.isSafeInteger(value)) return value;
    if (typeof value === 'string' && value.trim()) {
      const parsed = Date.parse(value);
      if (Number.isFinite(parsed)) return parsed;
    }
    return null;
  }

  function rowTimestamp(row, hint, decoded) {
    const values = [
      { source: 'createdAt', value: decoded && decoded.createdAt },
      { source: 'createdAt', value: hint && hint.createdAt },
      { source: 'createdAt', value: row && row.createdAt },
      { source: 'lastModified', value: row && row.lastModified },
    ];
    for (const item of values) {
      const parsed = timestampMs(item.value);
      if (parsed !== null) return { time: parsed, source: item.source };
    }
    return { time: null, source: null };
  }

  function hasVerifiedTimestamp(candidate) {
    return !!(candidate.decoded && timestampMs(candidate.decoded.createdAt) !== null);
  }

  function timestampDifferenceIsRoundingNoise(a, b) {
    return Math.abs(a.time - b.time) < 1000 &&
      (a.timestampSource === 'lastModified' || b.timestampSource === 'lastModified');
  }

  function compareNewest(a, b) {
    const aSequence = a.hint && a.hint.sequence, bSequence = b.hint && b.hint.sequence;
    const sequenceKnown = Number.isSafeInteger(aSequence) && Number.isSafeInteger(bSequence);
    if (a.time !== null && b.time !== null && a.time !== b.time) {
      // Last-Modified is only second-precision. If either timestamp came from
      // server metadata and the values are within one second, sequence resolves
      // storage-time rounding when an embedded timestamp is unavailable.
      if (sequenceKnown && timestampDifferenceIsRoundingNoise(a, b) &&
          (!hasVerifiedTimestamp(a) || !hasVerifiedTimestamp(b))) return bSequence - aSequence;
      return b.time - a.time;
    }
    if ((a.time === null || b.time === null) && sequenceKnown && aSequence !== bSequence) return bSequence - aSequence;
    if (a.time !== null && b.time === null) return -1;
    if (a.time === null && b.time !== null) return 1;
    return (bSequence || 0) - (aSequence || 0) ||
      (Number(a.row.slot) || 0) - (Number(b.row.slot) || 0);
  }

  function isAtLeastAsNew(row, reference) {
    const rowSequence = row.hint && row.hint.sequence;
    const referenceSequence = reference.hint && reference.hint.sequence;
    const sequenceKnown = Number.isSafeInteger(rowSequence) && Number.isSafeInteger(referenceSequence);
    if (row.time !== null && reference.time !== null && row.time !== reference.time) {
      if (sequenceKnown && timestampDifferenceIsRoundingNoise(row, reference) &&
          (!hasVerifiedTimestamp(row) || !hasVerifiedTimestamp(reference))) return rowSequence >= referenceSequence;
      return row.time > reference.time;
    }
    if (sequenceKnown) return rowSequence >= referenceSequence;
    return true; // unknown or tied order: fail closed when deciding whether to overwrite
  }

  function create(source, providers, crypto, vault) {
    const verify = key => async text => {
      const result = await crypto.decodeSyncSlot(text, key);
      vault.parseStrict(result.vault);
      return result;
    };

    async function assignStableVersionIds(scan) {
      for (const row of scan.rows || []) {
        if (!row || !row.exists || row.uniqueVersion) continue;
        row.versionId = await crypto.syncVersionId(String(row.url || '') + '\n' + String(row.text || ''));
      }
    }

    function candidateVersionId(candidate) {
      return String(candidate && candidate.hint && candidate.hint.versionId ||
        candidate && candidate.row && candidate.row.versionId || '');
    }

    function hasCandidateCycle(candidates) {
      const byId = new Map(candidates.filter(item => item.row.uniqueVersion && item.decoded)
        .map(item => [candidateVersionId(item), item]));
      const visiting = new Set(), visited = new Set();
      function visit(id) {
        if (visiting.has(id)) return true;
        if (visited.has(id)) return false;
        visiting.add(id);
        const item = byId.get(id);
        for (const parent of item && item.decoded && item.decoded.parents || []) {
          if (byId.has(parent) && visit(parent)) return true;
        }
        visiting.delete(id); visited.add(id); return false;
      }
      for (const id of byId.keys()) if (visit(id)) return true;
      return false;
    }

    function newerUnknown(rows, valid) {
      if (!valid.length) return;
      const newest = valid[0];
      const newestHint = { encrypted: newest.verified.encrypted, envelope: newest.verified.envelope };
      const referenceTimestamp = rowTimestamp(newest, newest.verified, newest.verified);
      const reference = {
        row: newest,
        hint: { sequence: newest.sequence, createdAt: newest.verified.createdAt },
        decoded: newest.verified,
        time: referenceTimestamp.time,
        timestampSource: referenceTimestamp.source,
      };
      for (const row of rows) {
        if (!row.exists || row.valid) continue;
        let hint = null;
        try { hint = crypto.inspectSyncSlot(row.text); } catch (_) { /* use storage time only as an ordering hint */ }
        if (hint && Number.isSafeInteger(hint.sequence)) row.sequence = hint.sequence;
        const timestamp = rowTimestamp(row, hint, null);
        const candidate = { row, hint: hint || { sequence: 0 }, time: timestamp.time, timestampSource: timestamp.source };
        if (!isAtLeastAsNew(candidate, reference)) continue;
        if (!hint) {
          if (candidate.time === null) {
            const err = new Error('损坏的同步文件没有可用时间戳，无法安全判断新旧；文件均已保留');
            err.code = 'invalid-sync-history';
            throw err;
          }
          continue;
        }
        if (hint.encrypted && !crypto.sameKdf(hint.envelope.kdf, newestHint.envelope && newestHint.envelope.kdf)) {
          const err = new Error('较新的加密同步版本可能已改密；已停止写入并保留全部文件');
          err.code = 'bad-key';
          throw err;
        }
      }
    }

    function readV2Candidates(scan, candidates, invalid, key, password) {
      const decodedUnique = candidates.filter(item => item.row.uniqueVersion && item.decoded);
      const lockedUnique = candidates.filter(item => item.row.uniqueVersion && item.locked);
      const graphUnique = decodedUnique.concat(lockedUnique);
      const referenced = new Set();
      for (const item of graphUnique) {
        const parents = item.decoded ? item.decoded.parents : item.hint && item.hint.parents;
        for (const parent of parents || []) referenced.add(parent);
      }
      if (hasCandidateCycle(decodedUnique)) {
        const error = new Error('不可变同步版本继承关系出现循环；已保留所有文件并停止同步');
        error.code = 'invalid-sync-history'; throw error;
      }

      const invalidUniqueHead = invalid.find(item => item.row.uniqueVersion && !referenced.has(item.row.versionId));
      if (invalidUniqueHead) {
        const newest = candidates.slice().sort(compareNewest)[0];
        const differentKdf = invalidUniqueHead.hint && invalidUniqueHead.hint.encrypted && newest && newest.hint &&
          newest.hint.encrypted && !crypto.sameKdf(invalidUniqueHead.hint.envelope.kdf, newest.hint.envelope.kdf);
        const isKeyError = invalidUniqueHead.failureCode === 'bad-key' || differentKdf;
        const error = new Error(isKeyError
          ? '远端存在无法用当前主密钥验证的不可变同步分支；可能已使用其他主密码加密，请保留全部版本并核对密码'
          : '存在无法验证的不可变同步分支；为避免丢失并发设备数据，已停止同步并保留所有文件');
        error.code = isKeyError ? 'bad-key' : 'invalid-sync-history'; throw error;
      }

      const heads = graphUnique.filter(item => !referenced.has(candidateVersionId(item)));
      const fixed = candidates.filter(item => !item.row.uniqueVersion).sort(compareNewest);
      if (fixed[0] && !referenced.has(fixed[0].row.versionId)) heads.push(fixed[0]);
      const orderedHeads = heads.slice().sort(compareNewest);
      const orderingReference = orderedHeads[0] || null;
      for (const item of invalid) {
        if (item.row.uniqueVersion || referenced.has(item.row.versionId)) continue;
        if (!orderingReference || isAtLeastAsNew(item, orderingReference)) {
          const newest = orderingReference;
          const differentKdf = item.hint && item.hint.encrypted && newest && newest.hint && newest.hint.encrypted &&
            !crypto.sameKdf(item.hint.envelope.kdf, newest.hint.envelope.kdf);
          const keyError = item.failureCode === 'bad-key' || differentKdf;
          const error = new Error(keyError
            ? '较新的加密同步版本可能已改密；请使用当前主密码解锁并保留所有文件'
            : '存在可能更新或无法排序的损坏同步历史；为避免遗漏并发数据，已停止同步并保留所有文件');
          error.code = keyError ? 'bad-key' : 'invalid-sync-history'; throw error;
        }
      }
      if (!heads.length) {
        if (scan.rows.some(row => row.exists)) {
          const error = new Error('不可变同步历史没有可确定的分支头；已保留所有文件并停止同步');
          error.code = 'invalid-sync-history'; throw error;
        }
        return null;
      }

      const versionHeads = heads.map(candidateVersionId).sort();
      if (versionHeads.length > 256) throw new Error('远端并发同步分支过多；为保护所有数据，本次停止同步');
      const lockedHead = heads.find(item => item.locked);
      const encryptedHeads = heads.filter(item => item.decoded && item.decoded.encrypted || item.locked).sort(compareNewest);
      const representative = encryptedHeads[0] || orderedHeads[0];
      const envelope = representative && representative.hint && representative.hint.encrypted
        ? representative.hint.envelope : null;
      const etag = versionHeadsToken(versionHeads);
      if (lockedHead || (encryptedHeads.length && !key && !password)) {
        return {
          exists: true, text: representative.row.text, etag, encrypted: true, envelope,
          locked: true, vault: null, fallback: invalid.length > 0,
          versionProtocol: 2, versionHeads,
        };
      }

      let merged = vault.empty();
      for (const item of heads.slice().sort((a, b) => candidateVersionId(a).localeCompare(candidateVersionId(b)))) {
        if (!item.decoded) {
          const error = new Error('不可变同步分支尚未通过解密校验；本地数据未修改');
          error.code = item.failureCode || 'invalid-sync-history'; throw error;
        }
        merged = vault.merge(merged, vault.parseStrict(item.decoded.vault));
      }
      return {
        exists: true,
        text: representative.row.text,
        etag,
        encrypted: encryptedHeads.length > 0,
        envelope,
        locked: false,
        vault: merged,
        key: representative && representative.key,
        fallback: invalid.length > 0,
        versionProtocol: 2,
        versionHeads,
      };
    }

    async function read(key, password) {
      return readAttempt(key, password || null, false);
    }

    async function readAttempt(key, password, retried) {
      const scan = await providers.readSyncRows(source);
      await assignStableVersionIds(scan);
      const candidates = [], invalid = [], derivedKeys = new Map();
      const orderedRows = scan.rows.filter(row => row.exists).map(row => {
        try {
          const hint = row.text ? crypto.inspectSyncSlot(row.text) : null;
          if (row.uniqueVersion && (!hint || hint.versionId !== row.versionId)) {
            const error = new Error('不可变同步文件名与槽内版本 ID 不一致'); error.code = 'invalid-sync-slot'; throw error;
          }
          const timestamp = rowTimestamp(row, hint, null);
          return { row, hint, time: timestamp.time, timestampSource: timestamp.source, inspectError: null };
        } catch (error) {
          const timestamp = rowTimestamp(row, null, null);
          return { row, hint: null, time: timestamp.time, timestampSource: timestamp.source, inspectError: error };
        }
      }).sort(compareNewest);
      for (const item of orderedRows) {
        const { row, hint } = item;
        if (!row.text) {
          invalid.push({ row, hint: null, time: item.time, timestampSource: item.timestampSource, failureCode: 'invalid-sync-slot' });
          continue;
        }
        if (item.inspectError || !hint) {
          invalid.push({ row, hint: null, time: item.time, timestampSource: item.timestampSource, failureCode: item.inspectError && item.inspectError.code || 'invalid-sync-slot' });
          continue;
        }
        const hintedTime = item.time;
        if (!key && !password && hint.encrypted) {
          candidates.push({ row, hint, time: hintedTime, timestampSource: item.timestampSource, locked: true });
          continue;
        }
        try {
          let candidateKey = key;
          if (password && hint.encrypted) {
            const normalizedKdf = crypto.normalizeKdf(hint.envelope.kdf);
            const cacheKey = JSON.stringify(normalizedKdf);
            if (!derivedKeys.has(cacheKey)) derivedKeys.set(cacheKey, await crypto.deriveKey(password, normalizedKdf));
            candidateKey = derivedKeys.get(cacheKey);
          }
          const decoded = await verify(candidateKey)(row.text);
          const timestamp = rowTimestamp(row, hint, decoded);
          candidates.push({ row, hint, decoded, time: timestamp.time, timestampSource: timestamp.source, key: candidateKey });
        } catch (error) {
          invalid.push({
            row,
            hint,
            time: hintedTime,
            timestampSource: item.timestampSource,
            failureCode: error && error.code || 'invalid-content',
          });
        }
      }

      if (scan.versionProtocol === 2 && scan.rows.some(row => row.exists && row.uniqueVersion)) {
        const mergedVersions = readV2Candidates(scan, candidates, invalid, key, password);
        if (mergedVersions) return mergedVersions;
      }

      candidates.sort(compareNewest);
      const bySequence = new Map();
      for (const candidate of candidates) {
        if (candidate.row.uniqueVersion) continue; // concurrent immutable branches may share a sequence
        const previous = bySequence.get(candidate.hint.sequence);
        if (previous && previous.row.text !== candidate.row.text) throw new Error('同步版本序号冲突；已保留所有文件');
        if (!previous) bySequence.set(candidate.hint.sequence, candidate);
      }

      const top = candidates[0] || null;
      const unknownOrder = invalid.some(item => item.time === null && (!item.hint || !Number.isSafeInteger(item.hint.sequence)));
      if (top && unknownOrder) {
        const err = new Error('存在无法确定时间戳的损坏同步文件；已保留所有文件，无法安全选择最新版本');
        err.code = 'invalid-sync-history';
        throw err;
      }
      const newerInvalid = top && invalid.filter(item => isAtLeastAsNew(item, top));
      const newerKeyGeneration = !!(top && newerInvalid.some(item => item.hint && item.hint.encrypted &&
        !crypto.sameKdf(item.hint.envelope.kdf, top.hint.envelope && top.hint.envelope.kdf)));

      // Re-read once when an already-unlocked device sees a possibly transient
      // corrupt response at or above the newest valid timestamp. A stable
      // failure falls back to the next verified older snapshot.
      const retryableInvalid = top
        ? !!(newerInvalid && newerInvalid.length)
        : invalid.some(item => item.hint && item.hint.encrypted && item.failureCode !== 'locked');
      if (!retried && !password && key && retryableInvalid && !newerKeyGeneration) {
        return readAttempt(key, password, true);
      }

      if (top) {
        if (newerKeyGeneration) {
          const err = new Error('远端较新的加密同步版本可能已改密，请使用当前主密码解锁');
          err.code = 'bad-key';
          throw err;
        }
        const envelope = top.hint.encrypted ? top.hint.envelope : null;
        const fallback = invalid.length > 0;
        const versionHeads = scan.versionProtocol === 2 ? [top.row.versionId] : undefined;
        const etag = versionHeads ? versionHeadsToken(versionHeads) : top.row.text;
        if (top.locked) {
          return { exists: true, text: top.row.text, etag, encrypted: true, envelope, locked: true, vault: null, fallback,
            versionProtocol: scan.versionProtocol, versionHeads };
        }
        return {
          exists: true,
          text: top.row.text,
          etag,
          encrypted: top.decoded.encrypted,
          envelope,
          locked: false,
          vault: vault.parseStrict(top.decoded.vault),
          key: top.key,
          fallback,
          versionProtocol: scan.versionProtocol,
          versionHeads,
        };
      }

      if (scan.rows.some(row => row.exists)) {
        const encryptedBadKeyCount = invalid.filter(item => item.hint && item.hint.encrypted && item.failureCode === 'bad-key').length;
        const malformedCount = invalid.filter(item => !item.hint || item.failureCode === 'invalid-sync-slot').length;
        const invalidEnvelopeCount = invalid.filter(item => item.failureCode === 'invalid-envelope').length;
        const invalidPayloadCount = invalid.filter(item => item.hint && !['bad-key', 'invalid-sync-slot', 'invalid-envelope'].includes(item.failureCode)).length;
        const reasons = [];
        if (encryptedBadKeyCount) {
          const locations = invalid.filter(item => item.hint && item.hint.encrypted && item.failureCode === 'bad-key').map(item =>
            (Number.isSafeInteger(item.row.slot) ? '槽位 ' + item.row.slot : '同步槽') +
            (Number.isSafeInteger(item.hint.sequence) ? '，序号 ' + item.hint.sequence : ''));
          reasons.push(encryptedBadKeyCount + ' 个加密同步槽未能通过当前输入的密码校验（' +
            (locations.length ? locations.join('、') + '；' : '') +
            '可能是密码不匹配、远端密钥不同或密文已损坏；仅凭此结果无法判断密码是否正确）');
        }
        if (malformedCount) reasons.push(malformedCount + ' 个同步槽格式或完整性校验失败');
        if (invalidEnvelopeCount) reasons.push(invalidEnvelopeCount + ' 个同步槽的加密信封或 KDF 参数无效');
        if (invalidPayloadCount) reasons.push(invalidPayloadCount + ' 个同步槽未通过密码库内容校验');
        const detail = reasons.length ? reasons.join('；') : '没有可读取的有效同步槽';
        const err = new Error('同步历史无法验证：' + detail + '。远端文件未修改；请核对来源密码并保留所有历史文件');
        err.code = encryptedBadKeyCount ? 'bad-key' : 'invalid-sync-history';
        throw err;
      }

      if (!scan.legacy.exists) {
        const versionHeads = scan.versionProtocol === 2 ? [] : undefined;
        return { exists: false, text: '', etag: versionHeads ? versionHeadsToken(versionHeads) : null,
          encrypted: false, envelope: null, locked: false, vault: vault.empty(),
          versionProtocol: scan.versionProtocol, versionHeads };
      }
      const text = scan.legacy.text;
      const legacyVersionId = scan.versionProtocol === 2
        ? await crypto.syncVersionId(String(providers.rotationUrls(source).base) + '\n' + String(text || ''))
        : null;
      const versionHeads = legacyVersionId ? [legacyVersionId] : undefined;
      const legacyEtag = versionHeads ? versionHeadsToken(versionHeads) : text;
      if (!text.trim()) throw new Error('远端密码库文件为空，本地数据未更改');
      if (/^\s*<(?:!doctype|html|head|body|title|meta|h1|p|div|\?xml)/i.test(text)) throw new Error('这个地址返回的是网页，不是密码库文件；请检查 WebDAV 路径及登录状态');
      const envelope = crypto.parseEnvelope(text);
      if (envelope) {
        const candidateKey = password ? await crypto.deriveKey(password, envelope.kdf) : key;
        if (!candidateKey) return { exists: true, text, etag: legacyEtag, encrypted: true, envelope, locked: true, vault: null,
          legacy: true, versionProtocol: scan.versionProtocol, versionHeads };
        return { exists: true, text, etag: legacyEtag, encrypted: true, envelope, locked: false,
          vault: vault.parseStrict(await crypto.decryptText(envelope, candidateKey)), key: candidateKey, legacy: true,
          versionProtocol: scan.versionProtocol, versionHeads };
      }
      return { exists: true, text, etag: legacyEtag, encrypted: false, envelope: null, locked: false,
        vault: vault.parseStrict(text), legacy: true, versionProtocol: scan.versionProtocol, versionHeads };
    }

    async function readForForce(key) {
      const scan = await providers.readSyncRows(source);
      if (!scan.rows.some(row => row.exists)) {
        let versionHeads;
        if (scan.versionProtocol === 2) {
          versionHeads = scan.legacy.exists
            ? [await crypto.syncVersionId(String(providers.rotationUrls(source).base) + '\n' + String(scan.legacy.text || ''))]
            : [];
        }
        return {
          exists: scan.legacy.exists,
          text: scan.legacy.exists ? scan.legacy.text : '',
          etag: versionHeads ? versionHeadsToken(versionHeads) : scan.legacy.exists ? scan.legacy.text : null,
          versionProtocol: scan.versionProtocol,
          versionHeads,
        };
      }
      return read(key);
    }

    async function write(expectedText, vaultText, mode, oldKey) {
      const writeMode = mode || {};
      const checkOld = verify(oldKey);
      const tokenHeads = parseVersionHeadsToken(expectedText);
      const expectedHeads = Array.isArray(writeMode.expectedHeads) ? writeMode.expectedHeads : tokenHeads;
      const versionProtocol = writeMode.versionProtocol === 2 || tokenHeads ? 2 : writeMode.versionProtocol;
      const comparisonText = tokenHeads || versionProtocol === 2 ? null : (expectedText || null);
      return providers.writeRotated(source, checkOld, async (sequence, scan) => {
        let outputVault = vault.parseStrict(vaultText);
        if (!writeMode.forceReplace && scan && scan.versionProtocol === 2) {
          for (const head of scan.heads || []) {
            let headText;
            if (head.verified && typeof head.verified.vault === 'string') headText = head.verified.vault;
            else if (head.legacy) {
              const legacyEnvelope = crypto.parseEnvelope(head.text);
              if (legacyEnvelope) {
                const legacyKey = oldKey || writeMode.readKey || writeMode.key;
                if (!legacyKey) throw new Error('旧加密同步文件尚未解锁；为保留数据，本次未写入');
                headText = await crypto.decryptText(legacyEnvelope, legacyKey);
              } else headText = head.text;
            } else continue;
            outputVault = vault.merge(vault.parseStrict(headText), outputVault);
          }
        }
        return crypto.encodeSyncSlot(vault.serialize(outputVault), sequence, writeMode, [], scan.createdAt,
          scan && scan.versionId ? { versionId: scan.versionId, parents: scan.parents } : null);
      }, {
        expectedText: comparisonText,
        expectedHeads,
        versionProtocol,
        forceReplace: !!writeMode.forceReplace,
        createOnly: !!(writeMode.createOnly === true),
        remoteExists: typeof writeMode.remoteExists === 'boolean' ? writeMode.remoteExists : undefined,
        // Conditional WebDAV creation remains the preferred legacy protocol.
        // If unavailable, the provider promotes the source to discoverable
        // immutable snapshots instead of overwriting a shared history slot.
        allowUnsafeAppend: false,
        allowUnsafeInitialCreate: false,
        allowUnsafeFallback: false,
        verifyNew: verify(writeMode.encrypted ? writeMode.key : null),
        checkRows: newerUnknown,
        beforeWrite: writeMode.beforeWrite,
      });
    }

    return { read, readForForce, write };
  }
  return { create };
});
