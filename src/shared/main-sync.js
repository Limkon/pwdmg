/* Main-vault append-only sync history; the legacy root file is read-only. */
(function (root, factory) {
  'use strict';
  const mod = factory();
  if (typeof module === 'object' && module.exports) module.exports = mod;
  if (root) root.PwdmgMainSync = mod;
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  'use strict';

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

    async function read(key, password) {
      return readAttempt(key, password || null, false);
    }

    async function readAttempt(key, password, retried) {
      const scan = await providers.readSyncRows(source);
      const candidates = [], invalid = [], derivedKeys = new Map();
      const orderedRows = scan.rows.filter(row => row.exists).map(row => {
        try {
          const hint = row.text ? crypto.inspectSyncSlot(row.text) : null;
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

      candidates.sort(compareNewest);
      const bySequence = new Map();
      for (const candidate of candidates) {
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
        if (top.locked) {
          return { exists: true, text: top.row.text, etag: top.row.text, encrypted: true, envelope, locked: true, vault: null, fallback };
        }
        return {
          exists: true,
          text: top.row.text,
          etag: top.row.text,
          encrypted: top.decoded.encrypted,
          envelope,
          locked: false,
          vault: vault.parseStrict(top.decoded.vault),
          key: top.key,
          fallback,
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

      if (!scan.legacy.exists) return { exists: false, text: '', etag: null, encrypted: false, envelope: null, locked: false, vault: vault.empty() };
      const text = scan.legacy.text;
      if (!text.trim()) throw new Error('远端密码库文件为空，本地数据未更改');
      if (/^\s*<(?:!doctype|html|head|body|title|meta|h1|p|div|\?xml)/i.test(text)) throw new Error('这个地址返回的是网页，不是密码库文件；请检查 WebDAV 路径及登录状态');
      const envelope = crypto.parseEnvelope(text);
      if (envelope) {
        const candidateKey = password ? await crypto.deriveKey(password, envelope.kdf) : key;
        if (!candidateKey) return { exists: true, text, etag: text, encrypted: true, envelope, locked: true, vault: null, legacy: true };
        return { exists: true, text, etag: text, encrypted: true, envelope, locked: false, vault: vault.parseStrict(await crypto.decryptText(envelope, candidateKey)), key: candidateKey, legacy: true };
      }
      return { exists: true, text, etag: text, encrypted: false, envelope: null, locked: false, vault: vault.parseStrict(text), legacy: true };
    }

    async function readForForce(key) {
      const scan = await providers.readSyncRows(source);
      if (!scan.rows.some(row => row.exists)) {
        return { exists: scan.legacy.exists, text: scan.legacy.exists ? scan.legacy.text : '', etag: scan.legacy.exists ? scan.legacy.text : null };
      }
      return read(key);
    }

    async function write(expectedText, vaultText, mode, oldKey) {
      const checkOld = verify(oldKey);
      return providers.writeRotated(source, checkOld, async (sequence, scan) => {
        return crypto.encodeSyncSlot(vaultText, sequence, mode, [], scan.createdAt);
      }, {
        expectedText: expectedText || null,
        forceReplace: !!(mode && mode.forceReplace),
        createOnly: !!(mode && mode.createOnly === true),
        remoteExists: mode && typeof mode.remoteExists === 'boolean' ? mode.remoteExists : undefined,
        // Only an explicitly confirmed local replacement may append alongside
        // existing history when conditional creation is unsupported.
        allowUnsafeAppend: !!(mode && mode.forceReplace),
        // An encrypted first snapshot may use an append-only first-create
        // fallback only after the caller observed no remote file; the provider
        // rechecks every slot and the legacy path before writing.
        allowUnsafeInitialCreate: !!(mode && mode.encrypted === true && mode.createOnly === true && mode.remoteExists === false),
        // Ordinary sync never falls back to overwriting existing history.
        allowUnsafeFallback: false,
        verifyNew: verify(mode.encrypted ? mode.key : null),
        checkRows: newerUnknown,
        beforeWrite: mode && mode.beforeWrite,
      });
    }

    return { read, readForForce, write };
  }
  return { create };
});
