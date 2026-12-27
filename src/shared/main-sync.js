/* WebDAV main-vault multi-slot sync; background also refreshes the legacy vault.json copy. */
(function (root, factory) {
  'use strict';
  const mod = factory();
  if (typeof module === 'object' && module.exports) module.exports = mod;
  if (root) root.PwdmgMainSync = mod;
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  'use strict';

  function create(source, providers, crypto, vault) {
    const verify = key => async text => {
      const result = await crypto.decodeSyncSlot(text, key);
      vault.parseStrict(result.vault);
      return result;
    };
    function newerUnknown(rows, valid) {
      const newest = valid.length ? valid[0].sequence : 0;
      for (const row of rows) {
        if (!row.exists || row.valid || !row.text) continue;
        let hint;
        try { hint = crypto.inspectSyncSlot(row.text); } catch (_) { continue; }
        if (hint.sequence >= newest) {
          const err = new Error('较新的同步版本无法验证，可能已改密或损坏；已停止写入并保留所有文件');
          err.code = 'bad-key';
          throw err;
        }
      }
    }
    async function read(key, password) {
      return readAttempt(key, password, false);
    }
    async function readAttempt(key, password, retried) {
      const scan = await providers.readSyncRows(source);
      const candidates = [], invalid = [];
      for (const row of scan.rows) {
        if (!row.exists) continue;
        if (!row.text) { invalid.push({ ...row, failureCode: 'invalid-sync-slot' }); continue; }
        let hint;
        try { hint = crypto.inspectSyncSlot(row.text); }
        catch (error) {
          invalid.push({ ...row, failureCode: error && error.code || 'invalid-sync-slot' });
          continue;
        }
        if (!key && !password && hint.encrypted) {
          candidates.push({ row, hint, locked: true });
          continue;
        }
        try {
          const candidateKey = password && hint.encrypted ? await crypto.deriveKey(password, hint.envelope.kdf) : key;
          const decoded = await verify(candidateKey)(row.text);
          candidates.push({ row, hint, decoded, key: candidateKey });
        } catch (error) {
          invalid.push({
            ...row,
            hint,
            failureCode: error && error.code || 'invalid-content',
          });
        }
      }
      candidates.sort((a, b) => b.hint.sequence - a.hint.sequence);
      for (let i = 1; i < candidates.length; i++) {
        if (candidates[i].hint.sequence === candidates[i - 1].hint.sequence && candidates[i].row.text !== candidates[i - 1].row.text) throw new Error('同步版本序号冲突；已保留所有文件');
      }
      // A transiently truncated or inconsistent response can sometimes remain
      // valid JSON but fail its payload authentication. For background reads
      // using an already-derived key, re-fetch once when the newest slot failed
      // validation. The second response is still fully authenticated; a stable
      // failure follows the normal fail-closed path below. Password-entry reads
      // skip this retry to avoid doubling expensive KDF work for a wrong input.
      const newestVerifiedSequence = candidates.length ? candidates[0].hint.sequence : 0;
      const newestInvalidRow = invalid.some(row => row.hint &&
        row.hint.sequence >= newestVerifiedSequence && row.failureCode !== 'locked');
      const newerKeyGeneration = candidates.length && invalid.some(row => row.hint &&
        row.hint.sequence >= newestVerifiedSequence && row.hint.encrypted &&
        !crypto.sameKdf(row.hint.envelope.kdf, candidates[0].hint.envelope && candidates[0].hint.envelope.kdf));
      if (!retried && !password && newestInvalidRow && !newerKeyGeneration) return readAttempt(key, password, true);

      if (candidates.length) {
        const top = candidates[0];
        // A readable newer header with another key may be a password change.
        // Never silently use an older generation and then overwrite it.
        if (invalid.some(x => x.hint && x.hint.sequence >= top.hint.sequence && x.hint.encrypted && !crypto.sameKdf(x.hint.envelope.kdf, top.hint.envelope && top.hint.envelope.kdf))) {
          const err = new Error('远端同步版本可能已改密，请使用当前主密码解锁'); err.code = 'bad-key'; throw err;
        }
        const envelope = top.hint.encrypted ? top.hint.envelope : null;
        if (top.locked) return { exists: true, text: top.row.text, etag: top.row.text, encrypted: true, envelope, locked: true, vault: null, fallback: invalid.length > 0 };
        return { exists: true, text: top.row.text, etag: top.row.text, encrypted: top.decoded.encrypted, envelope, locked: false, vault: vault.parseStrict(top.decoded.vault), key: top.key, fallback: invalid.length > 0 };
      }
      if (scan.rows.some(x => x.exists)) {
        const encryptedBadKeyCount = invalid.filter(row => row.hint && row.hint.encrypted && row.failureCode === 'bad-key').length;
        const malformedCount = invalid.filter(row => !row.hint || row.failureCode === 'invalid-sync-slot').length;
        const invalidEnvelopeCount = invalid.filter(row => row.failureCode === 'invalid-envelope').length;
        const invalidPayloadCount = invalid.filter(row => row.hint && !['bad-key', 'invalid-sync-slot', 'invalid-envelope'].includes(row.failureCode)).length;
        const reasons = [];
        if (encryptedBadKeyCount) {
          const locations = invalid.filter(row => row.hint && row.hint.encrypted && row.failureCode === 'bad-key').map(row => {
            const slotNumber = Number.isSafeInteger(row.slot) ? row.slot : scan.rows.findIndex(candidate => candidate.url === row.url) + 1;
            return (slotNumber > 0 ? '槽位 ' + slotNumber : '同步槽') +
              (Number.isSafeInteger(row.hint.sequence) ? '，序号 ' + row.hint.sequence : '');
          });
          const locationText = locations.length ? locations.join('、') + '；' : '';
          reasons.push(encryptedBadKeyCount + ' 个加密同步槽未能通过当前输入的密码校验（' + locationText + '可能是密码不匹配、远端密钥不同或密文已损坏；仅凭此结果无法判断密码是否正确）');
        }
        if (malformedCount) reasons.push(malformedCount + ' 个同步槽格式或完整性校验失败');
        if (invalidEnvelopeCount) reasons.push(invalidEnvelopeCount + ' 个同步槽的加密信封或 KDF 参数无效');
        if (invalidPayloadCount) reasons.push(invalidPayloadCount + ' 个同步槽未通过密码库内容校验');
        const detail = reasons.length ? reasons.join('；') : '没有可读取的有效同步槽';
        const err = new Error('同步历史无法验证：' + detail + '。远端文件未修改；请核对来源密码和文件路径，并保留所有历史槽');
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
      return providers.writeRotated(source, checkOld, async (seq, scan) => {
        const latest = scan.valid[0] && scan.valid[0].verified;
        const previouslyRetired = new Set(latest ? latest.retired : []);
        const changingKey = latest && (latest.encrypted !== !!mode.encrypted || (mode.encrypted && oldKey !== mode.key));
        const retired = [];
        for (const row of scan.rows) {
          if (!row.exists || row.url === scan.candidate.url || !row.text) continue;
          const digest = await crypto.syncChecksum(row.text);
          if ((changingKey && row.valid) || previouslyRetired.has(digest)) retired.push(digest);
        }
        return crypto.encodeSyncSlot(vaultText, seq, mode, retired);
      }, {
        expectedText: expectedText || null,
        allowUnsafeFallback: true,
        verifyNew: verify(mode.encrypted ? mode.key : null),
        checkRows: newerUnknown,
        beforeWrite: mode && mode.beforeWrite,
        async canReplace(row, valid) {
          const retired = valid[0].verified.retired;
          return retired.includes(await crypto.syncChecksum(row.text));
        },
      });
    }
    return { read, readForForce, write };
  }
  return { create };
});
