/**
 * BLINDPASS Deliverable 3 — Scale-Spending Reference Client ("Cash Machine for Your Reputation")
 *
 * - Discovers issuers via RFC 9578 `/.well-known/private-token-issuer-directory`
 * - Batch-mints up to 128 blinded tokens per call with retry + backoff & serial unblinding progress
 * - Persists wallet + telemetry locally in SQLite WAL (`~/.blindpass/wallet.db`)
 * - Wraps `fetch()` to automatically answer `401 WWW-Authenticate: PrivateToken`
 * - Strictly honors non-batchable 32-byte `redemption_context` (one-shot, never warehoused)
 * - Enforces configurable per-origin velocity governor (`redemptionsPerMinute`)
 */

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import initWasm, { WasmBlindBatch } from '../../app/src/wasm/blindpass_wasm.js';
import {
  base64UrlDecode,
  base64UrlEncode,
  bytesToHex,
  encodeTokenChallenge,
  MemorySpendStore,
} from '../../sdk/verifier.ts';

const ROOT = resolve(import.meta.dirname, '..', '..');
let wasmReady = false;

export async function ensureFarmWasm() {
  if (!wasmReady) {
    const wasmPath = resolve(ROOT, 'app/src/wasm/blindpass_wasm_bg.wasm');
    await initWasm({ module_or_path: readFileSync(wasmPath) });
    wasmReady = true;
  }
}

/** Decode RFC 9577 `WWW-Authenticate: PrivateToken challenge=..., token-key=...`. */
export function parseWwwAuthenticate(header) {
  if (!header || !header.trim().toLowerCase().startsWith('privatetoken ')) {
    return null;
  }
  const rest = header.trim().slice('PrivateToken '.length);
  let challengeB64 = null;
  let tokenKeyB64 = null;
  for (const part of rest.split(',')) {
    const p = part.trim();
    const eq = p.indexOf('=');
    if (eq <= 0) continue;
    const k = p.slice(0, eq).trim().toLowerCase();
    const v = p.slice(eq + 1).trim().replace(/^"|"$/g, '');
    if (k === 'challenge') challengeB64 = v;
    if (k === 'token-key') tokenKeyB64 = v;
  }
  if (!challengeB64 || !tokenKeyB64) return null;

  const raw = base64UrlDecode(challengeB64);
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  let pos = 0;
  const tokenType = view.getUint16(pos, false);
  pos += 2;
  const issuerLen = view.getUint16(pos, false);
  pos += 2;
  const issuerName = new TextDecoder().decode(raw.subarray(pos, pos + issuerLen));
  pos += issuerLen;
  const ctxLen = raw[pos++];
  const redemptionContext = raw.subarray(pos, pos + ctxLen);
  pos += ctxLen;
  const originLen = view.getUint16(pos, false);
  pos += 2;
  const originInfo = new TextDecoder().decode(raw.subarray(pos, pos + originLen));

  return {
    tokenType,
    issuerName,
    redemptionContext,
    originInfo,
    challengeB64url: challengeB64,
    tokenKeySpkiB64url: tokenKeyB64,
    isBatchable: ctxLen === 0,
  };
}

async function computeTokenKeyIdHex(spkiB64url) {
  const bytes = base64UrlDecode(spkiB64url);
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest('SHA-256', copy.buffer);
  return bytesToHex(new Uint8Array(digest));
}

async function issueWithBackoff(issueUrl, requestsB64, maxRetries = 4) {
  let attempt = 0;
  while (true) {
    try {
      const res = await fetch(issueUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ requests: requestsB64 }),
      });
      if (res.ok) {
        const data = await res.json();
        return data.responses;
      }
      const text = await res.text();
      const retryable =
        res.status === 429 ||
        res.status >= 500 ||
        text.toLowerCase().includes('rng_error');
      if (!retryable || attempt >= maxRetries) {
        throw new Error(`Issuer error ${res.status}: ${text}`);
      }
    } catch (err) {
      if (attempt >= maxRetries) throw err;
    }
    const delayMs = Math.min(2000, 50 * Math.pow(2, attempt));
    attempt++;
    await new Promise((r) => setTimeout(r, delayMs));
  }
}

function renderProgress(done, total, silent) {
  if (silent) return;
  const width = 24;
  const filled = Math.round((done / Math.max(1, total)) * width);
  const bar = '#'.repeat(filled) + '-'.repeat(width - filled);
  process.stdout.write(`\r  [${bar}] ${done}/${total} tokens unblinded`);
  if (done >= total) process.stdout.write('\n');
}

/**
 * Discover an issuer via RFC 9578 directory and batch-mint `totalCount` universal tokens
 * in chunks of up to 128, persisting atomically into the SQLite WAL wallet.
 */
export async function mintFromIssuer(
  wallet,
  issuerBaseUrl,
  totalCount,
  options = {},
) {
  await ensureFarmWasm();
  const batchSize = Math.max(1, Math.min(128, options.batchSize ?? 128));
  const silent = options.silent ?? false;

  const base = issuerBaseUrl.replace(/\/$/, '');
  const dirRes = await fetch(`${base}/.well-known/private-token-issuer-directory`);
  if (!dirRes.ok) {
    throw new Error(`Directory fetch failed (${dirRes.status})`);
  }
  const directory = await dirRes.json();
  const infoRes = await fetch(`${base}/api/issuer/info`);
  const info = infoRes.ok ? await infoRes.json() : null;

  const keyEntry = directory['token-keys']?.[0];
  if (!keyEntry) throw new Error('Issuer directory returned zero token-keys');

  const spkiB64 = keyEntry['token-key'];
  const issuerName = info?.issuer_name ?? new URL(base).hostname;
  const attribute = keyEntry.attribute ?? info?.attribute ?? 'age:18+';
  const tokenKeyId = keyEntry.token_key_id_hex ?? (await computeTokenKeyIdHex(spkiB64));
  const issueUri = directory['issuer-request-uri'] ?? '/api/issuer/issue-batch';
  const issueUrl = issueUri.startsWith('http') ? issueUri : `${base}${issueUri}`;

  const universalChallengeB64 =
    info?.universal_challenge_b64url ??
    base64UrlEncode(encodeTokenChallenge({ issuerName, originInfo: '' }));

  wallet.upsertIssuer({
    tokenKeyId,
    issuerName,
    issuerUrl: base,
    attribute,
    tokenKeySpkiB64url: spkiB64,
  });

  let mintedTotal = 0;
  let remaining = totalCount;

  while (remaining > 0) {
    const chunk = Math.min(remaining, batchSize);
    const batch = new WasmBlindBatch(spkiB64, universalChallengeB64, chunk);
    try {
      const summary = JSON.parse(batch.summary_json());
      const reqs = summary.items.map((i) => i.token_request_b64url);
      const resps = await issueWithBackoff(issueUrl, reqs);
      const tokens = JSON.parse(batch.finalize_json(JSON.stringify(resps)));

      const rows = tokens.map((t) => ({
        tokenKeyId,
        issuerName,
        attribute,
        nonceHex: t.nonce_hex,
        tokenB64url: t.token_b64url,
        authorizationHeader: t.authorization_header,
      }));
      wallet.insertTokenBatch(rows);

      mintedTotal += rows.length;
      remaining -= chunk;
      renderProgress(mintedTotal, totalCount, silent);
    } finally {
      batch.free();
    }
  }

  return { mintedTotal, issuerName, attribute, tokenKeyId };
}

/** Per-origin sliding-window velocity governor (polite by construction). */
class VelocityGovernor {
  constructor(redemptionsPerMinute = 120) {
    this.limit = Math.max(1, redemptionsPerMinute);
    this.windows = new Map();
  }

  allow(origin) {
    const now = Date.now();
    const cutoff = now - 60_000;
    const list = (this.windows.get(origin) ?? []).filter((ts) => ts > cutoff);
    if (list.length >= this.limit) {
      this.windows.set(origin, list);
      return false;
    }
    list.push(now);
    this.windows.set(origin, list);
    return true;
  }
}

/**
 * Create a Privacy Pass-aware `fetch()` wrapper backed by the local SQLite wallet + SpendStore.
 *
 * - Intercepts `401 + WWW-Authenticate: PrivateToken`
 * - Enforces per-origin velocity governor
 * - Warehoused batch tokens are claimed atomically and retried once
 * - Non-batchable 32-byte `redemption_context` challenges are honored strictly one-shot (never warehoused)
 * - Fires `onAvoidedUpload` hook on every successful anonymous redemption
 */
export function createBlindPassFetch(wallet, options = {}) {
  const baseFetch = options.fetchImpl ?? globalThis.fetch;
  const spendStore = options.spendStore ?? new MemorySpendStore({ maxEntries: 65_536 });
  const governor = new VelocityGovernor(options.redemptionsPerMinute ?? 120);
  const onAvoidedUpload = options.onAvoidedUpload ?? null;
  const issuerUrlOverride = options.issuerBaseUrl ?? null;

  return async function blindPassFetch(input, init = {}) {
    const urlStr = typeof input === 'string' ? input : input.url;
    const origin = options.originKeyForUrl
      ? options.originKeyForUrl(urlStr)
      : new URL(urlStr).origin;

    const firstRes = await baseFetch(input, init);
    if (firstRes.status !== 401) {
      return firstRes;
    }

    const wwwAuth = firstRes.headers.get('WWW-Authenticate');
    const parsed = parseWwwAuthenticate(wwwAuth);
    if (!parsed) {
      return firstRes;
    }

    if (!governor.allow(origin)) {
      throw new Error(
        `Velocity governor limit exceeded for ${origin} (${governor.limit} redemptions/min)`,
      );
    }

    const tokenKeyId = await computeTokenKeyIdHex(parsed.tokenKeySpkiB64url);

    // Non-batchable 32-byte redemption_context: NEVER warehouse; mint one-shot & redeem immediately.
    if (!parsed.isBatchable) {
      await ensureFarmWasm();
      const issuerRec =
        wallet.getIssuerByKeyId(tokenKeyId) ?? wallet.getIssuerByName(parsed.issuerName);
      const issuerBase = (issuerUrlOverride ?? issuerRec?.issuer_url)?.replace(/\/$/, '');
      if (!issuerBase) {
        throw new Error(`No known issuer URL for non-batchable challenge from ${parsed.issuerName}`);
      }

      const batch = new WasmBlindBatch(parsed.tokenKeySpkiB64url, parsed.challengeB64url, 1);
      let oneShotTok;
      try {
        const sum = JSON.parse(batch.summary_json());
        const resps = await issueWithBackoff(`${issuerBase}/api/issuer/issue-batch`, [
          sum.items[0].token_request_b64url,
        ]);
        const toks = JSON.parse(batch.finalize_json(JSON.stringify(resps)));
        oneShotTok = toks[0];
      } finally {
        batch.free();
      }

      const headers = new Headers(init.headers ?? {});
      headers.set('Authorization', oneShotTok.authorization_header);
      const retryRes = await baseFetch(input, { ...init, headers });
      if (retryRes.ok) {
        const attr = issuerRec?.attribute ?? 'age:18+';
        wallet.recordOneShotAvoided(origin, attr, oneShotTok.nonce_hex);
        if (onAvoidedUpload) {
          onAvoidedUpload({
            origin,
            attribute: attr,
            nonceHex: oneShotTok.nonce_hex,
            oneShot: true,
            telemetry: wallet.getTelemetry(),
          });
        }
      }
      return retryRes;
    }

    // Batchable universal token: claim atomically from SQLite wallet + local SpendStore
    const issuerRec = wallet.getIssuerByKeyId(tokenKeyId);
    const tokenRow = wallet.claimUnspent(tokenKeyId, issuerRec?.attribute ?? null);
    if (!tokenRow) {
      return firstRes; // wallet empty for this issuer/attribute
    }

    const won = await spendStore.claimOnce(tokenRow.nonce_hex, 30);
    if (!won) {
      wallet.releaseClaim(tokenRow.id);
      return firstRes;
    }

    const headers = new Headers(init.headers ?? {});
    headers.set('Authorization', tokenRow.authorization_header);
    const retryRes = await baseFetch(input, { ...init, headers });

    if (retryRes.ok) {
      await spendStore.confirm(tokenRow.nonce_hex);
      wallet.markSpent(tokenRow.id, origin, tokenRow.attribute, tokenRow.nonce_hex);
      if (onAvoidedUpload) {
        onAvoidedUpload({
          origin,
          attribute: tokenRow.attribute,
          nonceHex: tokenRow.nonce_hex,
          oneShot: false,
          telemetry: wallet.getTelemetry(),
        });
      }
    } else {
      await spendStore.rollback(tokenRow.nonce_hex);
      // If server rejected due to non-replay transient error, release claim; on replay keep burned
      if (retryRes.status >= 500) {
        wallet.releaseClaim(tokenRow.id);
      }
    }
    return retryRes;
  };
}
