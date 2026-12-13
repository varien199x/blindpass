/**
 * BLINDPASS Zero-Dependency RFC 9577 / RFC 9578 Privacy Pass Verifier SDK
 *
 * Works natively in Cloudflare Workers, Node.js 20+, Deno, Bun, and modern browsers
 * using only the standard Web Crypto API (`crypto.subtle`) — zero mandatory dependencies.
 *
 * Verifies Token Type 0x0002 (Blind RSA 2048-bit, RSABSSA-SHA384-PSS-Deterministic, sLen=48)
 * with atomic SpendStore tombstone protection against concurrent TOCTOU double-redemption.
 */

import { MemorySpendStore, type SpendStore } from './spend-store.ts';

export { MemorySpendStore, RedisSpendStore, WorkersKVSpendStore } from './spend-store.ts';
export type {
  DurableObjectNamespaceLike,
  DurableObjectStubLike,
  RedisClientLike,
  SpendStore,
} from './spend-store.ts';

export const TOKEN_TYPE_BLIND_RSA_2048 = 0x0002;
export const RSA_2048_BYTES = 256;
export const TOKEN_BYTES = 2 + 32 + 32 + 32 + RSA_2048_BYTES; // 354 bytes
export const TOKEN_INPUT_BYTES = 2 + 32 + 32 + 32; // 98 bytes

export interface DecodedToken {
  tokenType: number;
  nonce: Uint8Array;
  challengeDigest: Uint8Array;
  tokenKeyId: Uint8Array;
  authenticator: Uint8Array;
  authenticatorInput: Uint8Array;
}

export interface TokenChallengeSpec {
  issuerName: string;
  redemptionContext?: Uint8Array;
  originInfo?: string;
}

export type VerifyResult =
  | {
      ok: true;
      nonceHex: string;
      tokenKeyIdHex: string;
      challengeDigestHex: string;
      spentCount: number;
    }
  | {
      ok: false;
      code:
        | 'missing_header'
        | 'invalid_header'
        | 'unsupported_token_type'
        | 'key_id_mismatch'
        | 'challenge_mismatch'
        | 'token_replay'
        | 'invalid_signature';
      reason: string;
    };

/**
 * Decode RFC 4648 §5 base64url, tolerating canonical optional trailing `=` padding
 * while rejecting whitespace, standard `+`/`/` characters, or malformed padding.
 */
export function base64UrlDecode(input: string): Uint8Array {
  const clean = input.trim();
  if (clean.length === 0) {
    throw new Error('empty base64url input');
  }
  if (!/^[A-Za-z0-9_-]+={0,2}$/.test(clean)) {
    throw new Error('invalid base64url characters');
  }
  const hasPad = clean.endsWith('=');
  if (hasPad && clean.length % 4 !== 0) {
    throw new Error('non-canonical base64url padding length');
  }
  const unpadded = clean.replace(/=+$/, '');
  const rem = unpadded.length % 4;
  if (rem === 1) {
    throw new Error('invalid base64url length');
  }
  const expectedPad = (4 - rem) % 4;
  if (hasPad && clean.length - unpadded.length !== expectedPad) {
    throw new Error('incorrect base64url padding count');
  }
  const b64 = unpadded.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(expectedPad);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const digest = await crypto.subtle.digest('SHA-256', copy.buffer);
  return new Uint8Array(digest);
}

/**
 * Serialize an RFC 9577 TokenChallenge (Token Type 0x0002).
 */
export function encodeTokenChallenge(spec: TokenChallengeSpec): Uint8Array {
  const enc = new TextEncoder();
  const issuerBytes = enc.encode(spec.issuerName);
  const ctxBytes = spec.redemptionContext ?? new Uint8Array(0);
  const originBytes = enc.encode(spec.originInfo ?? '');

  if (issuerBytes.length === 0 || issuerBytes.length > 253) {
    throw new Error('invalid issuerName length');
  }
  if (ctxBytes.length !== 0 && ctxBytes.length !== 32) {
    throw new Error('redemptionContext must be 0 or 32 bytes (RFC 9577)');
  }
  if (originBytes.length > 512) {
    throw new Error('originInfo exceeds 512 bytes');
  }

  const out = new Uint8Array(
    2 + 2 + issuerBytes.length + 1 + ctxBytes.length + 2 + originBytes.length,
  );
  const view = new DataView(out.buffer);
  let pos = 0;
  view.setUint16(pos, TOKEN_TYPE_BLIND_RSA_2048, false);
  pos += 2;
  view.setUint16(pos, issuerBytes.length, false);
  pos += 2;
  out.set(issuerBytes, pos);
  pos += issuerBytes.length;
  out[pos++] = ctxBytes.length;
  out.set(ctxBytes, pos);
  pos += ctxBytes.length;
  view.setUint16(pos, originBytes.length, false);
  pos += 2;
  out.set(originBytes, pos);
  return out;
}

/**
 * Decode a raw 354-byte RFC 9578 Token Type 0x0002.
 */
export function decodeTokenBytes(raw: Uint8Array): DecodedToken {
  if (raw.length !== TOKEN_BYTES) {
    throw new Error(`expected ${TOKEN_BYTES}-byte Token, got ${raw.length}`);
  }
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const tokenType = view.getUint16(0, false);
  if (tokenType !== TOKEN_TYPE_BLIND_RSA_2048) {
    throw new Error(`unsupported token_type 0x${tokenType.toString(16)}`);
  }
  return {
    tokenType,
    nonce: raw.slice(2, 34),
    challengeDigest: raw.slice(34, 66),
    tokenKeyId: raw.slice(66, 98),
    authenticator: raw.slice(98, 98 + RSA_2048_BYTES),
    authenticatorInput: raw.slice(0, TOKEN_INPUT_BYTES),
  };
}

/**
 * Parse RFC 9577 / RFC 9110 `Authorization: PrivateToken <auth-params>` header.
 *
 * Accepts:
 * - Case-insensitive scheme (`PrivateToken`, `privatetoken`, `PRIVATETOKEN`)
 * - Optional spaces/tabs around `=` and `,`, leading/trailing whitespace
 * - Quoted or unquoted values (`token="..."`, `pri="..."`)
 * - Extra extension auth-params in any order (`attr=age:18+, token=..., pri="v1"`)
 * - Canonical optional base64url trailing `=` padding
 *
 * Rejects (anti-smuggling / anti-differential):
 * - Control characters (`0x00..0x1f`, `0x7f` including CR/LF)
 * - Ambiguous duplicate `token=` parameters (`token=A, token=B`)
 * - Unclosed quotes, malformed parameter syntax, or oversized (>4096 B) headers
 */
export function parseAuthorizationHeader(header: string): DecodedToken {
  if (header.length > 4096) {
    throw new Error('Authorization header exceeds maximum length');
  }
  for (let i = 0; i < header.length; i++) {
    const c = header.charCodeAt(i);
    if ((c < 0x20 && c !== 0x09) || c === 0x7f) {
      throw new Error('control character in Authorization header');
    }
  }

  let i = 0;
  const len = header.length;
  const skipWs = () => {
    while (i < len && (header[i] === ' ' || header[i] === '\t')) i++;
  };

  skipWs();
  const schemeStart = i;
  while (i < len && header[i] !== ' ' && header[i] !== '\t') i++;
  const scheme = header.slice(schemeStart, i);
  if (scheme.toLowerCase() !== 'privatetoken') {
    throw new Error('missing PrivateToken auth scheme');
  }
  if (i >= len || (header[i] !== ' ' && header[i] !== '\t')) {
    throw new Error('missing whitespace after PrivateToken scheme');
  }
  skipWs();
  if (i >= len) {
    throw new Error('missing auth parameters');
  }

  let tokenValue: string | null = null;
  let paramCount = 0;

  while (i < len) {
    skipWs();
    if (i >= len) break;

    // Parse RFC 9110 token name (tchar)
    const nameStart = i;
    while (i < len && /^[!#$%&'*+\-.^_`|~0-9A-Za-z]$/.test(header[i])) i++;
    const name = header.slice(nameStart, i).toLowerCase();
    if (name.length === 0) {
      throw new Error('invalid auth-param name');
    }

    skipWs();
    if (i >= len || header[i] !== '=') {
      throw new Error('missing = in auth-param');
    }
    i++; // consume '='
    skipWs();
    if (i >= len) {
      throw new Error('missing auth-param value');
    }

    let val = '';
    if (header[i] === '"') {
      i++; // opening quote
      while (i < len && header[i] !== '"') {
        if (header[i] === '\\') {
          i++;
          if (i >= len) throw new Error('truncated escape in quoted-string');
        }
        val += header[i++];
      }
      if (i >= len || header[i] !== '"') {
        throw new Error('unterminated quoted-string in auth-param');
      }
      i++; // closing quote
    } else {
      const valStart = i;
      while (i < len && header[i] !== ',' && header[i] !== ' ' && header[i] !== '\t') {
        if (header[i] === '"') {
          throw new Error('unexpected quote inside unquoted auth-param value');
        }
        i++;
      }
      val = header.slice(valStart, i);
      if (val.length === 0) {
        throw new Error('empty auth-param value');
      }
    }

    paramCount++;
    if (name === 'token') {
      if (tokenValue !== null) {
        throw new Error('ambiguous duplicate token parameter');
      }
      tokenValue = val;
    }

    skipWs();
    if (i < len) {
      if (header[i] !== ',') {
        throw new Error('expected comma separator between auth-params');
      }
      i++; // consume ','
      skipWs();
      if (i >= len) {
        throw new Error('trailing comma in Authorization header');
      }
    }
  }

  if (paramCount === 0 || tokenValue === null) {
    throw new Error('missing token= parameter');
  }

  return decodeTokenBytes(base64UrlDecode(tokenValue));
}

/**
 * Convert an RFC 5756 RSASSA-PSS SPKI DER (OID 1.2.840.113549.1.1.10) into standard
 * PKCS#8 rsaEncryption SPKI DER (OID 1.2.840.113549.1.1.1) so Web Crypto's
 * `crypto.subtle.importKey('spki', ..., { name: 'RSA-PSS', hash: 'SHA-384' })`
 * accepts canonical RFC 9578 `token-key` values directly across all runtimes.
 */
export function normalizeSpkiForWebCrypto(spkiDer: Uint8Array): Uint8Array {
  const rsassaPssOid = new Uint8Array([
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a,
  ]);
  const isRsassaPss =
    spkiDer.length > 72 &&
    spkiDer[0] === 0x30 &&
    spkiDer[4] === 0x30 &&
    constantTimeEqual(spkiDer.slice(6, 17), rsassaPssOid);

  if (!isRsassaPss) {
    return spkiDer;
  }

  const algLen = spkiDer[5];
  const bitStringOffset = 6 + algLen;
  if (bitStringOffset + 4 >= spkiDer.length || spkiDer[bitStringOffset] !== 0x03) {
    throw new Error('malformed RSASSA-PSS SPKI BIT STRING');
  }
  const rawBitContent = spkiDer.slice(bitStringOffset + 4);
  const header = new Uint8Array([
    0x30, 0x82, 0x00, 0x00,
    0x30, 0x0d,
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    0x05, 0x00,
    0x03, 0x82, 0x00, 0x00,
  ]);
  const outerLen = 15 + 4 + rawBitContent.length;
  header[2] = (outerLen >> 8) & 0xff;
  header[3] = outerLen & 0xff;
  header[21] = (rawBitContent.length >> 8) & 0xff;
  header[22] = rawBitContent.length & 0xff;

  const out = new Uint8Array(header.length + rawBitContent.length);
  out.set(header, 0);
  out.set(rawBitContent, header.length);
  return out;
}

export interface BlindPassVerifierOptions {
  /** Canonical RFC 9578 `token-key` (RSASSA-PSS SPKI DER, base64url). */
  tokenKeySpkiB64url: string;
  /** Expected issuer hostname in TokenChallenge. */
  issuerName: string;
  /** Optional origin_info (empty string for universal batchable attribute passes). */
  originInfo?: string;
  /** Optional 32-byte redemption_context for non-batchable one-shot challenges. */
  redemptionContext?: Uint8Array;
  /** Bounded single-use replay cache size when using the default MemorySpendStore (default: 65536). */
  maxSpentNonces?: number;
  /**
   * Pluggable atomic SpendStore for single-use replay protection.
   * Defaults to `MemorySpendStore` (single-isolate atomicity only; use `RedisSpendStore`
   * or `WorkersKVSpendStore` (Durable Object) in multi-isolate production deployments).
   */
  spendStore?: SpendStore;
  /** Pending tombstone TTL in seconds (default: 30). Prevents crashed verifiers from poisoning keys. */
  claimTtlSeconds?: number;
}

export interface BlindPassVerifier {
  readonly wwwAuthenticateHeader: string;
  readonly tokenKeyIdHex: string;
  readonly challengeB64url: string;
  verifyAuthorizationHeader(header: string | null | undefined): Promise<VerifyResult>;
  /** Drop-in Fetch/Cloudflare Worker gate: returns 401 Response if invalid, or null if granted. */
  gateRequest(request: Request): Promise<{ denied: Response | null; result: VerifyResult }>;
}

/**
 * Create a publicly verifiable RFC 9578 Privacy Pass verifier with atomic tombstone replay protection.
 * Zero callbacks to the Issuer. Zero user PII.
 */
export async function createBlindPassVerifier(
  options: BlindPassVerifierOptions,
): Promise<BlindPassVerifier> {
  const spkiBytes = base64UrlDecode(options.tokenKeySpkiB64url);
  const tokenKeyId = await sha256(spkiBytes);
  const tokenKeyIdHex = bytesToHex(tokenKeyId);

  const challengeBytes = encodeTokenChallenge({
    issuerName: options.issuerName,
    originInfo: options.originInfo ?? '',
    redemptionContext: options.redemptionContext,
  });
  const challengeB64url = base64UrlEncode(challengeBytes);
  const expectedChallengeDigest = await sha256(challengeBytes);
  const wwwAuthenticateHeader = `PrivateToken challenge=${challengeB64url}, token-key=${options.tokenKeySpkiB64url}`;

  const webCryptoSpki = normalizeSpkiForWebCrypto(spkiBytes);
  const keyBuf = new Uint8Array(webCryptoSpki.byteLength);
  keyBuf.set(webCryptoSpki);

  const cryptoKey = await crypto.subtle.importKey(
    'spki',
    keyBuf.buffer,
    { name: 'RSA-PSS', hash: 'SHA-384' },
    false,
    ['verify'],
  );

  const store: SpendStore =
    options.spendStore ??
    new MemorySpendStore({ maxEntries: Math.max(1, options.maxSpentNonces ?? 65_536) });
  const claimTtlSeconds = Math.max(1, options.claimTtlSeconds ?? 30);

  async function verifyAuthorizationHeader(
    header: string | null | undefined,
  ): Promise<VerifyResult> {
    if (!header) {
      return {
        ok: false,
        code: 'missing_header',
        reason: 'Missing Authorization: PrivateToken header',
      };
    }

    let token: DecodedToken;
    try {
      token = parseAuthorizationHeader(header);
    } catch (err) {
      return {
        ok: false,
        code: 'invalid_header',
        reason: err instanceof Error ? err.message : 'invalid PrivateToken header',
      };
    }

    if (!constantTimeEqual(token.tokenKeyId, tokenKeyId)) {
      return {
        ok: false,
        code: 'key_id_mismatch',
        reason: 'Token signed by a different Issuer key or attribute',
      };
    }

    if (!constantTimeEqual(token.challengeDigest, expectedChallengeDigest)) {
      return {
        ok: false,
        code: 'challenge_mismatch',
        reason: 'Token challenge digest does not match this verifier',
      };
    }

    const nonceHex = bytesToHex(token.nonce);

    // CRITICAL TOCTOU FIX: Atomically claim a tombstone BEFORE any async crypto yield.
    // With MemorySpendStore this runs synchronously before returning a Promise; with
    // RedisSpendStore / Durable Object it executes an atomic NX / single-threaded claim.
    const claimed = await store.claimOnce(nonceHex, claimTtlSeconds);
    if (!claimed) {
      return {
        ok: false,
        code: 'token_replay',
        reason: 'Token nonce already claimed or redeemed (replay blocked)',
      };
    }

    let valid = false;
    try {
      const sigCopy = new Uint8Array(token.authenticator.byteLength);
      sigCopy.set(token.authenticator);
      const inputCopy = new Uint8Array(token.authenticatorInput.byteLength);
      inputCopy.set(token.authenticatorInput);

      valid = await crypto.subtle.verify(
        { name: 'RSA-PSS', saltLength: 48 },
        cryptoKey,
        sigCopy.buffer,
        inputCopy.buffer,
      );
    } catch (err) {
      await store.rollback(nonceHex);
      throw err;
    }

    if (!valid) {
      await store.rollback(nonceHex);
      return {
        ok: false,
        code: 'invalid_signature',
        reason: 'RSA-PSS-SHA384 signature verification failed',
      };
    }

    await store.confirm(nonceHex);

    return {
      ok: true,
      nonceHex,
      tokenKeyIdHex,
      challengeDigestHex: bytesToHex(token.challengeDigest),
      spentCount: store.spentCount ? store.spentCount() : 0,
    };
  }

  async function gateRequest(request: Request) {
    const result = await verifyAuthorizationHeader(request.headers.get('Authorization'));
    if (result.ok) {
      return { denied: null, result };
    }
    const denied = new Response(
      JSON.stringify({ error: result.code, detail: result.reason }),
      {
        status: 401,
        headers: {
          'Content-Type': 'application/json',
          'Cache-Control': 'no-store',
          'WWW-Authenticate': wwwAuthenticateHeader,
        },
      },
    );
    return { denied, result };
  }

  return {
    wwwAuthenticateHeader,
    tokenKeyIdHex,
    challengeB64url,
    verifyAuthorizationHeader,
    gateRequest,
  };
}
