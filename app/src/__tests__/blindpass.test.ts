import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import initWasm, {
  WasmBlindBatch,
  WasmIssuer,
  WasmVerifier,
  inspect_token_json,
  run_collusion_audit_json,
  tamper_token_b64url,
} from '../wasm/blindpass_wasm.js';
import {
  createBlindPassVerifier,
  parseAuthorizationHeader,
  RedisSpendStore,
} from '../../../sdk/verifier';

beforeAll(async () => {
  const wasmPath = resolve(import.meta.dirname, '../wasm/blindpass_wasm_bg.wasm');
  const bytes = readFileSync(wasmPath);
  await initWasm({ module_or_path: bytes });
});

describe('BLINDPASS Rust/WASM <-> WebCrypto SDK RFC 9474 / 9577 / 9578 Interop', () => {
  it('mints RFC 9578 0x0002 tokens in Rust/WASM and verifies them in zero-dep WebCrypto SDK', async () => {
    const issuer = new WasmIssuer('18plus.issuer.blindpass.local', 'age:18+');
    const info = JSON.parse(issuer.public_info_json()) as {
      issuer_name: string;
      token_key_spki_b64url: string;
      universal_challenge_b64url: string;
      token_key_id_hex: string;
    };

    const batch = new WasmBlindBatch(
      info.token_key_spki_b64url,
      info.universal_challenge_b64url,
      4,
    );
    const summary = JSON.parse(batch.summary_json()) as {
      items: Array<{ token_request_b64url: string; blinded_msg_hex: string }>;
    };
    const signed = JSON.parse(
      issuer.blind_sign_batch_json(
        JSON.stringify(summary.items.map((i) => i.token_request_b64url)),
      ),
    ) as Array<{ token_response_b64url: string; blind_sig_hex: string }>;

    const tokens = JSON.parse(
      batch.finalize_json(JSON.stringify(signed.map((s) => s.token_response_b64url))),
    ) as Array<{
      byte_length: number;
      nonce_hex: string;
      authenticator_hex: string;
      token_key_id_hex: string;
      token_b64url: string;
      authorization_header: string;
    }>;

    expect(tokens).toHaveLength(4);
    expect(tokens[0].byte_length).toBe(354);

    // Cross-implementation verification: Rust/WASM minted -> Pure-JS WebCrypto SDK verifies!
    const sdkVerifier = await createBlindPassVerifier({
      tokenKeySpkiB64url: info.token_key_spki_b64url,
      issuerName: info.issuer_name,
    });
    expect(sdkVerifier.tokenKeyIdHex).toBe(info.token_key_id_hex);

    // 1. Missing header returns 401 with RFC 9577 WWW-Authenticate challenge
    const unauth = await sdkVerifier.gateRequest(new Request('https://example.org/protected'));
    expect(unauth.denied?.status).toBe(401);
    expect(unauth.denied?.headers.get('WWW-Authenticate')).toContain('PrivateToken challenge=');

    // 2. Tampered 1-bit token fails and DOES NOT pollute spent cache
    const tampered = tamper_token_b64url(tokens[0].token_b64url, 140);
    const badRes = await sdkVerifier.verifyAuthorizationHeader(`PrivateToken token=${tampered}`);
    expect(badRes.ok).toBe(false);
    if (!badRes.ok) expect(badRes.code).toBe('invalid_signature');

    // 3. Valid token succeeds via Fetch gateRequest
    const okGate = await sdkVerifier.gateRequest(
      new Request('https://example.org/protected', {
        headers: { Authorization: tokens[0].authorization_header },
      }),
    );
    expect(okGate.denied).toBeNull();
    expect(okGate.result.ok).toBe(true);
    if (okGate.result.ok) {
      expect(okGate.result.nonceHex).toBe(tokens[0].nonce_hex);
      expect(okGate.result.spentCount).toBe(1);
    }

    // 4. Replay of same token is blocked
    const replay = await sdkVerifier.verifyAuthorizationHeader(tokens[0].authorization_header);
    expect(replay.ok).toBe(false);
    if (!replay.ok) expect(replay.code).toBe('token_replay');

    // 5. Rust WasmVerifier also verifies & rejects replay
    const rustVerifier = new WasmVerifier(
      info.token_key_spki_b64url,
      info.universal_challenge_b64url,
    );
    rustVerifier.redeem_authorization_header(tokens[1].authorization_header);
    expect(rustVerifier.spent_count()).toBe(1);
    expect(() =>
      rustVerifier.redeem_authorization_header(tokens[1].authorization_header),
    ).toThrow(/replay/i);

    // 6. Token inspector decodes header cleanly
    const inspected = JSON.parse(inspect_token_json(tokens[2].authorization_header)) as {
      token_type: number;
      nonce_hex: string;
    };
    expect(inspected.token_type).toBe(2);
    expect(inspected.nonce_hex).toBe(tokens[2].nonce_hex);

    // 7. Collusion audit verifies 0 crypto matches AND honest timing warning for single-mint
    const audit = JSON.parse(
      run_collusion_audit_json(
        JSON.stringify({
          issuer_rows: [
            {
              issuance_id: 'iss-1',
              verified_subject: 'Alex',
              attribute: 'age:18+',
              batch_id: 'b1',
              batch_size: 1,
              blinded_msg_hex: summary.items[0].blinded_msg_hex,
              blind_sig_hex: signed[0].blind_sig_hex,
              issued_at_ms: 1_700_000_000_000,
            },
          ],
          verifier_rows: [
            {
              redemption_id: 'red-1',
              site: 'media.gated-site.example',
              nonce_hex: tokens[0].nonce_hex,
              authenticator_hex: tokens[0].authenticator_hex,
              token_key_id_hex: tokens[0].token_key_id_hex,
              redeemed_at_ms: 1_700_000_001_000,
              verified: true,
            },
          ],
        }),
      ),
    ) as { exact_or_hash_matches: number; timing_risk_level: string };

    expect(audit.exact_or_hash_matches).toBe(0);
    expect(audit.timing_risk_level).toBe('high');

    batch.free();
    rustVerifier.free();
    issuer.free();
  });

  it('rejects cross-attribute key substitution (18+ token at 21+ site)', async () => {
    const issuer18 = new WasmIssuer('18plus.issuer.local', 'age:18+');
    const issuer21 = new WasmIssuer('21plus.issuer.local', 'age:21+');
    const info18 = JSON.parse(issuer18.public_info_json()) as {
      issuer_name: string;
      token_key_spki_b64url: string;
      universal_challenge_b64url: string;
    };
    const info21 = JSON.parse(issuer21.public_info_json()) as {
      issuer_name: string;
      token_key_spki_b64url: string;
    };

    const batch = new WasmBlindBatch(
      info18.token_key_spki_b64url,
      info18.universal_challenge_b64url,
      1,
    );
    const summary = JSON.parse(batch.summary_json()) as {
      items: Array<{ token_request_b64url: string }>;
    };
    const signed = JSON.parse(
      issuer18.blind_sign_batch_json(JSON.stringify([summary.items[0].token_request_b64url])),
    ) as Array<{ token_response_b64url: string }>;
    const tokens = JSON.parse(
      batch.finalize_json(JSON.stringify([signed[0].token_response_b64url])),
    ) as Array<{ authorization_header: string }>;

    const verifier21 = await createBlindPassVerifier({
      tokenKeySpkiB64url: info21.token_key_spki_b64url,
      issuerName: info21.issuer_name,
    });
    const res = await verifier21.verifyAuthorizationHeader(tokens[0].authorization_header);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.code).toBe('key_id_mismatch');

    batch.free();
    issuer18.free();
    issuer21.free();
  });

  it('enforces atomic TOCTOU tombstones, RFC 9110/9577 header tolerance, and RedisSpendStore semantics', async () => {
    const issuer = new WasmIssuer('18plus.issuer.local', 'age:18+');
    const info = JSON.parse(issuer.public_info_json()) as {
      issuer_name: string;
      token_key_spki_b64url: string;
      universal_challenge_b64url: string;
    };
    const batch = new WasmBlindBatch(
      info.token_key_spki_b64url,
      info.universal_challenge_b64url,
      2,
    );
    const sum = JSON.parse(batch.summary_json()) as {
      items: Array<{ token_request_b64url: string }>;
    };
    const signed = JSON.parse(
      issuer.blind_sign_batch_json(
        JSON.stringify(sum.items.map((i) => i.token_request_b64url)),
      ),
    ) as Array<{ token_response_b64url: string }>;
    const toks = JSON.parse(
      batch.finalize_json(JSON.stringify(signed.map((s) => s.token_response_b64url))),
    ) as Array<{ token_b64url: string; authorization_header: string }>;

    // 1. Concurrent TOCTOU race with 16 parallel callers -> exactly 1 succeeds
    const verifier = await createBlindPassVerifier({
      tokenKeySpkiB64url: info.token_key_spki_b64url,
      issuerName: info.issuer_name,
    });
    const volley = await Promise.all(
      Array.from({ length: 16 }, () =>
        verifier.verifyAuthorizationHeader(toks[0].authorization_header),
      ),
    );
    expect(volley.filter((r) => r.ok)).toHaveLength(1);
    expect(volley.filter((r) => !r.ok && r.code === 'token_replay')).toHaveLength(15);

    // 2. RFC 9110/9577 surface variants parse & verify cleanly; duplicate token= rejected
    const variantHeader = `  privatetoken attr=age:18+, TOKEN = "${toks[1].token_b64url}" , pri="a,b=c" `;
    expect(() => parseAuthorizationHeader(variantHeader)).not.toThrow();
    expect(() =>
      parseAuthorizationHeader(
        `PrivateToken token=${toks[0].token_b64url}, token=${toks[1].token_b64url}`,
      ),
    ).toThrow(/duplicate/i);

    // 3. RedisSpendStore atomic NX claim + confirm + Lua rollback contract
    const kv = new Map<string, string>();
    const fakeRedis = {
      async set(key: string, val: string, opts: { NX?: boolean; XX?: boolean; EX?: number }) {
        if (opts.NX && kv.has(key)) return null;
        if (opts.XX && !kv.has(key)) return null;
        kv.set(key, val);
        return 'OK';
      },
      async eval(_script: string, opts: { keys: string[]; arguments: string[] }) {
        if (kv.get(opts.keys[0]) === opts.arguments[0]) {
          kv.delete(opts.keys[0]);
          return 1;
        }
        return 0;
      },
    };
    const redisStore = new RedisSpendStore(fakeRedis);
    const redisVerifier = await createBlindPassVerifier({
      tokenKeySpkiB64url: info.token_key_spki_b64url,
      issuerName: info.issuer_name,
      spendStore: redisStore,
    });
    // Tampered token claims then rolls back cleanly
    const bad = tamper_token_b64url(toks[1].token_b64url, 140);
    const badRes = await redisVerifier.verifyAuthorizationHeader(`PrivateToken token=${bad}`);
    expect(badRes.ok).toBe(false);
    expect(kv.size).toBe(0);

    // Legitimate variant header verifies & promotes tombstone -> spent
    const goodRes = await redisVerifier.verifyAuthorizationHeader(variantHeader);
    expect(goodRes.ok).toBe(true);
    expect(kv.size).toBe(1);
    expect([...kv.values()][0]).toBe('spent');

    batch.free();
    issuer.free();
  });
});
