/**
 * Generates the reusable cross-ecosystem `interop/header-corpus.json` test fixture
 * with a real RFC 9474 / 9578 Token Type 0x0002 keypair + valid/tampered tokens +
 * 24 surface-syntax and anti-smuggling header test vectors.
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import initWasm, {
  WasmBlindBatch,
  WasmIssuer,
  tamper_token_b64url,
} from '../../app/src/wasm/blindpass_wasm.js';

const ROOT = resolve(import.meta.dirname, '..', '..');
const CORPUS_PATH = resolve(ROOT, 'interop', 'header-corpus.json');

export async function generateHeaderCorpus() {
  const wasmPath = resolve(ROOT, 'app/src/wasm/blindpass_wasm_bg.wasm');
  await initWasm({ module_or_path: readFileSync(wasmPath) });

  const issuer = new WasmIssuer('corpus.issuer.blindpass.local', 'age:18+');
  const info = JSON.parse(issuer.public_info_json());

  const batch = new WasmBlindBatch(
    info.token_key_spki_b64url,
    info.universal_challenge_b64url,
    2,
  );
  const sum = JSON.parse(batch.summary_json());
  const signed = JSON.parse(
    issuer.blind_sign_batch_json(JSON.stringify(sum.items.map((i) => i.token_request_b64url))),
  );
  const toks = JSON.parse(
    batch.finalize_json(JSON.stringify(signed.map((s) => s.token_response_b64url))),
  );
  batch.free();
  issuer.free();

  const tokA = toks[0].token_b64url;
  const tokB = toks[1].token_b64url;
  const tamperedTok = tamper_token_b64url(tokA, 150);
  const truncated353 = Buffer.from(Buffer.from(tokA, 'base64url').subarray(0, 353)).toString(
    'base64url',
  );
  const wrongTypeBuf = Buffer.from(tokA, 'base64url');
  wrongTypeBuf[1] = 0x01; // token_type 0x0001 instead of 0x0002
  const wrongTypeTok = wrongTypeBuf.toString('base64url');
  const stdBase64Tok = tokA.replace(/-/g, '+').replace(/_/g, '/');

  const cases = [
    // --- LEGAL RFC 9577 / RFC 9110 VARIANTS (MUST ACCEPT) ---
    {
      id: 'canonical-unquoted',
      category: 'canonical',
      header: `PrivateToken token=${tokA}`,
      expected_parse: true,
      expected_verify: true,
      rationale: 'Canonical RFC 9577 §2.2 Authorization header',
    },
    {
      id: 'scheme-lowercase',
      category: 'scheme-casing',
      header: `privatetoken token=${tokA}`,
      expected_parse: true,
      expected_verify: true,
      rationale: 'HTTP auth-scheme is case-insensitive per RFC 9110 §11.1',
    },
    {
      id: 'scheme-uppercase',
      category: 'scheme-casing',
      header: `PRIVATETOKEN token=${tokA}`,
      expected_parse: true,
      expected_verify: true,
      rationale: 'Uppercase HTTP auth-scheme per RFC 9110 §11.1',
    },
    {
      id: 'scheme-mixedcase',
      category: 'scheme-casing',
      header: `pRiVaTeToKeN token=${tokA}`,
      expected_parse: true,
      expected_verify: true,
      rationale: 'Mixed-case HTTP auth-scheme per RFC 9110 §11.1',
    },
    {
      id: 'param-name-uppercase',
      category: 'param-casing',
      header: `PrivateToken TOKEN=${tokA}`,
      expected_parse: true,
      expected_verify: true,
      rationale: 'Auth-param names are case-insensitive per RFC 9110 §11.2',
    },
    {
      id: 'quoted-token-value',
      category: 'quoting',
      header: `PrivateToken token="${tokA}"`,
      expected_parse: true,
      expected_verify: true,
      rationale: 'Quoted auth-param value per RFC 9110 §11.2',
    },
    {
      id: 'whitespace-leading-trailing-tabs',
      category: 'whitespace',
      header: `  \t PrivateToken \t token=${tokA}  \t`,
      expected_parse: true,
      expected_verify: true,
      rationale: 'Leading/trailing SP and HTAB around scheme and parameter',
    },
    {
      id: 'whitespace-around-equals',
      category: 'whitespace',
      header: `PrivateToken token = "${tokA}"`,
      expected_parse: true,
      expected_verify: true,
      rationale: 'Optional whitespace around = in auth-param',
    },
    {
      id: 'extra-params-after',
      category: 'extra-params',
      header: `PrivateToken token=${tokA}, attr=age:18+, pri="v1"`,
      expected_parse: true,
      expected_verify: true,
      rationale: 'Unknown extension auth-params after token= ignored per RFC 9110',
    },
    {
      id: 'extra-params-before-and-after',
      category: 'extra-params',
      header: `PrivateToken attr=age:18+ , token = "${tokA}" , pri = "a,b=c"`,
      expected_parse: true,
      expected_verify: true,
      rationale: 'Extension auth-params in arbitrary order including quoted comma/equals',
    },
    // --- PARSES CLEANLY, MUST FAIL CRYPTO VERIFICATION ---
    {
      id: 'valid-syntax-1bit-tamper',
      category: 'crypto-reject',
      header: `PrivateToken token=${tamperedTok}`,
      expected_parse: true,
      expected_verify: false,
      rationale: 'Syntactically valid 354-byte Token with 1-bit flipped signature must parse then fail RSA-PSS verify',
    },
    // --- ILLEGAL / AMBIGUOUS / ANTI-SMUGGLING VARIANTS (ALL READERS MUST REJECT) ---
    {
      id: 'duplicate-token-different-values',
      category: 'multi-token-smuggling',
      header: `PrivateToken token=${tokA}, token=${tokB}`,
      expected_parse: false,
      expected_verify: false,
      rationale: 'Ambiguous duplicate token= invites first-wins vs last-wins gateway/app parser smuggling',
    },
    {
      id: 'duplicate-token-same-value',
      category: 'multi-token-smuggling',
      header: `PrivateToken token=${tokA}, token=${tokA}`,
      expected_parse: false,
      expected_verify: false,
      rationale: 'Duplicate token= parameter rejected unconditionally',
    },
    {
      id: 'multi-credential-header',
      category: 'multi-token-smuggling',
      header: `PrivateToken token=${tokA}, PrivateToken token=${tokB}`,
      expected_parse: false,
      expected_verify: false,
      rationale: 'Comma-chained multiple PrivateToken credentials rejected to prevent gateway/app divergence',
    },
    {
      id: 'spurious-base64-padding-on-354b',
      category: 'base64-padding',
      header: `PrivateToken token=${tokA}=`,
      expected_parse: false,
      expected_verify: false,
      rationale: '354 bytes is divisible by 3 (472 base64url chars); trailing = is non-canonical',
    },
    {
      id: 'wrong-scheme-bearer',
      category: 'invalid-syntax',
      header: `Bearer token=${tokA}`,
      expected_parse: false,
      expected_verify: false,
      rationale: 'Non-PrivateToken auth scheme',
    },
    {
      id: 'missing-token-param',
      category: 'invalid-syntax',
      header: `PrivateToken attr=age:18+, pri="v1"`,
      expected_parse: false,
      expected_verify: false,
      rationale: 'Valid PrivateToken scheme without token= parameter',
    },
    {
      id: 'unclosed-quote',
      category: 'invalid-syntax',
      header: `PrivateToken token="${tokA}`,
      expected_parse: false,
      expected_verify: false,
      rationale: 'Unterminated quoted-string',
    },
    {
      id: 'trailing-comma',
      category: 'invalid-syntax',
      header: `PrivateToken token=${tokA},`,
      expected_parse: false,
      expected_verify: false,
      rationale: 'Dangling trailing comma',
    },
    {
      id: 'crlf-header-injection',
      category: 'injection',
      header: `PrivateToken token=${tokA}\r\nX-Bypass: true`,
      expected_parse: false,
      expected_verify: false,
      rationale: 'CR/LF control characters rejected',
    },
    {
      id: 'nul-byte-injection',
      category: 'injection',
      header: `PrivateToken token=${tokA}\u0000`,
      expected_parse: false,
      expected_verify: false,
      rationale: 'NUL control character rejected',
    },
    {
      id: 'truncated-353-bytes',
      category: 'wire-bounds',
      header: `PrivateToken token=${truncated353}`,
      expected_parse: false,
      expected_verify: false,
      rationale: '353-byte token (1 byte short of RFC 9578 Type 0x0002)',
    },
    {
      id: 'unsupported-token-type-0001',
      category: 'wire-bounds',
      header: `PrivateToken token=${wrongTypeTok}`,
      expected_parse: false,
      expected_verify: false,
      rationale: 'Token type 0x0001 rejected by Type 0x0002 verifier',
    },
    {
      id: 'standard-base64-not-url',
      category: 'base64-alphabet',
      header:
        stdBase64Tok !== tokA
          ? `PrivateToken token=${stdBase64Tok}`
          : `PrivateToken token=${tokA.slice(0, 10)}+${tokA.slice(11)}`,
      expected_parse: false,
      expected_verify: false,
      rationale: 'Standard base64 (+ or /) rejected; RFC 9577 requires base64url',
    },
    {
      id: 'oversized-header-5000b',
      category: 'dos-bounds',
      header: `PrivateToken pri="${'a'.repeat(4500)}", token=${tokA}`,
      expected_parse: false,
      expected_verify: false,
      rationale: 'Header exceeding 4096-byte hard ceiling rejected',
    },
  ];

  const corpus = {
    schema: 'blindpass-rfc9577-header-corpus-v1',
    standard: 'IETF RFC 9110 + RFC 9577 + RFC 9578 (Token Type 0x0002)',
    description:
      'Reusable cross-implementation Privacy Pass Authorization header test fixture for verifying zero parser-differential drift between gateways, proxies, and verifiers.',
    issuer: {
      issuer_name: info.issuer_name,
      attribute: info.attribute,
      token_type: 2,
      token_key_spki_b64url: info.token_key_spki_b64url,
      universal_challenge_b64url: info.universal_challenge_b64url,
      token_key_id_hex: info.token_key_id_hex,
    },
    cases,
  };

  mkdirSync(resolve(ROOT, 'interop'), { recursive: true });
  writeFileSync(CORPUS_PATH, JSON.stringify(corpus, null, 2) + '\n');
  return corpus;
}

if (import.meta.url === `file://${process.argv[1].replace(/\\/g, '/')}`) {
  generateHeaderCorpus().then((c) => {
    console.log(`Generated ${c.cases.length} corpus vectors at ${CORPUS_PATH}`);
  });
}
