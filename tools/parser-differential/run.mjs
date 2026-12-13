/**
 * BLINDPASS Deliverable 2 — 3-Reader Parser Differential Harness
 *
 * Runs every entry in `interop/header-corpus.json` through THREE independent readers:
 *   1. `sdk/verifier.ts` (TypeScript WebCrypto SDK)
 *   2. `tools/parser-differential/reference-parser.mjs` (Independent RFC 9110/9577 ABNF parser)
 *   3. `crates/blindpass-core` via `blindpass-wasm` (Rust parser + RSA-PSS verifier)
 *
 * Asserts ZERO disagreements across all 3 readers and also checks RFC 4648 §5 canonical
 * base64url padding tolerance on non-multiple-of-3 payloads.
 */

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import initWasm, {
  WasmVerifier,
  parse_authorization_header_json,
} from '../../app/src/wasm/blindpass_wasm.js';
import {
  base64UrlDecode,
  base64UrlEncode,
  createBlindPassVerifier,
  parseAuthorizationHeader,
} from '../../sdk/verifier.ts';
import { referenceParsePrivateTokenHeader } from './reference-parser.mjs';
import { generateHeaderCorpus } from './generate-corpus.mjs';

const ROOT = resolve(import.meta.dirname, '..', '..');
const CORPUS_PATH = resolve(ROOT, 'interop', 'header-corpus.json');
const REPORT_PATH = resolve(import.meta.dirname, 'differential_report.json');

async function main() {
  const wasmPath = resolve(ROOT, 'app/src/wasm/blindpass_wasm_bg.wasm');
  await initWasm({ module_or_path: readFileSync(wasmPath) });

  const corpus = existsSync(CORPUS_PATH)
    ? JSON.parse(readFileSync(CORPUS_PATH, 'utf8'))
    : await generateHeaderCorpus();

  const { issuer, cases } = corpus;

  // Check canonical RFC 4648 §5 base64url padding tolerance (e.g. 32-byte value -> 43 chars + 1 '=' pad)
  const sample32 = new Uint8Array(32).fill(0xab);
  const unpadded32 = base64UrlEncode(sample32);
  const padded32 = `${unpadded32}=`;
  const decUnpad = base64UrlDecode(unpadded32);
  const decPad = base64UrlDecode(padded32);
  if (decUnpad.length !== 32 || decPad.length !== 32 || decUnpad[0] !== 0xab || decPad[31] !== 0xab) {
    throw new Error('RFC 4648 §5 padded base64url decode mismatch');
  }

  const discrepancies = [];
  const results = [];

  for (const tc of cases) {
    // Reader 1: TypeScript SDK (fresh verifier per test case so replays don't interfere across syntax variants)
    let sdkParse = false;
    try {
      parseAuthorizationHeader(tc.header);
      sdkParse = true;
    } catch {
      sdkParse = false;
    }
    const sdkVerifier = await createBlindPassVerifier({
      tokenKeySpkiB64url: issuer.token_key_spki_b64url,
      issuerName: issuer.issuer_name,
    });
    const sdkVerifyRes = await sdkVerifier.verifyAuthorizationHeader(tc.header);
    const sdkVerify = sdkVerifyRes.ok;

    // Reader 2: Independent RFC 9110/9577 ABNF Reference Parser
    let refParse = false;
    try {
      referenceParsePrivateTokenHeader(tc.header);
      refParse = true;
    } catch {
      refParse = false;
    }

    // Reader 3: Rust blindpass-core via WASM
    let rustParse = false;
    try {
      parse_authorization_header_json(tc.header);
      rustParse = true;
    } catch {
      rustParse = false;
    }
    const rustVerifier = new WasmVerifier(
      issuer.token_key_spki_b64url,
      issuer.universal_challenge_b64url,
    );
    let rustVerify = false;
    try {
      rustVerifier.redeem_authorization_header(tc.header);
      rustVerify = true;
    } catch {
      rustVerify = false;
    }
    rustVerifier.free();

    const parseAgree = sdkParse === refParse && refParse === rustParse && sdkParse === tc.expected_parse;
    const verifyAgree = sdkVerify === rustVerify && sdkVerify === tc.expected_verify;

    const row = {
      id: tc.id,
      category: tc.category,
      expected_parse: tc.expected_parse,
      expected_verify: tc.expected_verify,
      sdkParse,
      refParse,
      rustParse,
      sdkVerify,
      rustVerify,
      ok: parseAgree && verifyAgree,
    };
    results.push(row);

    if (!row.ok) {
      discrepancies.push({ ...row, header: tc.header, rationale: tc.rationale });
    }
  }

  const report = {
    generatedAt: new Date().toISOString(),
    corpusPath: 'interop/header-corpus.json',
    readers: ['sdk/verifier.ts (TS)', 'reference-parser.mjs (ABNF)', 'blindpass-core (Rust/WASM)'],
    totalCases: cases.length,
    discrepanciesCount: discrepancies.length,
    paddedBase64Url32BCheck: 'pass',
    discrepancies,
    results,
  };

  writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2) + '\n');
  console.log(`Parser differential report written to ${REPORT_PATH}`);
  console.log(`  Cases tested: ${cases.length} × 3 independent readers | Discrepancies: ${discrepancies.length}`);

  if (discrepancies.length > 0) {
    console.error('PARSER DIFFERENTIAL FAILED:', JSON.stringify(discrepancies, null, 2));
    process.exit(1);
  }
  console.log('PARSER DIFFERENTIAL PASS: 0 disagreements across TS SDK, ABNF Reference, and Rust/WASM.');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
