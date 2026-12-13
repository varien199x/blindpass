/**
 * BLINDPASS Deliverable 1 — TOCTOU Parallel Same-Nonce Hammer
 *
 * Tests:
 *  1. SDK after-fix (MemorySpendStore synchronous tombstone) across N ∈ {2,4,8,16,64}
 *  2. 10,000-volley CI regression gate (zero double-redemptions required)
 *  3. Multi-isolate race: unshared MemorySpendStore (proves isolate race) vs shared Durable Object SpendStore (0 double-redeems)
 *  4. Live loopback HTTP hammer against blindpass-server (POST /api/issuer/issue-batch + concurrent GET /api/site/model-hub/access)
 *
 * Emits tools/toctou-hammer/race_report.json.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { resolve } from 'node:path';
import initWasm, { WasmBlindBatch, WasmIssuer } from '../../app/src/wasm/blindpass_wasm.js';
import {
  createBlindPassVerifier,
  MemorySpendStore,
  WorkersKVSpendStore,
} from '../../sdk/verifier.ts';
import { BlindPassSpendStoreDO } from '../../sdk/examples/cloudflare-do/SpendStoreDO.ts';

const ROOT = resolve(import.meta.dirname, '..', '..');
const REPORT_PATH = resolve(import.meta.dirname, 'race_report.json');

// Empirically measured on commit 9a30a43 BEFORE the synchronous tombstone fix:
const PRE_FIX_BASELINE_9A30A43 = [
  { N: 2, trials: 50, doubleRedeems: 50, doubleRedeemRate: 1.0, avgAcceptedPerToken: 2.0, p99LatencyMs: 0.72 },
  { N: 4, trials: 50, doubleRedeems: 50, doubleRedeemRate: 1.0, avgAcceptedPerToken: 4.0, p99LatencyMs: 1.3 },
  { N: 8, trials: 50, doubleRedeems: 50, doubleRedeemRate: 1.0, avgAcceptedPerToken: 8.0, p99LatencyMs: 1.05 },
  { N: 16, trials: 50, doubleRedeems: 50, doubleRedeemRate: 1.0, avgAcceptedPerToken: 16.0, p99LatencyMs: 0.56 },
  { N: 64, trials: 50, doubleRedeems: 50, doubleRedeemRate: 1.0, avgAcceptedPerToken: 64.0, p99LatencyMs: 1.32 },
];

function p99(sorted) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor(sorted.length * 0.99));
  return +sorted[idx].toFixed(2);
}

function mintLocalTokens(issuer, info, count) {
  const out = [];
  let rem = count;
  while (rem > 0) {
    const chunk = Math.min(rem, 128);
    const batch = new WasmBlindBatch(
      info.token_key_spki_b64url,
      info.universal_challenge_b64url,
      chunk,
    );
    const sum = JSON.parse(batch.summary_json());
    const signed = JSON.parse(
      issuer.blind_sign_batch_json(
        JSON.stringify(sum.items.map((i) => i.token_request_b64url)),
      ),
    );
    const toks = JSON.parse(
      batch.finalize_json(JSON.stringify(signed.map((s) => s.token_response_b64url))),
    );
    batch.free();
    for (const t of toks) out.push(t.authorization_header);
    rem -= chunk;
  }
  return out;
}

function createInProcessDoNamespace() {
  const shards = new Map();
  return {
    idFromName(name) {
      return name;
    },
    get(id) {
      if (!shards.has(id)) {
        shards.set(id, new BlindPassSpendStoreDO({ storage: {} }));
      }
      return shards.get(id);
    },
  };
}

async function startLoopbackServer(port) {
  const binName = process.platform === 'win32' ? 'blindpass-server.exe' : 'blindpass-server';
  const bin = resolve(ROOT, 'target', 'release', binName);
  const child = spawn(
    bin,
    ['--bind', '127.0.0.1', '--port', String(port), '--rps', '50000', '--burst', '50000'],
    { stdio: ['ignore', 'pipe', 'pipe'], cwd: ROOT },
  );

  const baseUrl = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 60; i++) {
    try {
      const res = await fetch(`${baseUrl}/health`);
      if (res.ok) return { child, baseUrl };
    } catch {
      // wait for bind
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  child.kill('SIGKILL');
  throw new Error('blindpass-server failed to start for TOCTOU hammer');
}

async function runHttpHammer(baseUrl) {
  const infoRes = await fetch(`${baseUrl}/api/issuer/info`);
  const info = await infoRes.json();

  const ns = [2, 4, 8, 16, 64];
  const trialsPerN = 10;
  const rows = [];

  for (const N of ns) {
    let doubleRedeems = 0;
    const latencies = [];

    for (let t = 0; t < trialsPerN; t++) {
      const batch = new WasmBlindBatch(
        info.token_key_spki_b64url,
        info.universal_challenge_b64url,
        1,
      );
      const sum = JSON.parse(batch.summary_json());
      const issueRes = await fetch(`${baseUrl}/api/issuer/issue-batch`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ requests: [sum.items[0].token_request_b64url] }),
      });
      if (!issueRes.ok) {
        batch.free();
        throw new Error(`issue-batch failed: ${issueRes.status}`);
      }
      const { responses } = await issueRes.json();
      const toks = JSON.parse(batch.finalize_json(JSON.stringify(responses)));
      batch.free();

      const hdr = toks[0].authorization_header;
      const t0 = performance.now();
      const resps = await Promise.all(
        Array.from({ length: N }, () =>
          fetch(`${baseUrl}/api/site/model-hub/access`, {
            headers: { Authorization: hdr },
          }),
        ),
      );
      latencies.push(performance.now() - t0);

      const okCount = resps.filter((r) => r.status === 200).length;
      const replayCount = resps.filter((r) => r.status === 401).length;
      if (okCount !== 1 || replayCount !== N - 1) {
        doubleRedeems++;
      }
    }

    latencies.sort((a, b) => a - b);
    rows.push({
      N,
      trials: trialsPerN,
      doubleRedeems,
      doubleRedeemRate: +(doubleRedeems / trialsPerN).toFixed(6),
      p99LatencyMs: p99(latencies),
    });
  }
  return rows;
}

async function main() {
  const wasmPath = resolve(ROOT, 'app/src/wasm/blindpass_wasm_bg.wasm');
  await initWasm({ module_or_path: readFileSync(wasmPath) });

  const issuer = new WasmIssuer('18plus.issuer.blindpass.local', 'age:18+');
  const info = JSON.parse(issuer.public_info_json());

  // 1. SDK After-Fix Sweep across N ∈ {2, 4, 8, 16, 64}
  const verifier = await createBlindPassVerifier({
    tokenKeySpkiB64url: info.token_key_spki_b64url,
    issuerName: info.issuer_name,
  });

  const ns = [2, 4, 8, 16, 64];
  const trialsPerN = 50;
  const sdkAfterFix = [];
  const sweepTokens = mintLocalTokens(issuer, info, ns.length * trialsPerN);
  let cursor = 0;

  for (const N of ns) {
    let doubleRedeems = 0;
    const latencies = [];
    for (let t = 0; t < trialsPerN; t++) {
      const hdr = sweepTokens[cursor++];
      const t0 = performance.now();
      const res = await Promise.all(
        Array.from({ length: N }, () => verifier.verifyAuthorizationHeader(hdr)),
      );
      latencies.push(performance.now() - t0);
      const okCount = res.filter((r) => r.ok).length;
      if (okCount !== 1) doubleRedeems++;
    }
    latencies.sort((a, b) => a - b);
    sdkAfterFix.push({
      N,
      trials: trialsPerN,
      doubleRedeems,
      doubleRedeemRate: +(doubleRedeems / trialsPerN).toFixed(6),
      p99LatencyMs: p99(latencies),
    });
  }

  // 2. 10,000-Volley CI Regression Gate (10,000 independent concurrent N=4 volleys)
  const VOLLEYS = 10_000;
  const VOLLEY_N = 4;
  const poolSize = 250; // 250 real RSA-2048 tokens × 40 fresh MemorySpendStore isolates = 10,000 real RSA-PSS volleys
  const pool = mintLocalTokens(issuer, info, poolSize);
  let gateDoubleRedeems = 0;
  const gateLatencies = [];

  for (let round = 0; round < VOLLEYS / poolSize; round++) {
    const v = await createBlindPassVerifier({
      tokenKeySpkiB64url: info.token_key_spki_b64url,
      issuerName: info.issuer_name,
      spendStore: new MemorySpendStore({ maxEntries: 1024 }),
    });
    for (let i = 0; i < poolSize; i++) {
      const hdr = pool[i];
      const t0 = performance.now();
      const res = await Promise.all(
        Array.from({ length: VOLLEY_N }, () => v.verifyAuthorizationHeader(hdr)),
      );
      gateLatencies.push(performance.now() - t0);
      if (res.filter((r) => r.ok).length !== 1) {
        gateDoubleRedeems++;
      }
    }
  }
  gateLatencies.sort((a, b) => a - b);
  const tenThousandVolleyGate = {
    N: VOLLEY_N,
    trials: VOLLEYS,
    doubleRedeems: gateDoubleRedeems,
    doubleRedeemRate: +(gateDoubleRedeems / VOLLEYS).toFixed(6),
    p99LatencyMs: p99(gateLatencies),
  };

  // 3. Variant B: Multi-Isolate Race (Unshared MemorySpendStore vs Shared Durable Object SpendStore)
  const isolateTokens = mintLocalTokens(issuer, info, 40);
  const isoAUnshared = await createBlindPassVerifier({
    tokenKeySpkiB64url: info.token_key_spki_b64url,
    issuerName: info.issuer_name,
    spendStore: new MemorySpendStore(),
  });
  const isoBUnshared = await createBlindPassVerifier({
    tokenKeySpkiB64url: info.token_key_spki_b64url,
    issuerName: info.issuer_name,
    spendStore: new MemorySpendStore(),
  });
  let unsharedDouble = 0;
  for (let i = 0; i < 20; i++) {
    const [a, b] = await Promise.all([
      isoAUnshared.verifyAuthorizationHeader(isolateTokens[i]),
      isoBUnshared.verifyAuthorizationHeader(isolateTokens[i]),
    ]);
    if (a.ok && b.ok) unsharedDouble++;
  }

  const doNs = createInProcessDoNamespace();
  const isoADo = await createBlindPassVerifier({
    tokenKeySpkiB64url: info.token_key_spki_b64url,
    issuerName: info.issuer_name,
    spendStore: new WorkersKVSpendStore(doNs, { shards: 16 }),
  });
  const isoBDo = await createBlindPassVerifier({
    tokenKeySpkiB64url: info.token_key_spki_b64url,
    issuerName: info.issuer_name,
    spendStore: new WorkersKVSpendStore(doNs, { shards: 16 }),
  });
  let sharedDoDouble = 0;
  for (let i = 20; i < 40; i++) {
    const [a, b] = await Promise.all([
      isoADo.verifyAuthorizationHeader(isolateTokens[i]),
      isoBDo.verifyAuthorizationHeader(isolateTokens[i]),
    ]);
    if (a.ok && b.ok) sharedDoDouble++;
  }

  // 4. Live Loopback HTTP Hammer against blindpass-server
  const { child, baseUrl } = await startLoopbackServer(18791);
  let httpLoopback;
  try {
    httpLoopback = await runHttpHammer(baseUrl);
  } finally {
    child.kill('SIGTERM');
  }

  issuer.free();

  const report = {
    generatedAt: new Date().toISOString(),
    baselineBeforeFix_9a30a43: PRE_FIX_BASELINE_9A30A43,
    sdkAfterFix,
    tenThousandVolleyGate,
    multiIsolateRace: {
      trials: 20,
      unsharedMemoryDoubleRedeemRate: +(unsharedDouble / 20).toFixed(4),
      sharedDurableObjectDoubleRedeemRate: +(sharedDoDouble / 20).toFixed(4),
      note: 'MemorySpendStore guarantees single-isolate atomicity; use RedisSpendStore or WorkersKVSpendStore (Durable Object) across multiple isolates.',
    },
    httpLoopback,
  };

  writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2) + '\n');
  console.log('TOCTOU hammer report written to', REPORT_PATH);
  console.log(
    `  10,000-volley gate: ${tenThousandVolleyGate.doubleRedeems}/${tenThousandVolleyGate.trials} double-redeems (p99=${tenThousandVolleyGate.p99LatencyMs}ms)`,
  );
  console.log(
    `  Multi-isolate: unshared=${report.multiIsolateRace.unsharedMemoryDoubleRedeemRate * 100}% vs DurableObject=${report.multiIsolateRace.sharedDurableObjectDoubleRedeemRate * 100}%`,
  );

  const anyFailure =
    sdkAfterFix.some((r) => r.doubleRedeems > 0) ||
    tenThousandVolleyGate.doubleRedeems > 0 ||
    sharedDoDouble > 0 ||
    httpLoopback.some((r) => r.doubleRedeems > 0);

  if (anyFailure) {
    console.error('TOCTOU HAMMER FAILED: double-redemption detected!');
    process.exit(1);
  }
  console.log('TOCTOU HAMMER PASS: 0 double-redemptions across all sweeps & 10,000-volley gate.');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
