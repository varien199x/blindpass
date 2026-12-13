/**
 * BLINDPASS Deliverable 3 — Farm-Client Scale & Crash-Consistency Integration Test
 *
 * Verifies against a live loopback `blindpass-server`:
 *  1. Batch-mint 512 real RSA-2048 blind tokens (4 batches × 128) into SQLite WAL wallet
 *  2. Redeem all 512 across 8 simulated sites under N=16 concurrency
 *  3. Assert spent === 512, unspent === 0, distinctOrigins === 8, estUploadsAvoided === 512, 0 double-redeems
 *  4. Non-batchable 32-byte `redemption_context` honored strictly one-shot (0 tokens warehoused)
 *  5. Per-origin velocity governor enforces `redemptionsPerMinute` ceiling
 *  6. Mid-flight `SIGKILL` crash test confirms SQLite WAL integrity (`PRAGMA integrity_check === 'ok'`)
 *     and exact conservation (`spent + unspent === minted`) after recovery.
 */

import { mkdtempSync, rmSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { spawn } from 'node:child_process';
import assert from 'node:assert/strict';
import { BlindPassWalletDb } from './wallet-db.mjs';
import { createBlindPassFetch, mintFromIssuer } from './farm-client.mjs';

const ROOT = resolve(import.meta.dirname, '..', '..');

async function startServer(port) {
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
      const r = await fetch(`${baseUrl}/health`);
      if (r.ok) return { child, baseUrl };
    } catch {
      // wait
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  child.kill('SIGKILL');
  throw new Error('blindpass-server failed to start for farm-client test');
}

async function main() {
  const tmpDir = mkdtempSync(join(tmpdir(), 'blindpass-farm-'));
  const mainDbPath = join(tmpDir, 'wallet-512.db');
  const crashDbPath = join(tmpDir, 'wallet-crash.db');

  const { child: server, baseUrl } = await startServer(18792);

  try {
    // --- 1. Mint 512 tokens (4 batches of 128) ---
    const wallet = new BlindPassWalletDb(mainDbPath);
    const tMint0 = performance.now();
    const mintRes = await mintFromIssuer(wallet, baseUrl, 512, { batchSize: 128, silent: true });
    const mintMs = Math.round(performance.now() - tMint0);
    assert.equal(mintRes.mintedTotal, 512);
    assert.equal(wallet.getTelemetry().minted, 512);
    assert.equal(wallet.getTelemetry().unspent, 512);
    console.log(`  [1/5] Minted 512 RSA-2048 blind tokens (4×128 batches) in ${mintMs} ms`);

    // --- 2. Redeem all 512 across 8 simulated sites under N=16 concurrency ---
    let avoidedEvents = 0;
    const seenNonces = new Set();
    const bpFetch = createBlindPassFetch(wallet, {
      redemptionsPerMinute: 100_000,
      originKeyForUrl: (u) => new URL(u).pathname, // treat each /api/site/site-k/access as a distinct origin
      onAvoidedUpload: (ev) => {
        avoidedEvents++;
        assert.equal(seenNonces.has(ev.nonceHex), false, 'duplicate nonce redeemed!');
        seenNonces.add(ev.nonceHex);
      },
    });

    const tRedeem0 = performance.now();
    const queue = Array.from({ length: 512 }, (_, idx) => `site-${(idx % 8) + 1}`);
    let qPos = 0;
    let okResponses = 0;

    const workers = Array.from({ length: 16 }, async () => {
      while (true) {
        const myIdx = qPos++;
        if (myIdx >= queue.length) break;
        const siteId = queue[myIdx];
        const res = await bpFetch(`${baseUrl}/api/site/${siteId}/access`);
        assert.equal(res.status, 200, `expected 200 on ${siteId}, got ${res.status}`);
        okResponses++;
      }
    });
    await Promise.all(workers);
    const redeemMs = Math.round(performance.now() - tRedeem0);

    const tel = wallet.getTelemetry();
    assert.equal(okResponses, 512);
    assert.equal(avoidedEvents, 512);
    assert.equal(seenNonces.size, 512);
    assert.equal(tel.minted, 512);
    assert.equal(tel.spent, 512);
    assert.equal(tel.unspent, 0);
    assert.equal(tel.distinctOrigins, 8);
    assert.equal(tel.estUploadsAvoided, 512);
    console.log(
      `  [2/5] Redeemed 512/512 across 8 sites at N=16 concurrency in ${redeemMs} ms (0 double-redeems)`,
    );

    // --- 3. Non-batchable 32-byte redemption_context (strictly one-shot, never warehoused) ---
    const oneShotRes = await bpFetch(`${baseUrl}/api/site/one-shot/access`);
    assert.equal(oneShotRes.status, 200);
    const telAfterOneShot = wallet.getTelemetry();
    assert.equal(telAfterOneShot.minted, 512, 'non-batchable token must NEVER be warehoused');
    assert.equal(telAfterOneShot.estUploadsAvoided, 513);
    console.log('  [3/5] Non-batchable 32B redemption_context honored one-shot (0 warehoused)');

    // --- 4. Velocity governor enforcement ---
    await mintFromIssuer(wallet, baseUrl, 4, { batchSize: 4, silent: true });
    const throttledFetch = createBlindPassFetch(wallet, {
      redemptionsPerMinute: 2,
      originKeyForUrl: (u) => new URL(u).pathname,
    });
    assert.equal((await throttledFetch(`${baseUrl}/api/site/site-1/access`)).status, 200);
    assert.equal((await throttledFetch(`${baseUrl}/api/site/site-1/access`)).status, 200);
    let throttled = false;
    try {
      await throttledFetch(`${baseUrl}/api/site/site-1/access`);
    } catch (err) {
      throttled = String(err.message).includes('Velocity governor');
    }
    assert.equal(throttled, true, 'velocity governor must bound per-origin redemption rate');
    console.log('  [4/5] Per-origin velocity governor enforced cleanly');
    wallet.close();

    // --- 5. Mid-flight SIGKILL crash-consistency test (SQLite WAL journaling) ---
    const crashWallet = new BlindPassWalletDb(crashDbPath);
    await mintFromIssuer(crashWallet, baseUrl, 64, { batchSize: 64, silent: true });
    crashWallet.close();

    await new Promise((resolveKill, rejectKill) => {
      const worker = spawn(
        process.execPath,
        [resolve(import.meta.dirname, 'crash-worker.mjs'), crashDbPath, baseUrl],
        { stdio: ['ignore', 'pipe', 'pipe'] },
      );
      let killed = false;
      worker.stdout.on('data', (chunk) => {
        if (!killed && chunk.toString().includes('IN_FLIGHT_READY')) {
          killed = true;
          worker.kill('SIGKILL');
        }
      });
      worker.on('exit', () => resolveKill());
      worker.on('error', rejectKill);
    });

    const recovered = new BlindPassWalletDb(crashDbPath);
    assert.equal(recovered.integrityCheck(), true, 'SQLite WAL integrity_check must pass after SIGKILL');
    const staleRecovered = recovered.recoverStaleClaims(0);
    const crashTel = recovered.getTelemetry();
    assert.equal(crashTel.minted, 64);
    assert.equal(crashTel.claimed, 0);
    assert.equal(
      crashTel.spent + crashTel.unspent,
      64,
      'zero tokens lost or corrupted across SIGKILL',
    );
    assert.ok(crashTel.spent > 0, 'crash worker should have committed partial spends before SIGKILL');
    recovered.close();
    console.log(
      `  [5/5] SIGKILL mid-flight recovery PASS: integrity_check=ok, spent=${crashTel.spent}, unspent=${crashTel.unspent}, staleClaimsRecovered=${staleRecovered}`,
    );

    console.log('FARM-CLIENT INTEGRATION PASS: all 5 scale, one-shot, governor & crash checks green.');
  } finally {
    server.kill('SIGTERM');
    try {
      rmSync(tmpDir, { recursive: true, force: true });
    } catch {
      // ignore Windows transient handle release
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
