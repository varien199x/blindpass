#!/usr/bin/env node
/**
 * BLINDPASS Farm-Client CLI — Local SQLite WAL Wallet ("Cash Machine for Your Reputation")
 *
 * Usage:
 *   node tools/farm-client/cli.mjs mint <issuerUrl> [count=128] [--db <path>]
 *   node tools/farm-client/cli.mjs fetch <protectedUrl> [--db <path>]
 *   node tools/farm-client/cli.mjs status [--db <path>]
 *   node tools/farm-client/cli.mjs telemetry [--db <path>]
 */

import { BlindPassWalletDb, defaultWalletDbPath } from './wallet-db.mjs';
import { createBlindPassFetch, mintFromIssuer } from './farm-client.mjs';

const args = process.argv.slice(2);
let dbPath = defaultWalletDbPath();
const positional = [];

for (let i = 0; i < args.length; i++) {
  if (args[i] === '--db' && args[i + 1]) {
    dbPath = args[++i];
  } else {
    positional.push(args[i]);
  }
}

const cmd = positional[0] ?? 'status';
const wallet = new BlindPassWalletDb(dbPath);
wallet.recoverStaleClaims(30_000);

try {
  if (cmd === 'mint') {
    const issuerUrl = positional[1] ?? 'http://127.0.0.1:8788';
    const count = Number(positional[2] ?? 128);
    console.log(`Minting ${count} blind tokens from ${issuerUrl} -> ${dbPath}`);
    const res = await mintFromIssuer(wallet, issuerUrl, count);
    console.log(JSON.stringify({ ...res, telemetry: wallet.getTelemetry() }, null, 2));
  } else if (cmd === 'fetch') {
    const targetUrl = positional[1];
    if (!targetUrl) {
      console.error('Missing URL: cli.mjs fetch <protectedUrl>');
      process.exit(1);
    }
    const bpFetch = createBlindPassFetch(wallet, {
      onAvoidedUpload: (ev) => {
        console.log(
          `[1 ID-upload avoided] origin=${ev.origin} attribute=${ev.attribute} totalAvoided=${ev.telemetry.estUploadsAvoided}`,
        );
      },
    });
    const res = await bpFetch(targetUrl);
    console.log(`HTTP ${res.status}`);
    console.log(await res.text());
  } else if (cmd === 'status' || cmd === 'telemetry') {
    console.log(JSON.stringify({ dbPath, ...wallet.getTelemetry() }, null, 2));
  } else {
    console.error(`Unknown command: ${cmd}`);
    process.exit(1);
  }
} finally {
  wallet.close();
}
