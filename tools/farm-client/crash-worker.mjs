/**
 * Child worker spawned by `integration.test.mjs` and hard-killed mid-flight (`SIGKILL`)
 * to prove SQLite WAL journal consistency under abrupt process termination.
 */

import { BlindPassWalletDb } from './wallet-db.mjs';
import { createBlindPassFetch } from './farm-client.mjs';

const [, , dbPath, baseUrl] = process.argv;
const wallet = new BlindPassWalletDb(dbPath);
const bpFetch = createBlindPassFetch(wallet, {
  redemptionsPerMinute: 100_000,
  originKeyForUrl: (u) => new URL(u).pathname,
});

for (let i = 0; i < 64; i++) {
  const siteId = `site-${(i % 8) + 1}`;
  const res = await bpFetch(`${baseUrl}/api/site/${siteId}/access`);
  if (i === 5) {
    // Signal parent that redemptions are actively in flight so parent can SIGKILL us mid-loop
    process.stdout.write('IN_FLIGHT_READY\n');
  }
  if (!res.ok) break;
}

wallet.close();
