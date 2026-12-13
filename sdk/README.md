# BLINDPASS Verifier SDK (`sdk/`)

Zero-dependency TypeScript verifier for **IETF RFC 9577 / RFC 9578 (Token Type `0x0002`, Blind RSA-2048)** built on standard Web Crypto (`crypto.subtle`).

## Concurrency & Multi-Isolate Atomicity

> **Single-isolate atomicity by default; plug a shared `SpendStore` for multi-isolate production.**

Every `verifyAuthorizationHeader()` call acquires an optimistic tombstone via `SpendStore.claimOnce(nonceHex, ttlSeconds)` **before** awaiting `crypto.subtle.verify(...)`, promoting it via `confirm()` on success or releasing it via `rollback()` on failure:

- **`MemorySpendStore`** *(default — demo / single-process only)*: synchronous tombstone inside one JS isolate. Eliminates event-loop TOCTOU races (`0 / 10,000` double-redemptions under `Promise.all`), but does **not** share state across multiple Cloudflare Worker isolates or multi-process Node replicas.
- **`RedisSpendStore`** *(multi-process / multi-region)*: atomic `SET key "pending" NX EX ttl` + `SET key "spent" XX EX spentTtl` + atomic Lua compare-and-delete `rollback`. Pass any `redis` (node-redis v4+) client; `redis` is an optional user-installed peer dependency and is never bundled.
- **`WorkersKVSpendStore`** *(Cloudflare Workers multi-isolate)*: routes claims deterministically to sharded Durable Objects (never eventually-consistent Workers KV). See [examples/cloudflare-do/](examples/cloudflare-do/) for the complete Durable Object SQLite (`SQLITE_AVAILABLE`) recipe.

### Trade-off note on optimistic tombstones
If an attacker submits a *forged* token carrying the exact 32-byte nonce of a legitimate in-flight token at the exact same millisecond, the forged request temporarily holds the tombstone until `rollback()` runs (~0.2 ms) — failing closed (never double-spending). Pending tombstones also expire automatically via `claimTtlSeconds` (default `30s`) so a crashed verifier process can never permanently poison a nonce.

## Usage with `RedisSpendStore`

```ts
import { createClient } from 'redis';
import { createBlindPassVerifier, RedisSpendStore } from './verifier.ts';

const redis = createClient({ url: process.env.REDIS_URL });
await redis.connect();

const verifier = await createBlindPassVerifier({
  issuerName: '18plus.issuer.blindpass.local',
  tokenKeySpkiB64url: process.env.BLINDPASS_ISSUER_SPKI!,
  spendStore: new RedisSpendStore(redis, { spentTtlSeconds: 86_400 }),
  claimTtlSeconds: 15,
});
```
