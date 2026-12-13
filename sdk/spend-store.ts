/**
 * BLINDPASS SpendStore Adapters — Atomic Single-Use Nonce Protection
 *
 * Prevents TOCTOU double-redemption races across both single-isolate async event loops
 * and multi-isolate / multi-region serverless deployments.
 *
 * Zero mandatory runtime dependencies.
 */

export interface SpendStore {
  /**
   * Atomically claim exclusive right to verify & burn `nonceHex`.
   * MUST execute atomically under concurrent calls across processes/isolates.
   * Returns `true` if this caller won the claim, `false` if already claimed or spent.
   * `ttlSeconds` bounds pending tombstones so a crashed verifier cannot poison a nonce forever.
   */
  claimOnce(nonceHex: string, ttlSeconds: number): Promise<boolean>;

  /** Promote an active pending claim (`tombstone`) to permanently spent. */
  confirm(nonceHex: string): Promise<void>;

  /** Release a pending claim when cryptographic verification fails (never rolls back a confirmed spend). */
  rollback(nonceHex: string): Promise<void>;

  /** Optional diagnostic counter of currently tracked confirmed nonces. */
  spentCount?(): number;
}

interface MemoryEntry {
  state: 'pending' | 'spent';
  expiresAtMs: number;
}

/**
 * 1. MemorySpendStore — Single-isolate synchronous tombstone store (demo / single-process only).
 *
 * Safe against concurrent `Promise.all` / async event-loop TOCTOU within ONE isolate because
 * the check-and-insert executes synchronously BEFORE returning a Promise.
 * NOT safe across multiple Cloudflare Worker isolates or multi-process Node clusters —
 * plug `RedisSpendStore` or `WorkersKVSpendStore` (Durable Object) in production.
 */
export class MemorySpendStore implements SpendStore {
  private readonly entries = new Map<string, MemoryEntry>();
  private readonly spentOrder: string[] = [];
  private readonly maxEntries: number;
  private readonly spentTtlMs: number;
  private confirmedCount = 0;

  constructor(options: { maxEntries?: number; spentTtlSeconds?: number } = {}) {
    this.maxEntries = Math.max(1, options.maxEntries ?? 65_536);
    this.spentTtlMs = Math.max(60, options.spentTtlSeconds ?? 86_400) * 1000;
  }

  claimOnce(nonceHex: string, ttlSeconds: number): Promise<boolean> {
    // CRITICAL: Perform check + tombstone insert synchronously BEFORE yielding to the microtask queue.
    const now = Date.now();
    const existing = this.entries.get(nonceHex);
    if (existing) {
      if (existing.state === 'spent' && existing.expiresAtMs > now) {
        return Promise.resolve(false);
      }
      if (existing.state === 'pending' && existing.expiresAtMs > now) {
        return Promise.resolve(false);
      }
      // Expired tombstone or expired spend: remove stale record
      if (existing.state === 'spent') {
        this.confirmedCount = Math.max(0, this.confirmedCount - 1);
      }
      this.entries.delete(nonceHex);
    }

    const ttlMs = Math.max(1, ttlSeconds) * 1000;
    this.entries.set(nonceHex, {
      state: 'pending',
      expiresAtMs: now + ttlMs,
    });
    return Promise.resolve(true);
  }

  confirm(nonceHex: string): Promise<void> {
    const now = Date.now();
    const existing = this.entries.get(nonceHex);
    if (existing && existing.state === 'spent') {
      return Promise.resolve();
    }

    if (this.confirmedCount >= this.maxEntries) {
      while (this.spentOrder.length > 0 && this.confirmedCount >= this.maxEntries) {
        const oldest = this.spentOrder.shift();
        if (!oldest) break;
        const e = this.entries.get(oldest);
        if (e && e.state === 'spent') {
          this.entries.delete(oldest);
          this.confirmedCount = Math.max(0, this.confirmedCount - 1);
        }
      }
    }

    this.entries.set(nonceHex, {
      state: 'spent',
      expiresAtMs: now + this.spentTtlMs,
    });
    this.spentOrder.push(nonceHex);
    this.confirmedCount += 1;
    return Promise.resolve();
  }

  rollback(nonceHex: string): Promise<void> {
    const existing = this.entries.get(nonceHex);
    // Only delete pending tombstones; never erase a confirmed spend.
    if (existing && existing.state === 'pending') {
      this.entries.delete(nonceHex);
    }
    return Promise.resolve();
  }

  spentCount(): number {
    return this.confirmedCount;
  }
}

/**
 * Minimal structural interface compatible with the official `redis` (node-redis v4+) client.
 * Keeps `sdk/spend-store.ts` free of mandatory npm dependencies.
 */
export interface RedisClientLike {
  set(
    key: string,
    value: string,
    options: { NX?: boolean; XX?: boolean; EX?: number },
  ): Promise<string | null>;
  eval(
    script: string,
    options: { keys: string[]; arguments: string[] },
  ): Promise<unknown>;
}

const ROLLBACK_PENDING_LUA = `
if redis.call("GET", KEYS[1]) == ARGV[1] then
  return redis.call("DEL", KEYS[1])
end
return 0
`;

/**
 * 2. RedisSpendStore — Multi-process / multi-region atomic SpendStore backed by Redis.
 *
 * Uses `SET key "pending" NX EX ttl` for race-free claiming, `SET key "spent" XX EX spentTtl`
 * for confirmation, and an atomic Lua compare-and-delete for rollback so a failed verification
 * can never erase an already-confirmed spend.
 *
 * Optional peer dependency: `npm install redis` (never bundled into the core SDK).
 */
export class RedisSpendStore implements SpendStore {
  private readonly client: RedisClientLike;
  private readonly prefix: string;
  private readonly spentTtlSeconds: number;

  constructor(
    client: RedisClientLike,
    options: { keyPrefix?: string; spentTtlSeconds?: number } = {},
  ) {
    this.client = client;
    this.prefix = options.keyPrefix ?? 'blindpass:nonce:';
    this.spentTtlSeconds = Math.max(60, options.spentTtlSeconds ?? 86_400);
  }

  private key(nonceHex: string): string {
    return `${this.prefix}${nonceHex}`;
  }

  async claimOnce(nonceHex: string, ttlSeconds: number): Promise<boolean> {
    const res = await this.client.set(this.key(nonceHex), 'pending', {
      NX: true,
      EX: Math.max(1, Math.ceil(ttlSeconds)),
    });
    return res === 'OK';
  }

  async confirm(nonceHex: string): Promise<void> {
    await this.client.set(this.key(nonceHex), 'spent', {
      XX: true,
      EX: this.spentTtlSeconds,
    });
  }

  async rollback(nonceHex: string): Promise<void> {
    await this.client.eval(ROLLBACK_PENDING_LUA, {
      keys: [this.key(nonceHex)],
      arguments: ['pending'],
    });
  }
}

/** Minimal Cloudflare Durable Object namespace binding interface. */
export interface DurableObjectStubLike {
  fetch(input: Request | string, init?: RequestInit): Promise<Response>;
}

export interface DurableObjectNamespaceLike {
  idFromName(name: string): unknown;
  get(id: unknown): DurableObjectStubLike;
}

/**
 * 3. WorkersKVSpendStore — Cloudflare Workers multi-isolate SpendStore backed by a Durable Object.
 *
 * Plain Workers KV is eventually consistent (unsafe for replay protection). Instead, this adapter
 * routes each nonce deterministically to a sharded Durable Object (see `sdk/examples/cloudflare-do/`)
 * which provides single-threaded strong consistency + SQLite persistence (`SQLITE_AVAILABLE`).
 */
export class WorkersKVSpendStore implements SpendStore {
  private readonly namespace: DurableObjectNamespaceLike;
  private readonly shards: number;

  constructor(
    namespace: DurableObjectNamespaceLike,
    options: { shards?: number } = {},
  ) {
    this.namespace = namespace;
    this.shards = Math.max(1, Math.min(256, options.shards ?? 16));
  }

  private stubFor(nonceHex: string): DurableObjectStubLike {
    const byte = parseInt(nonceHex.slice(0, 2) || '0', 16) || 0;
    const shard = byte % this.shards;
    const id = this.namespace.idFromName(`blindpass-spend-shard-${shard}`);
    return this.namespace.get(id);
  }

  async claimOnce(nonceHex: string, ttlSeconds: number): Promise<boolean> {
    const req = new Request('https://spend-store.internal/claim', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ nonceHex, ttlSeconds }),
    });
    const res = await this.stubFor(nonceHex).fetch(req);
    if (!res.ok) return false;
    const data = (await res.json()) as { claimed?: boolean };
    return data.claimed === true;
  }

  async confirm(nonceHex: string): Promise<void> {
    const req = new Request('https://spend-store.internal/confirm', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ nonceHex }),
    });
    await this.stubFor(nonceHex).fetch(req);
  }

  async rollback(nonceHex: string): Promise<void> {
    const req = new Request('https://spend-store.internal/rollback', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ nonceHex }),
    });
    await this.stubFor(nonceHex).fetch(req);
  }
}
