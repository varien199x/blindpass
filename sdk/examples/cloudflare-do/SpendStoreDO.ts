/**
 * Cloudflare Durable Object SpendStore Reference (SQLite-backed, single-threaded atomic)
 *
 * Plain Cloudflare Workers KV is eventually consistent and vulnerable to cross-isolate
 * TOCTOU double-redemption. A Durable Object serializes access per shard and uses
 * SQLite storage (`SQLITE_AVAILABLE` / `ctx.storage.sql`) so spent nonces survive eviction.
 */

export interface SqlStorageCursorLike {
  toArray(): Array<Record<string, unknown>>;
}

export interface SqlStorageLike {
  exec(query: string, ...bindings: unknown[]): SqlStorageCursorLike;
}

export interface DurableObjectStateLike {
  storage: {
    sql?: SqlStorageLike;
  };
}

interface NonceRow {
  state: 'pending' | 'spent';
  expiresAtMs: number;
}

const SPENT_TTL_MS = 86_400 * 1000;

export class BlindPassSpendStoreDO {
  private readonly sql?: SqlStorageLike;
  private readonly mem = new Map<string, NonceRow>();
  private readonly sqliteAvailable: boolean;

  constructor(ctx: DurableObjectStateLike) {
    this.sql = ctx.storage.sql;
    this.sqliteAvailable = Boolean(this.sql);

    if (this.sql) {
      this.sql.exec(`
        CREATE TABLE IF NOT EXISTS nonces (
          nonce TEXT PRIMARY KEY,
          state TEXT NOT NULL,
          expires_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_nonces_exp ON nonces(expires_at);
      `);
    }
  }

  private claim(nonceHex: string, ttlSeconds: number): boolean {
    const now = Date.now();
    const exp = now + Math.max(1, ttlSeconds) * 1000;

    if (this.sql) {
      this.sql.exec('DELETE FROM nonces WHERE nonce = ? AND expires_at <= ?', nonceHex, now);
      const existing = this.sql
        .exec('SELECT state FROM nonces WHERE nonce = ?', nonceHex)
        .toArray();
      if (existing.length > 0) return false;
      this.sql.exec(
        'INSERT INTO nonces (nonce, state, expires_at) VALUES (?, ?, ?)',
        nonceHex,
        'pending',
        exp,
      );
      return true;
    }

    const row = this.mem.get(nonceHex);
    if (row && row.expiresAtMs > now) return false;
    this.mem.set(nonceHex, { state: 'pending', expiresAtMs: exp });
    return true;
  }

  private confirm(nonceHex: string): void {
    const exp = Date.now() + SPENT_TTL_MS;
    if (this.sql) {
      this.sql.exec(
        'UPDATE nonces SET state = ?, expires_at = ? WHERE nonce = ?',
        'spent',
        exp,
        nonceHex,
      );
      return;
    }
    this.mem.set(nonceHex, { state: 'spent', expiresAtMs: exp });
  }

  private rollback(nonceHex: string): void {
    if (this.sql) {
      this.sql.exec(
        'DELETE FROM nonces WHERE nonce = ? AND state = ?',
        nonceHex,
        'pending',
      );
      return;
    }
    const row = this.mem.get(nonceHex);
    if (row && row.state === 'pending') {
      this.mem.delete(nonceHex);
    }
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const body = (await request.json()) as { nonceHex?: string; ttlSeconds?: number };
    const nonceHex = body.nonceHex ?? '';
    if (!/^[0-9a-f]{64}$/i.test(nonceHex)) {
      return Response.json({ error: 'invalid_nonce' }, { status: 400 });
    }

    if (url.pathname === '/claim') {
      const claimed = this.claim(nonceHex.toLowerCase(), body.ttlSeconds ?? 30);
      return Response.json({ claimed, sqliteAvailable: this.sqliteAvailable });
    }
    if (url.pathname === '/confirm') {
      this.confirm(nonceHex.toLowerCase());
      return Response.json({ ok: true });
    }
    if (url.pathname === '/rollback') {
      this.rollback(nonceHex.toLowerCase());
      return Response.json({ ok: true });
    }
    return new Response('Not Found', { status: 404 });
  }
}
