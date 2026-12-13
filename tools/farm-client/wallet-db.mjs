/**
 * SQLite WAL-backed local BlindPass Wallet (`~/.blindpass/wallet.db` by default).
 * Uses Node 24's built-in `node:sqlite` (zero native C++ addon builds).
 */

import { mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { homedir } from 'node:os';
import { DatabaseSync } from 'node:sqlite';

export function defaultWalletDbPath() {
  return join(homedir(), '.blindpass', 'wallet.db');
}

export class BlindPassWalletDb {
  constructor(dbPath = defaultWalletDbPath()) {
    this.dbPath = dbPath;
    mkdirSync(dirname(dbPath), { recursive: true });
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      PRAGMA busy_timeout = 5000;
      PRAGMA foreign_keys = ON;

      CREATE TABLE IF NOT EXISTS issuers (
        token_key_id TEXT PRIMARY KEY,
        issuer_name TEXT NOT NULL,
        issuer_url TEXT NOT NULL,
        attribute TEXT NOT NULL,
        token_key_spki_b64url TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS tokens (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        token_key_id TEXT NOT NULL,
        issuer_name TEXT NOT NULL,
        attribute TEXT NOT NULL,
        nonce_hex TEXT NOT NULL UNIQUE,
        token_b64url TEXT NOT NULL,
        authorization_header TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('unspent', 'claimed', 'spent')),
        origin_spent TEXT,
        minted_at_ms INTEGER NOT NULL,
        claimed_at_ms INTEGER,
        spent_at_ms INTEGER
      );

      CREATE INDEX IF NOT EXISTS idx_tokens_lookup
        ON tokens(state, token_key_id, attribute);

      CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        kind TEXT NOT NULL,
        origin TEXT NOT NULL,
        attribute TEXT NOT NULL,
        nonce_hex TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL
      );
    `);

    this.stmtUpsertIssuer = this.db.prepare(`
      INSERT INTO issuers (token_key_id, issuer_name, issuer_url, attribute, token_key_spki_b64url, updated_at_ms)
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(token_key_id) DO UPDATE SET
        issuer_name = excluded.issuer_name,
        issuer_url = excluded.issuer_url,
        attribute = excluded.attribute,
        token_key_spki_b64url = excluded.token_key_spki_b64url,
        updated_at_ms = excluded.updated_at_ms
    `);

    this.stmtInsertToken = this.db.prepare(`
      INSERT INTO tokens (token_key_id, issuer_name, attribute, nonce_hex, token_b64url, authorization_header, state, minted_at_ms)
      VALUES (?, ?, ?, ?, ?, ?, 'unspent', ?)
    `);

    this.stmtFindByKey = this.db.prepare(`
      SELECT id, token_key_id, issuer_name, attribute, nonce_hex, token_b64url, authorization_header
      FROM tokens
      WHERE state = 'unspent' AND token_key_id = ?
      ORDER BY id ASC
      LIMIT 1
    `);

    this.stmtFindByAttr = this.db.prepare(`
      SELECT id, token_key_id, issuer_name, attribute, nonce_hex, token_b64url, authorization_header
      FROM tokens
      WHERE state = 'unspent' AND attribute = ?
      ORDER BY id ASC
      LIMIT 1
    `);

    this.stmtClaimById = this.db.prepare(`
      UPDATE tokens
      SET state = 'claimed', claimed_at_ms = ?
      WHERE id = ? AND state = 'unspent'
    `);

    this.stmtMarkSpent = this.db.prepare(`
      UPDATE tokens
      SET state = 'spent', origin_spent = ?, spent_at_ms = ?
      WHERE id = ?
    `);

    this.stmtReleaseClaim = this.db.prepare(`
      UPDATE tokens
      SET state = 'unspent', claimed_at_ms = NULL
      WHERE id = ? AND state = 'claimed'
    `);

    this.stmtInsertEvent = this.db.prepare(`
      INSERT INTO events (kind, origin, attribute, nonce_hex, created_at_ms)
      VALUES (?, ?, ?, ?, ?)
    `);
  }

  upsertIssuer({ tokenKeyId, issuerName, issuerUrl, attribute, tokenKeySpkiB64url }) {
    this.stmtUpsertIssuer.run(
      tokenKeyId,
      issuerName,
      issuerUrl,
      attribute,
      tokenKeySpkiB64url,
      Date.now(),
    );
  }

  getIssuerByKeyId(tokenKeyId) {
    return this.db
      .prepare('SELECT * FROM issuers WHERE token_key_id = ?')
      .get(tokenKeyId);
  }

  getIssuerByName(issuerName) {
    return this.db
      .prepare('SELECT * FROM issuers WHERE issuer_name = ? LIMIT 1')
      .get(issuerName);
  }

  /** Atomically persist a batch of unblinded tokens in a single WAL transaction. */
  insertTokenBatch(tokens) {
    const now = Date.now();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      for (const t of tokens) {
        this.stmtInsertToken.run(
          t.tokenKeyId,
          t.issuerName,
          t.attribute,
          t.nonceHex,
          t.tokenB64url,
          t.authorizationHeader,
          now,
        );
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  /**
   * Atomically claim one unspent token matching `tokenKeyId` (falling back to compatible `attribute`).
   * Safe under concurrent callers within and across processes via BEGIN IMMEDIATE.
   */
  claimUnspent(tokenKeyId, fallbackAttribute = null) {
    const now = Date.now();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      let row = this.stmtFindByKey.get(tokenKeyId);
      if (!row && fallbackAttribute) {
        row = this.stmtFindByAttr.get(fallbackAttribute);
      }
      if (!row) {
        this.db.exec('COMMIT');
        return null;
      }
      const res = this.stmtClaimById.run(now, row.id);
      if (res.changes !== 1) {
        this.db.exec('ROLLBACK');
        return null;
      }
      this.db.exec('COMMIT');
      return row;
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // ignore rollback error
      }
      throw err;
    }
  }

  markSpent(id, origin, attribute, nonceHex) {
    const now = Date.now();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.stmtMarkSpent.run(origin, now, id);
      this.stmtInsertEvent.run('avoided_upload', origin, attribute, nonceHex, now);
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  recordOneShotAvoided(origin, attribute, nonceHex) {
    this.stmtInsertEvent.run('one_shot_avoided_upload', origin, attribute, nonceHex, Date.now());
  }

  releaseClaim(id) {
    this.stmtReleaseClaim.run(id);
  }

  /** Reclaim stale in-flight 'claimed' rows left behind by a SIGKILL / power loss. */
  recoverStaleClaims(olderThanMs = 0) {
    const cutoff = Date.now() - olderThanMs;
    const res = this.db
      .prepare(
        `UPDATE tokens SET state = 'unspent', claimed_at_ms = NULL WHERE state = 'claimed' AND claimed_at_ms <= ?`,
      )
      .run(cutoff);
    return Number(res.changes ?? 0);
  }

  integrityCheck() {
    const row = this.db.prepare('PRAGMA integrity_check').get();
    return row?.integrity_check === 'ok';
  }

  getTelemetry() {
    const counts = this.db
      .prepare(
        `SELECT
           COUNT(*) AS minted,
           SUM(CASE WHEN state = 'spent' THEN 1 ELSE 0 END) AS spent,
           SUM(CASE WHEN state = 'unspent' THEN 1 ELSE 0 END) AS unspent,
           SUM(CASE WHEN state = 'claimed' THEN 1 ELSE 0 END) AS claimed
         FROM tokens`,
      )
      .get();

    const origins = this.db
      .prepare(`SELECT COUNT(DISTINCT origin) AS distinctOrigins, COUNT(*) AS avoided FROM events`)
      .get();

    return {
      minted: Number(counts?.minted ?? 0),
      spent: Number(counts?.spent ?? 0),
      unspent: Number(counts?.unspent ?? 0),
      claimed: Number(counts?.claimed ?? 0),
      distinctOrigins: Number(origins?.distinctOrigins ?? 0),
      estUploadsAvoided: Number(origins?.avoided ?? 0),
    };
  }

  close() {
    this.db.close();
  }
}
