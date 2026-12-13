# BLINDPASS Protocol Specification & Threat Model

BLINDPASS implements **IETF RFC 9474** (RSA Blind Signatures), **IETF RFC 9577** (The `PrivateToken` HTTP Authentication Scheme), and **IETF RFC 9578** (Privacy Pass Issuance Protocols — Token Type `0x0002`, Publicly Verifiable Blind RSA 2048-bit).

---

## 1. Cryptographic Primitives & Standards

- **Suite:** `RSABSSA-SHA384-PSS-Deterministic` (RFC 9474 §5, RFC 9578 §6.4)
- **Modulus:** 2048-bit RSA (`e = 65537`), key encoding as RFC 5756 RSASSA-PSS SPKI DER
- **Hash / MGF / Salt:** SHA-384, MGF1-SHA384, `sLen = 48` bytes
- **Implementation:** Audited pure-Rust [`blind-rsa-signatures`](https://crates.io/crates/blind-rsa-signatures) (`0.19.0`) compiled natively and to `wasm32-unknown-unknown`, cross-verified against native Web Crypto (`crypto.subtle.verify('RSA-PSS', { saltLength: 48 })`) in `sdk/verifier.ts`
- **Entropy:** Fail-closed OS / WebCrypto CSPRNG via `getrandom` (`wasm_js`); zero deterministic or zero-byte fallback
- **Zeroization:** Client blinding factors `r` stay inside WASM linear memory inside `BlindTokenState` and are zeroized immediately on `finalize_token` or `Drop`

---

## 2. Wire Format (Exact RFC 9577 / RFC 9578 Layout)

### `TokenChallenge` (RFC 9577 §2.1)
```text
token_type          : uint16  = 0x0002
issuer_name         : uint16 length + UTF-8 ASCII hostname (1..253 bytes)
redemption_context  : uint8 length (0 or 32) + bytes (0 for universal batchable attribute passes)
origin_info         : uint16 length + comma-separated origins (0 for cross-site attribute passes)
```

### `TokenRequest` (RFC 9578 §6.1 — 259 bytes)
```text
token_type              : uint16  = 0x0002
truncated_token_key_id  : uint8   = SHA-256(spki_der)[31]
blinded_msg             : uint8[256]
```

### `TokenResponse` (RFC 9578 §6.2 — 256 bytes)
```text
blind_sig               : uint8[256]
```

### `Token` (RFC 9578 §6.4 — 354 bytes)
```text
token_type        : uint16     = 0x0002
nonce             : uint8[32]  // CSPRNG client nonce (replay protection)
challenge_digest  : uint8[32]  // SHA-256(TokenChallenge)
token_key_id      : uint8[32]  // SHA-256(RSASSA-PSS SPKI DER)
authenticator     : uint8[256] // RSASSA-PSS-SHA384 signature over bytes [0..98]
```

### HTTP Headers (RFC 9577)
- Server `401 Unauthorized`: `WWW-Authenticate: PrivateToken challenge=<base64url>, token-key=<base64url>`
- Client redemption: `Authorization: PrivateToken token=<base64url>`
- Issuer discovery (RFC 9578 §4): `GET /.well-known/private-token-issuer-directory`

---

## 3. Attribute-Scoped Keys (Zero PII in Tokens)

Each RSA-2048 keypair represents **one coarse attribute** (for example `age:18+`, `age:21+`, `human:verified`, `researcher:verified`). Because the public key itself carries the claim, **zero personal data** (name, DOB, document ID, email, user ID) ever enters the token or reaches any website.

Keeping the number of attribute keys small maximizes the anonymity set shared across all eligible users.

---

## 4. Security Properties & Honest Limitations

### Demonstrated Properties
1. **Unlinkability (Information-Theoretic / Quantum-Safe Forever):**
   Because the blinding factor $r \in \mathbb{Z}_N^*$ is chosen uniformly at random and destroyed after unblinding, every valid redeemed `(nonce, s)` corresponds to every issued `(x', s')` for some valid $r$. Even an adversary who merges the Issuer's full database with every Website's full database—and even a future quantum computer that factors $N$—cannot mathematically link an issuance to a redemption.
2. **Zero ID Exposure to Websites:**
   Websites verify tokens locally using only the Issuer's public SPKI key—zero Issuer callbacks, zero ID uploads, zero cross-site user identifiers.
3. **Replay & Tamper Resistance (Validate-All-Before-Mutate):**
   Every verifier checks `token_type`, constant-time `token_key_id`, constant-time `challenge_digest`, and RSA-PSS-SHA384 before recording `nonce` in a bounded FIFO spent-nonce cache. Invalid or bit-flipped tokens cannot pollute the cache.

### Honest Limitations
1. **Not a KYC Bypass:** You cannot forge tokens without the Issuer's private key. An eligible user verifies once with a trusted Issuer (bank, eID, OS wallet, carrier) and withdraws unlinkable attribute tokens—analogous to withdrawing cash at an ATM.
2. **Website Adoption Required:** Websites must verify `Authorization: PrivateToken` (e.g., via `sdk/verifier.ts` or Cloudflare Privacy Pass). A client extension alone cannot force a site hardcoded to legacy ID-upload vendors to accept blind tokens.
3. **Network / IP Metadata:** Blind tokens hide identity, not IP address or browser fingerprint. Combine with VPN, Tor, or OHTTP where network anonymity is needed.
4. **Timing Correlation Without Batching:** Minting a single token and spending it immediately in a small crowd leaks wall-clock timing. Clients should batch-mint tokens upfront and redeem them later across a shared anonymity set.
5. **Post-Quantum Unforgeability:** While *unlinkability* is unconditionally quantum-safe today, RSA-2048 *unforgeability* against a future cryptographically relevant quantum computer will require migrating to standardized lattice blind signatures once IETF standardizes them.
6. **Resale & Wallet Farming (By Design):** Because batchable Privacy Pass tokens are intentionally bearer-like and unlinkable—just like physical cash—an eligible adult *can* warehouse batches in a wallet (such as `tools/farm-client/`) or transfer unused tokens. **Verifiers should not attempt to distinguish "human browsers" from automated wallets; they cannot, and that indistinguishability is the exact property that prevents tracking.** Abuse and resale mitigations belong strictly on the **Issuer** side:
   - Per-enrollment issuance rate caps (e.g., weekly/monthly token quotas per verified account).
   - Optional **non-batchable mode** (issuing a fresh 32-byte `redemption_context` per challenge for high-stakes one-shot actions so tokens cannot be stockpiled in advance).

---

## 5. Operational Recommendations

1. **Daily-Rotating `redemption_context` Presets:** For origins that want to bound token hoarding while preserving cross-request batching within a day, derive a public, globally shared 32-byte `redemption_context = SHA-256("blindpass-epoch:" || YYYY-MM-DD)` (rotated once per UTC day). All users share the exact same daily context (preserving anonymity set size), while tokens minted yesterday expire automatically at midnight UTC without per-user tracking.
2. **Issuer Key-Rotation Cadence:** Rotate attribute-scoped RSA-2048 keys on a predictable public schedule (e.g., 30–90 days) with an overlapping grace window of 7 days in `/.well-known/private-token-issuer-directory`. Frequent enough to bound key-compromise exposure and stale spent-nonce cache growth; coarse enough that thousands of users share each active key.
3. **Publish the SHA-256 Hash of Your Current SPKI (`token_key_id`):** Issuers should publish the 32-byte `SHA-256(spki_der)` (`token_key_id`) across independent out-of-band channels (DNSSEC TXT record, transparency log, signed release notes) so verifiers can pin issuer keys without blindly trusting a single HTTPS fetch of `/.well-known/private-token-issuer-directory`.
4. **Multi-Isolate Spend Stores:** Single-process verifiers can use `MemorySpendStore` (synchronous tombstone protection against event-loop TOCTOU). Multi-isolate serverless deployments (Cloudflare Workers, multi-replica Node/Kubernetes) **must** plug a shared atomic `SpendStore` (`RedisSpendStore` via `SET NX EX` or `WorkersKVSpendStore` via sharded Durable Objects—never eventually-consistent Workers KV).

