# BLINDPASS

**You already proved your age once. Stop uploading your ID to every website.**

**[Try the live Rust/WASM demo →](https://varien199x.github.io/blindpass/)**

![BLINDPASS Landing](docs/screenshots/blindpass-landing.png)
![BLINDPASS Collusion Verdict](docs/screenshots/blindpass-verdict.png)

BLINDPASS is an open-source, zero-database **IETF RFC 9474 / RFC 9577 / RFC 9578 (Privacy Pass Token Type `0x0002`)** implementation in **Rust + WebAssembly**, paired with a 3-click interactive proof, a **Dev View** RFC wire inspector, a **zero-dependency WebCrypto verifier SDK** for websites, and a **SQLite WAL scale-spending wallet**.

---

## How It Works (The ATM Cash Model)

Age-verification and ID-gate laws (KOSA, the EU KIDS Act, state ID mandates, and TRACE-style download gates) are pushing websites toward uploading driver's licenses and selfies to centralized third-party ID brokers.

BLINDPASS demonstrates the IETF-standardized alternative:

1. **Verify once at an Issuer** (an institution that already knows your eligibility—your bank, state eID, OS wallet, or carrier). Your browser blinds a batch of random 32-byte nonces inside Rust/WASM (`x' = x · r^e mod N`) and sends only scrambled hex noise.
2. **Unblind locally & destroy `r`:** Your browser strips `r` (`s = s' · r^-1 mod N`), verifies each 2048-bit RSA-PSS signature, and immediately zeroizes `r` in WASM linear memory.
3. **Spend at any website:** Send a single 354-byte `Authorization: PrivateToken token=...` header. The website verifies the `age:18+` proof locally using only the Issuer's public key—**0 bytes of PII received, 0 callbacks to the Issuer**.
4. **Even if Issuer + Websites secretly merge their databases:** Cryptographic linkability is **0.0% (information-theoretically unlinkable—survives even future quantum factoring of RSA-2048)**.

---

## Architecture & Footprint

| Component | Path | Size / Runtime |
|---|---|---|
| Pure-Rust RFC 9474/9577/9578 core | `crates/blindpass-core` | Pure Rust (`blind-rsa-signatures` 0.19) |
| WebAssembly client engine | `crates/blindpass-wasm` | `458.8 kB` raw `.wasm` (secrets zeroized in linear memory) |
| Standalone Issuer + Verifier + UI server | `crates/blindpass-server` | `1.02 MiB` single binary · zero database |
| Drop-in Website Verifier SDK | `sdk/verifier.ts` | 1 TypeScript file · **0 npm dependencies** (Web Crypto) |
| Interactive 3-Pane Proof Lab UI | `app/` | `59.95 KiB` gzipped JS + `2.41 KiB` gzipped CSS |

---

## Drop-In Website Verifier (0 Dependencies)

Works natively in **Cloudflare Workers, Node 20+, Deno, and Bun** using only `crypto.subtle`:

```ts
import { createBlindPassVerifier } from './sdk/verifier';

const verifier = await createBlindPassVerifier({
  issuerName: '18plus.issuer.blindpass.local',
  tokenKeySpkiB64url: '<RFC 9578 token-key from /.well-known/private-token-issuer-directory>',
});

export default {
  async fetch(request: Request): Promise<Response> {
    const { denied, result } = await verifier.gateRequest(request);
    if (denied) return denied; // 401 + WWW-Authenticate: PrivateToken challenge=...

    // Verified 18+ with zero ID stored and zero issuer phone-home
    return Response.json({ access: 'granted', nonce: result.nonceHex });
  },
};
```

---

## Quickstart

### Prerequisites
- Rust (`rustup target add wasm32-unknown-unknown`) + `wasm-bindgen-cli` (`0.2.130`)
- Node.js 20+

### Build, Test & Run Locally
```bash
npm --prefix app install
npm run build
npm test
npm start
```

`npm start` binds `blindpass-server` to `http://127.0.0.1:8788` (loopback-only by default) and opens the interactive 3-pane Proof Lab:
- **Local WASM mode** works 100% offline or hosted on static GitHub Pages.
- **Live HTTP Server mode** exercises real `GET /.well-known/private-token-issuer-directory`, `POST /api/issuer/issue-batch`, and `GET /api/site/:site/access` (`401 WWW-Authenticate: PrivateToken` -> `200 Authorization: PrivateToken`) exchanges.

---

## Battle-Tested (Red-Team Harnesses & Interop)

Every PR runs our dedicated red-team suite (`.github/workflows/redteam.yml` / `npm run test:redteam`) against real RSA-2048 tokens and a live loopback `blindpass-server`:

| Harness | Metric / Result | Artifact |
|---|---|---|
| **TOCTOU Concurrency Hammer** (`tools/toctou-hammer/`) | **Before fix (`9a30a43`):** `100.0%` double-redemption across `N ∈ {2, 4, 8, 16, 64}` (`N=64` redeemed 1 token 64 times).<br>**After tombstone `SpendStore` fix:** **`0.0%` (`0 / 10,000` volleys, `p99 = 0.19 ms`)**; live loopback HTTP `0 / 50` double-redeems (`p99 = 11.14 ms` at `N=64`); multi-isolate `100%` unshared → **`0%`** with Durable Object `SpendStore`. | [tools/toctou-hammer/race_report.json](tools/toctou-hammer/race_report.json) |
| **3-Reader Parser Differential** (`tools/parser-differential/`) | **`25` RFC 9110 / 9577 vectors × `3` independent readers** (`sdk/verifier.ts`, independent ABNF reference parser, Rust `blindpass-core` via WASM): **`0` disagreements** across scheme casing, quoted/reordered auth-params, whitespace, base64url padding, and anti-smuggling duplicate `token=` rejection. | [interop/header-corpus.json](interop/header-corpus.json) |
| **Scale-Spending Wallet & Crash Test** (`tools/farm-client/`) | Minted **512** real RSA-2048 tokens (`4 × 128` batches) in `1,481 ms`, redeemed **512 / 512** across **8 simulated sites** at `N=16` concurrency in `2,717 ms` (`0` double-redeems), verified one-shot `32B` `redemption_context` (`0` warehoused), enforced per-origin velocity governor, and passed mid-flight **`SIGKILL` SQLite WAL recovery** (`PRAGMA integrity_check = ok`, `0` lost tokens). | [tools/farm-client/](tools/farm-client/) |

### Reusable Ecosystem Interop Corpus (`interop/header-corpus.json`)
We publish [interop/header-corpus.json](interop/header-corpus.json) as an open, self-contained Privacy Pass `Authorization: PrivateToken` test fixture (including a real RSA-2048 test issuer SPKI, valid & 1-bit-tampered Type `0x0002` tokens, and 25 edge-case headers). Any gateway, CDN, proxy, or verifier implementing RFC 9577 can run this corpus directly to verify zero parser-differential drift between edge and origin.

### Production `SpendStore` Adapters (`sdk/spend-store.ts`)
- **`MemorySpendStore`** *(default)* — single-isolate synchronous tombstone (demo / single-process only).
- **`RedisSpendStore`** — multi-process / multi-region atomic `SET key "pending" NX EX ttl` + Lua conditional rollback (optional `redis` peer dep, never bundled).
- **`WorkersKVSpendStore` + Durable Object SQLite** — strongly consistent sharded Cloudflare Durable Object recipe in [sdk/examples/cloudflare-do/](sdk/examples/cloudflare-do/).

---

## Verification

- **Rust workspace tests (`cargo test --workspace`):** RFC 9578 full roundtrip, RFC 9577 header parsing, cross-attribute key confusion rejection, 1-bit signature/nonce tamper rejection without spent-cache pollution, wire parser bounds/panic-freedom, and live HTTP server replay rejection.
- **Cross-implementation interop (`npm --prefix app run test`):** Mints real RFC 9578 `0x0002` tokens in Rust/WASM and verifies them independently in pure-TypeScript Web Crypto (`sdk/verifier.ts`), testing `401` challenge emission, TOCTOU concurrency, header syntax variants, replay/tamper rejection, cross-attribute rejection, and collusion audit timing warnings.
- **Red-team & scale suite (`npm run test:redteam`):** Runs the 10,000-volley TOCTOU hammer, 3-reader parser differential against `interop/header-corpus.json`, and 512-token SQLite WAL `farm-client` + `SIGKILL` recovery test.

See [PROTOCOL.md](PROTOCOL.md) for the full wire format, operational recommendations, and honest threat model.

## License

MIT
