# BLINDPASS

**Prove you're 18+. Show nobody your ID.**

BLINDPASS is an open-source, zero-database **IETF RFC 9474 / RFC 9577 / RFC 9578 (Privacy Pass Token Type `0x0002`)** implementation in **Rust + WebAssembly**, paired with an interactive **3-pane live Wire Inspector + Collusion Simulator** and a **zero-dependency WebCrypto verifier SDK** for websites.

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

## Verification

- **Rust workspace tests (`cargo test --workspace`):** RFC 9578 full roundtrip, RFC 9577 header parsing, cross-attribute key confusion rejection, 1-bit signature/nonce tamper rejection without spent-cache pollution, wire parser bounds/panic-freedom, and live HTTP server replay rejection.
- **Cross-implementation interop (`npm --prefix app run test`):** Mints real RFC 9578 `0x0002` tokens in Rust/WASM and verifies them independently in pure-TypeScript Web Crypto (`sdk/verifier.ts`), testing `401` challenge emission, replay rejection, tamper rejection, cross-attribute rejection, and collusion audit timing warnings.

See [PROTOCOL.md](PROTOCOL.md) for the full wire format and honest threat model (including what blind signatures do *not* solve on their own: IP correlation, timing without batching, and website adoption).

## License

MIT
