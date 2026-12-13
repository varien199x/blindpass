import initWasm, {
  WasmBlindBatch,
  WasmIssuer,
  WasmVerifier,
  inspect_token_json,
  run_collusion_audit_json,
  tamper_token_b64url,
} from '../wasm/blindpass_wasm.js';
import {
  createBlindPassVerifier,
  type BlindPassVerifier,
} from '../../../sdk/verifier';

export interface AttributePreset {
  id: string;
  label: string;
  attribute: string;
  issuerName: string;
  issuerTitle: string;
  defaultSubject: string;
  contextNote: string;
}

export const ATTRIBUTE_PRESETS: AttributePreset[] = [
  {
    id: 'age18',
    label: 'Age 18+',
    attribute: 'age:18+',
    issuerName: '18plus.issuer.blindpass.local',
    issuerTitle: 'State eID / Bank Age Issuer',
    defaultSubject: 'Alex Rivera · DOB 1994-06-12 · FL-DL-8841',
    contextNote: 'KOSA / EU KIDS Act / State age-gate laws',
  },
  {
    id: 'age21',
    label: 'Age 21+',
    attribute: 'age:21+',
    issuerName: '21plus.issuer.blindpass.local',
    issuerTitle: 'Accredited 21+ Eligibility Issuer',
    defaultSubject: 'Jordan Chen · DOB 1998-03-19 · ID-4429',
    contextNote: 'Restricted commerce & regulated venues',
  },
  {
    id: 'human',
    label: 'Verified Human',
    attribute: 'human:verified',
    issuerName: 'human.issuer.blindpass.local',
    issuerTitle: 'Device / Passkey Attestation Issuer',
    defaultSubject: 'Device Key #9F1A · Hardware Attested',
    contextNote: 'Anti-bot gating without CAPTCHA tracking',
  },
  {
    id: 'dev',
    label: 'Authorized Dev',
    attribute: 'researcher:verified',
    issuerName: 'dev.issuer.blindpass.local',
    issuerTitle: 'Open-Source Eligibility Issuer',
    defaultSubject: 'Sam Patel · Verified Maintainer #307',
    contextNote: 'TRACE Act alternative: prove eligibility without download logs',
  },
];

export interface DemoSite {
  id: 'social-feed' | 'model-hub' | 'civic-forum';
  name: string;
  hostname: string;
  scenario: string;
  gateTag: string;
}

export const DEMO_SITES: DemoSite[] = [
  {
    id: 'social-feed',
    name: 'Public Social Feed',
    hostname: 'feed.social-example.org',
    scenario: 'KOSA / EU KIDS Act age gate',
    gateTag: 'No selfie · No ID upload',
  },
  {
    id: 'model-hub',
    name: 'Open-Weight Model Hub',
    hostname: 'weights.open-ai.example',
    scenario: 'TRACE-style download gate',
    gateTag: 'Zero download-to-name log',
  },
  {
    id: 'civic-forum',
    name: 'Age-Gated Media & Forum',
    hostname: 'media.gated-site.example',
    scenario: 'State ID-check compliance',
    gateTag: 'Zero breachable ID database',
  },
];

export interface IssuerPublicInfo {
  issuer_name: string;
  attribute: string;
  token_type: number;
  token_key_spki_b64url: string;
  webcrypto_spki_b64url: string;
  public_key_pem: string;
  token_key_id_hex: string;
  truncated_token_key_id: number;
  universal_challenge_b64url: string;
  www_authenticate: string;
}

export interface WalletToken {
  id: string;
  tokenType: number;
  nonceHex: string;
  challengeDigestHex: string;
  tokenKeyIdHex: string;
  authenticatorHex: string;
  byteLength: number;
  tokenB64url: string;
  authorizationHeader: string;
  blindingFactorFingerprint: string;
  mintedAtMs: number;
  spentAtSite: string | null;
}

export interface IssuerLogEntry {
  issuance_id: string;
  verified_subject: string;
  attribute: string;
  batch_id: string;
  batch_size: number;
  blinded_msg_hex: string;
  blind_sig_hex: string;
  issued_at_ms: number;
  isCrowd?: boolean;
}

export interface VerifierLogEntry {
  redemption_id: string;
  site: string;
  siteName: string;
  nonce_hex: string;
  authenticator_hex: string;
  token_key_id_hex: string;
  redeemed_at_ms: number;
  verified: boolean;
  webCryptoVerified: boolean;
  httpStatus: number;
  verdictLabel: string;
  detail: string;
  tokenB64url: string;
  authorizationHeader: string;
  transport: 'wasm' | 'http';
}

export interface CollusionFinding {
  check: string;
  status: 'unlinked' | 'warning' | 'info';
  detail: string;
}

export interface CollusionAuditReport {
  issuer_rows: number;
  verifier_rows: number;
  pairs_tested: number;
  exact_or_hash_matches: number;
  shared_byte_prefix_matches: number;
  cryptographic_linkability: string;
  quantum_privacy_guarantee: string;
  timing_risk_level: 'low' | 'elevated' | 'high';
  timing_summary: string;
  findings: CollusionFinding[];
}

export interface TimingMetrics {
  keygenMs: number;
  lastBlindMs: number | null;
  lastSignMs: number | null;
  lastUnblindMs: number | null;
  lastVerifyMs: number | null;
}

export interface InspectedToken {
  token_type: number;
  nonce_hex: string;
  challenge_digest_hex: string;
  token_key_id_hex: string;
  authenticator_hex: string;
  byte_length: number;
  token_b64url: string;
  authorization_header: string;
}

const CROWD_SUBJECTS = [
  'Maya Lin · DOB 1991-11-04 · CA-ID-2201',
  'Devon Brooks · DOB 1988-02-27 · TX-DL-6610',
  'Elena Rossi · DOB 1996-09-15 · EU-eID-0942',
];

let wasmInitialized = false;

export async function ensureWasmReady(): Promise<void> {
  if (!wasmInitialized) {
    await initWasm();
    wasmInitialized = true;
  }
}

export class BlindPassEngine {
  private wasmIssuer: WasmIssuer | null = null;
  private wasmVerifiers = new Map<string, WasmVerifier>();
  private webCryptoVerifiers = new Map<string, BlindPassVerifier>();
  public publicInfo: IssuerPublicInfo | null = null;
  public preset: AttributePreset = ATTRIBUTE_PRESETS[0];
  public liveHttpAvailable = false;
  public transportMode: 'wasm' | 'http' = 'wasm';
  public metrics: TimingMetrics = {
    keygenMs: 0,
    lastBlindMs: null,
    lastSignMs: null,
    lastUnblindMs: null,
    lastVerifyMs: null,
  };

  async probeLiveServer(): Promise<boolean> {
    try {
      const res = await fetch('./health', { cache: 'no-store' });
      if (!res.ok) return false;
      const json = (await res.json()) as { protocol?: string };
      this.liveHttpAvailable = Boolean(json.protocol?.includes('RFC9474'));
      return this.liveHttpAvailable;
    } catch {
      this.liveHttpAvailable = false;
      return false;
    }
  }

  async initPreset(preset: AttributePreset, mode: 'wasm' | 'http' = 'wasm'): Promise<IssuerPublicInfo> {
    await ensureWasmReady();
    this.freeHandles();
    this.preset = preset;
    this.transportMode = mode === 'http' && this.liveHttpAvailable ? 'http' : 'wasm';

    const t0 = performance.now();
    let info: IssuerPublicInfo;

    if (this.transportMode === 'http') {
      const res = await fetch('./api/issuer/info', { cache: 'no-store' });
      if (!res.ok) {
        throw new Error(`Issuer HTTP /api/issuer/info returned ${res.status}`);
      }
      info = (await res.json()) as IssuerPublicInfo;
    } else {
      this.wasmIssuer = new WasmIssuer(preset.issuerName, preset.attribute);
      info = JSON.parse(this.wasmIssuer.public_info_json()) as IssuerPublicInfo;
    }

    this.metrics.keygenMs = Math.round((performance.now() - t0) * 10) / 10;
    this.publicInfo = info;

    for (const site of DEMO_SITES) {
      this.wasmVerifiers.set(
        site.id,
        new WasmVerifier(info.token_key_spki_b64url, info.universal_challenge_b64url),
      );
      this.webCryptoVerifiers.set(
        site.id,
        await createBlindPassVerifier({
          tokenKeySpkiB64url: info.token_key_spki_b64url,
          issuerName: info.issuer_name,
        }),
      );
    }

    return info;
  }

  async mintBatch(
    subjectLabel: string,
    count: number,
    isCrowd = false,
  ): Promise<{ tokens: WalletToken[]; issuerRows: IssuerLogEntry[] }> {
    if (!this.publicInfo) {
      throw new Error('Engine not initialized');
    }
    const info = this.publicInfo;
    const batchId = `batch-${Math.random().toString(16).slice(2, 8)}`;

    // 1. Client blinds in WASM (blinding factors `r` stay strictly inside WASM linear memory)
    const tBlind0 = performance.now();
    const batch = new WasmBlindBatch(
      info.token_key_spki_b64url,
      info.universal_challenge_b64url,
      count,
    );
    const summary = JSON.parse(batch.summary_json()) as {
      items: Array<{
        index: number;
        nonce_hex: string;
        blinding_factor_fingerprint: string;
        blinded_msg_hex: string;
        token_request_b64url: string;
      }>;
    };
    this.metrics.lastBlindMs = Math.round((performance.now() - tBlind0) * 10) / 10;

    // 2. Issuer blind-signs without seeing any nonce or target website
    const reqsB64 = summary.items.map((it) => it.token_request_b64url);
    const tSign0 = performance.now();
    let respsB64: string[];
    let blindSigsHex: string[];

    if (this.transportMode === 'http') {
      const httpRes = await fetch('./api/issuer/issue-batch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ requests: reqsB64 }),
      });
      if (!httpRes.ok) {
        batch.free();
        throw new Error(`Issuer rejected batch (${httpRes.status})`);
      }
      const data = (await httpRes.json()) as { responses: string[] };
      respsB64 = data.responses;
      blindSigsHex = respsB64.map(b64urlToHex);
    } else {
      if (!this.wasmIssuer) {
        batch.free();
        throw new Error('Local WASM issuer missing');
      }
      const signed = JSON.parse(
        this.wasmIssuer.blind_sign_batch_json(JSON.stringify(reqsB64)),
      ) as Array<{ blind_sig_hex: string; token_response_b64url: string }>;
      respsB64 = signed.map((s) => s.token_response_b64url);
      blindSigsHex = signed.map((s) => s.blind_sig_hex);
    }
    this.metrics.lastSignMs = Math.round((performance.now() - tSign0) * 10) / 10;
    const issuedAtMs = Date.now();

    // 3. Client unblinds & verifies inside WASM, zeroizing every blinding factor `r` immediately
    const tUnblind0 = performance.now();
    let finalized: Array<InspectedToken>;
    try {
      finalized = JSON.parse(batch.finalize_json(JSON.stringify(respsB64))) as InspectedToken[];
    } finally {
      batch.free();
    }
    this.metrics.lastUnblindMs = Math.round((performance.now() - tUnblind0) * 10) / 10;

    const issuerRows: IssuerLogEntry[] = summary.items.map((item, idx) => ({
      issuance_id: `${batchId}-${idx + 1}`,
      verified_subject: subjectLabel,
      attribute: info.attribute,
      batch_id: batchId,
      batch_size: count,
      blinded_msg_hex: item.blinded_msg_hex,
      blind_sig_hex: blindSigsHex[idx] ?? '',
      issued_at_ms: issuedAtMs,
      isCrowd,
    }));

    const tokens: WalletToken[] = finalized.map((tok, idx) => ({
      id: `tok-${tok.nonce_hex.slice(0, 10)}`,
      tokenType: tok.token_type,
      nonceHex: tok.nonce_hex,
      challengeDigestHex: tok.challenge_digest_hex,
      tokenKeyIdHex: tok.token_key_id_hex,
      authenticatorHex: tok.authenticator_hex,
      byteLength: tok.byte_length,
      tokenB64url: tok.token_b64url,
      authorizationHeader: tok.authorization_header,
      blindingFactorFingerprint: summary.items[idx]?.blinding_factor_fingerprint ?? '',
      mintedAtMs: issuedAtMs,
      spentAtSite: null,
    }));

    return { tokens, issuerRows };
  }

  async simulateCrowdIssuances(): Promise<IssuerLogEntry[]> {
    const rows: IssuerLogEntry[] = [];
    for (const subj of CROWD_SUBJECTS) {
      const res = await this.mintBatch(subj, 4, true);
      rows.push(...res.issuerRows);
    }
    return rows;
  }

  async redeemAtSite(
    site: DemoSite,
    tokenB64url: string,
    labelOverride?: string,
  ): Promise<VerifierLogEntry> {
    const authHeader = `PrivateToken token=${tokenB64url}`;
    const t0 = performance.now();
    const inspected = safeInspectToken(tokenB64url);

    if (this.transportMode === 'http') {
      const res = await fetch(`./api/site/${site.id}/access`, {
        method: 'GET',
        headers: { Authorization: authHeader },
        cache: 'no-store',
      });
      const body = (await res.json()) as {
        access?: string;
        error?: string;
        detail?: string;
      };
      this.metrics.lastVerifyMs = Math.round((performance.now() - t0) * 10) / 10;

      // Also cross-verify statelessly via WebCrypto SDK if server accepted
      let webCryptoOk = false;
      const wc = this.webCryptoVerifiers.get(site.id);
      if (wc && res.ok) {
        const wcRes = await wc.verifyAuthorizationHeader(authHeader);
        webCryptoOk = wcRes.ok;
      }

      return {
        redemption_id: `red-${Math.random().toString(16).slice(2, 8)}`,
        site: site.hostname,
        siteName: site.name,
        nonce_hex: inspected?.nonce_hex ?? 'malformed',
        authenticator_hex: inspected?.authenticator_hex ?? 'malformed',
        token_key_id_hex: inspected?.token_key_id_hex ?? '',
        redeemed_at_ms: Date.now(),
        verified: res.ok,
        webCryptoVerified: webCryptoOk,
        httpStatus: res.status,
        verdictLabel:
          labelOverride ??
          (res.ok ? '200 OK · Access Granted' : `${res.status} Rejected (${body.error ?? 'denied'})`),
        detail: res.ok
          ? 'Verified via live HTTP RFC 9577 server + WebCrypto RSA-PSS-SHA384. Zero PII received.'
          : body.detail ?? 'Rejected by verifier',
        tokenB64url,
        authorizationHeader: authHeader,
        transport: 'http',
      };
    }

    const wasmV = this.wasmVerifiers.get(site.id);
    const wcV = this.webCryptoVerifiers.get(site.id);
    if (!wasmV || !wcV) {
      throw new Error('Verifier not initialized');
    }

    let wasmOk = false;
    let errMsg = '';
    try {
      wasmV.redeem_authorization_header(authHeader);
      wasmOk = true;
    } catch (err) {
      errMsg = err instanceof Error ? err.message : String(err);
    }

    const wcRes = await wcV.verifyAuthorizationHeader(authHeader);
    this.metrics.lastVerifyMs = Math.round((performance.now() - t0) * 10) / 10;

    const ok = wasmOk && wcRes.ok;
    const isReplay = errMsg.toLowerCase().includes('replay') || (!wcRes.ok && wcRes.code === 'token_replay');

    return {
      redemption_id: `red-${Math.random().toString(16).slice(2, 8)}`,
      site: site.hostname,
      siteName: site.name,
      nonce_hex: inspected?.nonce_hex ?? 'malformed',
      authenticator_hex: inspected?.authenticator_hex ?? 'malformed',
      token_key_id_hex: inspected?.token_key_id_hex ?? '',
      redeemed_at_ms: Date.now(),
      verified: ok,
      webCryptoVerified: wcRes.ok,
      httpStatus: ok ? 200 : 401,
      verdictLabel:
        labelOverride ??
        (ok
          ? '200 OK · Access Granted'
          : isReplay
            ? '401 Replay Blocked'
            : '401 Invalid RSA-PSS Signature'),
      detail: ok
        ? 'Verified independently by Rust/WASM + native WebCrypto RSA-PSS-SHA384 (sLen=48). 0 bytes PII received.'
        : errMsg || (!wcRes.ok ? wcRes.reason : 'Verification failed'),
      tokenB64url,
      authorizationHeader: authHeader,
      transport: 'wasm',
    };
  }

  tamperBit(tokenB64url: string): string {
    return tamper_token_b64url(tokenB64url, 128);
  }

  runCollusionAudit(
    issuerRows: IssuerLogEntry[],
    verifierRows: VerifierLogEntry[],
  ): CollusionAuditReport {
    const verifiedOnly = verifierRows.filter((v) => v.verified);
    const payload = JSON.stringify({
      issuer_rows: issuerRows.map((r) => ({
        issuance_id: r.issuance_id,
        verified_subject: r.verified_subject,
        attribute: r.attribute,
        batch_id: r.batch_id,
        batch_size: r.batch_size,
        blinded_msg_hex: r.blinded_msg_hex,
        blind_sig_hex: r.blind_sig_hex,
        issued_at_ms: r.issued_at_ms,
      })),
      verifier_rows: verifiedOnly.map((v) => ({
        redemption_id: v.redemption_id,
        site: v.site,
        nonce_hex: v.nonce_hex,
        authenticator_hex: v.authenticator_hex,
        token_key_id_hex: v.token_key_id_hex,
        redeemed_at_ms: v.redeemed_at_ms,
        verified: v.verified,
      })),
    });
    return JSON.parse(run_collusion_audit_json(payload)) as CollusionAuditReport;
  }

  async verifyExternalHeaderWithWebCrypto(header: string): Promise<{
    ok: boolean;
    code?: string;
    detail: string;
    nonceHex?: string;
  }> {
    if (!this.publicInfo) {
      return { ok: false, detail: 'Initialize an issuer first.' };
    }
    const freshVerifier = await createBlindPassVerifier({
      tokenKeySpkiB64url: this.publicInfo.token_key_spki_b64url,
      issuerName: this.publicInfo.issuer_name,
    });
    const res = await freshVerifier.verifyAuthorizationHeader(header);
    if (res.ok) {
      return {
        ok: true,
        nonceHex: res.nonceHex,
        detail: `Valid RFC 9578 Token Type 0x0002 signed by ${this.publicInfo.issuer_name} (${this.publicInfo.attribute}).`,
      };
    }
    return { ok: false, code: res.code, detail: res.reason };
  }

  freeHandles(): void {
    if (this.wasmIssuer) {
      this.wasmIssuer.free();
      this.wasmIssuer = null;
    }
    for (const v of this.wasmVerifiers.values()) {
      v.free();
    }
    this.wasmVerifiers.clear();
    this.webCryptoVerifiers.clear();
  }
}

export function safeInspectToken(input: string): InspectedToken | null {
  try {
    return JSON.parse(inspect_token_json(input)) as InspectedToken;
  } catch {
    return null;
  }
}

function b64urlToHex(s: string): string {
  const pad = (4 - (s.length % 4)) % 4;
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(pad));
  let out = '';
  for (let i = 0; i < bin.length; i++) {
    out += bin.charCodeAt(i).toString(16).padStart(2, '0');
  }
  return out;
}

export function shortHex(hex: string, head = 12, tail = 8): string {
  if (!hex || hex.length <= head + tail + 3) return hex;
  return `${hex.slice(0, head)}…${hex.slice(-tail)}`;
}
