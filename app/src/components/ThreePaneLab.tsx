import {
  DEMO_SITES,
  shortHex,
  type DemoSite,
  type IssuerLogEntry,
  type IssuerPublicInfo,
  type TimingMetrics,
  type VerifierLogEntry,
  type WalletToken,
} from '../engine/blindpass';

interface ThreePaneLabProps {
  publicInfo: IssuerPublicInfo;
  subjectLabel: string;
  onSubjectChange: (val: string) => void;
  batchSize: number;
  busy: boolean;
  metrics: TimingMetrics;
  issuerLogs: IssuerLogEntry[];
  wallet: WalletToken[];
  verifierLogs: VerifierLogEntry[];
  onMintBatch: () => void;
  onAddCrowd: () => void;
  onRedeemAtSite: (site: DemoSite) => void;
  onReplayLast: (entry: VerifierLogEntry) => void;
  onTamperTest: (site: DemoSite) => void;
}

export function ThreePaneLab({
  publicInfo,
  subjectLabel,
  onSubjectChange,
  batchSize,
  busy,
  metrics,
  issuerLogs,
  wallet,
  verifierLogs,
  onMintBatch,
  onAddCrowd,
  onRedeemAtSite,
  onReplayLast,
  onTamperTest,
}: ThreePaneLabProps) {
  const unusedCount = wallet.filter((t) => !t.spentAtSite).length;
  const userIssuerRows = issuerLogs.filter((r) => !r.isCrowd).length;
  const crowdIssuerRows = issuerLogs.filter((r) => r.isCrowd).length;

  return (
    <section className="panes" aria-label="Three-pane blind signature protocol inspector">
      {/* PANE 1: ISSUER */}
      <article className="pane">
        <header className="pane-head">
          <span className="pane-step">Pane 1 · Issuer (Checks ID Once)</span>
          <div className="pane-title-row">
            <h2 className="pane-title">{publicInfo.issuer_name}</h2>
            <span className="pill pill--accent">{publicInfo.attribute}</span>
          </div>
          <span className="pane-blind-note">
            Verifies your eligibility once, blind-signs scrambled bytes, and <strong>never sees which websites you visit</strong>.
          </span>
        </header>

        <div className="pane-body">
          <div>
            <label className="field-label" htmlFor="subject-input">
              One-Time Verified Subject (Stays at Issuer Only)
            </label>
            <input
              id="subject-input"
              className="text-input"
              type="text"
              value={subjectLabel}
              onChange={(e) => onSubjectChange(e.target.value)}
              maxLength={96}
            />
          </div>

          <div className="btn-row">
            <button
              type="button"
              className="btn"
              disabled={busy}
              onClick={onMintBatch}
            >
              1. Blind &amp; Mint {batchSize} {batchSize === 1 ? 'Token' : 'Tokens'}
            </button>
            <button
              type="button"
              className="btn btn--secondary btn--sm"
              disabled={busy}
              onClick={onAddCrowd}
              title="Simulate 3 other verified adults minting tokens from the same Issuer key"
            >
              + Add Crowd (3 Users)
            </button>
          </div>

          <div className="math-callout">
            Issuer receives only blinded noise:<br />
            x&#39; = Encode(token_input) · r<sup>e</sup> mod N<br />
            Returns blind signature: s&#39; = (x&#39;)<sup>d</sup> mod N
            {metrics.lastSignMs !== null ? ` · ${metrics.lastSignMs} ms` : ''}
          </div>

          <div className="record-top">
            <span>Issuer Database ({issuerLogs.length} blind signatures)</span>
            <span className="pill">
              You: {userIssuerRows} · Crowd: {crowdIssuerRows}
            </span>
          </div>

          {issuerLogs.length === 0 ? (
            <div className="empty-note">
              Click <strong>Blind &amp; Mint</strong> to watch your browser send blinded hex noise for signing.
            </div>
          ) : (
            <div className="log-list">
              {issuerLogs.slice(0, 14).map((row) => (
                <div key={row.issuance_id} className="record-card">
                  <div className="record-top">
                    <span>{row.verified_subject}</span>
                    <span className="pill">{row.isCrowd ? 'crowd' : `batch×${row.batch_size}`}</span>
                  </div>
                  <div className="hex-line">
                    <strong>blinded_msg x&#39;:</strong> {shortHex(row.blinded_msg_hex, 16, 10)}
                  </div>
                  <div className="hex-line">
                    <strong>blind_sig s&#39;:</strong> {shortHex(row.blind_sig_hex, 16, 10)}
                  </div>
                  <div className="hex-line">
                    <strong>websites known:</strong> NONE (0 bytes)
                  </div>
                </div>
              ))}
              {issuerLogs.length > 14 && (
                <div className="empty-note">
                  + {issuerLogs.length - 14} more issuance rows included in the Collusion Test below.
                </div>
              )}
            </div>
          )}
        </div>
      </article>

      {/* PANE 2: YOUR BROWSER (WASM WALLET) */}
      <article className="pane">
        <header className="pane-head">
          <span className="pane-step">Pane 2 · Your Browser (Rust / WASM)</span>
          <div className="pane-title-row">
            <h2 className="pane-title">Local Unlinkable Wallet</h2>
            <span className={unusedCount > 0 ? 'pill pill--ok' : 'pill'}>
              {unusedCount} ready / {wallet.length} total
            </span>
          </div>
          <span className="pane-blind-note">
            Strips blinding factor <code>r</code> in WASM linear memory, verifies RSA-PSS, and <strong>zeroizes <code>r</code> immediately</strong>.
          </span>
        </header>

        <div className="pane-body">
          <div className="math-callout">
            Unblinding inside WASM:<br />
            s = s&#39; · r<sup>-1</sup> mod N &nbsp;&rarr;&nbsp; zeroize(r)<br />
            Result: 354-byte RFC 9578 Token (0x0002)
            {metrics.lastUnblindMs !== null ? ` · ${metrics.lastUnblindMs} ms` : ''}
          </div>

          <div className="record-top">
            <span>In-Memory Tokens (Zero localStorage)</span>
            <span className="pill">key_id: {publicInfo.token_key_id_hex.slice(0, 10)}…</span>
          </div>

          {wallet.length === 0 ? (
            <div className="empty-note">
              No tokens yet. Minted tokens are held strictly in volatile memory and wiped on page leave.
            </div>
          ) : (
            <div className="log-list">
              {wallet.map((tok, i) => (
                <div
                  key={tok.id}
                  className={tok.spentAtSite ? 'record-card' : 'record-card record-card--ok'}
                >
                  <div className="record-top">
                    <span>Token #{i + 1} · {tok.byteLength} B</span>
                    <span className={tok.spentAtSite ? 'pill' : 'pill pill--ok'}>
                      {tok.spentAtSite ? `Spent @ ${tok.spentAtSite}` : 'Unspent · Ready'}
                    </span>
                  </div>
                  <div className="hex-line">
                    <strong>nonce:</strong> {shortHex(tok.nonceHex, 16, 10)}
                  </div>
                  <div className="hex-line">
                    <strong>unblinded sig s:</strong> {shortHex(tok.authenticatorHex, 16, 10)}
                  </div>
                  <div className="hex-line">
                    <strong>r fingerprint:</strong> {tok.blindingFactorFingerprint} (zeroized)
                  </div>
                  <details className="details-box">
                    <summary>Inspect raw RFC 9577 Authorization header</summary>
                    <pre className="code-block">{tok.authorizationHeader}</pre>
                  </details>
                </div>
              ))}
            </div>
          )}
        </div>
      </article>

      {/* PANE 3: WEBSITES (INDEPENDENT VERIFIERS) */}
      <article className="pane">
        <header className="pane-head">
          <span className="pane-step">Pane 3 · Websites (Zero Shared DB)</span>
          <div className="pane-title-row">
            <h2 className="pane-title">Independent Site Verifiers</h2>
            <span className="pill pill--ok">0 bytes PII</span>
          </div>
          <span className="pane-blind-note">
            Each site checks the 2048-bit RSA-PSS signature using only the Issuer&#39;s public SPKI key—<strong>zero callback to the Issuer</strong>.
          </span>
        </header>

        <div className="pane-body">
          {DEMO_SITES.map((site) => (
            <div key={site.id} className="site-card">
              <div className="site-head">
                <div>
                  <div className="site-name">{site.name}</div>
                  <div className="site-host">{site.hostname} · {site.scenario}</div>
                </div>
                <span className="pill">{site.gateTag}</span>
              </div>
              <div className="btn-row">
                <button
                  type="button"
                  className="btn btn--ok btn--sm"
                  disabled={busy || unusedCount === 0}
                  onClick={() => onRedeemAtSite(site)}
                >
                  2. Enter with 1 Blind Token
                </button>
                <button
                  type="button"
                  className="btn btn--danger btn--sm"
                  disabled={busy || wallet.length === 0}
                  onClick={() => onTamperTest(site)}
                  title="Flip 1 bit inside a token signature and send it to this verifier"
                >
                  Flip 1 Bit (Tamper)
                </button>
              </div>
            </div>
          ))}

          <div className="record-top">
            <span>Website Verification Log ({verifierLogs.length})</span>
            {metrics.lastVerifyMs !== null && (
              <span className="pill">verify: {metrics.lastVerifyMs} ms</span>
            )}
          </div>

          {verifierLogs.length === 0 ? (
            <div className="empty-note">
              Click <strong>Enter with 1 Blind Token</strong> on any site above to spend an unlinkable proof.
            </div>
          ) : (
            <div className="log-list">
              {verifierLogs.map((log) => (
                <div
                  key={log.redemption_id}
                  className={log.verified ? 'record-card record-card--ok' : 'record-card record-card--bad'}
                >
                  <div className="record-top">
                    <span>{log.siteName}</span>
                    <span className={log.verified ? 'pill pill--ok' : 'pill pill--bad'}>
                      {log.verdictLabel}
                    </span>
                  </div>
                  <div className="hex-line">
                    <strong>nonce seen:</strong> {shortHex(log.nonce_hex, 14, 8)}
                  </div>
                  <div className="hex-line">
                    <strong>identity received:</strong> NONE (null) · <strong>sig:</strong>{' '}
                    {shortHex(log.authenticator_hex, 12, 8)}
                  </div>
                  <div className="hex-line">{log.detail}</div>
                  {log.verified && (
                    <div className="btn-row">
                      <button
                        type="button"
                        className="btn btn--danger btn--sm"
                        disabled={busy}
                        onClick={() => onReplayLast(log)}
                      >
                        Try Replay Attack
                      </button>
                      {log.webCryptoVerified && (
                        <span className="pill pill--ok">Rust/WASM + WebCrypto OK</span>
                      )}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </article>
    </section>
  );
}
