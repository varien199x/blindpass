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

  const lastVerifiedForSite = (site: DemoSite) =>
    verifierLogs.find((v) => v.site === site.hostname && v.verified) ?? null;

  return (
    <div className="panes" aria-label="Three-pane blind signature protocol inspector">
      {/* PANE 1: ISSUER */}
      <section className="pane">
        <div className="pane-head">
          <div className="pane-title-row">
            <span className="step-num step-num--on">1</span>
            <h2 className="pane-title">Issuer</h2>
            <span className="pill pill--accent">{publicInfo.attribute}</span>
          </div>
          <p className="pane-host">{publicInfo.issuer_name}</p>
          <p className="pane-blind-note">
            Checks your ID once, blind-signs scrambled bytes, and{' '}
            <strong>never sees which websites you visit</strong>.
          </p>
        </div>

        <div className="pane-body">
          <div>
            <label className="field-label" htmlFor="subject-input">
              One-time verified subject (stays at the issuer)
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
            <button type="button" className="btn" disabled={busy} onClick={onMintBatch}>
              Blind &amp; mint {batchSize} {batchSize === 1 ? 'token' : 'tokens'}
            </button>
            <button
              type="button"
              className="btn btn--secondary"
              disabled={busy}
              onClick={onAddCrowd}
            >
              Add crowd (3 users)
            </button>
          </div>

          {metrics.lastSignMs !== null && (
            <p className="math-callout">
              Issuer receives only blinded noise:<br />
              x&#8242; = Encode(token_input) · r<sup>e</sup> mod N<br />
              Returns blind signature: s&#8242; = (x&#8242;)<sup>d</sup> mod N · {metrics.lastSignMs} ms
            </p>
          )}

          <div className="pane-sub">
            <h3 className="pane-sub-title">Issuer database</h3>
            <span className="pane-sub-meta">
              {issuerLogs.length} blind signatures · You {userIssuerRows} · Crowd {crowdIssuerRows}
            </span>
          </div>

          {issuerLogs.length === 0 ? (
            <p className="empty-note">
              Click <strong>Blind &amp; mint</strong> to send blinded hex noise for signing.
            </p>
          ) : (
            <div className="log-list">
              {issuerLogs.slice(0, 12).map((row) => (
                <div key={row.issuance_id} className="record-card">
                  <div className="record-top">
                    <span>{row.verified_subject}</span>
                    <span className="pill">{row.isCrowd ? 'crowd' : `batch ×${row.batch_size}`}</span>
                  </div>
                  <div className="hex-line">
                    blinded_msg x&#8242; <strong>{shortHex(row.blinded_msg_hex, 16, 10)}</strong>
                  </div>
                  <div className="hex-line">
                    blind sig s&#8242; <strong>{shortHex(row.blind_sig_hex, 16, 10)}</strong>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </section>

      {/* PANE 2: YOUR BROWSER */}
      <section className="pane">
        <div className="pane-head">
          <div className="pane-title-row">
            <span className="step-num step-num--on">2</span>
            <h2 className="pane-title">Your browser</h2>
            <span className={unusedCount > 0 ? 'pill pill--ok' : 'pill'}>
              {unusedCount} ready / {wallet.length} total
            </span>
          </div>
          <p className="pane-host">Local unlinkable wallet · Rust/WASM</p>
          <p className="pane-blind-note">
            Strips blinding factor <code>r</code> in WASM linear memory, verifies RSA-PSS, and{' '}
            <strong>zeroizes <code>r</code> immediately</strong>.
          </p>
        </div>

        <div className="pane-body">
          {metrics.lastUnblindMs !== null && (
            <p className="math-callout">
              Unblinding inside WASM:<br />
              s = s&#8242; · r<sup>-1</sup> mod N &rarr; zeroize(r)<br />
              Result: 354-byte RFC 9578 token (0x0002) · {metrics.lastUnblindMs} ms
            </p>
          )}

          <div className="pane-sub">
            <h3 className="pane-sub-title">In-memory tokens</h3>
            <span className="pane-sub-meta">
              key_id {publicInfo.token_key_id_hex.slice(0, 10)}… · zero localStorage
            </span>
          </div>

          {wallet.length === 0 ? (
            <p className="empty-note">No tokens yet. Mint a batch at the issuer.</p>
          ) : (
            <div className="log-list">
              {wallet.map((tok, i) => (
                <div
                  key={tok.id}
                  className={tok.spentAtSite ? 'record-card' : 'record-card record-card--ok'}
                >
                  <div className="record-top">
                    <span>
                      Token #{i + 1} · {tok.byteLength} B
                    </span>
                    <span className={tok.spentAtSite ? 'pill' : 'pill pill--ok'}>
                      {tok.spentAtSite ? `Spent at ${tok.spentAtSite}` : 'Ready'}
                    </span>
                  </div>
                  <div className="hex-line">
                    nonce <strong>{shortHex(tok.nonceHex, 16, 10)}</strong>
                  </div>
                  <div className="hex-line">
                    unblinded sig s <strong>{shortHex(tok.authenticatorHex, 16, 10)}</strong>
                  </div>
                  <div className="hex-line">
                    r fingerprint <strong>{tok.blindingFactorFingerprint}</strong> (zeroized)
                  </div>
                  <details className="details-box">
                    <summary>Raw RFC 9577 Authorization header</summary>
                    <pre className="code-block">{tok.authorizationHeader}</pre>
                  </details>
                </div>
              ))}
            </div>
          )}
        </div>
      </section>

      {/* PANE 3: WEBSITES */}
      <section className="pane">
        <div className="pane-head">
          <div className="pane-title-row">
            <span className="step-num step-num--on">3</span>
            <h2 className="pane-title">Websites</h2>
            <span className="pill pill--ok">0 bytes PII</span>
          </div>
          <p className="pane-host">Independent site verifiers · zero shared DB</p>
          <p className="pane-blind-note">
            Each site checks the 2048-bit RSA-PSS signature using only the issuer&#39;s public SPKI
            key, with <strong>zero callback to the issuer</strong>.
          </p>
        </div>

        <div className="pane-body">
          {DEMO_SITES.map((site) => {
            const lastOk = lastVerifiedForSite(site);
            return (
              <div key={site.id} className="site-card">
                <div className="site-head">
                  <div>
                    <div className="site-name">{site.name}</div>
                    <div className="site-host">
                      {site.hostname} · {site.scenario}
                    </div>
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
                    Enter with 1 blind token
                  </button>
                  <button
                    type="button"
                    className="btn btn--danger btn--sm"
                    disabled={busy || wallet.length === 0}
                    onClick={() => onTamperTest(site)}
                  >
                    Flip 1 bit (tamper)
                  </button>
                  <button
                    type="button"
                    className="btn btn--danger btn--sm"
                    disabled={busy || !lastOk}
                    onClick={() => lastOk && onReplayLast(lastOk)}
                  >
                    Replay last token
                  </button>
                </div>
              </div>
            );
          })}

          <div className="pane-sub">
            <h3 className="pane-sub-title">Verification log</h3>
            <span className="pane-sub-meta">
              {verifierLogs.length} requests
              {metrics.lastVerifyMs !== null ? ` · ${metrics.lastVerifyMs} ms` : ''}
            </span>
          </div>

          {verifierLogs.length === 0 ? (
            <p className="empty-note">Nothing verified yet. Enter a site with a token.</p>
          ) : (
            <div className="log-list">
              {verifierLogs.map((log) => (
                <div
                  key={log.redemption_id}
                  className={
                    log.verified ? 'record-card record-card--ok' : 'record-card record-card--bad'
                  }
                >
                  <div className="record-top">
                    <span>{log.siteName}</span>
                    <span className={log.verified ? 'pill pill--ok' : 'pill pill--bad'}>
                      {log.verdictLabel}
                    </span>
                  </div>
                  <div className="hex-line">
                    nonce seen <strong>{shortHex(log.nonce_hex, 14, 8)}</strong>
                  </div>
                  <div className="hex-line">
                    identity received <strong>NONE (null)</strong> · sig{' '}
                    <strong>{shortHex(log.authenticator_hex, 12, 8)}</strong>
                  </div>
                  <div className="hex-line">{log.detail}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
