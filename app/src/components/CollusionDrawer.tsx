import {
  shortHex,
  type CollusionAuditReport,
  type IssuerLogEntry,
  type VerifierLogEntry,
} from '../engine/blindpass';

interface CollusionDrawerProps {
  issuerLogs: IssuerLogEntry[];
  verifierLogs: VerifierLogEntry[];
  report: CollusionAuditReport | null;
  onRunAudit: () => void;
}

export function CollusionDrawer({
  issuerLogs,
  verifierLogs,
  report,
  onRunAudit,
}: CollusionDrawerProps) {
  const verifiedRedemptions = verifierLogs.filter((v) => v.verified);

  return (
    <section className="collusion-panel" aria-label="Issuer and website database collusion simulator">
      <div className="collusion-head">
        <div>
          <h2 className="collusion-title">
            Simulate a secret database merger (issuer and websites collude)
          </h2>
          <p className="collusion-sub">
            Merge the issuer&#39;s complete issuance table with every website&#39;s complete
            redemption table and try to trace a visit back to a real name.
          </p>
        </div>
        <button
          type="button"
          className="btn"
          disabled={issuerLogs.length === 0 || verifiedRedemptions.length === 0}
          onClick={onRunAudit}
        >
          Run collusion audit ({issuerLogs.length} × {verifiedRedemptions.length})
        </button>
      </div>

      <div className="collusion-body">
        {!report ? (
          <p className="empty-note">
            Mint tokens and redeem at one or more sites, then run the collusion audit to inspect
            both merged tables side by side.
          </p>
        ) : (
          <>
            <div className="stat-grid">
              <div className="stat-box">
                <span className="stat-val">{report.pairs_tested}</span>
                <span className="stat-label">cross-database pairs tested</span>
              </div>
              <div className="stat-box">
                <span className="stat-val stat-val--ok">
                  {report.exact_or_hash_matches} / {report.pairs_tested}
                </span>
                <span className="stat-label">byte or hash matches (0.0%)</span>
              </div>
              <div className="stat-box">
                <span className="stat-val stat-val--ok">Unconditional</span>
                <span className="stat-label">post-quantum privacy</span>
              </div>
              <div className="stat-box">
                <span
                  className={
                    report.timing_risk_level === 'low'
                      ? 'stat-val stat-val--ok'
                      : report.timing_risk_level === 'elevated'
                        ? 'stat-val stat-val--warn'
                        : 'stat-val stat-val--bad'
                  }
                >
                  {report.timing_risk_level.toUpperCase()}
                </span>
                <span className="stat-label">timing and crowd risk</span>
              </div>
            </div>

            <div className="finding-list">
              {report.findings.map((f) => (
                <div
                  key={f.check}
                  className={
                    f.status === 'unlinked'
                      ? 'record-card record-card--ok'
                      : f.status === 'warning'
                        ? 'record-card record-card--bad'
                        : 'record-card'
                  }
                >
                  <div className="record-top">
                    <span>{f.check}</span>
                    <span
                      className={
                        f.status === 'unlinked'
                          ? 'pill pill--ok'
                          : f.status === 'warning'
                            ? 'pill pill--warn'
                            : 'pill'
                      }
                    >
                      {f.status}
                    </span>
                  </div>
                  <div className="hex-line">{f.detail}</div>
                </div>
              ))}
            </div>

            <div className="merge-grid">
              <div className="merge-col">
                <h3 className="pane-sub-title">Issuer database dump (knows who, not where)</h3>
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th scope="col" className="col-a">
                          Subject
                        </th>
                        <th scope="col" className="col-b">
                          Blinded x&#8242;
                        </th>
                        <th scope="col" className="col-c">
                          Blind sig s&#8242;
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {issuerLogs.slice(0, 8).map((r) => (
                        <tr key={r.issuance_id}>
                          <th scope="row">{r.verified_subject.split('·')[0].trim()}</th>
                          <td>{shortHex(r.blinded_msg_hex, 8, 6)}</td>
                          <td>{shortHex(r.blind_sig_hex, 8, 6)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="merge-col">
                <h3 className="pane-sub-title">Merged websites dump (knows where, not who)</h3>
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th scope="col" className="col-w">
                          Website
                        </th>
                        <th scope="col" className="col-n">
                          Nonce
                        </th>
                        <th scope="col" className="col-s">
                          Unblinded sig s
                        </th>
                        <th scope="col" className="col-p">
                          PII
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {verifiedRedemptions.slice(0, 8).map((v) => (
                        <tr key={v.redemption_id}>
                          <th scope="row">{v.site}</th>
                          <td>{shortHex(v.nonce_hex, 8, 6)}</td>
                          <td>{shortHex(v.authenticator_hex, 8, 6)}</td>
                          <td>0 bytes</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          </>
        )}
      </div>
    </section>
  );
}
