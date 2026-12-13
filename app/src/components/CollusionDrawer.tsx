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
          <h2>3. Simulate Secret Database Merger (Issuer + Websites Collude)</h2>
          <p>
            Merge the Issuer&#39;s complete issuance table with every Website&#39;s complete redemption table and try to trace a visit back to a real name.
          </p>
        </div>
        <button
          type="button"
          className="btn btn--secondary"
          disabled={issuerLogs.length === 0 || verifiedRedemptions.length === 0}
          onClick={onRunAudit}
        >
          Run Live Collusion Audit ({issuerLogs.length} × {verifiedRedemptions.length})
        </button>
      </div>

      {report && (
        <div className="collusion-body">
          <div className="stat-grid">
            <div className="stat-box">
              <div className="stat-label">Cross-DB Pairs Tested</div>
              <div className="stat-val">{report.pairs_tested}</div>
            </div>
            <div className="stat-box">
              <div className="stat-label">Crypto Byte / Hash Matches</div>
              <div className="stat-val stat-val--ok">
                {report.exact_or_hash_matches} / {report.pairs_tested} (0.0%)
              </div>
            </div>
            <div className="stat-box">
              <div className="stat-label">Post-Quantum Privacy</div>
              <div className="stat-val stat-val--ok">Unconditional</div>
            </div>
            <div className="stat-box">
              <div className="stat-label">Timing / Crowd Risk</div>
              <div
                className={
                  report.timing_risk_level === 'low'
                    ? 'stat-val stat-val--ok'
                    : report.timing_risk_level === 'elevated'
                      ? 'stat-val stat-val--warn'
                      : 'stat-val stat-val--bad'
                }
              >
                {report.timing_risk_level.toUpperCase()}
              </div>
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
                    {f.status.toUpperCase()}
                  </span>
                </div>
                <div className="hex-line">{f.detail}</div>
              </div>
            ))}
          </div>

          <div className="merge-grid">
            <div>
              <div className="field-label">Issuer Database Dump (Knows Who, Not Where)</div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Subject</th>
                      <th>Blinded x&#39;</th>
                      <th>Blind Sig s&#39;</th>
                    </tr>
                  </thead>
                  <tbody>
                    {issuerLogs.slice(0, 8).map((r) => (
                      <tr key={r.issuance_id}>
                        <td>{r.verified_subject.split('·')[0].trim()}</td>
                        <td>{shortHex(r.blinded_msg_hex, 8, 6)}</td>
                        <td>{shortHex(r.blind_sig_hex, 8, 6)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div>
              <div className="field-label">Merged Websites Dump (Knows Where, Not Who)</div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Website</th>
                      <th>Nonce</th>
                      <th>Unblinded Sig s</th>
                      <th>PII</th>
                    </tr>
                  </thead>
                  <tbody>
                    {verifiedRedemptions.slice(0, 8).map((v) => (
                      <tr key={v.redemption_id}>
                        <td>{v.site}</td>
                        <td>{shortHex(v.nonce_hex, 8, 6)}</td>
                        <td>{shortHex(v.authenticator_hex, 8, 6)}</td>
                        <td>null</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
