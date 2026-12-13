import {
  DEMO_SITES,
  type CollusionAuditReport,
  type DemoSite,
  type IssuerLogEntry,
  type TimingMetrics,
  type VerifierLogEntry,
  type WalletToken,
} from '../engine/blindpass';

interface SimpleStoryLabProps {
  subjectLabel: string;
  busy: boolean;
  metrics: TimingMetrics;
  issuerLogs: IssuerLogEntry[];
  wallet: WalletToken[];
  verifierLogs: VerifierLogEntry[];
  auditReport: CollusionAuditReport | null;
  onWithdrawPasses: () => void;
  onEnterSite: (site: DemoSite) => void;
  onReplaySite: (entry: VerifierLogEntry) => void;
  onTamperSite: (site: DemoSite) => void;
  onRunSpyTest: () => void;
  onReset: () => void;
  onOpenDevLab: () => void;
  onOpenDevSdk: () => void;
}

const SIMPLE_SITES: Array<{
  site: DemoSite;
  shortTitle: string;
  wallText: string;
}> = [
  {
    site: DEMO_SITES[0],
    shortTitle: 'Social Media',
    wallText: 'Asks for 18+ proof',
  },
  {
    site: DEMO_SITES[1],
    shortTitle: 'AI Model Hub',
    wallText: 'Asks for verified adult check',
  },
  {
    site: DEMO_SITES[2],
    shortTitle: '18+ Site',
    wallText: 'Asks for driver’s license',
  },
];

export function SimpleStoryLab({
  subjectLabel,
  busy,
  metrics,
  issuerLogs,
  wallet,
  verifierLogs,
  auditReport,
  onWithdrawPasses,
  onEnterSite,
  onReplaySite,
  onTamperSite,
  onRunSpyTest,
  onReset,
  onOpenDevLab,
  onOpenDevSdk,
}: SimpleStoryLabProps) {
  const hasPasses = wallet.length > 0;
  const unusedCount = wallet.filter((t) => !t.spentAtSite).length;
  const grantedLogs = verifierLogs.filter((v) => v.verified);
  const hasVisitedSite = grantedLogs.length > 0;
  const subjectName = subjectLabel.split('·')[0]?.trim() || 'Alex Rivera';

  const latestGrantedForSite = (site: DemoSite) =>
    grantedLogs.find((v) => v.site === site.hostname) ?? null;

  const latestRejectedForSite = (site: DemoSite) =>
    verifierLogs.find((v) => v.site === site.hostname && !v.verified) ?? null;

  return (
    <div className="story-stack">
      {/* STEP 1 */}
      <section
        className={
          !hasPasses ? 'story-card story-card--active' : 'story-card story-card--done'
        }
        aria-label="Step 1: Get 8 anonymous passes"
      >
        <div className="story-step-head">
          <span className={hasPasses ? 'step-num step-num--done' : 'step-num'}>
            {hasPasses ? '✓' : '1'}
          </span>
          <div>
            <h2 className="story-title">Get 8 anonymous 18+ passes</h2>
            <p className="story-desc">
              Your bank or DMV already knows your age. Like withdrawing $20 bills at an ATM, they
              stamp 8 passes your browser can spend anywhere.
            </p>
          </div>
        </div>

        <div className="story-row">
          <div className="id-card">
            <div className="id-name">{subjectName}</div>
            <div className="id-meta">
              Verified once at your bank or DMV (demo). Your ID never leaves here.
            </div>
          </div>

          <div className="story-action">
            <button
              type="button"
              className="btn btn--xl"
              disabled={busy}
              onClick={onWithdrawPasses}
            >
              {hasPasses
                ? `Get 8 More Passes (${unusedCount} left)`
                : '1. Get 8 Passes'}
            </button>
            {hasPasses && metrics.lastSignMs !== null && (
              <span className="story-hint">
                Signed in {metrics.lastSignMs} ms. No personal data inside.
              </span>
            )}
          </div>
        </div>

        {hasPasses && (
          <div className="ticket-tray" aria-label="Your passes">
            <div className="ticket-tray-head">
              <strong>Your passes ({unusedCount} ready)</strong>
            </div>
            <div className="ticket-grid">
              {wallet.slice(0, 8).map((tok, i) => (
                <div
                  key={tok.id}
                  className={tok.spentAtSite ? 'ticket ticket--spent' : 'ticket ticket--ready'}
                >
                  <span className="ticket-badge">18+</span>
                  <span className="ticket-num">#{i + 1}</span>
                  <span className="ticket-status">
                    {tok.spentAtSite ? 'Used' : 'Ready'}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      {/* STEP 2 */}
      <section
        className={
          !hasPasses
            ? 'story-card story-card--locked'
            : !hasVisitedSite
              ? 'story-card story-card--active'
              : 'story-card story-card--done'
        }
        aria-label="Step 2: Enter a blocked website"
      >
        <div className="story-step-head">
          <span className={hasVisitedSite ? 'step-num step-num--done' : 'step-num'}>
            {hasVisitedSite ? '✓' : '2'}
          </span>
          <div>
            <h2 className="story-title">Enter a blocked website</h2>
            <p className="story-desc">
              Hand over 1 pass. The site checks the stamp—and never sees your name, birthday, or ID.
            </p>
          </div>
        </div>

        <div className="simple-site-grid">
          {SIMPLE_SITES.map(({ site, shortTitle, wallText }) => {
            const granted = latestGrantedForSite(site);
            const rejected = latestRejectedForSite(site);
            return (
              <div
                key={site.id}
                className={
                  granted ? 'simple-site simple-site--open' : 'simple-site'
                }
              >
                <div className="simple-site-top">
                  <strong className="simple-site-name">{shortTitle}</strong>
                  <span className={granted ? 'pill pill--ok' : 'pill pill--bad'}>
                    {granted ? '✓ In' : 'Blocked'}
                  </span>
                </div>

                {granted ? (
                  <div className="simple-site-result">
                    <div className="result-line">
                      <strong>Verified:</strong> 18+ · <strong>ID seen:</strong> None
                    </div>
                    <div className="btn-row">
                      <button
                        type="button"
                        className="btn btn--secondary btn--sm"
                        disabled={busy || unusedCount === 0}
                        onClick={() => onEnterSite(site)}
                      >
                        Visit Again
                      </button>
                      <button
                        type="button"
                        className="btn btn--danger btn--sm"
                        disabled={busy}
                        onClick={() => onReplaySite(granted)}
                      >
                        Try Reusing
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="simple-site-result">
                    <div className="story-hint">{wallText}</div>
                    <div className="btn-row">
                      <button
                        type="button"
                        className="btn btn--ok"
                        disabled={busy || unusedCount === 0}
                        onClick={() => onEnterSite(site)}
                      >
                        Use 1 Pass
                      </button>
                      {hasPasses && (
                        <button
                          type="button"
                          className="btn btn--danger btn--sm"
                          disabled={busy}
                          onClick={() => onTamperSite(site)}
                        >
                          Try Faking
                        </button>
                      )}
                    </div>
                  </div>
                )}

                {rejected && (
                  <div className="cheat-alert">
                    <strong>Blocked:</strong>{' '}
                    {rejected.detail.toLowerCase().includes('replay')
                      ? 'Pass already used once.'
                      : 'Fake pass rejected.'}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>

      {/* STEP 3 */}
      <section
        className={
          !hasVisitedSite
            ? 'story-card story-card--locked'
            : !auditReport
              ? 'story-card story-card--active'
              : 'story-card story-card--done'
        }
        aria-label="Step 3: Check if anyone can track you"
      >
        <div className="story-step-head">
          <span className={auditReport ? 'step-num step-num--done' : 'step-num'}>
            {auditReport ? '✓' : '3'}
          </span>
          <div>
            <h2 className="story-title">Try to track yourself</h2>
            <p className="story-desc">
              What if your bank and the website secretly merge their databases?
            </p>
          </div>
        </div>

        <div className="btn-row">
          <button
            type="button"
            className="btn btn--xl"
            disabled={busy || !hasVisitedSite}
            onClick={onRunSpyTest}
          >
            3. Merge Both Databases
          </button>
        </div>

        {auditReport && (
          <div className="verdict-card">
            <div className="verdict-banner">
              <span className="verdict-stamp">✓ 0% MATCH — UNTRACEABLE</span>
              <span className="verdict-sub">
                Checked {auditReport.pairs_tested} pairs ({issuerLogs.length} bank stamps ×{' '}
                {grantedLogs.length} visits): 0 links found.
              </span>
            </div>

            <div className="compare-grid">
              <div className="compare-box">
                <div className="compare-label">Your bank knows</div>
                <ul className="compare-list">
                  <li><strong>Who you are:</strong> {subjectName} (18+)</li>
                  <li><strong>Sites you visited:</strong> None</li>
                </ul>
              </div>

              <div className="compare-box">
                <div className="compare-label">The website knows</div>
                <ul className="compare-list">
                  <li><strong>Visitor:</strong> Verified 18+</li>
                  <li><strong>Name, birthday, or ID:</strong> None</li>
                </ul>
              </div>
            </div>

            <div className="btn-row">
              <button type="button" className="btn btn--secondary" onClick={onReset}>
                Start Over
              </button>
              <button type="button" className="btn btn--secondary" onClick={onOpenDevLab}>
                See the Math (Dev View)
              </button>
              <button type="button" className="btn btn--ok" onClick={onOpenDevSdk}>
                Website SDK
              </button>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
