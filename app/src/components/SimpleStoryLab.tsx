import { useState } from 'react';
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
  onOpenTechLab: () => void;
  onOpenSdk: () => void;
}

const SIMPLE_SITES: Array<{
  site: DemoSite;
  shortTitle: string;
  wallText: string;
}> = [
  {
    site: DEMO_SITES[0],
    shortTitle: 'Social Media',
    wallText: 'Requires 18+ ID check (KOSA / EU rules)',
  },
  {
    site: DEMO_SITES[1],
    shortTitle: 'AI Model Hub',
    wallText: 'Requires verified account (TRACE-style gate)',
  },
  {
    site: DEMO_SITES[2],
    shortTitle: '18+ Media Site',
    wallText: 'Requires Driver’s License upload (State ID law)',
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
  onOpenTechLab,
  onOpenSdk,
}: SimpleStoryLabProps) {
  const [cheatFeedback, setCheatFeedback] = useState<string | null>(null);

  const hasPasses = wallet.length > 0;
  const unusedCount = wallet.filter((t) => !t.spentAtSite).length;
  const grantedLogs = verifierLogs.filter((v) => v.verified);
  const hasVisitedSite = grantedLogs.length > 0;

  const subjectName = subjectLabel.split('·')[0]?.trim() || 'Alex Rivera';

  const latestGrantedForSite = (site: DemoSite) =>
    grantedLogs.find((v) => v.site === site.hostname) ?? null;

  const latestRejectedForSite = (site: DemoSite) =>
    verifierLogs.find((v) => v.site === site.hostname && !v.verified) ?? null;

  function handleReplay(entry: VerifierLogEntry) {
    setCheatFeedback('Tried reusing a spent pass — blocked automatically.');
    onReplaySite(entry);
  }

  function handleTamper(site: DemoSite) {
    setCheatFeedback('Flipped 1 bit inside the pass signature — forgery rejected.');
    onTamperSite(site);
  }

  return (
    <div className="story-stack">
      {/* STEP 1 */}
      <section
        className={
          !hasPasses ? 'story-card story-card--active' : 'story-card story-card--done'
        }
        aria-label="Step 1: Withdraw anonymous 18+ passes"
      >
        <div className="story-step-head">
          <span className={hasPasses ? 'step-num step-num--done' : 'step-num'}>
            {hasPasses ? '✓' : '1'}
          </span>
          <div>
            <h2 className="story-title">
              Verify once with someone who already knows your age
            </h2>
            <p className="story-desc">
              Your bank, phone wallet, or DMV already checked your ID years ago. Like
              withdrawing $20 bills from an ATM, they stamp <strong>8 untraceable 18+ passes</strong>{' '}
              into your browser.
            </p>
          </div>
        </div>

        <div className="story-row">
          <div className="id-card">
            <div className="id-card-top">
              <span className="id-tag">SIMULATED BANK / DMV LOGIN</span>
              <span className="pill pill--ok">ID stays locked here</span>
            </div>
            <div className="id-name">{subjectName}</div>
            <div className="id-meta">Already verified on their server · Never sent to any website</div>
          </div>

          <div className="story-action">
            <button
              type="button"
              className="btn btn--xl"
              disabled={busy}
              onClick={onWithdrawPasses}
            >
              {hasPasses
                ? `Withdraw 8 More Passes (${unusedCount} left)`
                : '1. Get 8 Anonymous 18+ Passes'}
            </button>
            <span className="story-hint">
              {hasPasses && metrics.lastSignMs !== null
                ? `Real RSA-2048 blind signatures minted in ${metrics.lastSignMs} ms · Secret mask wiped.`
                : 'Takes 20 ms right in your browser. Zero accounts, zero servers required.'}
            </span>
          </div>
        </div>

        {hasPasses && (
          <div className="ticket-tray" aria-label="Your anonymous passes">
            <div className="ticket-tray-head">
              <strong>Your Pocket ({unusedCount} ready to spend)</strong>
              <span className="story-hint">
                Each pass is a fresh one-time ticket — zero name, zero birthday, zero ID inside.
              </span>
            </div>
            <div className="ticket-grid">
              {wallet.slice(0, 8).map((tok, i) => (
                <div
                  key={tok.id}
                  className={tok.spentAtSite ? 'ticket ticket--spent' : 'ticket ticket--ready'}
                >
                  <span className="ticket-badge">18+ PASS</span>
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
        aria-label="Step 2: Enter any blocked website without showing ID"
      >
        <div className="story-step-head">
          <span className={hasVisitedSite ? 'step-num step-num--done' : 'step-num'}>
            {hasVisitedSite ? '✓' : '2'}
          </span>
          <div>
            <h2 className="story-title">Walk into any age-gated website</h2>
            <p className="story-desc">
              Click any locked site below. Your browser hands over <strong>1 anonymous pass</strong>.
              The site verifies it mathematically—and learns <strong>nothing about who you are</strong>.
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
                    {granted ? '✓ YOU’RE IN' : 'ID WALL'}
                  </span>
                </div>

                {granted ? (
                  <div className="simple-site-result">
                    <div className="result-line">
                      <strong>Site verified:</strong> 18+ = YES
                    </div>
                    <div className="result-line">
                      <strong>Your name / ID seen:</strong> NONE (0 bytes)
                    </div>
                    <div className="btn-row">
                      <button
                        type="button"
                        className="btn btn--secondary btn--sm"
                        disabled={busy || unusedCount === 0}
                        onClick={() => onEnterSite(site)}
                      >
                        Visit Again (New Pass)
                      </button>
                      <button
                        type="button"
                        className="btn btn--danger btn--sm"
                        disabled={busy}
                        onClick={() => handleReplay(granted)}
                      >
                        Try Reusing Pass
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
                        Use 1 Anonymous Pass
                      </button>
                      {hasPasses && (
                        <button
                          type="button"
                          className="btn btn--danger btn--sm"
                          disabled={busy}
                          onClick={() => handleTamper(site)}
                        >
                          Try Faking It
                        </button>
                      )}
                    </div>
                  </div>
                )}

                {rejected && (
                  <div className="cheat-alert">
                    <strong>✕ BLOCKED:</strong>{' '}
                    {rejected.detail.toLowerCase().includes('replay')
                      ? 'Pass already used once — you cannot copy-paste passes.'
                      : 'Tampered pass rejected — you cannot fake a 2048-bit signature.'}
                  </div>
                )}
              </div>
            );
          })}
        </div>

        {cheatFeedback && (
          <div className="story-hint">{cheatFeedback}</div>
        )}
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
        aria-label="Step 3: Collusion spy test"
      >
        <div className="story-step-head">
          <span className={auditReport ? 'step-num step-num--done' : 'step-num'}>
            {auditReport ? '✓' : '3'}
          </span>
          <div>
            <h2 className="story-title">
              The Spy Test: What if your bank and the website secretly team up?
            </h2>
            <p className="story-desc">
              Put both databases side-by-side and try to connect your real name to the site you
              just visited.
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
            3. Merge Both Databases &amp; Try to Track Me
          </button>
        </div>

        {auditReport && (
          <div className="verdict-card">
            <div className="verdict-banner">
              <span className="verdict-stamp">✓ UNTRACEABLE · 0% MATCH</span>
              <span className="verdict-sub">
                Tested all {auditReport.pairs_tested} database pairs ({issuerLogs.length} bank
                stamps × {grantedLogs.length} site visits): <strong>0 cryptographic links</strong>.
              </span>
            </div>

            <div className="compare-grid">
              <div className="compare-box">
                <div className="compare-label">What Your Bank / DMV Knows</div>
                <ul className="compare-list">
                  <li><strong>Who you are:</strong> {subjectName} (18+)</li>
                  <li><strong>Websites you visited:</strong> ZERO — completely blind</li>
                  <li><strong>Could sell your browsing history?</strong> Impossible</li>
                </ul>
              </div>

              <div className="compare-box">
                <div className="compare-label">What the Websites Know</div>
                <ul className="compare-list">
                  <li><strong>Who visited:</strong> &ldquo;A verified adult&rdquo; (zero name, DOB, or ID)</li>
                  <li><strong>Can two sites link your visits?</strong> No — each pass has a random number</li>
                  <li><strong>If the site gets hacked:</strong> Zero IDs to leak</li>
                </ul>
              </div>
            </div>

            <div className="quantum-note">
              <strong>Quantum-proof privacy forever:</strong> Even if someone saves both databases
              today and cracks RSA-2048 with a quantum computer in 2040, the math <em>still</em>{' '}
              cannot connect your name to the site you visited.
            </div>

            <div className="btn-row">
              <button type="button" className="btn btn--secondary" onClick={onReset}>
                Start Over
              </button>
              <button type="button" className="btn btn--secondary" onClick={onOpenTechLab}>
                Inspect Raw Crypto &amp; Hex Wire →
              </button>
              <button type="button" className="btn btn--ok" onClick={onOpenSdk}>
                Run a Website? Drop In Our 1-File SDK →
              </button>
            </div>
          </div>
        )}
      </section>

      <div className="honest-bar">
        <strong>Real-world note:</strong> BLINDPASS isn’t a browser hack to bypass sites—it’s an
        open-source IETF standard (<code>RFC 9474 / 9578</code>) that websites adopt so they never
        have to ask for your driver’s license again.
      </div>
    </div>
  );
}
