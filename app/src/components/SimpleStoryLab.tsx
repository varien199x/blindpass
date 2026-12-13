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
    shortTitle: 'Social media',
    wallText: 'Asks for an 18+ ID check (KOSA / EU rules)',
  },
  {
    site: DEMO_SITES[1],
    shortTitle: 'AI model hub',
    wallText: 'Asks for a verified account (TRACE-style gate)',
  },
  {
    site: DEMO_SITES[2],
    shortTitle: '18+ media site',
    wallText: 'Asks for a driver’s license upload (state ID law)',
  },
];

function CheckIcon({ label }: { label: string }) {
  return (
    <svg className="ico" viewBox="0 0 14 14" role="img" aria-label={label}>
      <path d="M3 7.5l2.8 2.8L11 4.5" />
    </svg>
  );
}

function ArrowIcon() {
  return (
    <svg className="ico" viewBox="0 0 14 14" aria-hidden="true">
      <path d="M2 7h10M8.5 3.5L12 7l-3.5 3.5" />
    </svg>
  );
}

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
  const hasAudit = Boolean(auditReport);
  const subjectName = subjectLabel.split('·')[0]?.trim() || 'Alex Rivera';

  const latestGrantedForSite = (site: DemoSite) =>
    grantedLogs.find((v) => v.site === site.hostname) ?? null;

  const latestRejectedForSite = (site: DemoSite) =>
    verifierLogs.find((v) => v.site === site.hostname && !v.verified) ?? null;

  const st1Cls = hasPasses ? 'station station--done' : 'station station--active';
  const st2Cls = !hasPasses
    ? 'station station--locked'
    : hasVisitedSite
      ? 'station station--done'
      : 'station station--active';
  const st3Cls = !hasVisitedSite
    ? 'station station--locked'
    : hasAudit
      ? 'station station--done'
      : 'station station--active';

  const pocketSlots = hasPasses
    ? wallet.slice(0, 8)
    : Array.from({ length: 8 }, () => null);

  return (
    <>
      <ol className="rail">
        {/* STEP 1 */}
        <li className={st1Cls}>
          <div className="station-mark">
            <span className="step-num">
              {hasPasses ? <CheckIcon label="Step 1 done" /> : <span>1</span>}
            </span>
          </div>
          <section className="story-card" aria-label="Step 1: Get 8 anonymous passes">
            <div className="story-step-head">
              <h2 className="story-title">Get 8 anonymous 18+ passes</h2>
              <p className="story-desc">
                Your bank, phone wallet, or DMV already checked your ID. Like an ATM handing out
                $20 bills, they stamp 8 untraceable passes into your browser.
              </p>
            </div>
            <div className="story-row">
              <dl className="facts facts--boxed">
                <dt>Who vouches for you</dt>
                <dd>Your bank or DMV login (simulated here)</dd>
                <dt>What they know</dt>
                <dd>{subjectName}, already verified as 18+</dd>
                <dt>What websites get</dt>
                <dd className="fact-ok">Nothing. Your ID stays locked here.</dd>
              </dl>
              <div className="story-action">
                <button
                  type="button"
                  className={hasPasses ? 'btn btn--secondary btn--xl' : 'btn btn--xl'}
                  disabled={busy}
                  onClick={onWithdrawPasses}
                >
                  {hasPasses ? 'Withdraw 8 more passes' : 'Get 8 anonymous 18+ passes'}
                </button>
                <p className="story-hint">
                  {hasPasses && metrics.lastSignMs !== null
                    ? `Signed in ${metrics.lastSignMs} ms. No personal data inside.`
                    : 'Runs right in your browser. No account required.'}
                </p>
              </div>
            </div>
          </section>
        </li>

        {/* POCKET */}
        <li className="station station--pocket">
          <div className="station-mark" aria-hidden="true" />
          <section className="pocket" aria-label="Your pocket">
            <p className="pocket-read">
              <span className="pocket-count">{unusedCount}</span>
              <span className="pocket-unit">
                {unusedCount === 1 ? 'pass ready in your pocket' : 'passes ready in your pocket'}
              </span>
            </p>
            <ul className="ticket-grid">
              {pocketSlots.map((tok, i) =>
                tok ? (
                  <li
                    key={tok.id}
                    className={tok.spentAtSite ? 'ticket ticket--spent' : 'ticket'}
                  >
                    <span className="ticket-badge">18+ pass</span>
                    <span className="ticket-num">#{String(i + 1).padStart(2, '0')}</span>
                    <span className="ticket-status">
                      {tok.spentAtSite ? 'Used' : 'Ready'}
                    </span>
                  </li>
                ) : (
                  <li key={`empty-${i}`} className="ticket ticket--empty" aria-hidden="true" />
                ),
              )}
            </ul>
            <p className="pocket-note">
              Each pass is a one-time ticket with no name, no birthday, and no ID inside.
            </p>
          </section>
        </li>

        {/* STEP 2 */}
        <li className={st2Cls}>
          <div className="station-mark">
            <span className="step-num">
              {hasVisitedSite ? <CheckIcon label="Step 2 done" /> : <span>2</span>}
            </span>
          </div>
          <section className="story-card" aria-label="Step 2: Walk into any age-gated website">
            <div className="story-step-head">
              <h2 className="story-title">Walk into any age-gated website</h2>
              <p className="story-desc">
                Pick a locked site. Your browser hands over 1 pass. The site checks the stamp and
                learns nothing about who you are.
              </p>
            </div>
            <div className="simple-site-grid">
              {SIMPLE_SITES.map(({ site, shortTitle, wallText }) => {
                const granted = latestGrantedForSite(site);
                const rejected = latestRejectedForSite(site);
                return (
                  <article
                    key={site.id}
                    className={granted ? 'simple-site simple-site--open' : 'simple-site'}
                  >
                    <div className="simple-site-top">
                      <h3 className="simple-site-name">{shortTitle}</h3>
                      <span className={granted ? 'pill pill--ok' : 'pill pill--bad'}>
                        {granted ? "You're in" : 'ID wall'}
                      </span>
                    </div>

                    {granted ? (
                      <>
                        <dl className="facts">
                          <dt>Site verified</dt>
                          <dd className="fact-ok">18+ yes</dd>
                          <dt>Name or ID seen</dt>
                          <dd>None, 0 bytes</dd>
                        </dl>
                        <div className="btn-row">
                          <button
                            type="button"
                            className="btn btn--secondary btn--sm"
                            disabled={busy || unusedCount === 0}
                            onClick={() => onEnterSite(site)}
                          >
                            Visit again (new pass)
                          </button>
                          <button
                            type="button"
                            className="btn btn--danger btn--sm"
                            disabled={busy}
                            onClick={() => onReplaySite(granted)}
                          >
                            Try reusing pass
                          </button>
                        </div>
                      </>
                    ) : (
                      <>
                        <p className="simple-site-req">{wallText}</p>
                        <div className="btn-row">
                          <button
                            type="button"
                            className="btn btn--ok btn--sm"
                            disabled={busy || unusedCount === 0}
                            onClick={() => onEnterSite(site)}
                          >
                            Use 1 pass
                          </button>
                          <button
                            type="button"
                            className="btn btn--danger btn--sm"
                            disabled={busy || !hasPasses}
                            onClick={() => onTamperSite(site)}
                          >
                            Try faking it
                          </button>
                        </div>
                      </>
                    )}

                    {rejected && (
                      <p className="cheat-alert" role="status">
                        {rejected.detail.toLowerCase().includes('replay') ? (
                          <>
                            <strong>Blocked.</strong> This pass was already used once and cannot be
                            copied.
                          </>
                        ) : (
                          <>
                            <strong>Rejected.</strong> One flipped bit inside the signature and the
                            forgery fails.
                          </>
                        )}
                      </p>
                    )}
                  </article>
                );
              })}
            </div>
          </section>
        </li>

        {/* STEP 3 */}
        <li className={st3Cls}>
          <div className="station-mark">
            <span className="step-num">
              {hasAudit ? <CheckIcon label="Step 3 done" /> : <span>3</span>}
            </span>
          </div>
          <section className="story-card" aria-label="Step 3: Try to track yourself">
            <div className="story-step-head">
              <h2 className="story-title">
                What if your bank and the website secretly team up?
              </h2>
              <p className="story-desc">
                Merge both databases side by side and try to connect your real name to the site you
                just visited.
              </p>
            </div>
            <div className="story-action">
              <button
                type="button"
                className={hasAudit ? 'btn btn--secondary btn--xl' : 'btn btn--xl'}
                disabled={busy || !hasVisitedSite}
                onClick={onRunSpyTest}
              >
                Merge both databases and try to track me
              </button>
            </div>

            {auditReport && (
              <div className="verdict-card">
                <div className="verdict-banner" role="status">
                  <p className="verdict-stamp">
                    <span className="verdict-word">Untraceable</span>
                    <span className="verdict-val">0% match</span>
                  </p>
                  <p className="verdict-sub">
                    Tested all {auditReport.pairs_tested} database pairs ({issuerLogs.length} bank
                    stamps × {grantedLogs.length}{' '}
                    {grantedLogs.length === 1 ? 'visit' : 'visits'}).{' '}
                    <strong>0 cryptographic links.</strong>
                  </p>
                </div>

                <div className="ledgers">
                  <section className="ledger">
                    <h3 className="ledger-title">What your bank or DMV knows</h3>
                    <dl className="facts">
                      <dt>Who you are</dt>
                      <dd>{subjectName} (18+)</dd>
                      <dt>Websites you visited</dt>
                      <dd className="fact-ok">Zero. Completely blind.</dd>
                      <dt>Could sell your history</dt>
                      <dd className="fact-ok">Impossible</dd>
                    </dl>
                  </section>

                  <div className="gap-link" role="img" aria-label="No link between the two databases">
                    <span className="stub stub--l" />
                    <span className="gap-count">0 links</span>
                    <span className="stub stub--r" />
                  </div>

                  <section className="ledger">
                    <h3 className="ledger-title">What the websites know</h3>
                    <dl className="facts">
                      <dt>Who visited</dt>
                      <dd>&ldquo;A verified adult&rdquo;. No name, birthday, or ID.</dd>
                      <dt>Can two sites link you</dt>
                      <dd className="fact-ok">No. Each pass has its own random number.</dd>
                      <dt>If the site gets hacked</dt>
                      <dd className="fact-ok">Zero IDs to leak</dd>
                    </dl>
                  </section>
                </div>

                <p className="quantum-note">
                  <span className="quantum-text">
                    <strong>Still private after quantum computers.</strong> Even if someone saves
                    both databases today and breaks RSA-2048 in 2040, the math still cannot connect
                    your name to the site you visited.
                  </span>
                </p>

                <div className="btn-row">
                  <button type="button" className="btn btn--secondary" onClick={onReset}>
                    Start over
                  </button>
                  <button type="button" className="btn btn--secondary" onClick={onOpenDevLab}>
                    See the math (Dev View)
                    <ArrowIcon />
                  </button>
                  <button type="button" className="btn btn--ok" onClick={onOpenDevSdk}>
                    Run a website? Add the 1-file SDK
                    <ArrowIcon />
                  </button>
                </div>
              </div>
            )}
          </section>
        </li>
      </ol>

      <p className="honest-bar">
        <strong>Real-world note.</strong> BLINDPASS isn&#39;t a browser hack to bypass sites.
        It&#39;s an open IETF standard (<code>RFC 9474 / 9578</code>) that websites adopt so they
        never have to ask for your driver&#39;s license again.
      </p>
    </>
  );
}
