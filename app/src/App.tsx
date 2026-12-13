import { useCallback, useEffect, useRef, useState } from 'react';
import {
  ATTRIBUTE_PRESETS,
  BlindPassEngine,
  type AttributePreset,
  type CollusionAuditReport,
  type DemoSite,
  type IssuerLogEntry,
  type IssuerPublicInfo,
  type TimingMetrics,
  type VerifierLogEntry,
  type WalletToken,
} from './engine/blindpass';
import { SimpleStoryLab } from './components/SimpleStoryLab';
import { ThreePaneLab } from './components/ThreePaneLab';
import { CollusionDrawer } from './components/CollusionDrawer';
import { SdkPanel } from './components/SdkPanel';
import { ThreatModelView } from './components/ThreatModelView';

type DevTabId = 'lab' | 'sdk' | 'threat';

export function App() {
  const engineRef = useRef<BlindPassEngine | null>(null);
  const [devView, setDevView] = useState(false);
  const [devTab, setDevTab] = useState<DevTabId>('lab');
  const [preset, setPreset] = useState<AttributePreset>(ATTRIBUTE_PRESETS[0]);
  const [subjectLabel, setSubjectLabel] = useState(ATTRIBUTE_PRESETS[0].defaultSubject);
  const [batchSize, setBatchSize] = useState<number>(8);
  const [transportMode, setTransportMode] = useState<'wasm' | 'http'>('wasm');
  const [liveHttpAvailable, setLiveHttpAvailable] = useState(false);

  const [publicInfo, setPublicInfo] = useState<IssuerPublicInfo | null>(null);
  const [metrics, setMetrics] = useState<TimingMetrics>({
    keygenMs: 0,
    lastBlindMs: null,
    lastSignMs: null,
    lastUnblindMs: null,
    lastVerifyMs: null,
  });
  const [issuerLogs, setIssuerLogs] = useState<IssuerLogEntry[]>([]);
  const [wallet, setWallet] = useState<WalletToken[]>([]);
  const [verifierLogs, setVerifierLogs] = useState<VerifierLogEntry[]>([]);
  const [auditReport, setAuditReport] = useState<CollusionAuditReport | null>(null);
  const [busy, setBusy] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const wipeAllMemoryState = useCallback(() => {
    setIssuerLogs([]);
    setWallet([]);
    setVerifierLogs([]);
    setAuditReport(null);
  }, []);

  const bootPreset = useCallback(
    async (nextPreset: AttributePreset, mode: 'wasm' | 'http') => {
      setBusy(true);
      setErrorMsg(null);
      try {
        if (!engineRef.current) {
          engineRef.current = new BlindPassEngine();
        }
        const eng = engineRef.current;
        const hasHttp = await eng.probeLiveServer();
        setLiveHttpAvailable(hasHttp);
        const effectiveMode = mode === 'http' && hasHttp ? 'http' : 'wasm';
        setTransportMode(effectiveMode);

        const info = await eng.initPreset(nextPreset, effectiveMode);
        setPublicInfo(info);
        setMetrics({ ...eng.metrics });
        setPreset(nextPreset);
        setSubjectLabel(nextPreset.defaultSubject);
        wipeAllMemoryState();
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : String(err));
      } finally {
        setBusy(false);
      }
    },
    [wipeAllMemoryState],
  );

  useEffect(() => {
    void bootPreset(ATTRIBUTE_PRESETS[0], 'wasm');
    const handlePageHide = () => {
      wipeAllMemoryState();
      engineRef.current?.freeHandles();
    };
    const handlePageShow = (ev: PageTransitionEvent) => {
      if (ev.persisted) {
        void bootPreset(ATTRIBUTE_PRESETS[0], 'wasm');
      }
    };
    window.addEventListener('pagehide', handlePageHide);
    window.addEventListener('pageshow', handlePageShow);
    return () => {
      window.removeEventListener('pagehide', handlePageHide);
      window.removeEventListener('pageshow', handlePageShow);
      engineRef.current?.freeHandles();
    };
  }, [bootPreset, wipeAllMemoryState]);

  async function handleMintBatch(withCrowd = false) {
    if (!engineRef.current) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const cleanSubject = subjectLabel.trim() || preset.defaultSubject;
      const { tokens, issuerRows } = await engineRef.current.mintBatch(
        cleanSubject,
        withCrowd ? 8 : batchSize,
        false,
      );
      let combinedRows = issuerRows;
      if (withCrowd && !issuerLogs.some((r) => r.isCrowd)) {
        const crowdRows = await engineRef.current.simulateCrowdIssuances();
        combinedRows = [...issuerRows, ...crowdRows];
      }
      setIssuerLogs((prev) => [...combinedRows, ...prev]);
      setWallet((prev) => [...prev, ...tokens]);
      setMetrics({ ...engineRef.current.metrics });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleAddCrowd() {
    if (!engineRef.current) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const rows = await engineRef.current.simulateCrowdIssuances();
      setIssuerLogs((prev) => [...rows, ...prev]);
      setMetrics({ ...engineRef.current.metrics });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRedeemAtSite(site: DemoSite) {
    if (!engineRef.current) return;
    const nextToken = wallet.find((t) => !t.spentAtSite);
    if (!nextToken) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const log = await engineRef.current.redeemAtSite(site, nextToken.tokenB64url);
      setVerifierLogs((prev) => [log, ...prev]);
      if (log.verified) {
        setWallet((prev) =>
          prev.map((t) => (t.id === nextToken.id ? { ...t, spentAtSite: site.name } : t)),
        );
      }
      setMetrics({ ...engineRef.current.metrics });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleReplayLast(entry: VerifierLogEntry) {
    if (!engineRef.current) return;
    setBusy(true);
    try {
      const siteObj: DemoSite = {
        id:
          entry.site === 'feed.social-example.org'
            ? 'social-feed'
            : entry.site === 'weights.open-ai.example'
              ? 'model-hub'
              : 'civic-forum',
        name: entry.siteName,
        hostname: entry.site,
        scenario: '',
        gateTag: '',
      };
      const log = await engineRef.current.redeemAtSite(siteObj, entry.tokenB64url);
      setVerifierLogs((prev) => [log, ...prev]);
      setMetrics({ ...engineRef.current.metrics });
    } finally {
      setBusy(false);
    }
  }

  async function handleTamperTest(site: DemoSite) {
    if (!engineRef.current || wallet.length === 0) return;
    setBusy(true);
    try {
      const source = wallet.find((t) => !t.spentAtSite) ?? wallet[0];
      const corrupted = engineRef.current.tamperBit(source.tokenB64url);
      const log = await engineRef.current.redeemAtSite(
        site,
        corrupted,
        '401 Tampered Signature Rejected',
      );
      setVerifierLogs((prev) => [log, ...prev]);
      setMetrics({ ...engineRef.current.metrics });
    } finally {
      setBusy(false);
    }
  }

  function handleRunAudit() {
    if (!engineRef.current) return;
    const report = engineRef.current.runCollusionAudit(issuerLogs, verifierLogs);
    setAuditReport(report);
  }

  function openDevTab(target: DevTabId) {
    setDevTab(target);
    setDevView(true);
  }

  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand">
          <svg className="mark" viewBox="0 0 28 28" aria-hidden="true">
            <rect x="2" y="5" width="24" height="18" />
            <rect className="mark-in" x="7" y="10" width="14" height="8" />
          </svg>
          <span className="brand-name">BLINDPASS</span>
        </div>

        <div className="mode-group">
          {devView && (
            <nav className="nav-tabs" aria-label="Developer views">
              <button
                type="button"
                className={devTab === 'lab' ? 'nav-tab nav-tab--active' : 'nav-tab'}
                onClick={() => setDevTab('lab')}
              >
                Wire &amp; Math
              </button>
              <button
                type="button"
                className={devTab === 'sdk' ? 'nav-tab nav-tab--active' : 'nav-tab'}
                onClick={() => setDevTab('sdk')}
              >
                Site SDK
              </button>
              <button
                type="button"
                className={devTab === 'threat' ? 'nav-tab nav-tab--active' : 'nav-tab'}
                onClick={() => setDevTab('threat')}
              >
                Threat Model
              </button>
            </nav>
          )}

          <button
            type="button"
            className={devView ? 'btn btn--accent btn--sm' : 'btn btn--secondary btn--sm'}
            aria-pressed={devView}
            onClick={() => setDevView((prev) => !prev)}
          >
            {devView ? 'Exit Dev View' : 'Dev View'}
          </button>
        </div>
      </header>
      <hr className="rule" />

      {!devView ? (
        <section className="simple-hero">
          <h1 className="simple-hero-title">
            Prove you&#39;re 18+ without showing your ID.
          </h1>
          <p className="simple-hero-sub">
            Your bank or DMV stamps 8 anonymous passes. Websites check a pass without seeing who
            you are—and your bank never sees which websites you visit.
          </p>
        </section>
      ) : (
        <section className="hero">
          <div>
            <h1 className="hero-title">Dev View — RFC 9474 / 9577 / 9578</h1>
            <p className="hero-sub">
              Inspect blind RSA-2048 requests, unblinded 354-byte tokens, replay &amp; tamper
              rejection, database collusion math, and the 0-dependency WebCrypto verifier SDK.
            </p>
          </div>

          <div className="hero-controls">
            <div className="preset-row" role="group" aria-label="Attribute claim presets">
              {ATTRIBUTE_PRESETS.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  disabled={busy || transportMode === 'http'}
                  className={preset.id === p.id ? 'chip chip--active' : 'chip'}
                  onClick={() => void bootPreset(p, transportMode)}
                >
                  {p.label}
                </button>
              ))}
            </div>

            <div className="control-strip">
              <div className="batch-toggle" role="group" aria-label="Minting batch size">
                <button
                  type="button"
                  className={batchSize === 8 ? 'batch-btn batch-btn--active' : 'batch-btn'}
                  onClick={() => setBatchSize(8)}
                >
                  Batch ×8 (Safe)
                </button>
                <button
                  type="button"
                  className={batchSize === 1 ? 'batch-btn batch-btn--active' : 'batch-btn'}
                  onClick={() => setBatchSize(1)}
                >
                  Single ×1 (Timing Risk)
                </button>
              </div>

              {liveHttpAvailable && (
                <div className="batch-toggle" role="group" aria-label="Execution transport">
                  <button
                    type="button"
                    className={transportMode === 'wasm' ? 'batch-btn batch-btn--active' : 'batch-btn'}
                    disabled={busy}
                    onClick={() => void bootPreset(preset, 'wasm')}
                  >
                    Local WASM
                  </button>
                  <button
                    type="button"
                    className={transportMode === 'http' ? 'batch-btn batch-btn--active' : 'batch-btn'}
                    disabled={busy}
                    onClick={() => void bootPreset(preset, 'http')}
                  >
                    Live HTTP
                  </button>
                </div>
              )}
            </div>
          </div>
        </section>
      )}

      {errorMsg && (
        <div className="record-card record-card--bad" role="alert">
          <strong>Error:</strong> {errorMsg}
        </div>
      )}

      {devView && publicInfo && (
        <div className="meta-bar">
          <span className="meta-item">
            Suite: <strong>RSABSSA-SHA384-PSS (2048-bit)</strong>
          </span>
          <span className="meta-item">
            Token: <strong>354 B (0x0002)</strong>
          </span>
          <span className="meta-item">
            Key ID: <strong>{publicInfo.token_key_id_hex.slice(0, 16)}…</strong>
          </span>
          <span className="meta-item">
            Keygen: <strong>{metrics.keygenMs} ms</strong>
          </span>
          <span className="meta-item">
            Storage: <strong>RAM-only</strong>
          </span>
        </div>
      )}

      {!publicInfo ? (
        <div className="empty-note">Loading…</div>
      ) : !devView ? (
        <SimpleStoryLab
          subjectLabel={subjectLabel}
          busy={busy}
          metrics={metrics}
          issuerLogs={issuerLogs}
          wallet={wallet}
          verifierLogs={verifierLogs}
          auditReport={auditReport}
          onWithdrawPasses={() => void handleMintBatch(true)}
          onEnterSite={(site) => void handleRedeemAtSite(site)}
          onReplaySite={(entry) => void handleReplayLast(entry)}
          onTamperSite={(site) => void handleTamperTest(site)}
          onRunSpyTest={handleRunAudit}
          onReset={() => void bootPreset(ATTRIBUTE_PRESETS[0], transportMode)}
          onOpenDevLab={() => openDevTab('lab')}
          onOpenDevSdk={() => openDevTab('sdk')}
        />
      ) : devTab === 'lab' ? (
        <>
          <ThreePaneLab
            publicInfo={publicInfo}
            subjectLabel={subjectLabel}
            onSubjectChange={setSubjectLabel}
            batchSize={batchSize}
            busy={busy}
            metrics={metrics}
            issuerLogs={issuerLogs}
            wallet={wallet}
            verifierLogs={verifierLogs}
            onMintBatch={() => void handleMintBatch(false)}
            onAddCrowd={() => void handleAddCrowd()}
            onRedeemAtSite={(site) => void handleRedeemAtSite(site)}
            onReplayLast={(entry) => void handleReplayLast(entry)}
            onTamperTest={(site) => void handleTamperTest(site)}
          />
          <CollusionDrawer
            issuerLogs={issuerLogs}
            verifierLogs={verifierLogs}
            report={auditReport}
            onRunAudit={handleRunAudit}
          />
        </>
      ) : devTab === 'sdk' ? (
        <SdkPanel
          publicInfo={publicInfo}
          wallet={wallet}
          onVerifyHeader={(hdr) =>
            engineRef.current
              ? engineRef.current.verifyExternalHeaderWithWebCrypto(hdr)
              : Promise.resolve({ ok: false, detail: 'Engine not initialized' })
          }
        />
      ) : (
        <ThreatModelView />
      )}

      <footer className="footer">
        <span>BLINDPASS · MIT</span>
        <span>No accounts · No ID uploads · No database</span>
      </footer>
    </div>
  );
}
