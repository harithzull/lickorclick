import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { LiveStageStepper } from '../components/LiveStageStepper';
import { SafeScreenshot } from '../components/SafeScreenshot';
import { VerdictBadge } from '../components/VerdictBadge';
import { getScanReport, subscribeScanEvents } from '../lib/api';
import { ScanReport, StageEvent } from '../lib/types';

export function ReportPage() {
  const { publicId = '' } = useParams();
  const [report, setReport] = useState<ScanReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [liveStage, setLiveStage] = useState<StageEvent | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let active = true;
    let unsub: (() => void) | null = null;

    setLoading(true);
    setError('');
    setLiveStage(null);

    const load = async () => {
      try {
        const data = await getScanReport(publicId);
        if (!active) return;
        setReport(data);
        setLoading(false);

        if (data.status === 'queued' || data.status === 'running') {
          unsub = subscribeScanEvents(
            publicId,
            (ev) => {
              if (!active) return;
              setLiveStage(ev);
              if (
                ev.stage === 'completed' ||
                ev.status === 'completed' ||
                ev.status === 'partial' ||
                ev.status === 'failed'
              ) {
                void getScanReport(publicId).then((fresh) => {
                  if (active) {
                    setReport(fresh);
                    setLiveStage(null);
                  }
                });
              }
            },
            () => {
              void getScanReport(publicId).then((fresh) => {
                if (active) setReport(fresh);
              });
            },
          );
        }
      } catch (err) {
        if (!active) return;
        setError((err as Error).message || 'Could not load scan report.');
        setLoading(false);
      }
    };

    void load();
    return () => {
      active = false;
      if (unsub) unsub();
    };
  }, [publicId]);

  const handleCopyShareLink = async () => {
    const shareUrl = window.location.href;
    try {
      await navigator.clipboard.writeText(shareUrl);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  };

  if (loading) {
    return (
      <div className="panel" aria-busy="true">
        <h1 className="page-title">Loading scan report...</h1>
        <p className="page-subtitle">Fetching deterministic analysis and sandbox telemetry for {publicId}.</p>
      </div>
    );
  }

  if (error || !report) {
    return (
      <div className="panel">
        <h1 className="page-title">Report unavailable</h1>
        <div className="alert-box" role="alert">
          {error || 'Scan report was not found.'}
        </div>
        <div style={{ marginTop: '1rem' }}>
          <Link to="/" className="btn-primary">
            Return to Link Scanner
          </Link>
        </div>
      </div>
    );
  }

  return (
    <div>
      <section className="panel panel-elevated report-header-card">
        <div className="score-block">
          <div className="score-number-box" aria-label={`Risk score ${report.riskScore} out of 100`}>
            <span className="score-value">{report.riskScore}</span>
            <span className="score-denom">/ 100</span>
          </div>
          <div>
            <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '0.55rem', marginBottom: '0.35rem' }}>
              <VerdictBadge verdict={report.verdict} />
              <span className="mono" style={{ fontSize: '0.82rem', color: 'var(--ink-muted)' }}>
                ID: {report.publicId}
              </span>
              {report.cacheHit && (
                <span className="brand-chip">Cached result</span>
              )}
            </div>
            <h1 className="page-title" style={{ fontSize: 'clamp(1.25rem, 2.5vw, 1.7rem)', marginBottom: '0.2rem' }}>
              {report.finalDomain || report.submittedUrl}
            </h1>
            <p className="mono" style={{ margin: 0, color: 'var(--ink-muted)', fontSize: '0.84rem' }}>
              {report.finalUrl || report.normalizedUrl}
            </p>
          </div>
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.55rem' }}>
          <button type="button" className="btn-secondary" onClick={handleCopyShareLink}>
            {copied ? 'Link copied' : 'Copy report link'}
          </button>
          <Link to="/" className="btn-primary">
            Scan another link
          </Link>
        </div>
      </section>

      {liveStage && <LiveStageStepper event={liveStage} />}

      {report.matchedBrandName && !report.isOfficialDomain && (
        <div className="alert-box" role="alert" style={{ marginBottom: '1.25rem' }}>
          Brand impersonation warning: this link mimics {report.matchedBrandName} on an unofficial domain.
        </div>
      )}

      <div className="report-grid">
        <div className="report-stack">
          <section className="panel">
            <h2 className="section-heading">
              Deterministic Evidence Breakdown ({report.indicators?.length || 0})
            </h2>
            {!report.indicators || report.indicators.length === 0 ? (
              <p className="info-box">No risk indicators were triggered for this target.</p>
            ) : (
              <ul className="indicator-list">
                {report.indicators.map((ind) => (
                  <li key={ind.code} className="indicator-row">
                    <div className="indicator-top">
                      <p className="indicator-title">{ind.title}</p>
                      <span className="indicator-points">
                        {ind.points > 0 ? `+${ind.points}` : ind.points} pts
                      </span>
                    </div>
                    <p className="indicator-detail">{ind.detail}</p>
                    <p className="mono" style={{ margin: '0.35rem 0 0', fontSize: '0.74rem', color: 'var(--ink-muted)' }}>
                      {ind.code} | category: {ind.category} | severity: {ind.severity}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section className="panel">
            <h2 className="section-heading">
              Redirect Chain ({report.redirectHops?.length || 0} hops)
            </h2>
            {!report.redirectHops || report.redirectHops.length === 0 ? (
              <p className="info-box">No HTTP redirect hops were recorded.</p>
            ) : (
              <ol className="hop-list">
                {report.redirectHops.map((hop) => (
                  <li key={hop.hopIndex} className="hop-item">
                    <div className="hop-meta">
                      <span>Hop #{hop.hopIndex + 1}</span>
                      <span>HTTP {hop.statusCode || 'N/A'}</span>
                      {hop.resolvedIp && <span>IP {hop.resolvedIp}</span>}
                      <span>{hop.latencyMs}ms</span>
                      {hop.isShortener && <span>[shortener]</span>}
                      {hop.ssrfBlocked && <span style={{ color: 'var(--accent)', fontWeight: 700 }}>[SSRF BLOCKED]</span>}
                    </div>
                    <div className="mono">{hop.url}</div>
                  </li>
                ))}
              </ol>
            )}
          </section>
        </div>

        <div className="report-stack">
          <SafeScreenshot
            screenshotUrl={report.screenshotUrl}
            domain={report.finalDomain}
            sha256={report.screenshotSha256}
            sandboxStatus={report.sandboxMeta?.status}
            skippedReason={report.sandboxMeta?.skippedReason}
          />

          <section className="panel">
            <h2 className="section-heading">Domain, DNS, TLS &amp; RDAP Metadata</h2>
            <dl className="meta-dl">
              <dt>Registrable Domain</dt>
              <dd className="mono">{report.networkMeta?.registrableDomain || 'Unavailable'}</dd>
              <dt>Resolved IPs</dt>
              <dd className="mono">
                {report.networkMeta?.resolvedIps?.length
                  ? report.networkMeta.resolvedIps.join(', ')
                  : 'Unavailable'}
              </dd>
              <dt>HTTPS / TLS</dt>
              <dd>
                {report.networkMeta?.tlsValid === true
                  ? `Valid (${report.networkMeta.tlsIssuer || 'Trusted CA'})`
                  : report.networkMeta?.tlsError
                    ? `Invalid (${report.networkMeta.tlsError})`
                    : report.networkMeta?.usesHttps
                      ? 'Unverified'
                      : 'Plain HTTP (No TLS)'}
              </dd>
              <dt>TLS Expiry</dt>
              <dd className="mono">{report.networkMeta?.tlsNotAfter || 'N/A'}</dd>
              <dt>RDAP Registrar</dt>
              <dd>{report.networkMeta?.rdapRegistrar || 'Unavailable'}</dd>
              <dt>Domain Age</dt>
              <dd>
                {typeof report.networkMeta?.domainAgeDays === 'number'
                  ? `${report.networkMeta.domainAgeDays} days (registered ${report.networkMeta.rdapCreatedAt?.slice(0, 10)})`
                  : report.networkMeta?.rdapError || 'Unavailable'}
              </dd>
              <dt>Source Channel</dt>
              <dd>{report.source}</dd>
            </dl>
          </section>

          <section className="panel">
            <h2 className="section-heading">Playwright Sandbox Telemetry</h2>
            <dl className="meta-dl">
              <dt>Worker Status</dt>
              <dd>{report.sandboxMeta?.status || 'skipped'}</dd>
              <dt>Page Title</dt>
              <dd>{report.sandboxMeta?.pageTitle || 'N/A'}</dd>
              <dt>Downloads Blocked</dt>
              <dd>
                {report.sandboxMeta?.downloads?.length
                  ? report.sandboxMeta.downloads
                      .map((d) => `${d.suggestedFilename}${d.isExecutable ? ' (EXECUTABLE)' : ''}`)
                      .join(', ')
                  : 'None'}
              </dd>
              <dt>Credential Forms</dt>
              <dd>
                {report.sandboxMeta?.forms?.length
                  ? report.sandboxMeta.forms
                      .map((f) =>
                        [
                          f.hasMyKadField && 'MyKad',
                          f.hasOtpOrTacField && 'OTP/TAC',
                          f.hasPinField && 'PIN',
                          f.hasCardField && 'Card/CVV',
                          f.hasPasswordField && 'Password',
                          f.crossOrigin && 'Cross-Origin POST',
                        ]
                          .filter(Boolean)
                          .join(', '),
                      )
                      .join(' | ')
                  : 'None detected'}
              </dd>
              {report.sandboxMeta?.skippedReason && (
                <>
                  <dt>Note</dt>
                  <dd>{report.sandboxMeta.skippedReason}</dd>
                </>
              )}
            </dl>
          </section>
        </div>
      </div>
    </div>
  );
}
