import { FormEvent, useEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { LiveStageStepper } from '../components/LiveStageStepper';
import { createScan, getBrands, subscribeScanEvents } from '../lib/api';
import { BrandWatchlistItem, StageEvent } from '../lib/types';

const SAMPLE_INPUTS = [
  {
    label: 'Malay Maybank2u Scam SMS',
    value:
      'AMARAN: Akaun Maybank2u anda telah digantung. Sila sahkan nombor TAC segera dalam 24 jam di https://mayb4nk2u-verify.xyz/login?phone=0123456789',
  },
  {
    label: 'PosLaju Parcel Fee Lure',
    value:
      'Bungkusan PosLaju anda tertahan kerana alamat tidak lengkap. Bayar RM3.50 di https://poslaju-parcel-fee.top/track/MY9921',
  },
  {
    label: 'SSRF Metadata Guard Test',
    value: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
  },
  {
    label: 'Official Maybank2u Check',
    value: 'https://www.maybank2u.com.my/',
  },
];

export function ScannerPage() {
  const navigate = useNavigate();
  const [input, setInput] = useState('');
  const [forceRescan, setForceRescan] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [activePublicId, setActivePublicId] = useState('');
  const [stageEvent, setStageEvent] = useState<StageEvent | null>(null);

  const [brands, setBrands] = useState<BrandWatchlistItem[]>([]);
  const [brandsLoading, setBrandsLoading] = useState(true);
  const [brandsError, setBrandsError] = useState('');

  const unsubRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    let mounted = true;
    getBrands()
      .then((res) => {
        if (mounted) {
          setBrands(res.brands || []);
          setBrandsError('');
        }
      })
      .catch((err) => {
        if (mounted) {
          setBrandsError((err as Error).message || 'Could not load brand watchlist.');
        }
      })
      .finally(() => {
        if (mounted) setBrandsLoading(false);
      });

    return () => {
      mounted = false;
      if (unsubRef.current) unsubRef.current();
    };
  }, []);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const trimmed = input.trim();
    if (!trimmed) {
      setError('Paste a URL or a full Malay/English message containing a link.');
      return;
    }

    if (unsubRef.current) {
      unsubRef.current();
      unsubRef.current = null;
    }

    setError('');
    setSubmitting(true);
    setStageEvent(null);
    setActivePublicId('');

    try {
      const resp = await createScan(trimmed, forceRescan);
      setActivePublicId(resp.publicId);

      if (resp.cacheHit || resp.status === 'completed' || resp.status === 'partial') {
        navigate(`/report/${resp.publicId}`);
        return;
      }

      setStageEvent({
        publicId: resp.publicId,
        stage: resp.currentStage || 'queued',
        status: resp.status,
        message: 'Scan accepted. Connecting to live stage stream...',
        progress: 8,
        timestamp: new Date().toISOString(),
      });

      unsubRef.current = subscribeScanEvents(
        resp.publicId,
        (ev) => {
          setStageEvent(ev);
          if (
            ev.stage === 'completed' ||
            ev.status === 'completed' ||
            ev.status === 'partial'
          ) {
            setSubmitting(false);
            navigate(`/report/${resp.publicId}`);
          } else if (ev.status === 'failed') {
            setSubmitting(false);
            setError(ev.message || 'Scan failed.');
          }
        },
        () => {
          setSubmitting(false);
          navigate(`/report/${resp.publicId}`);
        },
      );
    } catch (err) {
      setSubmitting(false);
      setError((err as Error).message || 'Unable to start scan.');
    }
  };

  return (
    <div>
      <section className="page-intro">
        <h1 className="page-title">Inspect suspicious links before you tap</h1>
        <p className="page-subtitle">
          Paste a raw URL or forward an entire Malay or English SMS/WhatsApp message. lickorClick
          extracts links, unwraps redirects with strict SSRF protection, checks Malaysian brand
          impersonation, and opens the destination inside an isolated Chromium sandbox.
        </p>
      </section>

      <div className="scanner-grid">
        <div>
          <form className="panel panel-elevated" onSubmit={handleSubmit} noValidate>
            <label htmlFor="scan-input" className="field-label">
              Suspicious URL or full SMS / WhatsApp message
            </label>
            <textarea
              id="scan-input"
              className="scan-textarea"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Example: Akaun Maybank2u anda digantung, sahkan di https://mayb4nk2u-verify.xyz/login"
              disabled={submitting}
              required
            />

            <div className="form-controls-row">
              <label htmlFor="force-rescan" className="checkbox-label">
                <input
                  id="force-rescan"
                  type="checkbox"
                  checked={forceRescan}
                  onChange={(e) => setForceRescan(e.target.checked)}
                  disabled={submitting}
                />
                <span>Bypass cache and run a fresh sandbox scan</span>
              </label>

              <button type="submit" className="btn-primary" disabled={submitting}>
                {submitting ? 'Scanning link...' : 'Analyze in Sandbox'}
              </button>
            </div>

            {error && (
              <div className="alert-box" role="alert">
                {error}
              </div>
            )}

            <div className="preset-row">
              <p className="preset-label">Try a realistic Malaysian test case:</p>
              <div className="preset-list">
                {SAMPLE_INPUTS.map((sample) => (
                  <button
                    key={sample.label}
                    type="button"
                    className="preset-btn"
                    disabled={submitting}
                    onClick={() => {
                      setInput(sample.value);
                      setError('');
                    }}
                  >
                    {sample.label}
                  </button>
                ))}
              </div>
            </div>
          </form>

          {stageEvent && (
            <div>
              <LiveStageStepper event={stageEvent} />
              {activePublicId && (
                <p style={{ marginTop: '0.65rem', fontSize: '0.88rem' }}>
                  <Link to={`/report/${activePublicId}`} className="wa-report-link">
                    Open report page ({activePublicId})
                  </Link>
                </p>
              )}
            </div>
          )}
        </div>

        <aside className="report-stack">
          <section className="panel">
            <h2 className="section-heading">What the pipeline checks</h2>
            <dl className="meta-dl" style={{ gridTemplateColumns: '1fr', gap: '0.55rem' }}>
              <div>
                <dt>SSRF Hop Guard</dt>
                <dd>
                  Blocks loopback, RFC1918, CGNAT, cloud metadata (169.254.169.254), and private
                  IPv6 on initial lookup and every redirect hop.
                </dd>
              </div>
              <div>
                <dt>Malaysian Brand &amp; Lexical Engine</dt>
                <dd>
                  Detects typosquats, leetspeak, IDN punycode homoglyphs, high-abuse TLDs, and
                  Malay/English scam lure phrases.
                </dd>
              </div>
              <div>
                <dt>Isolated Playwright Worker</dt>
                <dd>
                  Intercepts forced .apk/.exe downloads, inspects forms asking for MyKad, OTP/TAC,
                  ATM PIN, or card details, and captures a blurred-by-default screenshot.
                </dd>
              </div>
            </dl>
          </section>

          <section className="panel">
            <h2 className="section-heading">Monitored Malaysian Brands</h2>
            {brandsLoading && <p className="info-box">Loading brand watchlist from API...</p>}
            {!brandsLoading && brandsError && (
              <div className="alert-box" role="alert">
                {brandsError}
              </div>
            )}
            {!brandsLoading && !brandsError && brands.length === 0 && (
              <p className="info-box">No watchlist brands returned by the API yet.</p>
            )}
            {!brandsLoading && !brandsError && brands.length > 0 && (
              <div className="brand-list">
                {brands.map((b) => (
                  <span key={b.slug} className="brand-chip" title={b.officialDomains.join(', ')}>
                    {b.name}
                  </span>
                ))}
              </div>
            )}
            <div style={{ marginTop: '1rem', display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
              <Link to="/simulator" className="btn-secondary">
                WhatsApp Bot Simulator
              </Link>
              <Link to="/whatsapp-setup" className="btn-secondary">
                Setup on Your WhatsApp
              </Link>
            </div>
          </section>
        </aside>
      </div>
    </div>
  );
}
