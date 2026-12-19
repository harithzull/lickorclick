import { useState } from 'react';
import { getScreenshotFullUrl } from '../lib/api';

interface SafeScreenshotProps {
  screenshotUrl?: string;
  domain?: string;
  sha256?: string;
  sandboxStatus?: string;
  skippedReason?: string;
}

export function SafeScreenshot({
  screenshotUrl,
  domain,
  sha256,
  sandboxStatus,
  skippedReason,
}: SafeScreenshotProps) {
  const [revealed, setRevealed] = useState(false);
  const [imgFailed, setImgFailed] = useState(false);

  const fullUrl = getScreenshotFullUrl(screenshotUrl);

  if (!fullUrl || imgFailed) {
    return (
      <div className="panel">
        <h2 className="section-heading">Sandbox Viewport Screenshot</h2>
        <div className="info-box">
          {skippedReason
            ? `No screenshot captured (${skippedReason}).`
            : sandboxStatus === 'completed'
              ? 'Sandbox completed without a rendered screenshot (for example, direct file download or empty response).'
              : 'Screenshot not available for this scan.'}
        </div>
      </div>
    );
  }

  return (
    <div className="panel">
      <h2 className="section-heading">Sandbox Viewport Screenshot</h2>
      <div className="screenshot-frame">
        <img
          src={fullUrl}
          width={1280}
          height={720}
          alt={`Isolated sandbox capture of ${domain || 'scanned page'}`}
          className={`screenshot-img ${revealed ? '' : 'blurred'}`}
          onError={() => setImgFailed(true)}
        />
        {!revealed && (
          <div className="screenshot-veil">
            <p style={{ margin: 0, fontWeight: 700, fontSize: '0.95rem' }}>
              Blurred by default for safety
            </p>
            <p style={{ margin: 0, fontSize: '0.84rem', maxWidth: '34ch' }}>
              Captured as a static PNG inside an isolated headless browser. No scripts execute here.
            </p>
            <button
              type="button"
              className="btn-primary"
              onClick={() => setRevealed(true)}
            >
              Reveal screenshot
            </button>
          </div>
        )}
      </div>

      <div className="screenshot-actions">
        <button
          type="button"
          className="btn-secondary"
          onClick={() => setRevealed((prev) => !prev)}
        >
          {revealed ? 'Blur screenshot again' : 'Reveal screenshot'}
        </button>
        {sha256 && (
          <span className="mono" style={{ fontSize: '0.76rem', color: 'var(--ink-muted)' }}>
            SHA-256: {sha256.slice(0, 16)}...
          </span>
        )}
      </div>
    </div>
  );
}
