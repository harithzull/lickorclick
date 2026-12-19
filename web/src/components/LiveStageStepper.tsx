import { StageEvent } from '../lib/types';

const STAGES = [
  { key: 'queued', label: '1. Queued' },
  { key: 'unwrapping_redirects', label: '2. Redirect Unwrap + SSRF' },
  { key: 'inspecting_network', label: '3. DNS, TLS & RDAP' },
  { key: 'analyzing_brand', label: '4. MY Brand & Lexical' },
  { key: 'sandboxing', label: '5. Playwright Sandbox' },
  { key: 'scoring', label: '6. Deterministic Score' },
];

export function LiveStageStepper({ event }: { event: StageEvent }) {
  const activeIdx = STAGES.findIndex((s) => s.key === event.stage);
  const isFinished =
    event.stage === 'completed' || event.status === 'completed' || event.status === 'partial';

  return (
    <section className="stepper-box" aria-live="polite">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem' }}>
        <strong>Live Sandbox Pipeline</strong>
        <span className="mono">{event.progress}%</span>
      </div>
      <p style={{ margin: '0.35rem 0 0', fontSize: '0.9rem', color: 'var(--ink-muted)' }}>
        {event.message}
      </p>
      <div className="progress-track" role="progressbar" aria-valuenow={event.progress} aria-valuemin={0} aria-valuemax={100}>
        <div className="progress-fill" style={{ width: `${Math.min(100, Math.max(5, event.progress))}%` }} />
      </div>
      <ol className="stage-list">
        {STAGES.map((stage, idx) => {
          let cls = 'stage-item';
          if (isFinished || (activeIdx >= 0 && idx < activeIdx)) {
            cls += ' done';
          } else if (idx === activeIdx) {
            cls += ' active';
          }
          return (
            <li key={stage.key} className={cls}>
              {stage.label}
            </li>
          );
        })}
      </ol>
    </section>
  );
}
