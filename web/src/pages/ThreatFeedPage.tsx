import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { VerdictBadge } from '../components/VerdictBadge';
import { getThreatFeed } from '../lib/api';
import { ThreatFeedItem, ThreatFeedStats } from '../lib/types';

export function ThreatFeedPage() {
  const [items, setItems] = useState<ThreatFeedItem[]>([]);
  const [stats, setStats] = useState<ThreatFeedStats | null>(null);
  const [verdictFilter, setVerdictFilter] = useState<string>('all');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadFeed = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const data = await getThreatFeed(30, 0);
      setItems(data.items || []);
      setStats(data.stats || null);
    } catch (err) {
      setError((err as Error).message || 'Could not load threat feed.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadFeed();
  }, [loadFeed]);

  const filteredItems =
    verdictFilter === 'all'
      ? items
      : items.filter((it) => it.verdict === verdictFilter);

  return (
    <div>
      <section className="page-intro">
        <h1 className="page-title">Anonymized Public Threat Feed</h1>
        <p className="page-subtitle">
          Recent suspicious, high-risk, and malicious links detected across web and WhatsApp scans.
          Query parameter values are automatically redacted before publication so personal tokens
          and phone numbers never appear here.
        </p>
      </section>

      {stats && (
        <section className="stats-strip" aria-label="Live scan statistics">
          <div className="stat-card">
            <div className="stat-label">Scans (last 24h)</div>
            <div className="stat-value">{stats.totalScans24h}</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">High-Risk / Malicious (24h)</div>
            <div className="stat-value">{stats.highRiskCount24h}</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Threats Logged (7d)</div>
            <div className="stat-value">{stats.totalThreats7d}</div>
          </div>
          {stats.topBrands && stats.topBrands.length > 0 && (
            <div className="stat-card">
              <div className="stat-label">Top Impersonated Brand (7d)</div>
              <div className="stat-value" style={{ fontSize: '1.25rem' }}>
                {stats.topBrands[0].brand} ({stats.topBrands[0].count})
              </div>
            </div>
          )}
        </section>
      )}

      <div className="filter-bar">
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
          <label htmlFor="verdict-filter" style={{ fontWeight: 600, fontSize: '0.88rem' }}>
            Filter by verdict:
          </label>
          <select
            id="verdict-filter"
            className="filter-select"
            value={verdictFilter}
            onChange={(e) => setVerdictFilter(e.target.value)}
          >
            <option value="all">All threats ({items.length})</option>
            <option value="malicious">Malicious</option>
            <option value="high_risk">High Risk</option>
            <option value="suspicious">Suspicious</option>
          </select>
        </div>

        <button type="button" className="btn-secondary" onClick={() => void loadFeed()} disabled={loading}>
          {loading ? 'Refreshing...' : 'Refresh feed'}
        </button>
      </div>

      {error && (
        <div className="alert-box" role="alert">
          {error}
        </div>
      )}

      {loading && (
        <div className="info-box" aria-busy="true">
          Loading recent anonymized threat records...
        </div>
      )}

      {!loading && !error && filteredItems.length === 0 && (
        <div className="panel">
          <p style={{ margin: '0 0 0.85rem', color: 'var(--ink-muted)' }}>
            No threat feed entries match this filter yet. Run a scan or test a scam preset in the
            WhatsApp Simulator to populate live threat telemetry.
          </p>
          <div style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap' }}>
            <Link to="/" className="btn-primary">
              Open Link Scanner
            </Link>
            <Link to="/simulator" className="btn-secondary">
              Open WhatsApp Simulator
            </Link>
          </div>
        </div>
      )}

      {!loading && !error && filteredItems.length > 0 && (
        <div className="feed-list">
          {filteredItems.map((item) => (
            <article key={item.id} className="feed-item">
              <div className="feed-main">
                <div className="feed-domain-row">
                  <VerdictBadge verdict={item.verdict} />
                  <strong>{item.domain}</strong>
                  <span className="mono" style={{ fontSize: '0.8rem', color: 'var(--ink-muted)' }}>
                    Score {item.riskScore}/100
                  </span>
                  {item.impersonatedBrand && (
                    <span className="brand-chip">Impersonates: {item.impersonatedBrand}</span>
                  )}
                </div>
                <div className="mono" style={{ fontSize: '0.82rem', color: 'var(--ink-muted)' }}>
                  {item.redactedUrl}
                </div>
                {item.topIndicators && item.topIndicators.length > 0 && (
                  <div className="feed-meta-row">
                    {item.topIndicators.map((ind) => (
                      <span key={ind}>• {ind}</span>
                    ))}
                  </div>
                )}
                <div className="feed-meta-row">
                  <span>Channel: {item.sourceChannel}</span>
                  <span>Logged: {new Date(item.createdAt).toLocaleString()}</span>
                </div>
              </div>

              <Link to={`/report/${item.publicId}`} className="btn-secondary">
                Inspect report
              </Link>
            </article>
          ))}
        </div>
      )}
    </div>
  );
}
