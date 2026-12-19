import { Verdict } from '../lib/types';

const VERDICT_LABELS: Record<string, string> = {
  safe: 'Safe',
  low_risk: 'Low Risk',
  suspicious: 'Suspicious',
  high_risk: 'High Risk',
  malicious: 'Malicious',
  blocked_ssrf: 'Blocked (SSRF)',
};

export function VerdictBadge({ verdict }: { verdict: Verdict }) {
  const key = verdict || 'safe';
  const label = VERDICT_LABELS[key] || key;
  return <span className={`verdict-badge verdict-${key}`}>{label}</span>;
}
