import { FormEvent, Fragment, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { VerdictBadge } from '../components/VerdictBadge';
import { sendSimulatorMessage } from '../lib/api';
import { Verdict } from '../lib/types';

interface ChatItem {
  id: string;
  sender: 'user' | 'bot';
  text: string;
  timestamp: string;
  publicId?: string;
  verdict?: Verdict;
  riskScore?: number;
}

const SIMULATOR_PRESETS = [
  {
    label: 'Maybank2u TAC Scam (BM)',
    text: 'AMARAN: Akaun Maybank2u anda telah disekat! Kemaskini nombor TAC segera dalam 24 jam di https://mayb4nk2u-secure.xyz/tac',
  },
  {
    label: 'Fake Wedding .APK Invite',
    text: 'Salam, jemputan kad kahwin digital kami. Sila muat turun aplikasi di https://kadkahwin-digital.top/JemputanKahwin.apk',
  },
  {
    label: 'PDRM Saman Phishing',
    text: 'Notis Saman PDRM tertunggak. Semak dan bayar segera di https://mybayar-pdrm-saman.xyz/semak',
  },
  {
    label: 'SSRF Internal IP Test',
    text: 'Tolong semak link ini http://169.254.169.254/latest/meta-data/',
  },
  {
    label: 'Official HASiL LHDN Link',
    text: 'Semakan Bantuan Tunai Rahmah rasmi di https://bantuantunai.hasil.gov.my/',
  },
];

function formatWhatsAppMarkdown(text: string) {
  const parts = text.split(/(\*[^*\n]+\*)/g);
  return parts.map((part, i) => {
    if (part.startsWith('*') && part.endsWith('*') && part.length > 2) {
      return <strong key={i}>{part.slice(1, -1)}</strong>;
    }
    return <Fragment key={i}>{part}</Fragment>;
  });
}

export function SimulatorPage() {
  const [messages, setMessages] = useState<ChatItem[]>([
    {
      id: 'welcome',
      sender: 'bot',
      text: '*lickorClick WhatsApp Bot Simulator*\n\nForward any suspicious link or Malay/English scam SMS here. This chat invokes the exact backend extraction, SSRF guard, scoring engine, and WhatsApp reply formatter used by the Meta Cloud API webhook.',
      timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    },
  ]);
  const [draft, setDraft] = useState('');
  const [sending, setSending] = useState(false);
  const [error, setError] = useState('');
  const endRef = useRef<HTMLDivElement | null>(null);

  const sendMessage = async (textToSend: string) => {
    const clean = textToSend.trim();
    if (!clean || sending) return;

    const nowLabel = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    setMessages((prev) => [
      ...prev,
      { id: `u-${Date.now()}`, sender: 'user', text: clean, timestamp: nowLabel },
    ]);
    setDraft('');
    setError('');
    setSending(true);

    try {
      const res = await sendSimulatorMessage(clean);
      const replyTime = new Date(res.respondedAt || Date.now()).toLocaleTimeString([], {
        hour: '2-digit',
        minute: '2-digit',
      });
      setMessages((prev) => [
        ...prev,
        {
          id: `b-${Date.now()}`,
          sender: 'bot',
          text: res.botReply,
          timestamp: replyTime,
          publicId: res.publicId,
          verdict: res.scan?.verdict,
          riskScore: res.scan?.riskScore,
        },
      ]);
      setTimeout(() => endRef.current?.scrollIntoView({ behavior: 'smooth' }), 50);
    } catch (err) {
      setError((err as Error).message || 'Simulator request failed.');
    } finally {
      setSending(false);
    }
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    void sendMessage(draft);
  };

  return (
    <div>
      <section className="page-intro">
        <h1 className="page-title">WhatsApp Bot Simulator</h1>
        <p className="page-subtitle">
          Test the live WhatsApp Cloud API bot response directly in your browser with zero Meta
          credentials required. Messages run through the real Go extraction, SSRF-safe analysis,
          and bilingual BM/EN formatter pipeline.
        </p>
      </section>

      <div className="simulator-layout">
        <section className="wa-phone" aria-label="WhatsApp Bot conversation simulator">
          <div className="wa-topbar">
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.7rem' }}>
              <span className="wa-avatar" aria-hidden="true">
                LC
              </span>
              <div>
                <div style={{ fontWeight: 700, fontSize: '0.96rem' }}>lickorClick Bot</div>
                <div style={{ fontSize: '0.78rem', opacity: 0.85 }}>
                  {sending ? 'Inspecting link in sandbox...' : 'Online | Bilingual BM / EN'}
                </div>
              </div>
            </div>
            <button
              type="button"
              className="btn-secondary"
              style={{ minHeight: '36px', padding: '0.3rem 0.65rem', fontSize: '0.78rem' }}
              onClick={() =>
                setMessages((prev) => prev.slice(0, 1))
              }
            >
              Clear chat
            </button>
          </div>

          <div className="wa-messages" aria-live="polite">
            {messages.map((m) => (
              <div key={m.id} className={`wa-bubble ${m.sender}`}>
                <div>{formatWhatsAppMarkdown(m.text)}</div>
                <div className="wa-bubble-meta">
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', flexWrap: 'wrap' }}>
                    {m.verdict && <VerdictBadge verdict={m.verdict} />}
                    {m.publicId && (
                      <Link to={`/report/${m.publicId}`} className="wa-report-link">
                        Open full report
                      </Link>
                    )}
                  </div>
                  <span>{m.timestamp}</span>
                </div>
              </div>
            ))}
            {sending && (
              <div className="wa-bubble bot">
                <em>Unwrapping link and running deterministic checks...</em>
              </div>
            )}
            <div ref={endRef} />
          </div>

          <form className="wa-composer" onSubmit={handleSubmit}>
            <label htmlFor="wa-message-input" className="sr-only">
              Type a link or scam message to test with the WhatsApp bot
            </label>
            <input
              id="wa-message-input"
              type="text"
              className="wa-input"
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              placeholder="Paste a suspicious link or forward a scam message..."
              disabled={sending}
            />
            <button type="submit" className="btn-primary" disabled={sending || !draft.trim()}>
              Send
            </button>
          </form>
        </section>

        <aside className="report-stack">
          <section className="panel">
            <h2 className="section-heading">One-Tap Scam Forward Presets</h2>
            <p style={{ margin: '0 0 0.85rem', fontSize: '0.88rem', color: 'var(--ink-muted)' }}>
              Click any preset below to send it immediately to the simulator backend.
            </p>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
              {SIMULATOR_PRESETS.map((preset) => (
                <button
                  key={preset.label}
                  type="button"
                  className="btn-secondary"
                  style={{ justifyContent: 'flex-start', textAlign: 'left' }}
                  disabled={sending}
                  onClick={() => void sendMessage(preset.text)}
                >
                  {preset.label}
                </button>
              ))}
            </div>
            {error && (
              <div className="alert-box" role="alert">
                {error}
              </div>
            )}
          </section>

          <section className="panel">
            <h2 className="section-heading">Use This Bot on Your Own WhatsApp</h2>
            <p style={{ margin: '0 0 0.85rem', fontSize: '0.88rem', color: 'var(--ink-muted)' }}>
              Want to forward links directly from your own WhatsApp? Connect via our public bot API
              (<span className="mono">/api/v1/bot/reply</span>) or self-host the official Meta
              WhatsApp Cloud API webhook with HMAC-SHA256 verification.
            </p>
            <Link to="/whatsapp-setup" className="btn-primary">
              Open WhatsApp Setup Guide
            </Link>
          </section>
        </aside>
      </div>
    </div>
  );
}
