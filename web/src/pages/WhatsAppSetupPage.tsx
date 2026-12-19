import { useState } from 'react';
import { Link } from 'react-router-dom';
import { sendBotReply } from '../lib/api';

function generateRandomHex(bytes: number): string {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');
}

function CopyButton({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <button type="button" className="btn-secondary copy-inline-btn" onClick={() => void handleCopy()}>
      {copied ? 'Copied' : label}
    </button>
  );
}

export function WhatsAppSetupPage() {
  const [activeTab, setActiveTab] = useState<'automation' | 'meta'>('automation');

  // Client-side config builder state (never transmitted to server)
  const [customDomain, setCustomDomain] = useState('https://bot.yourdomain.com');
  const [verifyToken, setVerifyToken] = useState('lickorclick_verify_token_2026');
  const [privacySalt, setPrivacySalt] = useState('replace_with_64_char_random_hex');

  // Live API probe state
  const [testingApi, setTestingApi] = useState(false);
  const [apiTestResult, setApiTestResult] = useState('');
  const [apiTestError, setApiTestError] = useState('');

  const cleanDomain = customDomain.trim().replace(/\/+$/, '') || 'https://bot.yourdomain.com';
  const callbackUrl = `${cleanDomain}/api/v1/webhooks/whatsapp`;
  const publicApiUrl = `${window.location.origin}/api/v1/bot/reply`;

  const curlAutomation = `curl -X POST "${publicApiUrl}" \\
  -H "Content-Type: application/json" \\
  -d '{"message":"Akaun Maybank2u digantung: https://mayb4nk2u-verify.xyz/login"}'`;

  const envSnippet = `PUBLIC_BASE_URL=${cleanDomain}
CORS_ALLOWED_ORIGIN=${cleanDomain}
POSTGRES_DB=lickorclick
POSTGRES_USER=lickorclick
POSTGRES_PASSWORD=change_me_strong_password
PRIVACY_SALT=${privacySalt}
SANDBOX_ENABLED=true
WHATSAPP_VERIFY_TOKEN=${verifyToken}
WHATSAPP_APP_SECRET=paste_meta_app_secret_here
WHATSAPP_ACCESS_TOKEN=paste_permanent_system_user_token_here
WHATSAPP_PHONE_NUMBER_ID=paste_meta_phone_number_id_here
WHATSAPP_GRAPH_VERSION=v21.0`;

  const deployCommands = `git clone https://github.com/harithzull/lickorclick.git
cd lickorclick
cp .env.example .env
# Paste the generated .env values above, then start all containers:
docker compose up -d --build`;

  const challengeCurl = `curl "${callbackUrl}?hub.mode=subscribe&hub.verify_token=${encodeURIComponent(verifyToken)}&hub.challenge=123456"`;

  const handleTestLiveApi = async () => {
    setTestingApi(true);
    setApiTestError('');
    setApiTestResult('');
    try {
      const res = await sendBotReply(
        'AMARAN: Bungkusan PosLaju tertahan di https://poslaju-parcel-fee.invalid/track',
      );
      setApiTestResult(
        JSON.stringify(
          {
            hasUrl: res.hasUrl,
            language: res.language,
            publicId: res.publicId,
            reportUrl: `${window.location.origin}${res.reportUrl}`,
            verdict: res.scan?.verdict,
            riskScore: res.scan?.riskScore,
            botReply: res.botReply,
          },
          null,
          2,
        ),
      );
    } catch (err) {
      setApiTestError((err as Error).message || 'Live API test failed.');
    } finally {
      setTestingApi(false);
    }
  };

  return (
    <div>
      <section className="page-intro">
        <h1 className="page-title">Connect lickorClick to Your WhatsApp</h1>
        <p className="page-subtitle">
          Anyone can connect this scam-link checker to their own WhatsApp. Pick the instant public
          API option for n8n, Make, Twilio, or WAHA, or self-host the official Meta WhatsApp Cloud
          API webhook on your own WhatsApp Business number.
        </p>
      </section>

      <div className="tab-row" role="tablist" aria-label="WhatsApp integration methods">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'automation'}
          className={`tab-btn ${activeTab === 'automation' ? 'active' : ''}`}
          onClick={() => setActiveTab('automation')}
        >
          Option 1: Connect via Public Bot API (No Server)
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'meta'}
          className={`tab-btn ${activeTab === 'meta' ? 'active' : ''}`}
          onClick={() => setActiveTab('meta')}
        >
          Option 2: Official Meta WhatsApp Cloud API (Self-Host)
        </button>
      </div>

      {activeTab === 'automation' ? (
        <div className="report-grid">
          <div className="report-stack">
            <section className="panel panel-elevated">
              <h2 className="section-heading">1. Send Incoming WhatsApp Text to Our Public Endpoint</h2>
              <p style={{ marginTop: 0, color: 'var(--ink-muted)', fontSize: '0.92rem' }}>
                If you already use <strong>n8n</strong>, <strong>Make.com</strong>,{' '}
                <strong>Twilio WhatsApp</strong>, <strong>Evolution API</strong>, or{' '}
                <strong>WAHA</strong>, forward every incoming WhatsApp message to this endpoint and
                reply with the returned <span className="mono">botReply</span> field. No API key is
                required (rate limit: 15 requests/minute per IP).
              </p>

              <div className="code-header">
                <span className="mono">POST {publicApiUrl}</span>
                <CopyButton text={publicApiUrl} label="Copy URL" />
              </div>

              <div className="code-block-wrap">
                <div className="code-block-bar">
                  <span>cURL Example</span>
                  <CopyButton text={curlAutomation} label="Copy cURL" />
                </div>
                <pre className="code-block">
                  <code>{curlAutomation}</code>
                </pre>
              </div>
            </section>

            <section className="panel">
              <h2 className="section-heading">2. Map the Response in Your WhatsApp Flow</h2>
              <ol className="setup-steps">
                <li>
                  <strong>Trigger:</strong> New incoming WhatsApp text message (e.g. from your
                  n8n WhatsApp Trigger, Twilio Webhook, or WAHA webhook).
                </li>
                <li>
                  <strong>HTTP Request node:</strong> Send <span className="mono">POST</span> to{' '}
                  <span className="mono">{publicApiUrl}</span> with JSON body{' '}
                  <span className="mono">{'{"message": "{{ $json.body }}"}'}</span>.
                </li>
                <li>
                  <strong>Send Reply node:</strong> Reply to the original sender with{' '}
                  <span className="mono">{'{{ $json.botReply }}'}</span>. It automatically adapts
                  to Bahasa Malaysia or English and includes the shareable report URL.
                </li>
              </ol>
            </section>
          </div>

          <aside className="report-stack">
            <section className="panel">
              <h2 className="section-heading">Live API Verification</h2>
              <p style={{ marginTop: 0, fontSize: '0.88rem', color: 'var(--ink-muted)' }}>
                Click below to send a real sample PosLaju scam text to{' '}
                <span className="mono">/api/v1/bot/reply</span> and inspect the live JSON payload
                your WhatsApp bot will receive.
              </p>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.55rem' }}>
                <button
                  type="button"
                  className="btn-primary"
                  disabled={testingApi}
                  onClick={() => void handleTestLiveApi()}
                >
                  {testingApi ? 'Testing live endpoint...' : 'Test /api/v1/bot/reply now'}
                </button>
                <Link to="/simulator" className="btn-secondary">
                  Open Visual Simulator
                </Link>
              </div>

              {apiTestError && (
                <div className="alert-box" role="alert">
                  {apiTestError}
                </div>
              )}

              {apiTestResult && (
                <div className="code-block-wrap" style={{ marginTop: '0.9rem' }}>
                  <div className="code-block-bar">
                    <span>Live JSON Response</span>
                    <CopyButton text={apiTestResult} label="Copy JSON" />
                  </div>
                  <pre className="code-block">
                    <code>{apiTestResult}</code>
                  </pre>
                </div>
              )}
            </section>
          </aside>
        </div>
      ) : (
        <div className="report-grid">
          <div className="report-stack">
            <section className="panel panel-elevated">
              <h2 className="section-heading">Step 1: Create Your Free Meta WhatsApp Cloud App</h2>
              <ol className="setup-steps">
                <li>
                  Open{' '}
                  <a
                    href="https://developers.facebook.com/"
                    target="_blank"
                    rel="noreferrer"
                    className="wa-report-link"
                  >
                    Meta for Developers
                  </a>{' '}
                  and create a <strong>Business</strong> app, then add the{' '}
                  <strong>WhatsApp</strong> product.
                </li>
                <li>
                  Go to <strong>App Settings &gt; Basic</strong> and copy your{' '}
                  <strong>App Secret</strong> (used by lickorClick to verify every webhook via
                  HMAC-SHA256).
                </li>
                <li>
                  Go to <strong>WhatsApp &gt; API Setup</strong>, copy your{' '}
                  <strong>Phone Number ID</strong>, and create a permanent System User token with{' '}
                  <span className="mono">whatsapp_business_messaging</span> permission.
                </li>
              </ol>
            </section>

            <section className="panel">
              <h2 className="section-heading">Step 2: Configure &amp; Launch Your Instance</h2>
              <p style={{ marginTop: 0, fontSize: '0.88rem', color: 'var(--ink-muted)' }}>
                Enter your domain below to generate a ready-to-paste <span className="mono">.env</span>{' '}
                file. Values stay in your browser and are never sent to our server.
              </p>

              <div className="config-fields">
                <div>
                  <label htmlFor="setup-domain" className="field-label">
                    Your Public HTTPS Domain
                  </label>
                  <input
                    id="setup-domain"
                    type="url"
                    className="wa-input"
                    style={{ width: '100%' }}
                    value={customDomain}
                    onChange={(e) => setCustomDomain(e.target.value)}
                  />
                </div>
                <div>
                  <label htmlFor="setup-verify-token" className="field-label">
                    Webhook Verify Token
                  </label>
                  <div style={{ display: 'flex', gap: '0.5rem' }}>
                    <input
                      id="setup-verify-token"
                      type="text"
                      className="wa-input"
                      style={{ flex: 1 }}
                      value={verifyToken}
                      onChange={(e) => setVerifyToken(e.target.value)}
                    />
                    <button
                      type="button"
                      className="btn-secondary"
                      onClick={() => {
                        setVerifyToken(`lc_${generateRandomHex(12)}`);
                        setPrivacySalt(generateRandomHex(32));
                      }}
                    >
                      Generate random
                    </button>
                  </div>
                </div>
              </div>

              <div className="code-block-wrap" style={{ marginTop: '0.9rem' }}>
                <div className="code-block-bar">
                  <span>.env Configuration</span>
                  <CopyButton text={envSnippet} label="Copy .env" />
                </div>
                <pre className="code-block">
                  <code>{envSnippet}</code>
                </pre>
              </div>

              <div className="code-block-wrap" style={{ marginTop: '0.9rem' }}>
                <div className="code-block-bar">
                  <span>Deploy with Docker Compose</span>
                  <CopyButton text={deployCommands} label="Copy commands" />
                </div>
                <pre className="code-block">
                  <code>{deployCommands}</code>
                </pre>
              </div>
            </section>
          </div>

          <aside className="report-stack">
            <section className="panel">
              <h2 className="section-heading">Step 3: Register Webhook in Meta Dashboard</h2>
              <p style={{ marginTop: 0, fontSize: '0.88rem', color: 'var(--ink-muted)' }}>
                Under <strong>WhatsApp &gt; Configuration &gt; Webhook</strong>, click{' '}
                <strong>Edit</strong> and paste these exact values, then subscribe to the{' '}
                <span className="mono">messages</span> field:
              </p>

              <dl className="meta-dl" style={{ gridTemplateColumns: '1fr', gap: '0.55rem' }}>
                <div>
                  <dt>Callback URL</dt>
                  <dd className="code-header" style={{ marginTop: '0.25rem' }}>
                    <span className="mono">{callbackUrl}</span>
                    <CopyButton text={callbackUrl} label="Copy" />
                  </dd>
                </div>
                <div>
                  <dt>Verify Token</dt>
                  <dd className="code-header" style={{ marginTop: '0.25rem' }}>
                    <span className="mono">{verifyToken}</span>
                    <CopyButton text={verifyToken} label="Copy" />
                  </dd>
                </div>
              </dl>

              <div className="code-block-wrap" style={{ marginTop: '0.9rem' }}>
                <div className="code-block-bar">
                  <span>Verify Challenge Check</span>
                  <CopyButton text={challengeCurl} label="Copy cURL" />
                </div>
                <pre className="code-block">
                  <code>{challengeCurl}</code>
                </pre>
              </div>
            </section>

            <section className="panel">
              <h2 className="section-heading">Built-In Webhook Security</h2>
              <ul className="setup-steps" style={{ paddingLeft: '1.1rem' }}>
                <li>
                  Rejects unsigned or tampered Meta webhooks using constant-time{' '}
                  <span className="mono">X-Hub-Signature-256</span> HMAC-SHA256 verification.
                </li>
                <li>
                  Never stores raw sender phone numbers in PostgreSQL (salted SHA-256 hashes only).
                </li>
                <li>
                  Deduplicates Meta retries by <span className="mono">wa_message_id</span> and
                  enforces per-sender sliding-window rate limits in Redis.
                </li>
              </ul>
            </section>
          </aside>
        </div>
      )}
    </div>
  );
}
