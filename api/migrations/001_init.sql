CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS schema_migrations (
    version VARCHAR(64) PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS brand_watchlist (
    id               SERIAL PRIMARY KEY,
    slug             VARCHAR(64) UNIQUE NOT NULL,
    name             VARCHAR(128) NOT NULL,
    category         VARCHAR(32) NOT NULL CHECK (category IN ('bank', 'ewallet', 'courier', 'ecommerce', 'gov')),
    official_domains TEXT[] NOT NULL,
    keywords         TEXT[] NOT NULL,
    aliases          TEXT[] NOT NULL DEFAULT '{}',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS scans (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    public_id            VARCHAR(20) UNIQUE NOT NULL,
    source               VARCHAR(16) NOT NULL CHECK (source IN ('web', 'whatsapp', 'simulator', 'api')),
    input_type           VARCHAR(16) NOT NULL CHECK (input_type IN ('url', 'message')),
    submitted_url        TEXT NOT NULL,
    normalized_url       TEXT NOT NULL,
    url_hash             CHAR(64) NOT NULL,
    final_url            TEXT,
    final_domain         TEXT,
    status               VARCHAR(16) NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed')),
    current_stage        VARCHAR(32) NOT NULL DEFAULT 'queued',
    risk_score           SMALLINT NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
    verdict              VARCHAR(16) CHECK (verdict IN ('safe', 'low_risk', 'suspicious', 'high_risk', 'malicious', 'blocked_ssrf')),
    matched_brand_id     INT REFERENCES brand_watchlist(id) ON DELETE SET NULL,
    matched_brand_name   VARCHAR(128),
    is_official_domain   BOOLEAN NOT NULL DEFAULT FALSE,
    lure_categories      TEXT[] NOT NULL DEFAULT '{}',
    network_meta         JSONB NOT NULL DEFAULT '{}',
    sandbox_meta         JSONB NOT NULL DEFAULT '{}',
    screenshot_path      TEXT,
    screenshot_sha256    CHAR(64),
    cache_hit            BOOLEAN NOT NULL DEFAULT FALSE,
    error_message        TEXT,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at         TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_scans_url_hash_created ON scans (url_hash, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_verdict_created ON scans (verdict, created_at DESC);

CREATE TABLE IF NOT EXISTS scan_redirect_hops (
    id              BIGSERIAL PRIMARY KEY,
    scan_id         UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    hop_index       SMALLINT NOT NULL,
    url             TEXT NOT NULL,
    domain          TEXT NOT NULL,
    resolved_ip     TEXT,
    status_code     SMALLINT,
    location_header TEXT,
    is_shortener    BOOLEAN NOT NULL DEFAULT FALSE,
    ssrf_blocked    BOOLEAN NOT NULL DEFAULT FALSE,
    latency_ms      INT NOT NULL DEFAULT 0,
    UNIQUE (scan_id, hop_index)
);

CREATE INDEX IF NOT EXISTS idx_scan_redirect_hops_scan_id ON scan_redirect_hops (scan_id, hop_index);

CREATE TABLE IF NOT EXISTS scan_indicators (
    id          BIGSERIAL PRIMARY KEY,
    scan_id     UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    code        VARCHAR(64) NOT NULL,
    category    VARCHAR(24) NOT NULL CHECK (category IN ('lexical', 'brand', 'redirect', 'network', 'tls', 'rdap', 'sandbox', 'content', 'ssrf')),
    severity    VARCHAR(16) NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    points      SMALLINT NOT NULL,
    title       TEXT NOT NULL,
    detail      TEXT NOT NULL,
    metadata    JSONB NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_scan_indicators_scan_id ON scan_indicators (scan_id);

CREATE TABLE IF NOT EXISTS threat_feed_events (
    id                  BIGSERIAL PRIMARY KEY,
    scan_id             UUID REFERENCES scans(id) ON DELETE SET NULL,
    public_id           VARCHAR(20) NOT NULL,
    redacted_url        TEXT NOT NULL,
    domain              TEXT NOT NULL,
    verdict             VARCHAR(16) NOT NULL,
    risk_score          SMALLINT NOT NULL,
    impersonated_brand  VARCHAR(128),
    top_indicators      TEXT[] NOT NULL DEFAULT '{}',
    source_channel      VARCHAR(16) NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_threat_feed_created ON threat_feed_events (created_at DESC);

CREATE TABLE IF NOT EXISTS whatsapp_messages (
    wa_message_id   VARCHAR(128) PRIMARY KEY,
    sender_hash     CHAR(64) NOT NULL,
    scan_id         UUID REFERENCES scans(id) ON DELETE SET NULL,
    reply_sent      BOOLEAN NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
