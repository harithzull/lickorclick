# lickorClick

**Real-Time Scam, Phishing & Fake-Link Sandbox with a WhatsApp Bot** designed for Malaysian internet threats and hosted behind Nginx / Cloudflare Tunnel at `lickorClick.harithzull.my`.

Paste any suspicious URL or forward a full Malay or English SMS/WhatsApp message to unwrap redirects safely, detect Malaysian brand impersonation, inspect forced `.apk`/`.exe` downloads and MyKad/TAC credential forms inside an isolated headless Chromium container, and share a deterministic 0-100 threat report.

---

## Architecture

```text
                    Cloudflare Tunnel / Nginx
                                |
                       [web: React + Vite]
                       (Nginx SPA + SSE proxy)
                                |
                    [api: Go 1.24 Core Engine]
        (SSRF guard, extractors, redirect/DNS/RDAP/TLS,
         MY brand analyzer, scoring, WhatsApp webhooks)
                   /                        \
    [PostgreSQL 16]                      [Redis 7]
   (scans, hops, brands,          (sandbox job queue, TTL cache,
    threat feed, WA dedup)        sliding-window RL, SSE pub/sub)
                                             |
                              [worker: Node.js + Playwright]
                          (hardened non-root sandbox network ONLY;
                           no access to Postgres or API internals)
```

### Core Components
1. **Go Core API (`api/`)**: Layered Go service using stdlib `net/http`, `pgx/v5`, and `go-redis/v9`:
   - **SSRF Guard (`internal/ssrf`)**: Blocks loopback, RFC1918, CGNAT (`100.64.0.0/10`), link-local & cloud metadata (`169.254.169.254`), private IPv6 (`::1`, `fe80::/10`, `fc00::/7`, IPv4-mapped `::ffff:...`), exotic IPv4 encodings (decimal, hex, octal, shorthand), and DNS rebinding via a custom `SafeDialContext` on initial lookup and every redirect hop.
   - **URL & Bilingual Lure Extractor (`internal/extract`)**: Refangs `hxxps://` and `[.]`, extracts bare domains from Malay/English messages, detects Malaysian scam lures (bank suspension, TAC/OTP urgency, PosLaju/J&T parcel fees, PDRM/JPJ saman, LHDN/STR/eMadani aid, fake wedding `.apk` invites), and redacts query values before publishing to the public Threat Feed.
   - **Network, Brand & Scoring Engine (`internal/analyze`)**: Hop-by-hop redirect unwrapper, strict TLS + RDAP domain-age inspector, 15-brand Malaysian watchlist (Maybank2u, CIMB Clicks, RHB, Public Bank, Hong Leong, OCBC, Touch 'n Go, PosLaju, J&T, Shopee, Lazada, LHDN, JPJ, MCMC, PDRM) with Levenshtein typosquatting, leetspeak, and IDN punycode homoglyph detection, plus a deterministic 0-100 scoring engine.
   - **WhatsApp Cloud API + Simulator (`internal/whatsapp`)**: Meta verification challenge (`GET`), constant-time HMAC-SHA256 `X-Hub-Signature-256` verification (`POST`), privacy-preserving salted sender hashing, Graph API reply client, bilingual BM/EN formatter, and `/api/v1/simulator/whatsapp`.
2. **Isolated Playwright Sandbox Worker (`worker/`)**: Hardened non-root Node.js + TypeScript + Playwright Chromium container running on a segregated `sandbox` Docker network with route-level SSRF blocking, forced `.apk`/`.exe` download interception, credential/MyKad/OTP/TAC/PIN/card form inspection, and viewport PNG screenshot capture.
3. **React + TypeScript + Vite UI (`web/`)**:
   - **Link Scanner (`/`)**: URL or full Malay/English message scanner with live Server-Sent Events (SSE) stage streaming and live Malaysian brand watchlist.
   - **Shareable Report (`/report/:publicId`)**: Deterministic score breakdown, hop-by-hop redirect chain, DNS/TLS/RDAP metadata, sandbox findings, and blurred-by-default safe screenshot with reveal toggle.
   - **WhatsApp Bot Simulator (`/simulator`)**: Test the real WhatsApp bot extraction and bilingual reply formatter directly in the browser with zero Meta credentials.
   - **Threat Feed (`/threat-feed`)**: Live anonymized public feed of recent suspicious/high-risk/malicious links with query params redacted.

---

## Quick Start (Local Development)

### Option A: Zero-Friction Instant Mode (No Docker Required)
Runs the Go API in memory mode (`DEV_INMEMORY=true`, static/network/SSRF/WhatsApp simulator all active) alongside the Vite dev server:

```bash
# Terminal 1: Go API
cd api
DEV_INMEMORY=true go run ./cmd/api

# Terminal 2: React Frontend
cd web
npm install
npm run dev
```
Open `http://localhost:5173`.

### Option B: Full Local Stack (Postgres + Redis + Playwright Sandbox)
```bash
cp .env.example .env

# Start Postgres 16 and Redis 7 on localhost
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d postgres redis

# Terminal 1: Go API (auto-applies SQL migrations + seeds 15 Malaysian brands)
cd api
go run ./cmd/api

# Terminal 2: Playwright Worker
cd worker
npm install
npx playwright install chromium
npm run dev

# Terminal 3: React Frontend
cd web
npm install
npm run dev
```

### Option C: Full Hardened Docker Compose Stack
```bash
cp .env.example .env
# Edit .env with strong POSTGRES_PASSWORD and PRIVACY_SALT
docker compose up -d --build
```
The unprivileged Nginx web container binds to `127.0.0.1:8088` by default.

---

## Deploying to `lickorClick.harithzull.my` (Nginx / Cloudflare Tunnel)

1. Point Cloudflare Tunnel ingress to `http://127.0.0.1:8088` using [deploy/cloudflared/config.example.yml](deploy/cloudflared/config.example.yml), or front it with host Nginx using [deploy/nginx/lickorclick.conf](deploy/nginx/lickorclick.conf) (which disables `proxy_buffering` on `/api/` so SSE stage events stream in real time).
2. Set `PUBLIC_BASE_URL=https://lickorClick.harithzull.my` and `CORS_ALLOWED_ORIGIN=https://lickorClick.harithzull.my` in `.env`.
3. Verify health probes:
   - `GET https://lickorClick.harithzull.my/healthz`
   - `GET https://lickorClick.harithzull.my/readyz`

---

## Meta WhatsApp Cloud API Setup

The browser simulator works immediately without Meta credentials. To connect a live WhatsApp Business number:

1. Create a **Business App** in the [Meta for Developers](https://developers.facebook.com/) dashboard and add the **WhatsApp** product.
2. Under **App Settings > Basic**, copy the **App Secret** and set `WHATSAPP_APP_SECRET` in `.env`.
3. Under **WhatsApp > API Setup**, generate a permanent System User **Access Token** (`whatsapp_business_messaging`) and copy your **Phone Number ID**:
   - `WHATSAPP_ACCESS_TOKEN=<permanent_token>`
   - `WHATSAPP_PHONE_NUMBER_ID=<phone_number_id>`
4. Choose a random string for `WHATSAPP_VERIFY_TOKEN` in `.env`, then restart the API:
   ```bash
   docker compose up -d api
   ```
5. Under **WhatsApp > Configuration > Webhook**, click **Edit**:
   - **Callback URL:** `https://lickorClick.harithzull.my/api/v1/webhooks/whatsapp`
   - **Verify Token:** the exact value of `WHATSAPP_VERIFY_TOKEN`
   - Click **Verify and Save**, then subscribe to the **`messages`** webhook field.
6. Send or forward any suspicious URL to your WhatsApp Business number. The API validates `X-Hub-Signature-256`, deduplicates retries, enforces per-sender sliding-window rate limits using salted SHA-256 phone hashes, runs the sandbox scan, and replies with a bilingual verdict and shareable report link.

---

## Testing & Verification

```bash
# Go API: vet + unit & integration tests (SSRF, typosquatting, redirects, scoring, HMAC webhook, simulator)
cd api && go vet ./... && go test -v ./...

# Playwright Worker: TypeScript check + Vitest unit tests (SSRF guard, APK/form detectors)
cd worker && npm run typecheck && npm test && npm run build

# React Frontend: TypeScript check + production Vite bundle
cd web && npm run typecheck && npm run build

# Validate Docker Compose manifests
docker compose -f docker-compose.yml config -q
docker compose -f docker-compose.yml -f docker-compose.dev.yml config -q
```
