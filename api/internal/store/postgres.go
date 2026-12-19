package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrNotFound = errors.New("record not found")

type PostgresStore struct {
	pool *pgxpool.Pool
}

func NewPostgresStore(ctx context.Context, databaseURL string) (*PostgresStore, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	cfg.MaxConns = 15
	cfg.MinConns = 2
	cfg.MaxConnLifetime = 30 * time.Minute

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return &PostgresStore{pool: pool}, nil
}

func (s *PostgresStore) Close() {
	s.pool.Close()
}

func (s *PostgresStore) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

// RunMigrations applies versioned *.sql migration files in lexical order.
func (s *PostgresStore) RunMigrations(ctx context.Context, migrationsDir string) error {
	entries, err := os.ReadDir(migrationsDir)
	if err != nil {
		return fmt.Errorf("read migrations dir %s: %w", migrationsDir, err)
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)

	// Ensure schema_migrations table exists before checking versions.
	_, err = s.pool.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version VARCHAR(64) PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)
	`)
	if err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	for _, name := range files {
		var exists bool
		if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = $1)`, name).Scan(&exists); err != nil {
			return fmt.Errorf("check migration %s: %w", name, err)
		}
		if exists {
			continue
		}

		sqlBytes, err := os.ReadFile(filepath.Join(migrationsDir, name))
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}

		tx, err := s.pool.Begin(ctx)
		if err != nil {
			return fmt.Errorf("begin migration %s: %w", name, err)
		}
		if _, err := tx.Exec(ctx, string(sqlBytes)); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("exec migration %s: %w", name, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, name); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("record migration %s: %w", name, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("commit migration %s: %w", name, err)
		}
	}
	return nil
}

func (s *PostgresStore) ListBrands(ctx context.Context) ([]Brand, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, slug, name, category, official_domains, keywords, aliases
		FROM brand_watchlist
		ORDER BY category, name
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var brands []Brand
	for rows.Next() {
		var b Brand
		if err := rows.Scan(&b.ID, &b.Slug, &b.Name, &b.Category, &b.OfficialDomains, &b.Keywords, &b.Aliases); err != nil {
			return nil, err
		}
		brands = append(brands, b)
	}
	return brands, rows.Err()
}

func (s *PostgresStore) CreateScan(ctx context.Context, scan *Scan) error {
	if scan.ID == uuid.Nil {
		scan.ID = uuid.New()
	}
	if scan.LureCategories == nil {
		scan.LureCategories = []string{}
	}
	netJSON, _ := json.Marshal(scan.NetworkMeta)
	sbJSON, _ := json.Marshal(scan.SandboxMeta)

	_, err := s.pool.Exec(ctx, `
		INSERT INTO scans (
			id, public_id, source, input_type, submitted_url, normalized_url, url_hash,
			status, current_stage, risk_score, lure_categories, network_meta, sandbox_meta, cache_hit
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
	`,
		scan.ID, scan.PublicID, scan.Source, scan.InputType, scan.SubmittedURL,
		scan.NormalizedURL, scan.URLHash, scan.Status, scan.CurrentStage, scan.RiskScore,
		scan.LureCategories, netJSON, sbJSON, scan.CacheHit,
	)
	return err
}

func (s *PostgresStore) UpdateScanStage(ctx context.Context, scanID uuid.UUID, status, stage string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE scans SET status = $2, current_stage = $3 WHERE id = $1
	`, scanID, status, stage)
	return err
}

func (s *PostgresStore) SaveScanResult(ctx context.Context, scan *Scan) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if scan.LureCategories == nil {
		scan.LureCategories = []string{}
	}
	netJSON, _ := json.Marshal(scan.NetworkMeta)
	sbJSON, _ := json.Marshal(scan.SandboxMeta)

	var verdictPtr *string
	if scan.Verdict != "" {
		v := scan.Verdict
		verdictPtr = &v
	}

	_, err = tx.Exec(ctx, `
		UPDATE scans SET
			final_url = $2,
			final_domain = $3,
			status = $4,
			current_stage = $5,
			risk_score = $6,
			verdict = $7,
			matched_brand_id = $8,
			matched_brand_name = $9,
			is_official_domain = $10,
			lure_categories = $11,
			network_meta = $12,
			sandbox_meta = $13,
			screenshot_path = $14,
			screenshot_sha256 = $15,
			error_message = $16,
			completed_at = $17
		WHERE id = $1
	`,
		scan.ID, nullString(scan.FinalURL), nullString(scan.FinalDomain), scan.Status,
		scan.CurrentStage, scan.RiskScore, verdictPtr, scan.MatchedBrandID,
		nullString(scan.MatchedBrandName), scan.IsOfficialDomain, scan.LureCategories,
		netJSON, sbJSON, nullString(scan.ScreenshotPath), nullString(scan.ScreenshotSHA256),
		nullString(scan.ErrorMessage), scan.CompletedAt,
	)
	if err != nil {
		return err
	}

	_, err = tx.Exec(ctx, `DELETE FROM scan_redirect_hops WHERE scan_id = $1`, scan.ID)
	if err != nil {
		return err
	}
	for _, h := range scan.Hops {
		_, err = tx.Exec(ctx, `
			INSERT INTO scan_redirect_hops (
				scan_id, hop_index, url, domain, resolved_ip, status_code,
				location_header, is_shortener, ssrf_blocked, latency_ms
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		`,
			scan.ID, h.HopIndex, h.URL, h.Domain, nullString(h.ResolvedIP),
			h.StatusCode, nullString(h.LocationHeader), h.IsShortener, h.SSRFBlocked, h.LatencyMs,
		)
		if err != nil {
			return err
		}
	}

	_, err = tx.Exec(ctx, `DELETE FROM scan_indicators WHERE scan_id = $1`, scan.ID)
	if err != nil {
		return err
	}
	for _, ind := range scan.Indicators {
		metaJSON, _ := json.Marshal(ind.Metadata)
		if len(metaJSON) == 0 || string(metaJSON) == "null" {
			metaJSON = []byte("{}")
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO scan_indicators (
				scan_id, code, category, severity, points, title, detail, metadata
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		`, scan.ID, ind.Code, ind.Category, ind.Severity, ind.Points, ind.Title, ind.Detail, metaJSON)
		if err != nil {
			return err
		}
	}

	return tx.Commit(ctx)
}

func (s *PostgresStore) GetScanByPublicID(ctx context.Context, publicID string) (*Scan, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT
			id, public_id, source, input_type, submitted_url, normalized_url, url_hash,
			COALESCE(final_url, ''), COALESCE(final_domain, ''), status, current_stage,
			risk_score, COALESCE(verdict, ''), matched_brand_id, COALESCE(matched_brand_name, ''),
			is_official_domain, lure_categories, network_meta, sandbox_meta,
			COALESCE(screenshot_path, ''), COALESCE(screenshot_sha256, ''), cache_hit,
			COALESCE(error_message, ''), created_at, completed_at
		FROM scans
		WHERE public_id = $1
	`, publicID)

	scan, err := scanRow(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if err := s.hydrateScanChildren(ctx, scan); err != nil {
		return nil, err
	}
	return scan, nil
}

func (s *PostgresStore) FindRecentCompletedScan(ctx context.Context, urlHash string, maxAge time.Duration) (*Scan, error) {
	cutoff := time.Now().UTC().Add(-maxAge)
	row := s.pool.QueryRow(ctx, `
		SELECT
			id, public_id, source, input_type, submitted_url, normalized_url, url_hash,
			COALESCE(final_url, ''), COALESCE(final_domain, ''), status, current_stage,
			risk_score, COALESCE(verdict, ''), matched_brand_id, COALESCE(matched_brand_name, ''),
			is_official_domain, lure_categories, network_meta, sandbox_meta,
			COALESCE(screenshot_path, ''), COALESCE(screenshot_sha256, ''), cache_hit,
			COALESCE(error_message, ''), created_at, completed_at
		FROM scans
		WHERE url_hash = $1 AND status IN ('completed', 'partial') AND created_at >= $2
		ORDER BY created_at DESC
		LIMIT 1
	`, urlHash, cutoff)

	scan, err := scanRow(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if err := s.hydrateScanChildren(ctx, scan); err != nil {
		return nil, err
	}
	return scan, nil
}

func (s *PostgresStore) hydrateScanChildren(ctx context.Context, scan *Scan) error {
	hopRows, err := s.pool.Query(ctx, `
		SELECT hop_index, url, domain, COALESCE(resolved_ip, ''), COALESCE(status_code, 0),
		       COALESCE(location_header, ''), is_shortener, ssrf_blocked, latency_ms
		FROM scan_redirect_hops
		WHERE scan_id = $1
		ORDER BY hop_index ASC
	`, scan.ID)
	if err != nil {
		return err
	}
	defer hopRows.Close()

	scan.Hops = []RedirectHop{}
	for hopRows.Next() {
		var h RedirectHop
		if err := hopRows.Scan(&h.HopIndex, &h.URL, &h.Domain, &h.ResolvedIP, &h.StatusCode,
			&h.LocationHeader, &h.IsShortener, &h.SSRFBlocked, &h.LatencyMs); err != nil {
			return err
		}
		scan.Hops = append(scan.Hops, h)
	}

	indRows, err := s.pool.Query(ctx, `
		SELECT code, category, severity, points, title, detail, metadata
		FROM scan_indicators
		WHERE scan_id = $1
		ORDER BY points DESC, id ASC
	`, scan.ID)
	if err != nil {
		return err
	}
	defer indRows.Close()

	scan.Indicators = []Indicator{}
	for indRows.Next() {
		var ind Indicator
		var metaBytes []byte
		if err := indRows.Scan(&ind.Code, &ind.Category, &ind.Severity, &ind.Points, &ind.Title, &ind.Detail, &metaBytes); err != nil {
			return err
		}
		if len(metaBytes) > 0 {
			_ = json.Unmarshal(metaBytes, &ind.Metadata)
		}
		scan.Indicators = append(scan.Indicators, ind)
	}

	return nil
}

func (s *PostgresStore) InsertThreatFeedEvent(ctx context.Context, item *ThreatFeedItem, scanID uuid.UUID) error {
	if item.TopIndicators == nil {
		item.TopIndicators = []string{}
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO threat_feed_events (
			scan_id, public_id, redacted_url, domain, verdict, risk_score,
			impersonated_brand, top_indicators, source_channel
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
	`,
		scanID, item.PublicID, item.RedactedURL, item.Domain, item.Verdict,
		item.RiskScore, nullString(item.ImpersonatedBrand), item.TopIndicators, item.SourceChannel,
	)
	return err
}

func (s *PostgresStore) ListThreatFeed(ctx context.Context, limit, offset int) ([]ThreatFeedItem, ThreatFeedStats, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	if offset < 0 {
		offset = 0
	}

	rows, err := s.pool.Query(ctx, `
		SELECT id, public_id, redacted_url, domain, verdict, risk_score,
		       COALESCE(impersonated_brand, ''), top_indicators, source_channel, created_at
		FROM threat_feed_events
		ORDER BY created_at DESC
		LIMIT $1 OFFSET $2
	`, limit, offset)
	if err != nil {
		return nil, ThreatFeedStats{}, err
	}
	defer rows.Close()

	items := []ThreatFeedItem{}
	for rows.Next() {
		var it ThreatFeedItem
		if err := rows.Scan(&it.ID, &it.PublicID, &it.RedactedURL, &it.Domain, &it.Verdict,
			&it.RiskScore, &it.ImpersonatedBrand, &it.TopIndicators, &it.SourceChannel, &it.CreatedAt); err != nil {
			return nil, ThreatFeedStats{}, err
		}
		items = append(items, it)
	}

	var stats ThreatFeedStats
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM scans WHERE created_at >= NOW() - INTERVAL '24 hours'`).Scan(&stats.TotalScans24h)
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM threat_feed_events WHERE created_at >= NOW() - INTERVAL '24 hours' AND verdict IN ('high_risk', 'malicious')`).Scan(&stats.HighRiskCount24h)
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM threat_feed_events WHERE created_at >= NOW() - INTERVAL '7 days'`).Scan(&stats.TotalThreats7d)

	brandRows, err := s.pool.Query(ctx, `
		SELECT impersonated_brand, COUNT(*) AS cnt
		FROM threat_feed_events
		WHERE impersonated_brand IS NOT NULL AND impersonated_brand <> ''
		  AND created_at >= NOW() - INTERVAL '7 days'
		GROUP BY impersonated_brand
		ORDER BY cnt DESC
		LIMIT 6
	`)
	if err == nil {
		defer brandRows.Close()
		stats.TopBrands = []BrandThreatStat{}
		for brandRows.Next() {
			var bs BrandThreatStat
			if err := brandRows.Scan(&bs.Brand, &bs.Count); err == nil {
				stats.TopBrands = append(stats.TopBrands, bs)
			}
		}
	}

	return items, stats, nil
}

func (s *PostgresStore) RecordWhatsAppMessage(ctx context.Context, waMessageID, senderHash string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO whatsapp_messages (wa_message_id, sender_hash)
		VALUES ($1, $2)
		ON CONFLICT (wa_message_id) DO NOTHING
	`, waMessageID, senderHash)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s *PostgresStore) MarkWhatsAppReplySent(ctx context.Context, waMessageID string, scanID *uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE whatsapp_messages SET reply_sent = TRUE, scan_id = $2 WHERE wa_message_id = $1
	`, waMessageID, scanID)
	return err
}

func scanRow(row pgx.Row) (*Scan, error) {
	var sc Scan
	var netBytes, sbBytes []byte
	err := row.Scan(
		&sc.ID, &sc.PublicID, &sc.Source, &sc.InputType, &sc.SubmittedURL,
		&sc.NormalizedURL, &sc.URLHash, &sc.FinalURL, &sc.FinalDomain, &sc.Status,
		&sc.CurrentStage, &sc.RiskScore, &sc.Verdict, &sc.MatchedBrandID,
		&sc.MatchedBrandName, &sc.IsOfficialDomain, &sc.LureCategories,
		&netBytes, &sbBytes, &sc.ScreenshotPath, &sc.ScreenshotSHA256,
		&sc.CacheHit, &sc.ErrorMessage, &sc.CreatedAt, &sc.CompletedAt,
	)
	if err != nil {
		return nil, err
	}
	if len(netBytes) > 0 {
		_ = json.Unmarshal(netBytes, &sc.NetworkMeta)
	}
	if len(sbBytes) > 0 {
		_ = json.Unmarshal(sbBytes, &sc.SandboxMeta)
	}
	if sc.LureCategories == nil {
		sc.LureCategories = []string{}
	}
	return &sc, nil
}

func nullString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
