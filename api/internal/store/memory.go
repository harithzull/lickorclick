package store

import (
	"context"
	"sync"
	"time"

	"github.com/google/uuid"
)

// MemoryStore provides a thread-safe in-memory Repository for unit tests and offline dev runs.
type MemoryStore struct {
	mu           sync.RWMutex
	brands       []Brand
	scansByPub   map[string]*Scan
	scansByID    map[uuid.UUID]*Scan
	threatFeed   []ThreatFeedItem
	waMessages   map[string]bool
	nextFeedID   int64
}

func NewMemoryStore(brands []Brand) *MemoryStore {
	return &MemoryStore{
		brands:     brands,
		scansByPub: make(map[string]*Scan),
		scansByID:  make(map[uuid.UUID]*Scan),
		waMessages: make(map[string]bool),
		nextFeedID: 1,
	}
}

func (m *MemoryStore) Ping(ctx context.Context) error { return nil }

func (m *MemoryStore) ListBrands(ctx context.Context) ([]Brand, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Brand, len(m.brands))
	copy(out, m.brands)
	return out, nil
}

func (m *MemoryStore) CreateScan(ctx context.Context, scan *Scan) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if scan.ID == uuid.Nil {
		scan.ID = uuid.New()
	}
	if scan.CreatedAt.IsZero() {
		scan.CreatedAt = time.Now().UTC()
	}
	cp := *scan
	m.scansByPub[scan.PublicID] = &cp
	m.scansByID[scan.ID] = &cp
	return nil
}

func (m *MemoryStore) UpdateScanStage(ctx context.Context, scanID uuid.UUID, status, stage string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if sc, ok := m.scansByID[scanID]; ok {
		sc.Status = status
		sc.CurrentStage = stage
	}
	return nil
}

func (m *MemoryStore) SaveScanResult(ctx context.Context, scan *Scan) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *scan
	cp.Hops = append([]RedirectHop(nil), scan.Hops...)
	cp.Indicators = append([]Indicator(nil), scan.Indicators...)
	m.scansByPub[scan.PublicID] = &cp
	m.scansByID[scan.ID] = &cp
	return nil
}

func (m *MemoryStore) GetScanByPublicID(ctx context.Context, publicID string) (*Scan, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	sc, ok := m.scansByPub[publicID]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *sc
	cp.Hops = append([]RedirectHop(nil), sc.Hops...)
	cp.Indicators = append([]Indicator(nil), sc.Indicators...)
	return &cp, nil
}

func (m *MemoryStore) FindRecentCompletedScan(ctx context.Context, urlHash string, maxAge time.Duration) (*Scan, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cutoff := time.Now().UTC().Add(-maxAge)
	var newest *Scan
	for _, sc := range m.scansByID {
		if sc.URLHash == urlHash && (sc.Status == "completed" || sc.Status == "partial") && sc.CreatedAt.After(cutoff) {
			if newest == nil || sc.CreatedAt.After(newest.CreatedAt) {
				newest = sc
			}
		}
	}
	if newest == nil {
		return nil, ErrNotFound
	}
	cp := *newest
	cp.Hops = append([]RedirectHop(nil), newest.Hops...)
	cp.Indicators = append([]Indicator(nil), newest.Indicators...)
	return &cp, nil
}

func (m *MemoryStore) InsertThreatFeedEvent(ctx context.Context, item *ThreatFeedItem, scanID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *item
	cp.ID = m.nextFeedID
	m.nextFeedID++
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	m.threatFeed = append([]ThreatFeedItem{cp}, m.threatFeed...)
	return nil
}

func (m *MemoryStore) ListThreatFeed(ctx context.Context, limit, offset int) ([]ThreatFeedItem, ThreatFeedStats, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 {
		limit = 25
	}
	start := offset
	if start > len(m.threatFeed) {
		start = len(m.threatFeed)
	}
	end := start + limit
	if end > len(m.threatFeed) {
		end = len(m.threatFeed)
	}
	items := append([]ThreatFeedItem(nil), m.threatFeed[start:end]...)

	brandCounts := make(map[string]int)
	highRisk := 0
	for _, it := range m.threatFeed {
		if it.Verdict == "high_risk" || it.Verdict == "malicious" {
			highRisk++
		}
		if it.ImpersonatedBrand != "" {
			brandCounts[it.ImpersonatedBrand]++
		}
	}
	var top []BrandThreatStat
	for b, c := range brandCounts {
		top = append(top, BrandThreatStat{Brand: b, Count: c})
	}
	return items, ThreatFeedStats{
		TotalScans24h:    len(m.scansByID),
		HighRiskCount24h: highRisk,
		TotalThreats7d:   len(m.threatFeed),
		TopBrands:        top,
	}, nil
}

func (m *MemoryStore) RecordWhatsAppMessage(ctx context.Context, waMessageID, senderHash string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.waMessages[waMessageID] {
		return false, nil
	}
	m.waMessages[waMessageID] = true
	return true, nil
}

func (m *MemoryStore) MarkWhatsAppReplySent(ctx context.Context, waMessageID string, scanID *uuid.UUID) error {
	return nil
}
