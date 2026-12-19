package queue

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/harithzull/lickorclick/api/internal/store"
)

const (
	SandboxJobQueueKey    = "lickorclick:sandbox:jobs"
	SandboxResultPrefix   = "lickorclick:sandbox:result:"
	StageEventPrefix      = "lickorclick:events:"
	ScanCacheKeyPrefix    = "lickorclick:cache:"
	RateLimitKeyPrefix    = "lickorclick:rl:"
)

type SandboxJob struct {
	ScanID     string `json:"scanId"`
	PublicID   string `json:"publicId"`
	TargetURL  string `json:"targetUrl"`
	TimeoutMs  int    `json:"timeoutMs"`
}

type SandboxResult struct {
	ScanID           string            `json:"scanId"`
	PublicID         string            `json:"publicId"`
	Meta             store.SandboxMeta `json:"meta"`
	ScreenshotPath   string            `json:"screenshotPath,omitempty"`
	ScreenshotSHA256 string            `json:"screenshotSha256,omitempty"`
}

type Broker interface {
	Ping(ctx context.Context) error
	GetCachedPublicID(ctx context.Context, urlHash string) (string, bool, error)
	SetCachedPublicID(ctx context.Context, urlHash, publicID string, ttl time.Duration) error
	AllowSlidingWindow(ctx context.Context, key string, limit int, window time.Duration) (bool, int, error)
	PublishStage(ctx context.Context, ev store.StageEvent) error
	SubscribeStages(ctx context.Context, publicID string) (<-chan store.StageEvent, func(), error)
	DispatchSandboxAndWait(ctx context.Context, job SandboxJob, timeout time.Duration) (*SandboxResult, error)
}

type RedisBroker struct {
	client *redis.Client
}

func NewRedisBroker(ctx context.Context, redisURL string) (*RedisBroker, error) {
	opts, err := redis.ParseURL(redisURL)
	if err != nil {
		return nil, fmt.Errorf("parse redis url: %w", err)
	}
	client := redis.NewClient(opts)
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("ping redis: %w", err)
	}
	return &RedisBroker{client: client}, nil
}

func (r *RedisBroker) Close() error {
	return r.client.Close()
}

func (r *RedisBroker) Ping(ctx context.Context) error {
	return r.client.Ping(ctx).Err()
}

func (r *RedisBroker) GetCachedPublicID(ctx context.Context, urlHash string) (string, bool, error) {
	val, err := r.client.Get(ctx, ScanCacheKeyPrefix+urlHash).Result()
	if err == redis.Nil {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return val, true, nil
}

func (r *RedisBroker) SetCachedPublicID(ctx context.Context, urlHash, publicID string, ttl time.Duration) error {
	return r.client.Set(ctx, ScanCacheKeyPrefix+urlHash, publicID, ttl).Err()
}

// AllowSlidingWindow enforces a Redis sorted-set sliding-window rate limit.
func (r *RedisBroker) AllowSlidingWindow(ctx context.Context, key string, limit int, window time.Duration) (bool, int, error) {
	if limit <= 0 {
		return true, 999, nil
	}
	now := time.Now().UTC()
	nowMs := now.UnixMilli()
	windowStart := now.Add(-window).UnixMilli()
	redisKey := RateLimitKeyPrefix + key

	pipe := r.client.TxPipeline()
	pipe.ZRemRangeByScore(ctx, redisKey, "0", fmt.Sprintf("%d", windowStart))
	countCmd := pipe.ZCard(ctx, redisKey)
	if _, err := pipe.Exec(ctx); err != nil {
		return true, limit, err // fail-open on transient Redis error
	}

	current := int(countCmd.Val())
	if current >= limit {
		return false, 0, nil
	}

	member := fmt.Sprintf("%d-%d", nowMs, now.UnixNano())
	pipe2 := r.client.TxPipeline()
	pipe2.ZAdd(ctx, redisKey, redis.Z{Score: float64(nowMs), Member: member})
	pipe2.PExpire(ctx, redisKey, window+5*time.Second)
	_, _ = pipe2.Exec(ctx)

	return true, limit - current - 1, nil
}

func (r *RedisBroker) PublishStage(ctx context.Context, ev store.StageEvent) error {
	payload, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return r.client.Publish(ctx, StageEventPrefix+ev.PublicID, payload).Err()
}

func (r *RedisBroker) SubscribeStages(ctx context.Context, publicID string) (<-chan store.StageEvent, func(), error) {
	pubsub := r.client.Subscribe(ctx, StageEventPrefix+publicID)
	if _, err := pubsub.Receive(ctx); err != nil {
		_ = pubsub.Close()
		return nil, nil, err
	}

	ch := make(chan store.StageEvent, 16)
	go func() {
		defer close(ch)
		msgCh := pubsub.Channel()
		for {
			select {
			case <-ctx.Done():
				return
			case msg, ok := <-msgCh:
				if !ok {
					return
				}
				var ev store.StageEvent
				if err := json.Unmarshal([]byte(msg.Payload), &ev); err == nil {
					select {
					case ch <- ev:
					default:
					}
				}
			}
		}
	}()

	cleanup := func() {
		_ = pubsub.Close()
	}
	return ch, cleanup, nil
}

// DispatchSandboxAndWait enqueues a Playwright job onto Redis and waits on its dedicated result list.
func (r *RedisBroker) DispatchSandboxAndWait(ctx context.Context, job SandboxJob, timeout time.Duration) (*SandboxResult, error) {
	payload, err := json.Marshal(job)
	if err != nil {
		return nil, err
	}
	resultKey := SandboxResultPrefix + job.ScanID
	if err := r.client.RPush(ctx, SandboxJobQueueKey, payload).Err(); err != nil {
		return nil, fmt.Errorf("enqueue sandbox job: %w", err)
	}

	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	res, err := r.client.BLPop(waitCtx, timeout, resultKey).Result()
	if err != nil {
		return nil, fmt.Errorf("sandbox worker timed out or unavailable: %w", err)
	}
	if len(res) < 2 {
		return nil, fmt.Errorf("empty sandbox response")
	}

	var sbRes SandboxResult
	if err := json.Unmarshal([]byte(res[1]), &sbRes); err != nil {
		return nil, fmt.Errorf("decode sandbox result: %w", err)
	}
	return &sbRes, nil
}

// MemoryBroker provides an in-memory Broker for unit tests and local dev without Redis.
type MemoryBroker struct {
	mu          sync.Mutex
	cache       map[string]cacheEntry
	rateWindows map[string][]time.Time
	subs        map[string][]chan store.StageEvent
	SandboxFn   func(ctx context.Context, job SandboxJob) (*SandboxResult, error)
}

type cacheEntry struct {
	publicID string
	expires  time.Time
}

func NewMemoryBroker() *MemoryBroker {
	return &MemoryBroker{
		cache:       make(map[string]cacheEntry),
		rateWindows: make(map[string][]time.Time),
		subs:        make(map[string][]chan store.StageEvent),
	}
}

func (m *MemoryBroker) Ping(ctx context.Context) error { return nil }

func (m *MemoryBroker) GetCachedPublicID(ctx context.Context, urlHash string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.cache[urlHash]
	if !ok || time.Now().After(e.expires) {
		return "", false, nil
	}
	return e.publicID, true, nil
}

func (m *MemoryBroker) SetCachedPublicID(ctx context.Context, urlHash, publicID string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cache[urlHash] = cacheEntry{publicID: publicID, expires: time.Now().Add(ttl)}
	return nil
}

func (m *MemoryBroker) AllowSlidingWindow(ctx context.Context, key string, limit int, window time.Duration) (bool, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-window)
	var kept []time.Time
	for _, t := range m.rateWindows[key] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= limit {
		m.rateWindows[key] = kept
		return false, 0, nil
	}
	kept = append(kept, now)
	m.rateWindows[key] = kept
	return true, limit - len(kept), nil
}

func (m *MemoryBroker) PublishStage(ctx context.Context, ev store.StageEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ch := range m.subs[ev.PublicID] {
		select {
		case ch <- ev:
		default:
		}
	}
	return nil
}

func (m *MemoryBroker) SubscribeStages(ctx context.Context, publicID string) (<-chan store.StageEvent, func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch := make(chan store.StageEvent, 16)
	m.subs[publicID] = append(m.subs[publicID], ch)
	cleanup := func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		list := m.subs[publicID]
		for i, c := range list {
			if c == ch {
				m.subs[publicID] = append(list[:i], list[i+1:]...)
				close(c)
				break
			}
		}
	}
	return ch, cleanup, nil
}

func (m *MemoryBroker) DispatchSandboxAndWait(ctx context.Context, job SandboxJob, timeout time.Duration) (*SandboxResult, error) {
	if m.SandboxFn != nil {
		return m.SandboxFn(ctx, job)
	}
	return &SandboxResult{
		ScanID:   job.ScanID,
		PublicID: job.PublicID,
		Meta: store.SandboxMeta{
			Status:        "skipped",
			SkippedReason: "sandbox worker disabled in memory mode",
		},
	}, nil
}
