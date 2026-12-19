package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/harithzull/lickorclick/api/internal/analyze"
	"github.com/harithzull/lickorclick/api/internal/config"
	"github.com/harithzull/lickorclick/api/internal/httpapi"
	"github.com/harithzull/lickorclick/api/internal/queue"
	"github.com/harithzull/lickorclick/api/internal/ssrf"
	"github.com/harithzull/lickorclick/api/internal/store"
	"github.com/harithzull/lickorclick/api/internal/whatsapp"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg := config.Load()
	if err := cfg.Validate(); err != nil {
		logger.Error("invalid config", "err", err)
		os.Exit(1)
	}

	ctx := context.Background()
	devInMemory := strings.EqualFold(os.Getenv("DEV_INMEMORY"), "true")

	var (
		repo     store.Repository
		broker   queue.Broker
		pgStore  *store.PostgresStore
		rdBroker *queue.RedisBroker
	)

	if devInMemory {
		logger.Warn("running in DEV_INMEMORY mode (no external Postgres/Redis required)")
		repo = store.NewMemoryStore(analyze.DefaultBrands())
		broker = queue.NewMemoryBroker()
		cfg.SandboxEnabled = false
	} else {
		var err error
		for attempt := 1; attempt <= 15; attempt++ {
			pgStore, err = store.NewPostgresStore(ctx, cfg.DatabaseURL)
			if err == nil {
				break
			}
			logger.Warn("waiting for postgres...", "attempt", attempt, "err", err)
			time.Sleep(2 * time.Second)
		}
		if err != nil {
			logger.Error("could not connect to postgres", "err", err)
			os.Exit(1)
		}
		defer pgStore.Close()

		migrationsDir := os.Getenv("MIGRATIONS_DIR")
		if migrationsDir == "" {
			migrationsDir = "./migrations"
		}
		if err := pgStore.RunMigrations(ctx, migrationsDir); err != nil {
			logger.Error("failed running SQL migrations", "dir", migrationsDir, "err", err)
			os.Exit(1)
		}
		logger.Info("postgres connected and migrations applied")
		repo = pgStore

		for attempt := 1; attempt <= 10; attempt++ {
			rdBroker, err = queue.NewRedisBroker(ctx, cfg.RedisURL)
			if err == nil {
				break
			}
			logger.Warn("waiting for redis...", "attempt", attempt, "err", err)
			time.Sleep(1500 * time.Millisecond)
		}
		if err != nil {
			logger.Error("could not connect to redis", "err", err)
			os.Exit(1)
		}
		defer func() { _ = rdBroker.Close() }()
		logger.Info("redis connected")
		broker = rdBroker
	}

	guard := ssrf.NewGuard()
	pipeline := analyze.NewPipeline(cfg, repo, broker, guard, logger)

	var waSender whatsapp.Sender
	graphClient := whatsapp.NewGraphClient(cfg.WhatsAppAccessToken, cfg.WhatsAppPhoneNumberID, cfg.WhatsAppGraphVersion)
	if graphClient.Configured() {
		waSender = graphClient
		logger.Info("meta whatsapp cloud api client enabled")
	} else {
		logger.Info("meta whatsapp cloud api credentials not set; simulator mode remains active")
	}

	srv := httpapi.NewServer(cfg, repo, broker, pipeline, waSender, logger)
	httpServer := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      0, // Required for long-lived SSE streams
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		logger.Info("lickorClick API listening", "port", cfg.Port, "publicBaseUrl", cfg.PublicBaseURL)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("server crashed", "err", err)
			os.Exit(1)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	logger.Info("shutting down API server...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
}
