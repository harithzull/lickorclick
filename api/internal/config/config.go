package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Port              string
	PublicBaseURL     string
	CORSAllowedOrigin string
	DatabaseURL       string
	RedisURL          string
	ScreenshotsDir    string

	ScanCacheTTL        time.Duration
	SandboxTimeout      time.Duration
	SandboxEnabled      bool
	HTTPTimeout         time.Duration
	MaxRedirects        int
	RateLimitIPPerMin   int
	RateLimitWAPerMin   int
	SimulatorPerMin     int
	PrivacySalt         string
	TrustedProxyHeaders bool

	WhatsAppVerifyToken   string
	WhatsAppAppSecret     string
	WhatsAppAccessToken   string
	WhatsAppPhoneNumberID string
	WhatsAppGraphVersion  string
}

func Load() Config {
	return Config{
		Port:              getEnv("PORT", "8080"),
		PublicBaseURL:     strings.TrimRight(getEnv("PUBLIC_BASE_URL", "https://lickorClick.harithzull.my"), "/"),
		CORSAllowedOrigin: getEnv("CORS_ALLOWED_ORIGIN", "*"),
		DatabaseURL:       getEnv("DATABASE_URL", "postgres://lickorclick:lickorclick@localhost:5432/lickorclick?sslmode=disable"),
		RedisURL:          getEnv("REDIS_URL", "redis://localhost:6379/0"),
		ScreenshotsDir:    getEnv("SCREENSHOTS_DIR", "./data/screenshots"),

		ScanCacheTTL:        time.Duration(getEnvInt("SCAN_CACHE_TTL_SECONDS", 900)) * time.Second,
		SandboxTimeout:      time.Duration(getEnvInt("SANDBOX_TIMEOUT_SECONDS", 25)) * time.Second,
		SandboxEnabled:      getEnvBool("SANDBOX_ENABLED", true),
		HTTPTimeout:         time.Duration(getEnvInt("HTTP_TIMEOUT_SECONDS", 10)) * time.Second,
		MaxRedirects:        getEnvInt("MAX_REDIRECTS", 10),
		RateLimitIPPerMin:   getEnvInt("RATE_LIMIT_IP_PER_MIN", 20),
		RateLimitWAPerMin:   getEnvInt("RATE_LIMIT_WA_PER_MIN", 10),
		SimulatorPerMin:     getEnvInt("RATE_LIMIT_SIMULATOR_PER_MIN", 15),
		PrivacySalt:         getEnv("PRIVACY_SALT", "dev-lickorclick-salt-change-in-prod"),
		TrustedProxyHeaders: getEnvBool("TRUSTED_PROXY_HEADERS", true),

		WhatsAppVerifyToken:   getEnv("WHATSAPP_VERIFY_TOKEN", ""),
		WhatsAppAppSecret:     getEnv("WHATSAPP_APP_SECRET", ""),
		WhatsAppAccessToken:   getEnv("WHATSAPP_ACCESS_TOKEN", ""),
		WhatsAppPhoneNumberID: getEnv("WHATSAPP_PHONE_NUMBER_ID", ""),
		WhatsAppGraphVersion:  getEnv("WHATSAPP_GRAPH_VERSION", "v21.0"),
	}
}

func (c Config) Validate() error {
	if c.Port == "" {
		return fmt.Errorf("PORT cannot be empty")
	}
	if c.MaxRedirects < 1 || c.MaxRedirects > 20 {
		return fmt.Errorf("MAX_REDIRECTS must be between 1 and 20")
	}
	return nil
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func getEnvBool(key string, fallback bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	if v == "" {
		return fallback
	}
	return v == "true" || v == "1" || v == "yes"
}
