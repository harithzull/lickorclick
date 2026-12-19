package store

import (
	"context"
	"time"

	"github.com/google/uuid"
)

type Brand struct {
	ID              int      `json:"id"`
	Slug            string   `json:"slug"`
	Name            string   `json:"name"`
	Category        string   `json:"category"`
	OfficialDomains []string `json:"officialDomains"`
	Keywords        []string `json:"keywords"`
	Aliases         []string `json:"aliases"`
}

type RedirectHop struct {
	HopIndex       int    `json:"hopIndex"`
	URL            string `json:"url"`
	Domain         string `json:"domain"`
	ResolvedIP     string `json:"resolvedIp,omitempty"`
	StatusCode     int    `json:"statusCode"`
	LocationHeader string `json:"locationHeader,omitempty"`
	IsShortener    bool   `json:"isShortener"`
	SSRFBlocked    bool   `json:"ssrfBlocked"`
	LatencyMs      int    `json:"latencyMs"`
}

type Indicator struct {
	Code     string         `json:"code"`
	Category string         `json:"category"`
	Severity string         `json:"severity"` // info, low, medium, high, critical
	Points   int            `json:"points"`
	Title    string         `json:"title"`
	Detail   string         `json:"detail"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

type NetworkMeta struct {
	ResolvedIPs        []string `json:"resolvedIps,omitempty"`
	ReverseDNS         []string `json:"reverseDns,omitempty"`
	TLSValid           *bool    `json:"tlsValid,omitempty"`
	TLSIssuer          string   `json:"tlsIssuer,omitempty"`
	TLSSubject         string   `json:"tlsSubject,omitempty"`
	TLSNotBefore       string   `json:"tlsNotBefore,omitempty"`
	TLSNotAfter        string   `json:"tlsNotAfter,omitempty"`
	TLSError           string   `json:"tlsError,omitempty"`
	RDAPRegistrar      string   `json:"rdapRegistrar,omitempty"`
	RDAPCreatedAt      string   `json:"rdapCreatedAt,omitempty"`
	DomainAgeDays      *int     `json:"domainAgeDays,omitempty"`
	RDAPError          string   `json:"rdapError,omitempty"`
	FinalHTTPStatus    int      `json:"finalHttpStatus,omitempty"`
	FinalContentType   string   `json:"finalContentType,omitempty"`
	RegistrableDomain  string   `json:"registrableDomain,omitempty"`
	UsesHTTPS          bool     `json:"usesHttps"`
	DowngradedToHTTP   bool     `json:"downgradedToHttp,omitempty"`
	NonStandardPort    bool     `json:"nonStandardPort,omitempty"`
}

type SandboxDownload struct {
	URL               string `json:"url"`
	SuggestedFilename string `json:"suggestedFilename"`
	MimeType          string `json:"mimeType,omitempty"`
	IsExecutable      bool   `json:"isExecutable"`
}

type SandboxFormFinding struct {
	Action               string   `json:"action,omitempty"`
	Method               string   `json:"method,omitempty"`
	CrossOrigin          bool     `json:"crossOrigin"`
	HasPasswordField     bool     `json:"hasPasswordField"`
	HasOTPOrTACField     bool     `json:"hasOtpOrTacField"`
	HasMyKadField        bool     `json:"hasMyKadField"`
	HasCardField         bool     `json:"hasCardField"`
	HasPINField          bool     `json:"hasPinField"`
	MatchedFieldLabels   []string `json:"matchedFieldLabels,omitempty"`
}

type SandboxMeta struct {
	Status              string               `json:"status"` // completed, skipped, failed, timeout
	SkippedReason       string               `json:"skippedReason,omitempty"`
	FinalBrowserURL     string               `json:"finalBrowserUrl,omitempty"`
	PageTitle           string               `json:"pageTitle,omitempty"`
	DetectedTextBrand   string               `json:"detectedTextBrand,omitempty"`
	Downloads           []SandboxDownload    `json:"downloads,omitempty"`
	Forms               []SandboxFormFinding `json:"forms,omitempty"`
	BlockedRequests     int                  `json:"blockedRequests,omitempty"`
	DurationMs          int                  `json:"durationMs,omitempty"`
	Error               string               `json:"error,omitempty"`
}

type Scan struct {
	ID               uuid.UUID     `json:"id"`
	PublicID         string        `json:"publicId"`
	Source           string        `json:"source"`
	InputType        string        `json:"inputType"`
	SubmittedURL     string        `json:"submittedUrl"`
	NormalizedURL    string        `json:"normalizedUrl"`
	URLHash          string        `json:"urlHash"`
	FinalURL         string        `json:"finalUrl,omitempty"`
	FinalDomain      string        `json:"finalDomain,omitempty"`
	Status           string        `json:"status"`
	CurrentStage     string        `json:"currentStage"`
	RiskScore        int           `json:"riskScore"`
	Verdict          string        `json:"verdict"`
	MatchedBrandID   *int          `json:"matchedBrandId,omitempty"`
	MatchedBrandName string        `json:"matchedBrandName,omitempty"`
	IsOfficialDomain bool          `json:"isOfficialDomain"`
	LureCategories   []string      `json:"lureCategories"`
	NetworkMeta      NetworkMeta   `json:"networkMeta"`
	SandboxMeta      SandboxMeta   `json:"sandboxMeta"`
	ScreenshotPath   string        `json:"-"`
	ScreenshotURL    string        `json:"screenshotUrl,omitempty"`
	ScreenshotSHA256 string        `json:"screenshotSha256,omitempty"`
	CacheHit         bool          `json:"cacheHit"`
	ErrorMessage     string        `json:"errorMessage,omitempty"`
	Hops             []RedirectHop `json:"redirectHops"`
	Indicators       []Indicator   `json:"indicators"`
	CreatedAt        time.Time     `json:"createdAt"`
	CompletedAt      *time.Time    `json:"completedAt,omitempty"`
}

type ThreatFeedItem struct {
	ID                int64     `json:"id"`
	PublicID          string    `json:"publicId"`
	RedactedURL       string    `json:"redactedUrl"`
	Domain            string    `json:"domain"`
	Verdict           string    `json:"verdict"`
	RiskScore         int       `json:"riskScore"`
	ImpersonatedBrand string    `json:"impersonatedBrand,omitempty"`
	TopIndicators     []string  `json:"topIndicators"`
	SourceChannel     string    `json:"sourceChannel"`
	CreatedAt         time.Time `json:"createdAt"`
}

type BrandThreatStat struct {
	Brand string `json:"brand"`
	Count int    `json:"count"`
}

type ThreatFeedStats struct {
	TotalScans24h     int               `json:"totalScans24h"`
	HighRiskCount24h  int               `json:"highRiskCount24h"`
	TotalThreats7d    int               `json:"totalThreats7d"`
	TopBrands         []BrandThreatStat `json:"topBrands"`
}

type StageEvent struct {
	PublicID  string    `json:"publicId"`
	Stage     string    `json:"stage"`
	Status    string    `json:"status"`
	Message   string    `json:"message"`
	Progress  int       `json:"progress"`
	RiskScore *int      `json:"riskScore,omitempty"`
	Verdict   string    `json:"verdict,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// Repository abstracts Postgres persistence so tests can swap in an in-memory store.
type Repository interface {
	Ping(ctx context.Context) error
	ListBrands(ctx context.Context) ([]Brand, error)
	CreateScan(ctx context.Context, scan *Scan) error
	UpdateScanStage(ctx context.Context, scanID uuid.UUID, status, stage string) error
	SaveScanResult(ctx context.Context, scan *Scan) error
	GetScanByPublicID(ctx context.Context, publicID string) (*Scan, error)
	FindRecentCompletedScan(ctx context.Context, urlHash string, maxAge time.Duration) (*Scan, error)
	InsertThreatFeedEvent(ctx context.Context, item *ThreatFeedItem, scanID uuid.UUID) error
	ListThreatFeed(ctx context.Context, limit, offset int) ([]ThreatFeedItem, ThreatFeedStats, error)
	RecordWhatsAppMessage(ctx context.Context, waMessageID, senderHash string) (bool, error)
	MarkWhatsAppReplySent(ctx context.Context, waMessageID string, scanID *uuid.UUID) error
}
