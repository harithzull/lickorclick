export type Verdict =
  | 'safe'
  | 'low_risk'
  | 'suspicious'
  | 'high_risk'
  | 'malicious'
  | 'blocked_ssrf'
  | '';

export interface RedirectHop {
  hopIndex: number;
  url: string;
  domain: string;
  resolvedIp?: string;
  statusCode: number;
  locationHeader?: string;
  isShortener: boolean;
  ssrfBlocked: boolean;
  latencyMs: number;
}

export interface Indicator {
  code: string;
  category: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  points: number;
  title: string;
  detail: string;
  metadata?: Record<string, unknown>;
}

export interface NetworkMeta {
  resolvedIps?: string[];
  reverseDns?: string[];
  tlsValid?: boolean;
  tlsIssuer?: string;
  tlsSubject?: string;
  tlsNotBefore?: string;
  tlsNotAfter?: string;
  tlsError?: string;
  rdapRegistrar?: string;
  rdapCreatedAt?: string;
  domainAgeDays?: number;
  rdapError?: string;
  finalHttpStatus?: number;
  finalContentType?: string;
  registrableDomain?: string;
  usesHttps: boolean;
  downgradedToHttp?: boolean;
  nonStandardPort?: boolean;
}

export interface SandboxDownload {
  url: string;
  suggestedFilename: string;
  mimeType?: string;
  isExecutable: boolean;
}

export interface SandboxFormFinding {
  action?: string;
  method?: string;
  crossOrigin: boolean;
  hasPasswordField: boolean;
  hasOtpOrTacField: boolean;
  hasMyKadField: boolean;
  hasCardField: boolean;
  hasPinField: boolean;
  matchedFieldLabels?: string[];
}

export interface SandboxMeta {
  status: string;
  skippedReason?: string;
  finalBrowserUrl?: string;
  pageTitle?: string;
  detectedTextBrand?: string;
  downloads?: SandboxDownload[];
  forms?: SandboxFormFinding[];
  blockedRequests?: number;
  durationMs?: number;
  error?: string;
}

export interface ScanReport {
  id: string;
  publicId: string;
  source: string;
  inputType: string;
  submittedUrl: string;
  normalizedUrl: string;
  urlHash: string;
  finalUrl?: string;
  finalDomain?: string;
  status: 'queued' | 'running' | 'completed' | 'partial' | 'failed';
  currentStage: string;
  riskScore: number;
  verdict: Verdict;
  matchedBrandName?: string;
  isOfficialDomain: boolean;
  lureCategories: string[];
  networkMeta: NetworkMeta;
  sandboxMeta: SandboxMeta;
  screenshotUrl?: string;
  screenshotSha256?: string;
  cacheHit: boolean;
  errorMessage?: string;
  redirectHops: RedirectHop[];
  indicators: Indicator[];
  createdAt: string;
  completedAt?: string;
}

export interface CreateScanResponse {
  publicId: string;
  status: string;
  currentStage: string;
  cacheHit: boolean;
  extractedUrl: string;
  inputType: string;
  lureCategories: string[];
  streamUrl: string;
  reportUrl: string;
  scan: ScanReport;
}

export interface StageEvent {
  publicId: string;
  stage: string;
  status: string;
  message: string;
  progress: number;
  riskScore?: number;
  verdict?: Verdict;
  timestamp: string;
}

export interface ThreatFeedItem {
  id: number;
  publicId: string;
  redactedUrl: string;
  domain: string;
  verdict: Verdict;
  riskScore: number;
  impersonatedBrand?: string;
  topIndicators: string[];
  sourceChannel: string;
  createdAt: string;
}

export interface ThreatFeedStats {
  totalScans24h: number;
  highRiskCount24h: number;
  totalThreats7d: number;
  topBrands: Array<{ brand: string; count: number }>;
}

export interface ThreatFeedResponse {
  items: ThreatFeedItem[];
  stats: ThreatFeedStats;
}

export interface BrandWatchlistItem {
  id: number;
  slug: string;
  name: string;
  category: string;
  officialDomains: string[];
}

export interface SimulatorResponse {
  hasUrl: boolean;
  botReply: string;
  language: string;
  publicId?: string;
  reportUrl?: string;
  scan?: ScanReport;
  respondedAt: string;
}
