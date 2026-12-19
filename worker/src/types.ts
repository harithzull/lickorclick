export interface SandboxJob {
  scanId: string;
  publicId: string;
  targetUrl: string;
  timeoutMs: number;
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
  status: 'completed' | 'skipped' | 'failed' | 'timeout';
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

export interface SandboxResult {
  scanId: string;
  publicId: string;
  meta: SandboxMeta;
  screenshotPath?: string;
  screenshotSha256?: string;
}

export interface RawFormInput {
  type: string;
  name: string;
  id: string;
  placeholder: string;
  autocomplete: string;
  labelText: string;
}

export interface RawFormDescriptor {
  action: string;
  method: string;
  inputs: RawFormInput[];
}
