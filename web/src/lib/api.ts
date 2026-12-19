import {
  BrandWatchlistItem,
  CreateScanResponse,
  ScanReport,
  SimulatorResponse,
  StageEvent,
  ThreatFeedResponse,
} from './types';

const API_BASE = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/$/, '');

async function requestJSON<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers || {}),
    },
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg =
      typeof data?.error === 'string'
        ? data.error
        : `Request failed with status ${res.status}`;
    throw new Error(msg);
  }
  return data as T;
}

export function createScan(input: string, forceRescan = false): Promise<CreateScanResponse> {
  return requestJSON<CreateScanResponse>('/api/v1/scans', {
    method: 'POST',
    body: JSON.stringify({ input, forceRescan }),
  });
}

export function getScanReport(publicId: string): Promise<ScanReport> {
  return requestJSON<ScanReport>(`/api/v1/scans/${encodeURIComponent(publicId)}`);
}

export function getThreatFeed(limit = 25, offset = 0): Promise<ThreatFeedResponse> {
  return requestJSON<ThreatFeedResponse>(
    `/api/v1/threat-feed?limit=${limit}&offset=${offset}`,
  );
}

export function getBrands(): Promise<{ brands: BrandWatchlistItem[] }> {
  return requestJSON<{ brands: BrandWatchlistItem[] }>('/api/v1/brands');
}

export function sendSimulatorMessage(message: string): Promise<SimulatorResponse> {
  return requestJSON<SimulatorResponse>('/api/v1/simulator/whatsapp', {
    method: 'POST',
    body: JSON.stringify({ message }),
  });
}

export function sendBotReply(message: string): Promise<SimulatorResponse> {
  return requestJSON<SimulatorResponse>('/api/v1/bot/reply', {
    method: 'POST',
    body: JSON.stringify({ message }),
  });
}

export function subscribeScanEvents(
  publicId: string,
  onEvent: (ev: StageEvent) => void,
  onError?: () => void,
): () => void {
  const url = `${API_BASE}/api/v1/scans/${encodeURIComponent(publicId)}/events`;
  const source = new EventSource(url);

  source.addEventListener('stage', (raw) => {
    try {
      const parsed = JSON.parse((raw as MessageEvent).data) as StageEvent;
      onEvent(parsed);
      if (
        parsed.stage === 'completed' ||
        parsed.status === 'completed' ||
        parsed.status === 'partial' ||
        parsed.status === 'failed'
      ) {
        source.close();
      }
    } catch {
      // ignore malformed SSE chunk
    }
  });

  source.onerror = () => {
    source.close();
    if (onError) onError();
  };

  return () => {
    source.close();
  };
}

export function getScreenshotFullUrl(relativeOrAbsolute?: string): string {
  if (!relativeOrAbsolute) return '';
  if (relativeOrAbsolute.startsWith('http://') || relativeOrAbsolute.startsWith('https://')) {
    return relativeOrAbsolute;
  }
  return `${API_BASE}${relativeOrAbsolute}`;
}
