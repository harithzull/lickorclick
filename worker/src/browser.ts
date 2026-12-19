import { chromium, Browser } from 'playwright';
import {
  analyzeFormDescriptors,
  detectMalaysianBrandInDOM,
  isExecutableDownload,
} from './detectors.js';
import { validateUrlForSandbox } from './ssrfGuard.js';
import { saveScreenshot } from './storage.js';
import {
  RawFormDescriptor,
  SandboxDownload,
  SandboxJob,
  SandboxResult,
} from './types.js';

let sharedBrowser: Browser | null = null;
let browserScanCount = 0;
let idleCloseTimer: NodeJS.Timeout | null = null;

const MAX_SCANS_BEFORE_RECYCLE = 15;
const BROWSER_IDLE_TTL_MS = 180_000;

function scheduleIdleClose(): void {
  if (idleCloseTimer) {
    clearTimeout(idleCloseTimer);
  }
  idleCloseTimer = setTimeout(() => {
    void closeBrowser();
  }, BROWSER_IDLE_TTL_MS);
  idleCloseTimer.unref?.();
}

async function getBrowser(): Promise<Browser> {
  if (sharedBrowser && sharedBrowser.isConnected() && browserScanCount < MAX_SCANS_BEFORE_RECYCLE) {
    return sharedBrowser;
  }
  await closeBrowser();
  sharedBrowser = await chromium.launch({
    headless: true,
    args: [
      '--no-sandbox',
      '--disable-setuid-sandbox',
      '--disable-dev-shm-usage',
      '--disable-gpu',
      '--disable-extensions',
      '--disable-background-networking',
      '--disable-sync',
      '--disable-translate',
      '--mute-audio',
      '--no-first-run',
    ],
  });
  browserScanCount = 0;
  return sharedBrowser;
}

export async function closeBrowser(): Promise<void> {
  if (idleCloseTimer) {
    clearTimeout(idleCloseTimer);
    idleCloseTimer = null;
  }
  if (sharedBrowser) {
    await sharedBrowser.close().catch(() => {});
    sharedBrowser = null;
    browserScanCount = 0;
  }
}

export async function visitInSandbox(
  job: SandboxJob,
  screenshotsDir: string,
): Promise<SandboxResult> {
  const startedAt = Date.now();
  const timeoutMs = Math.min(Math.max(job.timeoutMs || 18000, 5000), 25000);

  // Pre-flight SSRF check before opening Chromium context
  const initialCheck = await validateUrlForSandbox(job.targetUrl);
  if (!initialCheck.allowed) {
    return {
      scanId: job.scanId,
      publicId: job.publicId,
      meta: {
        status: 'skipped',
        skippedReason: `SSRF guard blocked target: ${initialCheck.reason}`,
        durationMs: Date.now() - startedAt,
      },
    };
  }

  const browser = await getBrowser();
  const context = await browser.newContext({
    viewport: { width: 1280, height: 720 },
    userAgent:
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
    locale: 'ms-MY',
    timezoneId: 'Asia/Kuala_Lumpur',
    acceptDownloads: true,
    ignoreHTTPSErrors: true,
    serviceWorkers: 'block',
    javaScriptEnabled: true,
  });

  const downloads: SandboxDownload[] = [];
  let blockedRequests = 0;

  try {
    // Route-level SSRF protection on EVERY subresource, XHR, script, image, and redirect
    await context.route('**/*', async (route) => {
      const reqUrl = route.request().url();
      if (reqUrl.startsWith('data:') || reqUrl.startsWith('blob:') || reqUrl === 'about:blank') {
        await route.continue();
        return;
      }
      const check = await validateUrlForSandbox(reqUrl);
      if (!check.allowed) {
        blockedRequests++;
        await route.abort('blockedbyclient');
        return;
      }
      await route.continue();
    });

    const page = await context.newPage();
    page.setDefaultTimeout(Math.min(timeoutMs, 15000));
    page.setDefaultNavigationTimeout(Math.min(timeoutMs, 15000));

    // Intercept forced downloads immediately and cancel saving malicious binaries
    page.on('download', async (download) => {
      const url = download.url();
      const suggested = download.suggestedFilename() || 'unknown';
      downloads.push({
        url,
        suggestedFilename: suggested,
        isExecutable: isExecutableDownload(suggested, '', url),
      });
      await download.cancel().catch(() => {});
    });

    // Also inspect response headers for forced attachment/APK downloads
    page.on('response', (resp) => {
      const headers = resp.headers();
      const ct = headers['content-type'] || '';
      const cd = headers['content-disposition'] || '';
      const url = resp.url();
      if (
        ct.toLowerCase().includes('application/vnd.android.package-archive') ||
        cd.toLowerCase().includes('attachment')
      ) {
        const match = /filename\*?=(?:UTF-8'')?"?([^";\r\n]+)"?/i.exec(cd);
        const filename = match ? decodeURIComponent(match[1]) : url.split('/').pop()?.split('?')[0] || 'download';
        const isExec = isExecutableDownload(filename, ct, url);
        if (isExec && !downloads.some((d) => d.url === url)) {
          downloads.push({
            url,
            suggestedFilename: filename,
            mimeType: ct,
            isExecutable: true,
          });
        }
      }
    });

    // Dismiss any alert/confirm/prompt dialogs automatically
    page.on('dialog', (dialog) => {
      dialog.dismiss().catch(() => {});
    });

    let navError = '';
    try {
      await page.goto(job.targetUrl, {
        waitUntil: 'domcontentloaded',
        timeout: Math.min(timeoutMs - 3000, 14000),
      });
      await page.waitForLoadState('networkidle', { timeout: 3500 }).catch(() => {});
    } catch (err) {
      navError = (err as Error).message;
      // Direct download URLs often trigger Playwright "Download is starting" nav error — that's expected!
      if (!navError.includes('Download is starting') && downloads.length === 0) {
        return {
          scanId: job.scanId,
          publicId: job.publicId,
          meta: {
            status: navError.toLowerCase().includes('timeout') ? 'timeout' : 'failed',
            finalBrowserUrl: page.url(),
            downloads,
            blockedRequests,
            durationMs: Date.now() - startedAt,
            error: navError,
          },
        };
      }
    }

    const finalBrowserUrl = page.url();
    const pageTitle = await page.title().catch(() => '');

    const { bodySnippet, rawForms } = await page
      .evaluate(() => {
        const bodyText = (document.body?.innerText || '').slice(0, 3000);
        const formEls = Array.from(document.querySelectorAll('form'));
        const forms: RawFormDescriptor[] = [];

        const extractInputs = (root: ParentNode) => {
          const inputs = Array.from(root.querySelectorAll('input, textarea, select'));
          return inputs.map((el) => {
            const input = el as HTMLInputElement;
            let labelText = '';
            if (input.id) {
              const lbl = document.querySelector(`label[for="${CSS.escape(input.id)}"]`);
              if (lbl) labelText = (lbl.textContent || '').trim();
            }
            if (!labelText) {
              const parentLabel = input.closest('label');
              if (parentLabel) labelText = (parentLabel.textContent || '').trim();
            }
            return {
              type: input.type || '',
              name: input.name || '',
              id: input.id || '',
              placeholder: input.placeholder || '',
              autocomplete: input.autocomplete || '',
              labelText: labelText.slice(0, 120),
            };
          });
        };

        for (const f of formEls) {
          forms.push({
            action: f.getAttribute('action') || '',
            method: f.getAttribute('method') || 'GET',
            inputs: extractInputs(f),
          });
        }

        // Also catch SPA phishing forms without a <form> wrapper
        if (formEls.length === 0) {
          const looseInputs = extractInputs(document);
          if (looseInputs.length > 0) {
            forms.push({ action: '', method: 'POST', inputs: looseInputs });
          }
        }

        return { bodySnippet: bodyText, rawForms: forms };
      })
      .catch(() => ({ bodySnippet: '', rawForms: [] as RawFormDescriptor[] }));

    const formFindings = analyzeFormDescriptors(rawForms, finalBrowserUrl);
    const detectedTextBrand = detectMalaysianBrandInDOM(pageTitle, bodySnippet);

    let screenshotPath: string | undefined;
    let screenshotSha256: string | undefined;
    try {
      const png = await page.screenshot({ type: 'png', fullPage: false, timeout: 4000 });
      const saved = await saveScreenshot(screenshotsDir, job.publicId, png);
      screenshotPath = saved.screenshotPath;
      screenshotSha256 = saved.sha256;
    } catch {
      // Screenshot may fail on direct download pages with no rendered DOM; non-fatal.
    }

    return {
      scanId: job.scanId,
      publicId: job.publicId,
      screenshotPath,
      screenshotSha256,
      meta: {
        status: 'completed',
        finalBrowserUrl,
        pageTitle,
        detectedTextBrand: detectedTextBrand || undefined,
        downloads,
        forms: formFindings,
        blockedRequests,
        durationMs: Date.now() - startedAt,
      },
    };
  } finally {
    await context.close().catch(() => {});
    browserScanCount++;
    scheduleIdleClose();
  }
}
