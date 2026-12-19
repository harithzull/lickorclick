import { Redis } from 'ioredis';
import { closeBrowser, visitInSandbox } from './browser.js';
import { pruneOldScreenshots } from './storage.js';
import { SandboxJob, SandboxResult } from './types.js';

const REDIS_URL = process.env.REDIS_URL || 'redis://localhost:6379/0';
const SCREENSHOTS_DIR = process.env.SCREENSHOTS_DIR || './data/screenshots';
const JOB_QUEUE_KEY = 'lickorclick:sandbox:jobs';
const RESULT_PREFIX = 'lickorclick:sandbox:result:';

let shuttingDown = false;

async function main() {
  const consumer = new Redis(REDIS_URL, { maxRetriesPerRequest: null });
  const publisher = new Redis(REDIS_URL, { maxRetriesPerRequest: null });

  console.log(`[worker] lickorClick Playwright sandbox started (queue=${JOB_QUEUE_KEY})`);

  // Prune screenshots older than 7 days on startup and every 6 hours to keep disk bounded
  void pruneOldScreenshots(SCREENSHOTS_DIR);
  const pruneInterval = setInterval(() => {
    void pruneOldScreenshots(SCREENSHOTS_DIR);
  }, 6 * 60 * 60 * 1000);
  pruneInterval.unref?.();

  const shutdown = async (sig: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    clearInterval(pruneInterval);
    console.log(`[worker] received ${sig}, shutting down cleanly...`);
    await closeBrowser();
    await consumer.quit().catch(() => {});
    await publisher.quit().catch(() => {});
    process.exit(0);
  };

  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));

  while (!shuttingDown) {
    try {
      const popped = await consumer.blpop(JOB_QUEUE_KEY, 5);
      if (!popped || popped.length < 2) {
        continue;
      }

      let job: SandboxJob;
      try {
        job = JSON.parse(popped[1]) as SandboxJob;
      } catch (err) {
        console.error('[worker] invalid job JSON:', err);
        continue;
      }

      console.log(`[worker] scanning publicId=${job.publicId} url=${job.targetUrl}`);
      let result: SandboxResult;
      try {
        result = await visitInSandbox(job, SCREENSHOTS_DIR);
      } catch (err) {
        result = {
          scanId: job.scanId,
          publicId: job.publicId,
          meta: {
            status: 'failed',
            error: (err as Error).message,
          },
        };
      }

      const resultKey = `${RESULT_PREFIX}${job.scanId}`;
      await publisher.rpush(resultKey, JSON.stringify(result));
      await publisher.expire(resultKey, 120);
      console.log(
        `[worker] completed publicId=${job.publicId} status=${result.meta.status} downloads=${result.meta.downloads?.length ?? 0} forms=${result.meta.forms?.length ?? 0}`,
      );
    } catch (err) {
      if (!shuttingDown) {
        console.error('[worker] loop error:', err);
        await new Promise((r) => setTimeout(r, 1500));
      }
    }
  }
}

void main();
