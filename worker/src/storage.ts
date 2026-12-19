import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

export async function saveScreenshot(
  screenshotsDir: string,
  publicId: string,
  pngBuffer: Buffer,
): Promise<{ screenshotPath: string; sha256: string }> {
  const safeId = publicId.replace(/[^a-zA-Z0-9_-]/g, '');
  if (!safeId) {
    throw new Error('Invalid publicId for screenshot filename');
  }
  await fs.mkdir(screenshotsDir, { recursive: true });
  const filename = `${safeId}.png`;
  const fullPath = path.join(screenshotsDir, filename);
  await fs.writeFile(fullPath, pngBuffer, { mode: 0o644 });
  const sha256 = crypto.createHash('sha256').update(pngBuffer).digest('hex');
  return { screenshotPath: filename, sha256 };
}

export async function pruneOldScreenshots(
  screenshotsDir: string,
  maxAgeMs = 7 * 24 * 60 * 60 * 1000,
): Promise<number> {
  let removed = 0;
  try {
    const entries = await fs.readdir(screenshotsDir);
    const cutoff = Date.now() - maxAgeMs;
    for (const file of entries) {
      if (!file.endsWith('.png')) continue;
      const fullPath = path.join(screenshotsDir, file);
      const st = await fs.stat(fullPath).catch(() => null);
      if (st && st.isFile() && st.mtimeMs < cutoff) {
        await fs.unlink(fullPath).catch(() => {});
        removed++;
      }
    }
  } catch {
    // Directory may not exist yet; safe to ignore
  }
  return removed;
}
