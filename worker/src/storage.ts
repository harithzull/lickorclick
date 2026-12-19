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
