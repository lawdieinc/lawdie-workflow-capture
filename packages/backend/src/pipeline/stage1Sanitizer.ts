import sharp from "sharp";
import {
  buildProcessedObjectKey,
  isSensitiveWindowTitle,
  redactSensitiveText,
  validateMediaMagicBytes,
  type AllowedContentType,
} from "@lawdie/shared";
import type { FrameJobPayload, StorageRepository } from "../aws/storage.js";

export interface SanitizedFrameResult {
  skipped: boolean;
  skipReason?: string;
  processedKey?: string;
  sanitizedJpegBase64?: string;
  sanitizedAppName: string;
  sanitizedWindowTitle: string;
}

function inferMimeFromKey(rawKey: string): AllowedContentType {
  if (rawKey.endsWith(".png")) return "image/png";
  if (rawKey.endsWith(".jpg")) return "image/jpeg";
  throw new Error(`Unsupported frame extension for key: ${rawKey}`);
}

export async function runStage1Sanitizer(
  storage: StorageRepository,
  job: FrameJobPayload
): Promise<SanitizedFrameResult> {
  const sanitizedAppName = redactSensitiveText(job.activeAppName).slice(0, 120);
  const sanitizedWindowTitle = redactSensitiveText(job.activeWindowTitle).slice(0, 240);

  if (isSensitiveWindowTitle(sanitizedAppName, sanitizedWindowTitle)) {
    await storage.writeAuditEvent({
      tenantId: job.tenantId,
      userId: job.userId,
      sessionId: job.sessionId,
      eventType: "PRIVACY_WINDOW_SKIPPED",
      detail: { frameId: job.frameId, reason: "Sensitive app/window title matched blocklist" },
      createdAtMs: Date.now(),
    });
    return {
      skipped: true,
      skipReason: "Sensitive window title blocked",
      sanitizedAppName,
      sanitizedWindowTitle,
    };
  }

  const rawBytes = await storage.getRawObject(job.tenantId, job.userId, job.rawKey);
  const expectedMime = inferMimeFromKey(job.rawKey);
  const magic = validateMediaMagicBytes(rawBytes, expectedMime);
  if (!magic.valid) {
    await storage.writeAuditEvent({
      tenantId: job.tenantId,
      userId: job.userId,
      sessionId: job.sessionId,
      eventType: "SECURITY_INVALID_MEDIA_REJECTED",
      detail: { frameId: job.frameId, reason: magic.reason ?? "Invalid media" },
      createdAtMs: Date.now(),
    });
    return {
      skipped: true,
      skipReason: magic.reason ?? "Invalid media",
      sanitizedAppName,
      sanitizedWindowTitle,
    };
  }

  // Re-encode via sharp to strip EXIF, comments, XMP, and any polyglot trailing bytes
  const cleanJpeg = await sharp(rawBytes, { limitInputPixels: 33_177_600 })
    .rotate()
    .resize({ width: 1280, withoutEnlargement: true })
    .jpeg({ quality: 80, mozjpeg: true })
    .toBuffer();

  const processedKey = buildProcessedObjectKey(
    job.tenantId,
    job.userId,
    job.sessionId,
    "frames",
    job.frameId,
    ".jpg"
  );

  await storage.putProcessedObject(
    job.tenantId,
    job.userId,
    processedKey,
    cleanJpeg,
    "image/jpeg"
  );

  return {
    skipped: false,
    processedKey,
    sanitizedJpegBase64: cleanJpeg.toString("base64"),
    sanitizedAppName,
    sanitizedWindowTitle,
  };
}
