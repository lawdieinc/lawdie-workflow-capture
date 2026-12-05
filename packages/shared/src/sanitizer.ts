import type { AllowedContentType } from "./schemas.js";

export const MAX_FRAME_BYTES = 10 * 1024 * 1024; // 10 MB
export const MAX_CHUNK_BYTES = 50 * 1024 * 1024; // 50 MB

export interface MagicByteCheckResult {
  valid: boolean;
  reason?: string;
}

export function validateMediaMagicBytes(
  buffer: Uint8Array,
  expectedMime: AllowedContentType
): MagicByteCheckResult {
  if (buffer.byteLength === 0) {
    return { valid: false, reason: "Empty buffer" };
  }

  if (expectedMime === "image/jpeg" || expectedMime === "image/png") {
    if (buffer.byteLength > MAX_FRAME_BYTES) {
      return { valid: false, reason: "Frame exceeds 10 MB limit" };
    }
  } else if (buffer.byteLength > MAX_CHUNK_BYTES) {
    return { valid: false, reason: "Chunk exceeds 50 MB limit" };
  }

  if (expectedMime === "image/jpeg") {
    const ok = buffer.byteLength >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
    return ok ? { valid: true } : { valid: false, reason: "Invalid JPEG magic bytes" };
  }

  if (expectedMime === "image/png") {
    const pngSig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
    const ok =
      buffer.byteLength >= pngSig.length && pngSig.every((byte, idx) => buffer[idx] === byte);
    return ok ? { valid: true } : { valid: false, reason: "Invalid PNG magic bytes" };
  }

  if (expectedMime === "video/webm") {
    const webmSig = [0x1a, 0x45, 0xdf, 0xa3];
    const ok =
      buffer.byteLength >= webmSig.length && webmSig.every((byte, idx) => buffer[idx] === byte);
    return ok ? { valid: true } : { valid: false, reason: "Invalid WebM EBML magic bytes" };
  }

  if (expectedMime === "application/json") {
    try {
      const text = new TextDecoder("utf-8", { fatal: true }).decode(buffer);
      JSON.parse(text);
      return { valid: true };
    } catch {
      return { valid: false, reason: "Invalid UTF-8 JSON" };
    }
  }

  return { valid: false, reason: "Unsupported MIME type" };
}

/**
 * Strips zero-width characters, BiDi overrides, and non-printable ASCII control
 * characters used to hide prompt injections or spoof UI text.
 */
export function stripInvisibleUnicode(input: string): string {
  return input
    .replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, "")
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "");
}

function passesLuhn(digitsOnly: string): boolean {
  if (digitsOnly.length < 13 || digitsOnly.length > 19) return false;
  let sum = 0;
  let alternate = false;
  for (let i = digitsOnly.length - 1; i >= 0; i--) {
    let n = Number(digitsOnly[i]);
    if (Number.isNaN(n)) return false;
    if (alternate) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alternate = !alternate;
  }
  return sum % 10 === 0;
}

/**
 * Redacts common secret & PII formats from window titles, OCR snippets, or user metadata.
 */
export function redactSensitiveText(input: string): string {
  let out = stripInvisibleUnicode(input);

  // AWS Access Key IDs
  out = out.replace(/\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, "[REDACTED_AWS_KEY]");

  // JWTs
  out = out.replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "[REDACTED_JWT]");

  // Bearer / Basic Authorization headers
  out = out.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{12,}/gi, "Bearer [REDACTED_TOKEN]");

  // Common provider API keys (OpenAI/Anthropic/GitHub/Clerk/Stripe)
  out = out.replace(/\b(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|rk_(?:live|test)_[A-Za-z0-9]{16,})\b/g, "[REDACTED_API_KEY]");

  // US SSN (XXX-XX-XXXX)
  out = out.replace(/\b\d{3}-\d{2}-\d{4}\b/g, "[REDACTED_SSN]");

  // Key-value secrets
  out = out.replace(
    /\b(password|passwd|secret|api_key|apikey|access_token|private_key)\s*[:=]\s*[^\s,;]{4,}/gi,
    "$1=[REDACTED]"
  );

  // Luhn-validated payment card numbers (13-19 digits, optional spaces/dashes)
  out = out.replace(/\b(?:\d[ -]*?){13,19}\b/g, (match) => {
    const digits = match.replace(/[^0-9]/g, "");
    return passesLuhn(digits) ? "[REDACTED_CARD]" : match;
  });

  return out;
}

const DEFAULT_SENSITIVE_PATTERNS: RegExp[] = [
  /\b1password\b/i,
  /\bbitwarden\b/i,
  /\blastpass\b/i,
  /\bkeepass\b/i,
  /\bdashlane\b/i,
  /\bkeychain\s*access\b/i,
  /\bincognito\b/i,
  /\binprivate\b/i,
  /\bprivate\s*browsing\b/i,
  /\btwo-factor\b/i,
  /\b2fa\b/i,
  /\bauthenticator\b/i,
];

export function isSensitiveWindowTitle(
  appName: string,
  windowTitle: string,
  customBlocklist: string[] = []
): boolean {
  const combined = stripInvisibleUnicode(`${appName} ${windowTitle}`);
  if (DEFAULT_SENSITIVE_PATTERNS.some((rx) => rx.test(combined))) {
    return true;
  }
  const lowered = combined.toLowerCase();
  return customBlocklist.some((term) => {
    const trimmed = term.trim().toLowerCase();
    return trimmed.length > 0 && lowered.includes(trimmed);
  });
}
