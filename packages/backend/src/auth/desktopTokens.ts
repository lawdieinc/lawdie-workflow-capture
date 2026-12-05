import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { assertSafeId } from "@lawdie/shared";

export const DESKTOP_ACCESS_TTL_MS = 15 * 60 * 1000;
export const DESKTOP_REFRESH_TTL_MS = 30 * 24 * 60 * 60 * 1000;
export const AUTH_CODE_TTL_MS = 60 * 1000;

export const DESKTOP_TOKEN_ISSUER = "lawdie-workflow-capture";
export const DESKTOP_TOKEN_AUDIENCE = "lawdie-workflow-api";

export interface DesktopTokenClaims {
  sub: string;
  org_id: string;
  sid: string;
}

export function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

export function randomTokenString(bytes = 32): string {
  return randomBytes(bytes).toString("base64url");
}

export function validateState(state: string): string {
  if (!/^[A-Za-z0-9_-]{16,128}$/.test(state)) {
    throw new Error("Invalid OAuth state parameter");
  }
  return state;
}

export function validateCodeChallenge(challenge: string): string {
  if (!/^[A-Za-z0-9_-]{43,128}$/.test(challenge)) {
    throw new Error("Invalid PKCE code_challenge");
  }
  return challenge;
}

export function validateLoopbackRedirectUri(uri: string): string {
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    throw new Error("Invalid redirect_uri URL");
  }
  if (parsed.protocol !== "http:") {
    throw new Error("redirect_uri must use http://127.0.0.1");
  }
  if (parsed.hostname !== "127.0.0.1") {
    throw new Error("redirect_uri host must be 127.0.0.1");
  }
  if (parsed.pathname !== "/callback" || parsed.search || parsed.hash) {
    throw new Error("redirect_uri must point strictly to /callback");
  }
  const port = Number(parsed.port);
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    throw new Error("redirect_uri port must be between 1024 and 65535");
  }
  return `http://127.0.0.1:${port}/callback`;
}

export function verifyPkceS256(codeVerifier: string, expectedChallenge: string): boolean {
  if (
    typeof codeVerifier !== "string" ||
    codeVerifier.length < 43 ||
    codeVerifier.length > 128 ||
    !/^[A-Za-z0-9._~-]+$/.test(codeVerifier)
  ) {
    return false;
  }
  if (!/^[A-Za-z0-9_-]{43,128}$/.test(expectedChallenge)) {
    return false;
  }
  const actualDigest = createHash("sha256").update(codeVerifier, "ascii").digest("base64url");
  const actualBuf = Buffer.from(actualDigest, "utf8");
  const expectedBuf = Buffer.from(expectedChallenge, "utf8");
  if (actualBuf.length !== expectedBuf.length) {
    return false;
  }
  return timingSafeEqual(actualBuf, expectedBuf);
}

function b64UrlJson(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64url");
}

function signHmacSha256(signingInput: string, secret: string): string {
  return createHmac("sha256", secret).update(signingInput, "utf8").digest("base64url");
}

export function signDesktopAccessToken(
  claims: DesktopTokenClaims,
  secret: string,
  nowMs = Date.now()
): { token: string; expiresAtMs: number } {
  if (!secret || secret.length < 32) {
    throw new Error("DESKTOP_TOKEN_SIGNING_SECRET must be at least 32 characters");
  }
  const sub = assertSafeId(claims.sub, "userId");
  const org_id = assertSafeId(claims.org_id, "tenantId");
  const sid = assertSafeId(claims.sid, "sessionId");

  const iatSec = Math.floor(nowMs / 1000);
  const expSec = iatSec + Math.floor(DESKTOP_ACCESS_TTL_MS / 1000);

  const header = b64UrlJson({ alg: "HS256", typ: "JWT" });
  const payload = b64UrlJson({
    iss: DESKTOP_TOKEN_ISSUER,
    aud: DESKTOP_TOKEN_AUDIENCE,
    typ: "desktop_access",
    sub,
    org_id,
    sid,
    iat: iatSec,
    nbf: iatSec,
    exp: expSec,
  });

  const signingInput = `${header}.${payload}`;
  const sig = signHmacSha256(signingInput, secret);
  return {
    token: `${signingInput}.${sig}`,
    expiresAtMs: expSec * 1000,
  };
}

export function isDesktopAccessJwtCandidate(token: string): boolean {
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  try {
    const payload = JSON.parse(Buffer.from(parts[1] ?? "", "base64url").toString("utf8")) as {
      iss?: unknown;
      typ?: unknown;
    };
    return payload.iss === DESKTOP_TOKEN_ISSUER && payload.typ === "desktop_access";
  } catch {
    return false;
  }
}

export function verifyDesktopAccessToken(
  token: string,
  secret: string,
  nowMs = Date.now()
): DesktopTokenClaims {
  if (!secret || secret.length < 32) {
    throw new Error("DESKTOP_TOKEN_SIGNING_SECRET is not configured");
  }
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new Error("Invalid desktop token format");
  }
  const [headerPart, payloadPart, sigPart] = parts as [string, string, string];
  if (!headerPart || !payloadPart || !sigPart) {
    throw new Error("Malformed desktop token segments");
  }

  let header: { alg?: unknown; typ?: unknown };
  try {
    header = JSON.parse(Buffer.from(headerPart, "base64url").toString("utf8")) as {
      alg?: unknown;
      typ?: unknown;
    };
  } catch {
    throw new Error("Invalid desktop token header");
  }
  if (header.alg !== "HS256" || header.typ !== "JWT") {
    throw new Error("Unsupported desktop token header");
  }

  const expectedSig = signHmacSha256(`${headerPart}.${payloadPart}`, secret);
  const actualBuf = Buffer.from(sigPart, "utf8");
  const expectedBuf = Buffer.from(expectedSig, "utf8");
  if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
    throw new Error("Invalid desktop token signature");
  }

  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(Buffer.from(payloadPart, "base64url").toString("utf8")) as Record<
      string,
      unknown
    >;
  } catch {
    throw new Error("Invalid desktop token payload");
  }

  const nowSec = Math.floor(nowMs / 1000);
  if (
    payload.iss !== DESKTOP_TOKEN_ISSUER ||
    payload.aud !== DESKTOP_TOKEN_AUDIENCE ||
    payload.typ !== "desktop_access"
  ) {
    throw new Error("Invalid desktop token claims");
  }
  if (typeof payload.exp !== "number" || payload.exp <= nowSec) {
    throw new Error("Desktop access token expired");
  }
  if (typeof payload.nbf !== "number" || payload.nbf > nowSec + 5) {
    throw new Error("Desktop access token not active yet");
  }

  const sub = assertSafeId(typeof payload.sub === "string" ? payload.sub : "", "userId");
  const org_id = assertSafeId(typeof payload.org_id === "string" ? payload.org_id : "", "tenantId");
  const sid = assertSafeId(typeof payload.sid === "string" ? payload.sid : "", "sessionId");
  return { sub, org_id, sid };
}
