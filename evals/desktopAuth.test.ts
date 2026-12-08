import { createHash, randomBytes } from "node:crypto";
import { IncomingMessage, ServerResponse } from "node:http";
import { Socket } from "node:net";
import type { Express, Request, Response } from "express";
import { describe, expect, it } from "vitest";
import {
  createApp,
  extractClerkOrgId,
  InMemoryDesktopAuthStore,
  InMemoryStorageRepository,
  loadConfigFromEnv,
  signDesktopAccessToken,
  StaticClerkDirectoryVerifier,
  verifyDesktopAccessToken,
} from "@lawdie/backend";

interface DispatchResponse {
  status: number;
  bodyText: string;
  headers: Record<string, number | string | string[] | undefined>;
  json: <T>() => T;
}

async function dispatch(
  app: Express,
  method: string,
  path: string,
  headers: Record<string, string> = {},
  body?: string
): Promise<DispatchResponse> {
  return new Promise((resolve, reject) => {
    const socket = new Socket();
    const req = new IncomingMessage(socket);
    req.method = method;
    req.url = path;
    req.headers = {};
    for (const [k, v] of Object.entries(headers)) {
      req.headers[k.toLowerCase()] = v;
    }

    const bodyBuf = body === undefined ? undefined : Buffer.from(body, "utf8");
    if (bodyBuf && !req.headers["content-length"]) {
      req.headers["content-length"] = String(bodyBuf.byteLength);
    }

    const res = new ServerResponse(req);
    const chunks: Buffer[] = [];
    const origWrite = res.write.bind(res);
    const origEnd = res.end.bind(res);

    res.write = ((chunk: unknown, ...rest: unknown[]) => {
      if (chunk) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
      }
      return origWrite(chunk as never, ...(rest as [never]));
    }) as typeof res.write;

    res.end = ((chunk?: unknown, ...rest: unknown[]) => {
      if (chunk && typeof chunk !== "function") {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
      }
      const result = origEnd(chunk as never, ...(rest as [never]));
      const bodyText = Buffer.concat(chunks).toString("utf8");
      resolve({
        status: res.statusCode,
        bodyText,
        headers: res.getHeaders() as Record<string, number | string | string[] | undefined>,
        json: <T>() => JSON.parse(bodyText) as T,
      });
      return result;
    }) as typeof res.end;

    app(req as unknown as Request, res as unknown as Response, (err?: unknown) => {
      if (err) reject(err);
    });

    queueMicrotask(() => {
      if (bodyBuf) req.push(bodyBuf);
      req.push(null);
    });
  });
}

function makePkcePair() {
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier, "ascii").digest("base64url");
  const state = randomBytes(24).toString("base64url");
  return { verifier, challenge, state };
}

const TEST_SIGNING_SECRET = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

describe("Desktop PKCE Auth, Refresh Rotation & Revocation", () => {
  it("completes PKCE flow, protects routes, rotates refresh tokens, and enforces single-use auth codes", async () => {
    const config = loadConfigFromEnv({
      NODE_ENV: "test",
      STORAGE_MODE: "memory",
      AUTH_MODE: "dev",
      CLERK_PUBLISHABLE_KEY: "pk_test_example",
      DESKTOP_TOKEN_SIGNING_SECRET: TEST_SIGNING_SECRET,
    });
    const storage = new InMemoryStorageRepository();
    const desktopAuthStore = new InMemoryDesktopAuthStore();
    const verifierState = { active: true, reason: undefined as string | undefined };
    const clerkVerifier = new StaticClerkDirectoryVerifier(async (userId, orgId) => {
      if (!verifierState.active) {
        return { active: false, reason: verifierState.reason };
      }
      return {
        active: true,
        user: {
          userId,
          email: "alice@lawdie.ai",
          name: "Alice Lawyer",
          orgId,
          orgName: "Lawdie LLP",
        },
      };
    });

    const app = createApp({
      config,
      storage,
      desktopAuthStore,
      clerkVerifier,
    });

    const pkce = makePkcePair();
    const redirectUri = "http://127.0.0.1:54321/callback";

    // 0. /auth/desktop serves hardened Clerk login HTML and rejects evil redirect_uri
    const badLoginPage = await dispatch(
      app,
      "GET",
      `/auth/desktop?state=${pkce.state}&code_challenge=${pkce.challenge}&redirect_uri=${encodeURIComponent("https://evil.com/callback")}`
    );
    expect(badLoginPage.status).toBe(400);

    const loginPage = await dispatch(
      app,
      "GET",
      `/auth/desktop?state=${pkce.state}&code_challenge=${pkce.challenge}&redirect_uri=${encodeURIComponent(redirectUri)}`
    );
    expect(loginPage.status).toBe(200);
    expect(loginPage.headers["x-frame-options"]).toBe("DENY");
    expect(loginPage.bodyText).toContain("pk_test_example");
    expect(loginPage.bodyText).toContain("forceRedirectUrl");
    expect(loginPage.bodyText).toContain("lawdie_desktop_auth_return");
    expect(loginPage.bodyText).toContain("skipCache: true");
    expect(loginPage.bodyText).toContain("org_id");

    const rootPage = await dispatch(app, "GET", "/");
    expect(rootPage.status).toBe(200);
    expect(rootPage.headers["x-frame-options"]).toBe("DENY");
    expect(rootPage.bodyText).toContain("lawdie_desktop_auth_return");
    expect(rootPage.bodyText).toContain("Sign in with Lawdie");

    expect(extractClerkOrgId({ org_id: "org_1" })).toBe("org_1");
    expect(extractClerkOrgId({ o: { id: "org_2" } })).toBe("org_2");
    expect(extractClerkOrgId({ tenant_id: "org_3" })).toBe("org_3");
    expect(extractClerkOrgId({ sub: "user_1" })).toBe("");

    // Reject mismatched org_id between active token and body
    const mismatchOrgReq = await dispatch(
      app,
      "POST",
      "/api/auth/desktop/code",
      {
        Authorization: "Bearer dev:org_lawdie:user_alice",
        "Content-Type": "application/json",
      },
      JSON.stringify({
        state: pkce.state,
        code_challenge: pkce.challenge,
        redirect_uri: redirectUri,
        org_id: "org_other",
      })
    );
    expect(mismatchOrgReq.status).toBe(403);

    // 1. Issue auth code (and reject non-loopback redirect URI)
    const badCodeReq = await dispatch(
      app,
      "POST",
      "/api/auth/desktop/code",
      {
        Authorization: "Bearer dev:org_lawdie:user_alice",
        "Content-Type": "application/json",
      },
      JSON.stringify({
        state: pkce.state,
        code_challenge: pkce.challenge,
        redirect_uri: "https://evil.com/callback",
      })
    );
    expect(badCodeReq.status).toBe(400);

    const codeRes = await dispatch(
      app,
      "POST",
      "/api/auth/desktop/code",
      {
        Authorization: "Bearer dev:org_lawdie:user_alice",
        "Content-Type": "application/json",
      },
      JSON.stringify({
        state: pkce.state,
        code_challenge: pkce.challenge,
        redirect_uri: redirectUri,
      })
    );
    expect(codeRes.status).toBe(200);
    const { code } = codeRes.json<{ code: string }>();
    expect(code.length).toBeGreaterThan(20);

    // 2. Reject wrong verifier first — note consumeAuthCode is single-use, so re-issue cleanly for positive test
    const badPkcePkce = makePkcePair();
    const badCodeRes = await dispatch(
      app,
      "POST",
      "/api/auth/desktop/code",
      {
        Authorization: "Bearer dev:org_lawdie:user_alice",
        "Content-Type": "application/json",
      },
      JSON.stringify({
        state: badPkcePkce.state,
        code_challenge: badPkcePkce.challenge,
        redirect_uri: redirectUri,
      })
    );
    const { code: codeForMismatch } = badCodeRes.json<{ code: string }>();
    const wrongVerifier = await dispatch(
      app,
      "POST",
      "/api/auth/desktop/token",
      { "Content-Type": "application/json" },
      JSON.stringify({
        grant_type: "authorization_code",
        code: codeForMismatch,
        code_verifier: makePkcePair().verifier,
        redirect_uri: redirectUri,
      })
    );
    expect(wrongVerifier.status).toBe(401);

    // 3. Exchange valid auth code + PKCE verifier
    const tokenRes = await dispatch(
      app,
      "POST",
      "/api/auth/desktop/token",
      { "Content-Type": "application/json" },
      JSON.stringify({
        grant_type: "authorization_code",
        code,
        code_verifier: pkce.verifier,
        redirect_uri: redirectUri,
      })
    );
    expect(tokenRes.status).toBe(200);
    const tokens1 = tokenRes.json<{
      accessToken: string;
      refreshToken: string;
      expiresAtMs: number;
      user: { userId: string; orgId: string };
    }>();
    expect(tokens1.user.orgId).toBe("org_lawdie");
    expect(tokens1.user.userId).toBe("user_alice");

    // 4. Replaying the same auth code fails with 401
    const replayCode = await dispatch(
      app,
      "POST",
      "/api/auth/desktop/token",
      { "Content-Type": "application/json" },
      JSON.stringify({
        grant_type: "authorization_code",
        code,
        code_verifier: pkce.verifier,
        redirect_uri: redirectUri,
      })
    );
    expect(replayCode.status).toBe(401);

    // 5. Desktop access token works on /api/auth/me and /api/sessions
    const meRes = await dispatch(app, "GET", "/api/auth/me", {
      Authorization: `Bearer ${tokens1.accessToken}`,
    });
    expect(meRes.status).toBe(200);
    expect(meRes.json<{ tenantId: string; authProvider: string }>()).toMatchObject({
      tenantId: "org_lawdie",
      authProvider: "desktop",
    });

    const sesRes = await dispatch(
      app,
      "POST",
      "/api/sessions",
      {
        Authorization: `Bearer ${tokens1.accessToken}`,
        "Content-Type": "application/json",
      },
      JSON.stringify({ platform: "darwin" })
    );
    expect(sesRes.status).toBe(201);

    // 6. Desktop access token cannot mint another auth code
    const escalateRes = await dispatch(
      app,
      "POST",
      "/api/auth/desktop/code",
      {
        Authorization: `Bearer ${tokens1.accessToken}`,
        "Content-Type": "application/json",
      },
      JSON.stringify({
        state: makePkcePair().state,
        code_challenge: makePkcePair().challenge,
        redirect_uri: redirectUri,
      })
    );
    expect(escalateRes.status).toBe(401);

    // 7. Refresh token rotates cleanly and invalidates old refresh token
    const refreshRes = await dispatch(
      app,
      "POST",
      "/api/auth/desktop/token",
      { "Content-Type": "application/json" },
      JSON.stringify({
        grant_type: "refresh_token",
        refresh_token: tokens1.refreshToken,
      })
    );
    expect(refreshRes.status).toBe(200);
    const tokens2 = refreshRes.json<{ accessToken: string; refreshToken: string }>();
    expect(tokens2.refreshToken).not.toBe(tokens1.refreshToken);

    const replayRefresh = await dispatch(
      app,
      "POST",
      "/api/auth/desktop/token",
      { "Content-Type": "application/json" },
      JSON.stringify({
        grant_type: "refresh_token",
        refresh_token: tokens1.refreshToken,
      })
    );
    expect(replayRefresh.status).toBe(401);

    // 8. Org removal triggers live revocation on refresh
    verifierState.active = false;
    verifierState.reason = "org_membership_revoked";
    const revokedRefresh = await dispatch(
      app,
      "POST",
      "/api/auth/desktop/token",
      { "Content-Type": "application/json" },
      JSON.stringify({
        grant_type: "refresh_token",
        refresh_token: tokens2.refreshToken,
      })
    );
    expect(revokedRefresh.status).toBe(401);

    // Even if re-added later, deleted session cannot be reused
    verifierState.active = true;
    const afterRevokeRefresh = await dispatch(
      app,
      "POST",
      "/api/auth/desktop/token",
      { "Content-Type": "application/json" },
      JSON.stringify({
        grant_type: "refresh_token",
        refresh_token: tokens2.refreshToken,
      })
    );
    expect(afterRevokeRefresh.status).toBe(401);
  });

  it("supports explicit revoke and rejects forged, tampered, or expired desktop tokens in production clerk mode", async () => {
    const config = loadConfigFromEnv({
      NODE_ENV: "production",
      STORAGE_MODE: "memory",
      AUTH_MODE: "clerk",
      CLERK_SECRET_KEY: "sk_test_dummy_unused_here",
      DESKTOP_TOKEN_SIGNING_SECRET: TEST_SIGNING_SECRET,
    });
    const storage = new InMemoryStorageRepository();
    const desktopAuthStore = new InMemoryDesktopAuthStore();
    const clerkVerifier = new StaticClerkDirectoryVerifier();
    const app = createApp({ config, storage, desktopAuthStore, clerkVerifier });

    // Seed a valid desktop session and verify revoke deletes it
    const pkce = makePkcePair();
    const redirectUri = "http://127.0.0.1:54322/callback";
    await desktopAuthStore.putAuthCode({
      codeHash: createHash("sha256").update("test_code_value_1234567890", "utf8").digest("hex"),
      codeChallenge: pkce.challenge,
      redirectUri,
      state: pkce.state,
      user: {
        userId: "user_bob",
        email: "bob@lawdie.ai",
        name: "Bob",
        orgId: "org_beta",
        orgName: "Beta Law",
      },
      expiresAtMs: Date.now() + 60_000,
    });

    const exch = await dispatch(
      app,
      "POST",
      "/api/auth/desktop/token",
      { "Content-Type": "application/json" },
      JSON.stringify({
        grant_type: "authorization_code",
        code: "test_code_value_1234567890",
        code_verifier: pkce.verifier,
        redirect_uri: redirectUri,
      })
    );
    expect(exch.status).toBe(200);
    const { accessToken, refreshToken } = exch.json<{ accessToken: string; refreshToken: string }>();

    // Valid token succeeds in AUTH_MODE=clerk + NODE_ENV=production
    const meOk = await dispatch(app, "GET", "/api/auth/me", {
      Authorization: `Bearer ${accessToken}`,
    });
    expect(meOk.status).toBe(200);

    // Explicit revoke invalidates refresh token
    const rev = await dispatch(
      app,
      "POST",
      "/api/auth/desktop/revoke",
      { "Content-Type": "application/json" },
      JSON.stringify({ refresh_token: refreshToken })
    );
    expect(rev.status).toBe(200);

    const postRevokeRefresh = await dispatch(
      app,
      "POST",
      "/api/auth/desktop/token",
      { "Content-Type": "application/json" },
      JSON.stringify({ grant_type: "refresh_token", refresh_token: refreshToken })
    );
    expect(postRevokeRefresh.status).toBe(401);

    // Tampered token fails
    const parts = accessToken.split(".");
    const tampered = `${parts[0]}.${parts[1]}.AAAA${parts[2]?.slice(4)}`;
    const resTampered = await dispatch(app, "GET", "/api/auth/me", {
      Authorization: `Bearer ${tampered}`,
    });
    expect(resTampered.status).toBe(401);

    // Wrong signing secret fails
    const { token: wrongSecretToken } = signDesktopAccessToken(
      { sub: "user_bob", org_id: "org_beta", sid: "ds_123" },
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    );
    const resWrongSecret = await dispatch(app, "GET", "/api/auth/me", {
      Authorization: `Bearer ${wrongSecretToken}`,
    });
    expect(resWrongSecret.status).toBe(401);

    // Expired token fails
    const { token: expiredToken } = signDesktopAccessToken(
      { sub: "user_bob", org_id: "org_beta", sid: "ds_123" },
      TEST_SIGNING_SECRET,
      Date.now() - 20 * 60 * 1000
    );
    expect(() => verifyDesktopAccessToken(expiredToken, TEST_SIGNING_SECRET)).toThrow(/expired/i);
    const resExpired = await dispatch(app, "GET", "/api/auth/me", {
      Authorization: `Bearer ${expiredToken}`,
    });
    expect(resExpired.status).toBe(401);
  });
});
