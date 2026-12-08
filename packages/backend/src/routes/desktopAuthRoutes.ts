import { randomUUID } from "node:crypto";
import { assertSafeId } from "@lawdie/shared";
import express, { type Express } from "express";
import { z } from "zod";
import {
  createAuthMiddleware,
  createClerkOnlyAuthMiddleware,
  type AuthenticatedRequest,
} from "../auth/middleware.js";
import type { ClerkDirectoryVerifier } from "../auth/clerkVerifier.js";
import type { DesktopAuthStore } from "../auth/desktopAuthStore.js";
import {
  AUTH_CODE_TTL_MS,
  DESKTOP_REFRESH_TTL_MS,
  randomTokenString,
  sha256Hex,
  signDesktopAccessToken,
  validateCodeChallenge,
  validateLoopbackRedirectUri,
  validateState,
  verifyPkceS256,
} from "../auth/desktopTokens.js";
import type { BackendConfig } from "../config.js";

const CodeExchangeRequestSchema = z.object({
  state: z.string().min(16).max(128),
  code_challenge: z.string().min(43).max(128),
  redirect_uri: z.string().url(),
  org_id: z.string().min(1).max(128).optional(),
});

const TokenRequestSchema = z.discriminatedUnion("grant_type", [
  z.object({
    grant_type: z.literal("authorization_code"),
    code: z.string().min(16).max(512),
    code_verifier: z.string().min(43).max(128),
    redirect_uri: z.string().url(),
  }),
  z.object({
    grant_type: z.literal("refresh_token"),
    refresh_token: z.string().min(16).max(512),
  }),
]);

const RevokeRequestSchema = z.object({
  refresh_token: z.string().min(16).max(512),
});

function escapeHtml(raw: string): string {
  return raw
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function renderDesktopErrorHtml(message: string): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Lawdie Workflow Capture — Sign in error</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #F9F6F2; color: #3D3731; margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px; }
    .card { max-width: 420px; width: 100%; background: #FFF; border: 1px solid #D8D1C7; border-radius: 14px; padding: 28px; box-shadow: 0 10px 30px rgba(61,55,49,0.08); }
    h1 { font-family: Georgia, serif; font-size: 22px; margin: 0 0 10px; }
    p { margin: 0; line-height: 1.5; color: #7C7366; font-size: 14px; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Unable to start sign-in</h1>
    <p>${escapeHtml(message)}</p>
  </div>
</body>
</html>`;
}

function renderDesktopAuthHtml(params: {
  clerkPublishableKey: string;
  state: string;
  codeChallenge: string;
  redirectUri: string;
}): string {
  const safeParams = JSON.stringify({
    state: params.state,
    codeChallenge: params.codeChallenge,
    redirectUri: params.redirectUri,
  });

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Sign in — Lawdie Workflow Capture</title>
  <style>
    :root { --bg: #F9F6F2; --panel: #FFFFFF; --raised: #F3F0E8; --line: #D8D1C7; --text: #3D3731; --muted: #7C7366; --accent: #8B5C2A; }
    * { box-sizing: border-box; }
    body { margin: 0; min-height: 100vh; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; display: grid; place-items: center; padding: 24px; }
    .shell { width: 100%; max-width: 460px; background: var(--panel); border: 1px solid var(--line); border-radius: 16px; padding: 28px; box-shadow: 0 16px 40px rgba(61,55,49,0.08); }
    .brand { font-family: Georgia, serif; font-size: 13px; letter-spacing: 0.14em; text-transform: uppercase; color: var(--accent); margin-bottom: 6px; font-weight: 600; }
    h1 { font-family: Georgia, serif; font-size: 24px; margin: 0 0 8px; font-weight: 600; }
    .sub { color: var(--muted); font-size: 14px; margin: 0 0 20px; line-height: 1.45; }
    #clerk-signin { display: flex; justify-content: center; }
    .org-list { display: flex; flex-direction: column; gap: 10px; margin-top: 12px; }
    button.org-btn { width: 100%; text-align: left; padding: 12px 14px; border-radius: 10px; border: 1px solid var(--line); background: var(--bg); color: var(--text); font-size: 14px; font-weight: 600; cursor: pointer; display: flex; justify-content: space-between; align-items: center; }
    button.org-btn:hover { border-color: var(--accent); background: var(--raised); }
    button.primary { width: 100%; padding: 12px 16px; border-radius: 10px; border: 0; background: var(--accent); color: #fff; font-size: 14px; font-weight: 600; cursor: pointer; margin-top: 14px; }
    button.quiet { width: 100%; padding: 10px 14px; border-radius: 10px; border: 1px solid var(--line); background: #fff; color: var(--text); font-size: 13px; font-weight: 600; cursor: pointer; margin-top: 12px; }
    .notice { padding: 14px; border-radius: 10px; background: var(--raised); border: 1px solid var(--line); font-size: 14px; line-height: 1.5; color: var(--text); }
    .hidden { display: none; }
  </style>
  <script
    id="clerk-script"
    async
    crossorigin="anonymous"
    data-clerk-publishable-key="${escapeHtml(params.clerkPublishableKey)}"
    src="https://clerk.lawdie.ai/npm/@clerk/clerk-js@5/dist/clerk.browser.js"
  ></script>
</head>
<body>
  <div class="shell">
    <div class="brand">Lawdie</div>
    <h1 id="title">Sign in to Workflow Capture</h1>
    <p class="sub" id="subtitle">Connect your Lawdie organization account.</p>
    <div id="status-box" class="notice">Loading Lawdie authentication…</div>
    <div id="clerk-signin" class="hidden"></div>
    <div id="org-picker" class="hidden">
      <div class="org-list" id="org-list"></div>
      <button type="button" class="quiet" id="switch-account-btn">Switch account</button>
    </div>
    <div id="no-org-box" class="hidden">
      <div class="notice">
        <strong>Organization required</strong><br />
        Your Lawdie account isn't part of an organization yet. Ask your workspace admin to add you to a Lawdie organization, then try signing in again.
      </div>
      <button type="button" class="quiet" id="no-org-switch-btn">Switch account</button>
    </div>
  </div>
  <script>
    (function () {
      const cfg = ${safeParams};
      const titleEl = document.getElementById("title");
      const subEl = document.getElementById("subtitle");
      const statusEl = document.getElementById("status-box");
      const signInEl = document.getElementById("clerk-signin");
      const orgPickerEl = document.getElementById("org-picker");
      const orgListEl = document.getElementById("org-list");
      const noOrgEl = document.getElementById("no-org-box");

      let exchangeInFlight = false;
      let handlingUser = false;
      let signInMounted = false;
      const RETURN_KEY = "lawdie_desktop_auth_return";
      const returnUrl = window.location.origin + window.location.pathname + window.location.search;

      try {
        sessionStorage.setItem(RETURN_KEY, JSON.stringify({ url: returnUrl, ts: Date.now() }));
      } catch {}

      function setStatus(text, visible = true) {
        statusEl.textContent = text;
        statusEl.classList.toggle("hidden", !visible);
      }

      async function switchAccount() {
        handlingUser = false;
        exchangeInFlight = false;
        setStatus("Signing out…", true);
        orgPickerEl.classList.add("hidden");
        noOrgEl.classList.add("hidden");
        await window.Clerk.signOut();
        window.location.replace(returnUrl);
      }

      document.getElementById("switch-account-btn").addEventListener("click", switchAccount);
      document.getElementById("no-org-switch-btn").addEventListener("click", switchAccount);

      async function completeExchange(orgId) {
        if (exchangeInFlight) return;
        exchangeInFlight = true;
        orgPickerEl.classList.add("hidden");
        signInEl.classList.add("hidden");
        noOrgEl.classList.add("hidden");
        setStatus("Completing sign-in…", true);
        try {
          if (orgId) {
            await window.Clerk.setActive({ organization: orgId });
          }
          const token =
            (await window.Clerk.session.getToken(
              orgId ? { organizationId: orgId, skipCache: true } : { skipCache: true }
            )) || (await window.Clerk.session.getToken({ skipCache: true }));
          if (!token) {
            throw new Error("Could not obtain a session token");
          }
          const res = await fetch("/api/auth/desktop/code", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "Authorization": "Bearer " + token
            },
            body: JSON.stringify({
              state: cfg.state,
              code_challenge: cfg.codeChallenge,
              redirect_uri: cfg.redirectUri,
              org_id: orgId
            })
          });
          if (!res.ok) {
            const errBody = await res.json().catch(() => ({}));
            throw new Error(errBody.error || ("Sign-in rejected (" + res.status + ")"));
          }
          const data = await res.json();
          setStatus("Signed in! Returning to Lawdie Workflow Capture…", true);
          try {
            sessionStorage.removeItem(RETURN_KEY);
          } catch {}
          const target = cfg.redirectUri + "?code=" + encodeURIComponent(data.code) + "&state=" + encodeURIComponent(cfg.state);
          window.location.assign(target);
        } catch (err) {
          exchangeInFlight = false;
          handlingUser = false;
          setStatus(err && err.message ? err.message : "Authentication failed", true);
        }
      }

      async function handleSignedInUser() {
        if (handlingUser || exchangeInFlight) return;
        handlingUser = true;
        try {
          signInEl.classList.add("hidden");
          setStatus("Checking organization membership…", true);
          const res = await window.Clerk.user.getOrganizationMemberships();
          const memberships = (res && res.data) || [];
          if (memberships.length === 0) {
            setStatus("", false);
            titleEl.textContent = "Organization required";
            subEl.textContent = "A Lawdie organization is required to use Workflow Capture.";
            noOrgEl.classList.remove("hidden");
            return;
          }
          if (memberships.length === 1) {
            await completeExchange(memberships[0].organization.id);
            return;
          }
          setStatus("", false);
          titleEl.textContent = "Choose organization";
          subEl.textContent = "Select the Lawdie workspace to record workflows into.";
          orgListEl.innerHTML = "";
          for (const m of memberships) {
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "org-btn";
            const nameSpan = document.createElement("span");
            nameSpan.textContent = m.organization.name || m.organization.id;
            const arrow = document.createElement("span");
            arrow.textContent = "→";
            btn.appendChild(nameSpan);
            btn.appendChild(arrow);
            btn.addEventListener("click", () => completeExchange(m.organization.id));
            orgListEl.appendChild(btn);
          }
          orgPickerEl.classList.remove("hidden");
        } catch (err) {
          handlingUser = false;
          setStatus(err && err.message ? err.message : "Failed to load organization memberships", true);
        }
      }

      async function init() {
        try {
          await window.Clerk.load({
            signInForceRedirectUrl: returnUrl,
            signInFallbackRedirectUrl: returnUrl,
            signUpForceRedirectUrl: returnUrl,
            signUpFallbackRedirectUrl: returnUrl
          });
          if (window.Clerk.user) {
            await handleSignedInUser();
            return;
          }
          setStatus("", false);
          signInEl.classList.remove("hidden");
          if (!signInMounted) {
            signInMounted = true;
            window.Clerk.mountSignIn(signInEl, {
              routing: "hash",
              forceRedirectUrl: returnUrl,
              fallbackRedirectUrl: returnUrl,
              signUpForceRedirectUrl: returnUrl,
              signUpFallbackRedirectUrl: returnUrl
            });
          }
          window.Clerk.addListener((resources) => {
            if (resources && resources.user && !handlingUser && !exchangeInFlight) {
              void handleSignedInUser();
            }
          });
        } catch (err) {
          setStatus(err && err.message ? err.message : "Failed to initialize sign-in", true);
        }
      }

      if (window.Clerk && window.Clerk.loaded !== undefined) {
        void init();
      } else {
        const script = document.getElementById("clerk-script");
        script.addEventListener("load", () => void init());
        script.addEventListener("error", () => setStatus("Failed to load Clerk authentication script", true));
      }
    })();
  </script>
</body>
</html>`;
}

function renderRootRecoveryHtml(): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Lawdie Workflow Capture</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #F9F6F2; color: #3D3731; margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px; }
    .card { max-width: 420px; width: 100%; background: #FFF; border: 1px solid #D8D1C7; border-radius: 16px; padding: 28px; box-shadow: 0 16px 40px rgba(61,55,49,0.08); }
    .brand { font-family: Georgia, serif; font-size: 13px; letter-spacing: 0.14em; text-transform: uppercase; color: #8B5C2A; margin-bottom: 6px; font-weight: 600; }
    h1 { font-family: Georgia, serif; font-size: 22px; margin: 0 0 8px; font-weight: 600; }
    p { margin: 0; line-height: 1.5; color: #7C7366; font-size: 14px; }
  </style>
  <script>
    (function () {
      try {
        var raw = sessionStorage.getItem("lawdie_desktop_auth_return");
        if (raw) {
          var parsed = JSON.parse(raw);
          if (
            parsed &&
            typeof parsed.url === "string" &&
            typeof parsed.ts === "number" &&
            Date.now() - parsed.ts <= 10 * 60 * 1000 &&
            parsed.url.startsWith(window.location.origin + "/auth/desktop?")
          ) {
            window.location.replace(parsed.url);
          }
        }
      } catch {}
    })();
  </script>
</head>
<body>
  <div class="card">
    <div class="brand">Lawdie</div>
    <h1>Lawdie Workflow Capture</h1>
    <p>Open the desktop app and click <strong>Sign in with Lawdie</strong>.</p>
  </div>
</body>
</html>`;
}

export interface RegisterDesktopAuthRoutesOptions {
  app: Express;
  config: BackendConfig;
  desktopAuthStore: DesktopAuthStore;
  clerkVerifier: ClerkDirectoryVerifier;
}

export function registerDesktopAuthRoutes({
  app,
  config,
  desktopAuthStore,
  clerkVerifier,
}: RegisterDesktopAuthRoutesOptions): void {
  const authMiddleware = createAuthMiddleware(config);
  const clerkOnlyAuth = createClerkOnlyAuthMiddleware(config, { requireOrg: false });

  app.get("/", (_req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
    );
    res.status(200).type("html").send(renderRootRecoveryHtml());
  });

  app.get("/auth/desktop", (req, res) => {
    try {
      const state = validateState(typeof req.query.state === "string" ? req.query.state : "");
      const codeChallenge = validateCodeChallenge(
        typeof req.query.code_challenge === "string" ? req.query.code_challenge : ""
      );
      const redirectUri = validateLoopbackRedirectUri(
        typeof req.query.redirect_uri === "string" ? req.query.redirect_uri : ""
      );

      if (!config.clerkPublishableKey) {
        res
          .status(500)
          .type("html")
          .send(renderDesktopErrorHtml("Clerk publishable key is not configured on the server."));
        return;
      }

      res.setHeader("Cache-Control", "no-store");
      res.setHeader("X-Frame-Options", "DENY");
      res.setHeader("Referrer-Policy", "no-referrer");
      res.setHeader(
        "Content-Security-Policy",
        [
          "default-src 'self'",
          "script-src 'self' 'unsafe-inline' https://clerk.lawdie.ai https://*.clerk.accounts.dev https://challenges.cloudflare.com",
          "style-src 'self' 'unsafe-inline' https://clerk.lawdie.ai",
          "img-src 'self' data: blob: https://img.clerk.com https://clerk.lawdie.ai",
          "font-src 'self' data:",
          "connect-src 'self' https://clerk.lawdie.ai https://accounts.lawdie.ai https://*.clerk.accounts.dev https://api.clerk.com",
          "frame-src https://challenges.cloudflare.com https://accounts.lawdie.ai https://clerk.lawdie.ai",
          "worker-src 'self' blob:",
          "frame-ancestors 'none'",
        ].join("; ")
      );
      res.status(200).type("html").send(
        renderDesktopAuthHtml({
          clerkPublishableKey: config.clerkPublishableKey,
          state,
          codeChallenge,
          redirectUri,
        })
      );
    } catch (err) {
      res
        .status(400)
        .type("html")
        .send(
          renderDesktopErrorHtml(err instanceof Error ? err.message : "Invalid authorization request")
        );
    }
  });

  app.post("/api/auth/desktop/code", clerkOnlyAuth, async (req: AuthenticatedRequest, res) => {
    try {
      if (!req.auth) {
        res.status(401).json({ error: "Unauthorized" });
        return;
      }
      const parsed = CodeExchangeRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({ error: "Invalid request", issues: parsed.error.issues });
        return;
      }

      const state = validateState(parsed.data.state);
      const codeChallenge = validateCodeChallenge(parsed.data.code_challenge);
      const redirectUri = validateLoopbackRedirectUri(parsed.data.redirect_uri);
      const requestedOrgId = parsed.data.org_id ? assertSafeId(parsed.data.org_id, "tenantId") : "";

      if (req.auth.tenantId && requestedOrgId && req.auth.tenantId !== requestedOrgId) {
        res.status(403).json({
          error: "Requested organization does not match active token organization",
        });
        return;
      }

      const effectiveOrgId = req.auth.tenantId || requestedOrgId;
      if (!effectiveOrgId) {
        res.status(403).json({
          error: "Active Lawdie organization membership is required",
        });
        return;
      }

      const check = await clerkVerifier.verifyUserAndOrgMembership(req.auth.userId, effectiveOrgId);
      if (!check.active || !check.user) {
        res.status(403).json({
          error:
            check.reason === "org_membership_revoked"
              ? "Active Lawdie organization membership is required"
              : "Clerk account is inactive",
        });
        return;
      }

      const code = randomTokenString(32);
      await desktopAuthStore.putAuthCode({
        codeHash: sha256Hex(code),
        codeChallenge,
        redirectUri,
        state,
        user: check.user,
        expiresAtMs: Date.now() + AUTH_CODE_TTL_MS,
      });

      res.json({ code });
    } catch (err) {
      res.status(400).json({
        error: "Failed to issue authorization code",
        detail: err instanceof Error ? err.message : "Bad request",
      });
    }
  });

  app.post("/api/auth/desktop/token", async (req, res) => {
    try {
      if (!config.desktopTokenSigningSecret) {
        res.status(500).json({ error: "DESKTOP_TOKEN_SIGNING_SECRET is not configured" });
        return;
      }

      const parsed = TokenRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({ error: "Invalid token request", issues: parsed.error.issues });
        return;
      }

      const body = parsed.data;
      const nowMs = Date.now();

      if (body.grant_type === "authorization_code") {
        let normalizedRedirectUri: string;
        try {
          normalizedRedirectUri = validateLoopbackRedirectUri(body.redirect_uri);
        } catch {
          res.status(401).json({ error: "Invalid redirect_uri" });
          return;
        }

        const record = await desktopAuthStore.consumeAuthCode(sha256Hex(body.code), nowMs);
        if (!record) {
          res.status(401).json({ error: "Invalid or expired authorization code" });
          return;
        }
        if (record.redirectUri !== normalizedRedirectUri) {
          res.status(401).json({ error: "redirect_uri mismatch" });
          return;
        }
        if (!verifyPkceS256(body.code_verifier, record.codeChallenge)) {
          res.status(401).json({ error: "PKCE verification failed" });
          return;
        }

        const sessionId = `ds_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
        const refreshToken = randomTokenString(32);
        const { token: accessToken, expiresAtMs } = signDesktopAccessToken(
          { sub: record.user.userId, org_id: record.user.orgId, sid: sessionId },
          config.desktopTokenSigningSecret,
          nowMs
        );

        await desktopAuthStore.putDesktopSession({
          tokenHash: sha256Hex(refreshToken),
          sessionId,
          user: record.user,
          createdAtMs: nowMs,
          expiresAtMs: nowMs + DESKTOP_REFRESH_TTL_MS,
        });

        res.json({
          accessToken,
          refreshToken,
          expiresAtMs,
          user: record.user,
        });
        return;
      }

      const existing = await desktopAuthStore.getDesktopSession(
        sha256Hex(body.refresh_token),
        nowMs
      );
      if (!existing) {
        res.status(401).json({ error: "Invalid or expired refresh token" });
        return;
      }

      const membershipCheck = await clerkVerifier.verifyUserAndOrgMembership(
        existing.user.userId,
        existing.user.orgId
      );
      if (!membershipCheck.active) {
        await desktopAuthStore.deleteDesktopSession(existing.tokenHash).catch(() => undefined);
        res.status(401).json({
          error: "Session revoked",
          reason: membershipCheck.reason ?? "membership_revoked",
        });
        return;
      }

      const userProfile = membershipCheck.user ?? existing.user;
      const nextRefreshToken = randomTokenString(32);
      const { token: accessToken, expiresAtMs } = signDesktopAccessToken(
        { sub: userProfile.userId, org_id: userProfile.orgId, sid: existing.sessionId },
        config.desktopTokenSigningSecret,
        nowMs
      );

      const rotated = await desktopAuthStore.rotateDesktopSession(existing.tokenHash, {
        tokenHash: sha256Hex(nextRefreshToken),
        sessionId: existing.sessionId,
        user: userProfile,
        createdAtMs: nowMs,
        expiresAtMs: nowMs + DESKTOP_REFRESH_TTL_MS,
      });

      if (!rotated) {
        res.status(401).json({ error: "Refresh token already used" });
        return;
      }

      res.json({
        accessToken,
        refreshToken: nextRefreshToken,
        expiresAtMs,
        user: userProfile,
      });
    } catch (err) {
      res.status(500).json({
        error: "Token exchange failed",
        detail: err instanceof Error ? err.message : "Internal error",
      });
    }
  });

  app.post("/api/auth/desktop/revoke", express.json({ limit: "64kb" }), async (req, res) => {
    const parsed = RevokeRequestSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({ error: "Invalid revoke request" });
      return;
    }
    await desktopAuthStore.deleteDesktopSession(sha256Hex(parsed.data.refresh_token));
    res.json({ ok: true });
  });

  app.get("/api/auth/me", authMiddleware, (req: AuthenticatedRequest, res) => {
    if (!req.auth) {
      res.status(401).json({ error: "Unauthorized" });
      return;
    }
    res.json({
      userId: req.auth.userId,
      tenantId: req.auth.tenantId,
      authProvider: req.auth.authProvider,
    });
  });
}
