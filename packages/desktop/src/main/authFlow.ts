import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { shell } from "electron";
import type {
  DesktopUserInfo,
  EncryptedTokenStore,
  StoredDesktopSession,
} from "./tokenStore.js";

const DEFAULT_API_BASE_URL = "https://workflow.lawdie.ai";
const AUTH_FLOW_TIMEOUT_MS = 5 * 60 * 1000;
const REFRESH_SKEW_MS = 120 * 1000;

export interface DesktopAuthStatus {
  apiBaseUrl: string;
  signedIn: boolean;
  user: DesktopUserInfo | null;
}

function renderCallbackPage(title: string, detail: string, isError = false): string {
  const accent = isError ? "#B0413E" : "#8B5C2A";
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>${title}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #F9F6F2; color: #3D3731; margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px; }
    .card { max-width: 420px; width: 100%; background: #FFF; border: 1px solid #D8D1C7; border-radius: 14px; padding: 28px; box-shadow: 0 12px 32px rgba(61,55,49,0.08); }
    .eyebrow { font-size: 11px; letter-spacing: 0.14em; text-transform: uppercase; color: ${accent}; font-weight: 700; margin-bottom: 6px; }
    h1 { font-family: Georgia, serif; font-size: 22px; margin: 0 0 8px; }
    p { margin: 0; color: #7C7366; font-size: 14px; line-height: 1.5; }
  </style>
</head>
<body>
  <div class="card">
    <div class="eyebrow">Lawdie Workflow Capture</div>
    <h1>${title}</h1>
    <p>${detail}</p>
  </div>
</body>
</html>`;
}

function parseDevUserInfo(devToken: string): DesktopUserInfo | null {
  if (!devToken.startsWith("dev:")) return null;
  const [, orgId = "tenant_demo", userId = "user_demo"] = devToken.split(":");
  return {
    userId,
    email: `${userId}@local.dev`,
    name: userId,
    orgId,
    orgName: orgId,
  };
}

export class DesktopAuthManager {
  private readonly apiBaseUrl: string;
  private activeServer: http.Server | null = null;
  private activeReject: ((err: Error) => void) | null = null;
  private activeTimeout: NodeJS.Timeout | null = null;
  private refreshPromise: Promise<string> | null = null;

  constructor(
    private readonly tokenStore: EncryptedTokenStore,
    private readonly onAuthChanged: (status: DesktopAuthStatus) => void
  ) {
    this.apiBaseUrl = (process.env.LAWDIE_API_URL || DEFAULT_API_BASE_URL).replace(/\/$/, "");
  }

  getApiBaseUrl(): string {
    return this.apiBaseUrl;
  }

  getStatus(): DesktopAuthStatus {
    const devToken = this.tokenStore.loadDevToken();
    if (devToken) {
      return {
        apiBaseUrl: this.apiBaseUrl,
        signedIn: true,
        user: parseDevUserInfo(devToken),
      };
    }
    const session = this.tokenStore.loadSession();
    return {
      apiBaseUrl: this.apiBaseUrl,
      signedIn: Boolean(session),
      user: session?.user ?? null,
    };
  }

  private cancelPendingSignIn(reason: string): void {
    if (this.activeTimeout) {
      clearTimeout(this.activeTimeout);
      this.activeTimeout = null;
    }
    if (this.activeServer) {
      try {
        this.activeServer.close();
      } catch {
        // Ignore close errors
      }
      this.activeServer = null;
    }
    if (this.activeReject) {
      const reject = this.activeReject;
      this.activeReject = null;
      reject(new Error(reason));
    }
  }

  async signIn(): Promise<DesktopUserInfo> {
    this.cancelPendingSignIn("Cancelled by a newer sign-in attempt");

    const state = randomBytes(32).toString("base64url");
    const codeVerifier = randomBytes(32).toString("base64url");
    const codeChallenge = createHash("sha256").update(codeVerifier, "ascii").digest("base64url");

    return new Promise<DesktopUserInfo>((resolve, reject) => {
      let settled = false;
      const finishResolve = (user: DesktopUserInfo) => {
        if (settled) return;
        settled = true;
        this.cleanupServer();
        this.onAuthChanged(this.getStatus());
        resolve(user);
      };
      const finishReject = (err: Error) => {
        if (settled) return;
        settled = true;
        this.cleanupServer();
        reject(err);
      };

      this.activeReject = finishReject;

      const server = http.createServer(async (req, res) => {
        try {
          const reqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
          if (req.method !== "GET" || reqUrl.pathname !== "/callback") {
            res.writeHead(404, { "Content-Type": "text/plain" });
            res.end("Not found");
            return;
          }

          const code = reqUrl.searchParams.get("code") ?? "";
          const returnedState = reqUrl.searchParams.get("state") ?? "";
          const expectedBuf = Buffer.from(state, "utf8");
          const actualBuf = Buffer.from(returnedState, "utf8");
          if (
            !code ||
            expectedBuf.length !== actualBuf.length ||
            !timingSafeEqual(expectedBuf, actualBuf)
          ) {
            res.writeHead(400, { "Content-Type": "text/html; charset=utf-8" });
            res.end(
              renderCallbackPage(
                "Invalid sign-in response",
                "Security state check failed. Please close this tab and try signing in again.",
                true
              )
            );
            finishReject(new Error("Invalid OAuth state received on callback"));
            return;
          }

          const addr = server.address() as AddressInfo;
          const redirectUri = `http://127.0.0.1:${addr.port}/callback`;

          const tokenRes = await fetch(`${this.apiBaseUrl}/api/auth/desktop/token`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              grant_type: "authorization_code",
              code,
              code_verifier: codeVerifier,
              redirect_uri: redirectUri,
            }),
          });

          if (!tokenRes.ok) {
            const errJson = (await tokenRes.json().catch(() => ({}))) as { error?: string };
            const msg = errJson.error || `Sign-in failed (${tokenRes.status})`;
            res.writeHead(401, { "Content-Type": "text/html; charset=utf-8" });
            res.end(renderCallbackPage("Sign-in failed", msg, true));
            finishReject(new Error(msg));
            return;
          }

          const session = (await tokenRes.json()) as StoredDesktopSession;
          this.tokenStore.saveSession(session);

          res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
          res.end(
            renderCallbackPage(
              "Signed in",
              "You can close this tab and return to Lawdie Workflow Capture."
            )
          );
          finishResolve(session.user);
        } catch (err) {
          const msg = err instanceof Error ? err.message : "Callback handling failed";
          try {
            res.writeHead(500, { "Content-Type": "text/html; charset=utf-8" });
            res.end(renderCallbackPage("Sign-in error", msg, true));
          } catch {
            // Ignore response write error
          }
          finishReject(new Error(msg));
        }
      });

      this.activeServer = server;
      server.on("error", (err) => {
        finishReject(err instanceof Error ? err : new Error("Failed to open callback listener"));
      });

      server.listen(0, "127.0.0.1", () => {
        const addr = server.address() as AddressInfo | null;
        if (!addr || typeof addr === "string") {
          finishReject(new Error("Could not resolve callback listener port"));
          return;
        }
        const redirectUri = `http://127.0.0.1:${addr.port}/callback`;
        const authUrl = new URL(`${this.apiBaseUrl}/auth/desktop`);
        authUrl.searchParams.set("state", state);
        authUrl.searchParams.set("code_challenge", codeChallenge);
        authUrl.searchParams.set("redirect_uri", redirectUri);

        this.activeTimeout = setTimeout(() => {
          finishReject(new Error("Sign-in timed out — please try again"));
        }, AUTH_FLOW_TIMEOUT_MS);

        void shell.openExternal(authUrl.toString()).catch((err) => {
          finishReject(err instanceof Error ? err : new Error("Could not open browser"));
        });
      });
    });
  }

  private cleanupServer(): void {
    if (this.activeTimeout) {
      clearTimeout(this.activeTimeout);
      this.activeTimeout = null;
    }
    if (this.activeServer) {
      try {
        this.activeServer.close();
      } catch {
        // Ignore close errors
      }
      this.activeServer = null;
    }
    this.activeReject = null;
  }

  async getAccessToken(forceRefresh = false): Promise<string> {
    const devToken = this.tokenStore.loadDevToken();
    if (devToken) {
      return devToken;
    }

    const session = this.tokenStore.loadSession();
    if (!session) {
      return "";
    }

    if (!forceRefresh && session.expiresAtMs - Date.now() > REFRESH_SKEW_MS) {
      return session.accessToken;
    }

    if (this.refreshPromise) {
      return this.refreshPromise;
    }

    this.refreshPromise = this.performRefresh(session).finally(() => {
      this.refreshPromise = null;
    });
    return this.refreshPromise;
  }

  private async performRefresh(session: StoredDesktopSession): Promise<string> {
    const res = await fetch(`${this.apiBaseUrl}/api/auth/desktop/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "refresh_token",
        refresh_token: session.refreshToken,
      }),
    });

    if (res.status === 401 || res.status === 403) {
      this.tokenStore.clear();
      this.onAuthChanged(this.getStatus());
      return "";
    }

    if (!res.ok) {
      if (session.expiresAtMs - Date.now() > 5_000) {
        return session.accessToken;
      }
      throw new Error(`Token refresh failed (${res.status})`);
    }

    const next = (await res.json()) as StoredDesktopSession;
    this.tokenStore.saveSession(next);
    this.onAuthChanged(this.getStatus());
    return next.accessToken;
  }

  async signOut(): Promise<void> {
    this.cancelPendingSignIn("Signed out");
    const session = this.tokenStore.loadSession();
    this.tokenStore.clear();
    if (session?.refreshToken) {
      await fetch(`${this.apiBaseUrl}/api/auth/desktop/revoke`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refresh_token: session.refreshToken }),
      }).catch(() => undefined);
    }
    this.onAuthChanged(this.getStatus());
  }
}
