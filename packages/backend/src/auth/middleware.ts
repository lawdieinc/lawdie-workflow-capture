import { verifyToken } from "@clerk/backend";
import { assertSafeId } from "@lawdie/shared";
import type { NextFunction, Request, Response } from "express";
import type { BackendConfig } from "../config.js";
import { isDesktopAccessJwtCandidate, verifyDesktopAccessToken } from "./desktopTokens.js";

export interface AuthenticatedContext {
  tenantId: string;
  userId: string;
  authProvider: "clerk" | "desktop" | "dev";
}

export interface AuthenticatedRequest extends Request {
  auth?: AuthenticatedContext;
}

export function parseDevBearerToken(token: string): AuthenticatedContext {
  // Format: dev:<tenantId>:<userId>
  if (!token.startsWith("dev:")) {
    throw new Error("Invalid dev bearer token prefix");
  }
  const parts = token.split(":");
  if (parts.length !== 3) {
    throw new Error("Dev token must follow dev:<tenantId>:<userId>");
  }
  const tenantId = assertSafeId(parts[1] ?? "", "tenantId");
  const userId = assertSafeId(parts[2] ?? "", "userId");
  return { tenantId, userId, authProvider: "dev" };
}

function extractBearerToken(req: Request): string {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    throw new Error("Missing Bearer authorization token");
  }
  const token = authHeader.slice("Bearer ".length).trim();
  if (!token) {
    throw new Error("Empty Bearer token");
  }
  return token;
}

export function extractClerkOrgId(verified: Record<string, unknown>): string {
  if (typeof verified.org_id === "string" && verified.org_id) {
    return verified.org_id;
  }
  const o = verified.o;
  if (typeof o === "object" && o !== null) {
    const nestedId = (o as Record<string, unknown>).id;
    if (typeof nestedId === "string" && nestedId) {
      return nestedId;
    }
  }
  if (typeof verified.tenant_id === "string" && verified.tenant_id) {
    return verified.tenant_id;
  }
  return "";
}

async function verifyClerkJwt(
  token: string,
  clerkSecretKey: string,
  requireOrg = true
): Promise<{ context?: AuthenticatedContext; errorStatus?: number; errorMessage?: string }> {
  if (!clerkSecretKey) {
    return { errorStatus: 500, errorMessage: "CLERK_SECRET_KEY is not configured" };
  }

  const verified = await verifyToken(token, {
    secretKey: clerkSecretKey,
  });

  const rawUserId = verified.sub;
  const rawTenantId = extractClerkOrgId(verified as Record<string, unknown>);

  if (!rawUserId || (requireOrg && !rawTenantId)) {
    return {
      errorStatus: 403,
      errorMessage: "JWT missing required tenant (org_id) or user (sub) claim",
    };
  }

  return {
    context: {
      tenantId: rawTenantId ? assertSafeId(rawTenantId, "tenantId") : "",
      userId: assertSafeId(rawUserId, "userId"),
      authProvider: "clerk",
    },
  };
}

export function createAuthMiddleware(config: BackendConfig) {
  return async (req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> => {
    try {
      const token = extractBearerToken(req);

      if (config.authMode === "dev") {
        if (config.nodeEnv === "production") {
          res.status(500).json({ error: "Dev auth mode is disallowed in production" });
          return;
        }
        if (config.desktopTokenSigningSecret && isDesktopAccessJwtCandidate(token)) {
          const claims = verifyDesktopAccessToken(token, config.desktopTokenSigningSecret);
          req.auth = {
            tenantId: assertSafeId(claims.org_id, "tenantId"),
            userId: assertSafeId(claims.sub, "userId"),
            authProvider: "desktop",
          };
          next();
          return;
        }
        req.auth = parseDevBearerToken(token);
        next();
        return;
      }

      if (config.desktopTokenSigningSecret && isDesktopAccessJwtCandidate(token)) {
        const claims = verifyDesktopAccessToken(token, config.desktopTokenSigningSecret);
        req.auth = {
          tenantId: assertSafeId(claims.org_id, "tenantId"),
          userId: assertSafeId(claims.sub, "userId"),
          authProvider: "desktop",
        };
        next();
        return;
      }

      const clerkResult = await verifyClerkJwt(token, config.clerkSecretKey);
      if (!clerkResult.context) {
        res.status(clerkResult.errorStatus ?? 401).json({
          error: clerkResult.errorMessage ?? "Authentication failed",
        });
        return;
      }

      req.auth = clerkResult.context;
      next();
    } catch (err) {
      res.status(401).json({
        error: "Authentication failed",
        detail: err instanceof Error ? err.message : "Unauthorized",
      });
    }
  };
}

export function createClerkOnlyAuthMiddleware(
  config: BackendConfig,
  options: { requireOrg?: boolean } = {}
) {
  const requireOrg = options.requireOrg ?? true;
  return async (req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> => {
    try {
      const token = extractBearerToken(req);

      if (config.authMode === "dev") {
        if (config.nodeEnv === "production") {
          res.status(500).json({ error: "Dev auth mode is disallowed in production" });
          return;
        }
        if (isDesktopAccessJwtCandidate(token)) {
          res.status(401).json({ error: "Clerk JWT is required for desktop auth code exchange" });
          return;
        }
        req.auth = parseDevBearerToken(token);
        next();
        return;
      }

      if (isDesktopAccessJwtCandidate(token)) {
        res.status(401).json({ error: "Clerk JWT is required for desktop auth code exchange" });
        return;
      }

      const clerkResult = await verifyClerkJwt(token, config.clerkSecretKey, requireOrg);
      if (!clerkResult.context) {
        res.status(clerkResult.errorStatus ?? 401).json({
          error: clerkResult.errorMessage ?? "Authentication failed",
        });
        return;
      }

      req.auth = clerkResult.context;
      next();
    } catch (err) {
      res.status(401).json({
        error: "Clerk authentication failed",
        detail: err instanceof Error ? err.message : "Unauthorized",
      });
    }
  };
}
