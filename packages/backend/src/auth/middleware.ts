import { verifyToken } from "@clerk/backend";
import { assertSafeId } from "@lawdie/shared";
import type { NextFunction, Request, Response } from "express";
import type { BackendConfig } from "../config.js";

export interface AuthenticatedContext {
  tenantId: string;
  userId: string;
  authProvider: "clerk" | "dev";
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

export function createAuthMiddleware(config: BackendConfig) {
  return async (req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> => {
    try {
      const authHeader = req.headers.authorization;
      if (!authHeader || !authHeader.startsWith("Bearer ")) {
        res.status(401).json({ error: "Missing Bearer authorization token" });
        return;
      }

      const token = authHeader.slice("Bearer ".length).trim();
      if (!token) {
        res.status(401).json({ error: "Empty Bearer token" });
        return;
      }

      if (config.authMode === "dev") {
        if (config.nodeEnv === "production") {
          res.status(500).json({ error: "Dev auth mode is disallowed in production" });
          return;
        }
        req.auth = parseDevBearerToken(token);
        next();
        return;
      }

      if (!config.clerkSecretKey) {
        res.status(500).json({ error: "CLERK_SECRET_KEY is not configured" });
        return;
      }

      const verified = await verifyToken(token, {
        secretKey: config.clerkSecretKey,
      });

      const rawUserId = verified.sub;
      const rawTenantId =
        (typeof verified.org_id === "string" && verified.org_id) ||
        (typeof (verified as Record<string, unknown>).tenant_id === "string" &&
          ((verified as Record<string, unknown>).tenant_id as string)) ||
        "";

      if (!rawUserId || !rawTenantId) {
        res.status(403).json({ error: "JWT missing required tenant (org_id) or user (sub) claim" });
        return;
      }

      req.auth = {
        tenantId: assertSafeId(rawTenantId, "tenantId"),
        userId: assertSafeId(rawUserId, "userId"),
        authProvider: "clerk",
      };
      next();
    } catch (err) {
      res.status(401).json({
        error: "Authentication failed",
        detail: err instanceof Error ? err.message : "Unauthorized",
      });
    }
  };
}
