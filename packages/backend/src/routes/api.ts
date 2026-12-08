import { randomUUID } from "node:crypto";
import express, { type Express, type Response } from "express";
import cors from "cors";
import {
  assertSafeId,
  buildProcessedObjectKey,
  buildRawObjectKey,
  DEFAULT_SESSION_BUDGETS,
  EXTENSION_FOR_CONTENT_TYPE,
  GUARANTEED_CHECKIN_FINGERPRINT,
  GUARANTEED_CHECKIN_GOAL_QUESTION_ID,
  InterviewCardSchema,
  PresignUploadRequestSchema,
  ProcessFrameRequestSchema,
  redactSensitiveText,
  StartSessionRequestSchema,
  SubmitInterviewAnswersRequestSchema,
  type InterviewCard,
  type SessionBudgetConfig,
  type WorkflowRecord,
} from "@lawdie/shared";
import { ensureGuaranteedCheckInInterview } from "../pipeline/guaranteedCheckIn.js";
import { createAuthMiddleware, type AuthenticatedRequest } from "../auth/middleware.js";
import type { FrameJobPayload, StorageRepository } from "../aws/storage.js";
import type { ClerkDirectoryVerifier } from "../auth/clerkVerifier.js";
import { LiveClerkDirectoryVerifier, StaticClerkDirectoryVerifier } from "../auth/clerkVerifier.js";
import { InMemoryDesktopAuthStore, type DesktopAuthStore } from "../auth/desktopAuthStore.js";
import type { BackendConfig } from "../config.js";
import type { WorkflowDetector } from "../pipeline/stage2Detector.js";
import { registerDesktopAuthRoutes } from "./desktopAuthRoutes.js";

function requireAuth(req: AuthenticatedRequest, res: Response) {
  if (!req.auth) {
    res.status(401).json({ error: "Unauthorized" });
    return null;
  }
  return req.auth;
}

export type InlineFrameProcessor = (
  storage: StorageRepository,
  detector: WorkflowDetector,
  payload: FrameJobPayload,
  budgets?: SessionBudgetConfig
) => Promise<unknown>;

export interface CreateAppOptions {
  config: BackendConfig;
  storage: StorageRepository;
  detector?: WorkflowDetector;
  processInlineFrame?: InlineFrameProcessor;
  desktopAuthStore?: DesktopAuthStore;
  clerkVerifier?: ClerkDirectoryVerifier;
  budgets?: SessionBudgetConfig;
}

export function createApp({
  config,
  storage,
  detector,
  processInlineFrame,
  desktopAuthStore = new InMemoryDesktopAuthStore(),
  clerkVerifier = config.authMode === "clerk"
    ? new LiveClerkDirectoryVerifier(config.clerkSecretKey)
    : new StaticClerkDirectoryVerifier(),
  budgets = DEFAULT_SESSION_BUDGETS,
}: CreateAppOptions): Express {
  const app = express();
  app.use(
    cors({
      origin: config.corsOrigins.includes("*") ? true : config.corsOrigins,
      credentials: false,
    })
  );

  app.get("/health", (_req, res) => {
    res.json({ ok: true, service: "lawdie-workflow-recorder", region: config.awsRegion });
  });

  const authMiddleware = createAuthMiddleware(config);

  // Local presigned upload endpoint (only active in memory storage mode)
  if (config.storageMode === "memory") {
    app.put(
      "/api/local-upload",
      authMiddleware,
      express.raw({ type: ["image/jpeg", "image/png", "video/webm", "application/json"], limit: "50mb" }),
      async (req: AuthenticatedRequest, res) => {
        try {
          const auth = requireAuth(req, res);
          if (!auth) return;
          const rawKey = typeof req.query.key === "string" ? req.query.key : "";
          const contentType = req.headers["content-type"] ?? "application/octet-stream";
          const body = Buffer.isBuffer(req.body) ? req.body : Buffer.from(req.body ?? "");
          await storage.putRawObject(auth.tenantId, auth.userId, rawKey, body, contentType);
          res.status(200).json({ ok: true, key: rawKey, bytes: body.byteLength });
        } catch (err) {
          res.status(403).json({
            error: "Upload rejected",
            detail: err instanceof Error ? err.message : "Forbidden",
          });
        }
      }
    );
  }

  app.use(express.json({ limit: "1mb" }));

  registerDesktopAuthRoutes({
    app,
    config,
    desktopAuthStore,
    clerkVerifier,
  });

  app.post("/api/sessions", authMiddleware, async (req: AuthenticatedRequest, res) => {
    try {
      const auth = requireAuth(req, res);
      if (!auth) return;
      const parsed = StartSessionRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({ error: "Invalid request", issues: parsed.error.issues });
        return;
      }

      const sessionId = `ses_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
      const nowMs = Date.now();
      await storage.createSession({
        tenantId: auth.tenantId,
        userId: auth.userId,
        sessionId,
        status: "RECORDING",
        startedAtMs: nowMs,
        framesProcessed: 0,
        interviewsCreated: 0,
        seenFingerprints: [],
        recentActivity: [],
      });

      await storage.writeAuditEvent({
        tenantId: auth.tenantId,
        userId: auth.userId,
        sessionId,
        eventType: "SESSION_STARTED",
        detail: { platform: parsed.data.platform ?? "unknown" },
        createdAtMs: nowMs,
      });

      res.status(201).json({
        sessionId,
        status: "RECORDING",
        startedAtMs: nowMs,
        budgets,
      });
    } catch (err) {
      res.status(500).json({
        error: "Failed to start session",
        detail: err instanceof Error ? err.message : "Unknown error",
      });
    }
  });

  app.post(
    "/api/sessions/:sessionId/presign",
    authMiddleware,
    async (req: AuthenticatedRequest, res) => {
      try {
        const auth = requireAuth(req, res);
        if (!auth) return;
        const sessionId = assertSafeId(String(req.params.sessionId ?? ""), "sessionId");
        const parsed = PresignUploadRequestSchema.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json({ error: "Invalid presign request", issues: parsed.error.issues });
          return;
        }

        const session = await storage.getSession(auth.tenantId, sessionId);
        if (!session || session.userId !== auth.userId) {
          res.status(404).json({ error: "Session not found" });
          return;
        }
        if (session.status !== "RECORDING") {
          res.status(409).json({ error: `Cannot upload while session is ${session.status}` });
          return;
        }

        const ext = EXTENSION_FOR_CONTENT_TYPE[parsed.data.contentType];
        const rawKey = buildRawObjectKey(
          auth.tenantId,
          auth.userId,
          sessionId,
          parsed.data.kind,
          parsed.data.objectId,
          ext
        );
        const uploadUrl = await storage.presignRawUpload(
          auth.tenantId,
          auth.userId,
          rawKey,
          parsed.data.contentType,
          parsed.data.contentLength
        );

        res.json({ rawKey, uploadUrl });
      } catch (err) {
        res.status(400).json({
          error: "Presign failed",
          detail: err instanceof Error ? err.message : "Bad request",
        });
      }
    }
  );

  app.post(
    "/api/sessions/:sessionId/frames/:frameId/process",
    authMiddleware,
    async (req: AuthenticatedRequest, res) => {
      try {
        const auth = requireAuth(req, res);
        if (!auth) return;
        const sessionId = assertSafeId(String(req.params.sessionId ?? ""), "sessionId");
        const frameId = assertSafeId(String(req.params.frameId ?? ""), "frameId");
        const parsed = ProcessFrameRequestSchema.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json({ error: "Invalid process request", issues: parsed.error.issues });
          return;
        }

        const expectedPrefix = `raw/${auth.tenantId}/${auth.userId}/${sessionId}/frames/`;
        if (!parsed.data.rawKey.startsWith(expectedPrefix) || parsed.data.rawKey.includes("..")) {
          res.status(403).json({ error: "rawKey does not belong to this tenant/user/session" });
          return;
        }

        const session = await storage.getSession(auth.tenantId, sessionId);
        if (!session || session.userId !== auth.userId) {
          res.status(404).json({ error: "Session not found" });
          return;
        }

        const payload: FrameJobPayload = {
          tenantId: auth.tenantId,
          userId: auth.userId,
          sessionId,
          frameId,
          rawKey: parsed.data.rawKey,
          capturedAtMs: parsed.data.capturedAtMs,
          activeAppName: parsed.data.activeAppName,
          activeWindowTitle: parsed.data.activeWindowTitle,
        };

        if (
          (config.storageMode === "memory" || process.env.INLINE_PIPELINE === "1") &&
          processInlineFrame &&
          detector
        ) {
          const outcome = await processInlineFrame(storage, detector, payload, budgets);
          res.json({ mode: "inline", outcome });
          return;
        }

        await storage.enqueueFrameJob(payload);
        res.status(202).json({ mode: "queued", frameId });
      } catch (err) {
        res.status(400).json({
          error: "Process request failed",
          detail: err instanceof Error ? err.message : "Bad request",
        });
      }
    }
  );

  app.get("/api/sessions/:sessionId/poll", authMiddleware, async (req: AuthenticatedRequest, res) => {
    try {
      const auth = requireAuth(req, res);
      if (!auth) return;
      const sessionId = assertSafeId(String(req.params.sessionId ?? ""), "sessionId");
      const session = await storage.getSession(auth.tenantId, sessionId);
      if (!session || session.userId !== auth.userId) {
        res.status(404).json({ error: "Session not found" });
        return;
      }

      let pendingInterview: InterviewCard | null = null;
      let interviewsCreated = session.interviewsCreated;
      if (session.status === "RECORDING") {
        pendingInterview = await storage.getPendingInterview(auth.tenantId, sessionId);
        if (!pendingInterview) {
          // Zero-frame guarantee: emit the deterministic check-in once warmup elapses,
          // even if no frames have been processed yet.
          const checkIn = await ensureGuaranteedCheckInInterview(storage, session, Date.now(), budgets);
          if (checkIn.interview) {
            pendingInterview = checkIn.interview;
            if (checkIn.created) {
              interviewsCreated += 1;
            }
          }
        }
      }

      res.json({
        sessionId: session.sessionId,
        status: session.status,
        framesProcessed: session.framesProcessed,
        interviewsCreated,
        interview: pendingInterview ? InterviewCardSchema.parse(pendingInterview) : null,
      });
    } catch (err) {
      res.status(400).json({
        error: "Poll failed",
        detail: err instanceof Error ? err.message : "Bad request",
      });
    }
  });

  app.post(
    "/api/sessions/:sessionId/interviews/:interviewId/answers",
    authMiddleware,
    async (req: AuthenticatedRequest, res) => {
      try {
        const auth = requireAuth(req, res);
        if (!auth) return;
        const sessionId = assertSafeId(String(req.params.sessionId ?? ""), "sessionId");
        const interviewId = assertSafeId(String(req.params.interviewId ?? ""), "interviewId");
        const parsed = SubmitInterviewAnswersRequestSchema.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json({ error: "Invalid answers payload", issues: parsed.error.issues });
          return;
        }

        const session = await storage.getSession(auth.tenantId, sessionId);
        if (!session || session.userId !== auth.userId) {
          res.status(404).json({ error: "Session not found" });
          return;
        }

        const interview = await storage.getInterview(auth.tenantId, sessionId, interviewId);
        if (!interview) {
          res.status(404).json({ error: "Interview not found" });
          return;
        }

        // Idempotent completion: if already resolved, acknowledge without error or duplicate follow-up
        if (interview.status !== "PENDING") {
          res.json({ ok: true, idempotent: true, status: interview.status });
          return;
        }

        const sanitizedAnswers = parsed.data.answers.map((a) => ({
          questionId: a.questionId,
          answer: redactSensitiveText(a.answer).slice(0, 500),
        }));

        await storage.updateInterviewStatus(
          auth.tenantId,
          sessionId,
          interviewId,
          "COMPLETED",
          sanitizedAnswers
        );

        const nowMs = Date.now();
        const workflowId = `wf_${interviewId}`;
        const promptMap = new Map(interview.questions.map((q) => [q.id, q.prompt]));
        let workflowTitle = interview.workflowTitle;
        if (interview.workflowFingerprint === GUARANTEED_CHECKIN_FINGERPRINT) {
          // Auto-name the check-in workflow from the user's own (redacted) goal answer.
          const goalAnswer = sanitizedAnswers.find(
            (a) => a.questionId === GUARANTEED_CHECKIN_GOAL_QUESTION_ID
          )?.answer;
          if (goalAnswer && goalAnswer.trim().length > 0) {
            workflowTitle = goalAnswer.trim().slice(0, 80);
          }
        }
        const workflow: WorkflowRecord = {
          workflowId,
          sessionId,
          tenantId: auth.tenantId,
          userId: auth.userId,
          fingerprint: interview.workflowFingerprint,
          title: workflowTitle,
          steps: interview.detectedSteps,
          qaPairs: sanitizedAnswers.map((a) => ({
            questionId: a.questionId,
            prompt: promptMap.get(a.questionId) ?? a.questionId,
            answer: a.answer,
          })),
          interviewStatus: "COMPLETED",
          createdAtMs: interview.createdAtMs,
          updatedAtMs: nowMs,
        };

        await storage.putWorkflow(workflow);
        const workflowKey = buildProcessedObjectKey(
          auth.tenantId,
          auth.userId,
          sessionId,
          "workflows",
          workflowId,
          ".json"
        );
        await storage.putProcessedObject(
          auth.tenantId,
          auth.userId,
          workflowKey,
          JSON.stringify(workflow, null, 2),
          "application/json"
        );

        res.json({ ok: true, idempotent: false, status: "COMPLETED", workflow });
      } catch (err) {
        res.status(400).json({
          error: "Failed to save interview answers",
          detail: err instanceof Error ? err.message : "Bad request",
        });
      }
    }
  );

  app.post(
    "/api/sessions/:sessionId/interviews/:interviewId/skip",
    authMiddleware,
    async (req: AuthenticatedRequest, res) => {
      try {
        const auth = requireAuth(req, res);
        if (!auth) return;
        const sessionId = assertSafeId(String(req.params.sessionId ?? ""), "sessionId");
        const interviewId = assertSafeId(String(req.params.interviewId ?? ""), "interviewId");
        const reason = req.body?.reason === "expired" ? "EXPIRED" : "SKIPPED";

        const session = await storage.getSession(auth.tenantId, sessionId);
        if (!session || session.userId !== auth.userId) {
          res.status(404).json({ error: "Session not found" });
          return;
        }

        const interview = await storage.getInterview(auth.tenantId, sessionId, interviewId);
        if (!interview) {
          res.status(404).json({ error: "Interview not found" });
          return;
        }

        if (interview.status !== "PENDING") {
          res.json({ ok: true, idempotent: true, status: interview.status });
          return;
        }

        await storage.updateInterviewStatus(auth.tenantId, sessionId, interviewId, reason);
        await storage.putWorkflow({
          workflowId: `wf_${interviewId}`,
          sessionId,
          tenantId: auth.tenantId,
          userId: auth.userId,
          fingerprint: interview.workflowFingerprint,
          title: interview.workflowTitle,
          steps: interview.detectedSteps,
          qaPairs: [],
          interviewStatus: reason,
          createdAtMs: interview.createdAtMs,
          updatedAtMs: Date.now(),
        });
        res.json({ ok: true, idempotent: false, status: reason });
      } catch (err) {
        res.status(400).json({
          error: "Failed to skip interview",
          detail: err instanceof Error ? err.message : "Bad request",
        });
      }
    }
  );

  app.post("/api/sessions/:sessionId/stop", authMiddleware, async (req: AuthenticatedRequest, res) => {
    try {
      const auth = requireAuth(req, res);
      if (!auth) return;
      const sessionId = assertSafeId(String(req.params.sessionId ?? ""), "sessionId");
      const session = await storage.getSession(auth.tenantId, sessionId);
      if (!session || session.userId !== auth.userId) {
        res.status(404).json({ error: "Session not found" });
        return;
      }

      if (session.status === "COMPLETED") {
        res.json({ ok: true, idempotent: true, session });
        return;
      }

      await storage.cancelPendingInterviews(auth.tenantId, sessionId);
      const stoppedAtMs = Date.now();
      const updated = await storage.updateSession(auth.tenantId, auth.userId, sessionId, {
        status: "COMPLETED",
        stoppedAtMs,
      });

      const summaryKey = buildProcessedObjectKey(
        auth.tenantId,
        auth.userId,
        sessionId,
        "workflows",
        `session_${sessionId}`,
        ".json"
      );
      await storage.putProcessedObject(
        auth.tenantId,
        auth.userId,
        summaryKey,
        JSON.stringify(updated, null, 2),
        "application/json"
      );

      await storage.writeAuditEvent({
        tenantId: auth.tenantId,
        userId: auth.userId,
        sessionId,
        eventType: "SESSION_STOPPED",
        detail: { framesProcessed: updated.framesProcessed, interviewsCreated: updated.interviewsCreated },
        createdAtMs: stoppedAtMs,
      });

      res.json({ ok: true, idempotent: false, session: updated });
    } catch (err) {
      res.status(400).json({
        error: "Failed to stop session",
        detail: err instanceof Error ? err.message : "Bad request",
      });
    }
  });

  app.get("/api/workflows", authMiddleware, async (req: AuthenticatedRequest, res) => {
    try {
      const auth = requireAuth(req, res);
      if (!auth) return;
      const workflows = await storage.listWorkflows(auth.tenantId);
      const userWorkflows = workflows.filter((w) => w.userId === auth.userId);
      res.json({ workflows: userWorkflows });
    } catch (err) {
      res.status(500).json({
        error: "Failed to list workflows",
        detail: err instanceof Error ? err.message : "Unknown error",
      });
    }
  });

  return app;
}
