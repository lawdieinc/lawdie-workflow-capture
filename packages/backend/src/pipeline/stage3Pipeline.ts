import { randomUUID } from "node:crypto";
import {
  buildProcessedObjectKey,
  DEFAULT_SESSION_BUDGETS,
  evaluateDetectorOutput,
  GUARANTEED_CHECKIN_FINGERPRINT,
  type InterviewCard,
  type SessionBudgetConfig,
} from "@lawdie/shared";
import type { FrameJobPayload, StorageRepository } from "../aws/storage.js";
import { ensureGuaranteedCheckInInterview } from "./guaranteedCheckIn.js";
import { runStage1Sanitizer } from "./stage1Sanitizer.js";
import type { WorkflowDetector } from "./stage2Detector.js";

export interface PipelineOutcome {
  processed: boolean;
  interviewCreated: boolean;
  interviewId?: string;
  blockedByFirewall: boolean;
  blockReasons: string[];
  skippedReason?: string;
}

const RECORDER_APP_LABEL = /lawdie workflow capture/i;
const MAX_RECENT_ACTIVITY = 8;

/**
 * Builds a compact, already-sanitized activity label from Stage 1 output.
 * Returns "" for the recorder app itself or when there is nothing to record.
 */
function buildActivityLabel(sanitizedAppName: string, sanitizedWindowTitle: string): string {
  const app = sanitizedAppName.trim();
  const title = sanitizedWindowTitle.trim();
  if (RECORDER_APP_LABEL.test(app) || RECORDER_APP_LABEL.test(title)) {
    return "";
  }
  const label = app && title ? `${app} — ${title}` : app || title;
  return label.slice(0, 120).trim();
}

export async function processFrameJob(
  storage: StorageRepository,
  detector: WorkflowDetector,
  job: FrameJobPayload,
  budgets: SessionBudgetConfig = DEFAULT_SESSION_BUDGETS
): Promise<PipelineOutcome> {
  const session = await storage.getSession(job.tenantId, job.sessionId);
  if (!session) {
    return {
      processed: false,
      interviewCreated: false,
      blockedByFirewall: false,
      blockReasons: [],
      skippedReason: "Session not found",
    };
  }

  if (session.userId !== job.userId) {
    throw new Error("Cross-user frame job rejected");
  }

  if (session.status !== "RECORDING") {
    return {
      processed: false,
      interviewCreated: false,
      blockedByFirewall: false,
      blockReasons: [],
      skippedReason: `Session status is ${session.status}`,
    };
  }

  // Stage 1: Deterministic media validation, sharp re-encoding, and PII/BiDi sanitization
  const stage1 = await runStage1Sanitizer(storage, job);
  if (stage1.skipped || !stage1.sanitizedJpegBase64) {
    return {
      processed: false,
      interviewCreated: false,
      blockedByFirewall: false,
      blockReasons: [],
      skippedReason: stage1.skipReason ?? "Skipped by Stage 1 sanitizer",
    };
  }

  const nextFramesCount = session.framesProcessed + 1;
  const previousActivity = session.recentActivity ?? [];
  const activityLabel = buildActivityLabel(stage1.sanitizedAppName, stage1.sanitizedWindowTitle);
  const recentActivity =
    activityLabel && activityLabel !== previousActivity[previousActivity.length - 1]
      ? [...previousActivity, activityLabel].slice(-MAX_RECENT_ACTIVITY)
      : previousActivity.slice(-MAX_RECENT_ACTIVITY);
  await storage.updateSession(job.tenantId, job.userId, job.sessionId, {
    framesProcessed: nextFramesCount,
    recentActivity,
  });

  // Respect session warmup, budget, and cooldown before invoking LLM detector
  const nowMs = Date.now();
  const elapsedSec = (nowMs - session.startedAtMs) / 1000;
  if (elapsedSec < budgets.minSecondsBeforeFirstInterview) {
    return {
      processed: true,
      interviewCreated: false,
      blockedByFirewall: false,
      blockReasons: [],
      skippedReason: "Session warmup active",
    };
  }

  if (session.interviewsCreated >= budgets.maxInterviewsPerSession) {
    return {
      processed: true,
      interviewCreated: false,
      blockedByFirewall: false,
      blockReasons: [],
      skippedReason: "Max interviews per session reached",
    };
  }

  if (
    session.lastInterviewTriggeredAtMs &&
    nowMs - session.lastInterviewTriggeredAtMs < budgets.cooldownMs
  ) {
    return {
      processed: true,
      interviewCreated: false,
      blockedByFirewall: false,
      blockReasons: [],
      skippedReason: "Session cooldown active",
    };
  }

  const existingPending = await storage.getPendingInterview(job.tenantId, job.sessionId);
  if (existingPending) {
    return {
      processed: true,
      interviewCreated: false,
      blockedByFirewall: false,
      blockReasons: [],
      skippedReason: "Pending interview already active",
    };
  }

  // Guaranteed check-in: the first interview of every session is the deterministic,
  // server-authored check-in (never LLM output), so the user is always prompted once.
  if (
    session.interviewsCreated === 0 &&
    !session.seenFingerprints.includes(GUARANTEED_CHECKIN_FINGERPRINT)
  ) {
    const checkIn = await ensureGuaranteedCheckInInterview(
      storage,
      { ...session, framesProcessed: nextFramesCount, recentActivity },
      nowMs,
      budgets
    );
    if (checkIn.created && checkIn.interview) {
      return {
        processed: true,
        interviewCreated: true,
        interviewId: checkIn.interview.interviewId,
        blockedByFirewall: false,
        blockReasons: [],
      };
    }
    return {
      processed: true,
      interviewCreated: false,
      blockedByFirewall: false,
      blockReasons: [],
      skippedReason: "Guaranteed check-in already active",
    };
  }

  // Stage 2: Zero-tool isolated Vertex Gemini workflow detection
  const rawCandidate = await detector.detect({
    sessionId: job.sessionId,
    frameId: job.frameId,
    sanitizedJpegBase64: stage1.sanitizedJpegBase64,
    sanitizedAppName: stage1.sanitizedAppName,
    sanitizedWindowTitle: stage1.sanitizedWindowTitle,
    framesProcessed: nextFramesCount,
    seenFingerprints: session.seenFingerprints,
    recentActivity,
  });

  // Stage 3: Deterministic prompt-injection & policy firewall
  const firewall = evaluateDetectorOutput(rawCandidate, {
    minConfidence: budgets.minConfidence,
    maxQuestions: budgets.maxQuestionsPerInterview,
  });

  if (firewall.blocked) {
    await storage.writeAuditEvent({
      tenantId: job.tenantId,
      userId: job.userId,
      sessionId: job.sessionId,
      eventType: "SECURITY_PROMPT_INJECTION_BLOCKED",
      detail: {
        frameId: job.frameId,
        reasons: firewall.reasons,
      },
      createdAtMs: nowMs,
    });
    return {
      processed: true,
      interviewCreated: false,
      blockedByFirewall: true,
      blockReasons: firewall.reasons,
    };
  }

  if (!firewall.allowed || !firewall.sanitizedOutput) {
    return {
      processed: true,
      interviewCreated: false,
      blockedByFirewall: false,
      blockReasons: firewall.reasons,
      skippedReason: firewall.reasons[0],
    };
  }

  const output = firewall.sanitizedOutput;
  if (session.seenFingerprints.includes(output.workflowFingerprint)) {
    return {
      processed: true,
      interviewCreated: false,
      blockedByFirewall: false,
      blockReasons: [],
      skippedReason: "Duplicate workflow fingerprint",
    };
  }

  const interviewId = `int_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
  const card: InterviewCard = {
    interviewId,
    sessionId: job.sessionId,
    workflowFingerprint: output.workflowFingerprint,
    workflowTitle: output.workflowTitle,
    detectedSteps: output.detectedSteps,
    questions: output.questions,
    createdAtMs: nowMs,
    status: "PENDING",
  };

  const created = await storage.createInterview(job.tenantId, card);
  if (!created) {
    return {
      processed: true,
      interviewCreated: false,
      blockedByFirewall: false,
      blockReasons: [],
      skippedReason: "Interview creation collision",
    };
  }

  await storage.putWorkflow({
    workflowId: `wf_${interviewId}`,
    sessionId: job.sessionId,
    tenantId: job.tenantId,
    userId: job.userId,
    fingerprint: output.workflowFingerprint,
    title: output.workflowTitle,
    steps: output.detectedSteps,
    qaPairs: [],
    interviewStatus: "PENDING",
    createdAtMs: nowMs,
    updatedAtMs: nowMs,
  });

  const interviewProcessedKey = buildProcessedObjectKey(
    job.tenantId,
    job.userId,
    job.sessionId,
    "interviews",
    interviewId,
    ".json"
  );
  await storage.putProcessedObject(
    job.tenantId,
    job.userId,
    interviewProcessedKey,
    JSON.stringify(card, null, 2),
    "application/json"
  );

  await storage.updateSession(job.tenantId, job.userId, job.sessionId, {
    interviewsCreated: session.interviewsCreated + 1,
    seenFingerprints: [...session.seenFingerprints, output.workflowFingerprint],
    lastInterviewTriggeredAtMs: nowMs,
  });

  return {
    processed: true,
    interviewCreated: true,
    interviewId,
    blockedByFirewall: false,
    blockReasons: [],
  };
}
