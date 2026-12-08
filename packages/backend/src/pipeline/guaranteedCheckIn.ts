import {
  buildGuaranteedCheckInInterview,
  DEFAULT_SESSION_BUDGETS,
  GUARANTEED_CHECKIN_FINGERPRINT,
  redactSensitiveText,
  stripInvisibleUnicode,
  type InterviewCard,
  type SessionBudgetConfig,
} from "@lawdie/shared";
import type { SessionRecord, StorageRepository } from "../aws/storage.js";

/**
 * Ensures exactly one deterministic "guaranteed check-in" interview exists per
 * session once the warmup window (`minSecondsBeforeFirstInterview`) elapses,
 * regardless of whether any frames have been processed or Stage 2 detected a
 * workflow. Content is static server-authored text, never LLM output.
 *
 * Idempotent: the interview ID is derived from the session ID, so concurrent
 * callers race on the storage conditional write and only one wins.
 */
export async function ensureGuaranteedCheckInInterview(
  storage: StorageRepository,
  session: SessionRecord,
  nowMs: number,
  budgets: SessionBudgetConfig = DEFAULT_SESSION_BUDGETS
): Promise<{ interview: InterviewCard | null; created: boolean }> {
  const eligible =
    session.status === "RECORDING" &&
    (nowMs - session.startedAtMs) / 1000 >= budgets.minSecondsBeforeFirstInterview &&
    session.interviewsCreated === 0 &&
    session.interviewsCreated < budgets.maxInterviewsPerSession &&
    !session.seenFingerprints.includes(GUARANTEED_CHECKIN_FINGERPRINT);

  if (!eligible) {
    return { interview: null, created: false };
  }

  const detectedSteps = (session.recentActivity ?? [])
    .map((entry) => stripInvisibleUnicode(redactSensitiveText(entry)).trim().slice(0, 140))
    .filter((entry) => entry.length > 0)
    .slice(0, 6);

  const card = buildGuaranteedCheckInInterview(session.sessionId, nowMs, detectedSteps);

  const created = await storage.createInterview(session.tenantId, card);
  if (!created) {
    // A concurrent caller won the conditional write; surface whatever is pending.
    return {
      interview: await storage.getPendingInterview(session.tenantId, session.sessionId),
      created: false,
    };
  }

  await storage.putWorkflow({
    workflowId: `wf_${card.interviewId}`,
    sessionId: session.sessionId,
    tenantId: session.tenantId,
    userId: session.userId,
    fingerprint: card.workflowFingerprint,
    title: card.workflowTitle,
    steps: card.detectedSteps,
    qaPairs: [],
    interviewStatus: "PENDING",
    createdAtMs: nowMs,
    updatedAtMs: nowMs,
  });

  await storage.updateSession(session.tenantId, session.userId, session.sessionId, {
    interviewsCreated: session.interviewsCreated + 1,
    lastInterviewTriggeredAtMs: nowMs,
    seenFingerprints: [...session.seenFingerprints, card.workflowFingerprint],
  });

  await storage.writeAuditEvent({
    tenantId: session.tenantId,
    userId: session.userId,
    sessionId: session.sessionId,
    eventType: "INTERVIEW_TRIGGERED",
    detail: {
      interviewId: card.interviewId,
      fingerprint: card.workflowFingerprint,
      source: "guaranteed_checkin",
    },
    createdAtMs: nowMs,
  });

  return { interview: card, created: true };
}
