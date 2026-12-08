import {
  DEFAULT_SESSION_BUDGETS,
  type InterviewCard,
  type SessionBudgetConfig,
} from "./schemas.js";

export type FsmPhase =
  | "IDLE"
  | "STARTING"
  | "RECORDING_WATCHING"
  | "INTERVIEW_ACTIVE"
  | "INTERVIEW_COOLDOWN"
  | "STOPPING"
  | "FINALIZING"
  | "COMPLETED"
  | "ERROR";

export interface FsmState {
  phase: FsmPhase;
  sessionId: string | null;
  startedAtMs: number | null;
  cooldownEndsAtMs: number | null;
  activeInterview: InterviewCard | null;
  queuedInterview: InterviewCard | null;
  completedInterviewIds: string[];
  seenFingerprints: string[];
  interviewsTriggeredCount: number;
  budgets: SessionBudgetConfig;
  lastError: string | null;
}

export type FsmEvent =
  | { type: "START_REQUESTED" }
  | { type: "SESSION_STARTED"; sessionId: string; budgets?: Partial<SessionBudgetConfig> }
  | { type: "START_FAILED"; error: string }
  | { type: "WORKFLOW_DETECTED"; interview: InterviewCard; confidence: number }
  | { type: "SUBMIT_ANSWERS"; interviewId: string; answers: Array<{ questionId: string; answer: string }> }
  | { type: "SKIP_INTERVIEW"; interviewId: string }
  | { type: "TICK" }
  | { type: "STOP_REQUESTED" }
  | { type: "CHUNKS_FLUSHED" }
  | { type: "SESSION_FINALIZED" }
  | { type: "FATAL_ERROR"; error: string }
  | { type: "RESET" };

export type FsmEffect =
  | { type: "SHOW_POPUP"; interview: InterviewCard }
  | { type: "CLOSE_POPUP"; interviewId: string; reason: "submitted" | "skipped" | "expired" | "stopped" }
  | { type: "SUBMIT_ANSWERS_API"; sessionId: string; interviewId: string; answers: Array<{ questionId: string; answer: string }> }
  | { type: "SKIP_INTERVIEW_API"; sessionId: string; interviewId: string; reason: "skipped" | "expired" | "stopped" }
  | { type: "CANCEL_PENDING_DETECTIONS" }
  | { type: "FLUSH_AND_STOP_API"; sessionId: string };

export interface TransitionResult {
  state: FsmState;
  effects: FsmEffect[];
}

export function createInitialFsmState(
  budgets: Partial<SessionBudgetConfig> = {}
): FsmState {
  return {
    phase: "IDLE",
    sessionId: null,
    startedAtMs: null,
    cooldownEndsAtMs: null,
    activeInterview: null,
    queuedInterview: null,
    completedInterviewIds: [],
    seenFingerprints: [],
    interviewsTriggeredCount: 0,
    budgets: { ...DEFAULT_SESSION_BUDGETS, ...budgets },
    lastError: null,
  };
}

function hasReachedBudget(state: FsmState): boolean {
  return state.interviewsTriggeredCount >= state.budgets.maxInterviewsPerSession;
}

function isWarmupComplete(state: FsmState, nowMs: number): boolean {
  if (state.startedAtMs === null) return false;
  return nowMs - state.startedAtMs >= state.budgets.minSecondsBeforeFirstInterview * 1000;
}

function acceptInterview(
  state: FsmState,
  interview: InterviewCard,
  nowMs: number
): TransitionResult {
  const cappedQuestions = interview.questions.slice(0, state.budgets.maxQuestionsPerInterview);
  const cleanInterview: InterviewCard = {
    ...interview,
    questions: cappedQuestions,
    createdAtMs: interview.createdAtMs || nowMs,
  };

  return {
    state: {
      ...state,
      phase: "INTERVIEW_ACTIVE",
      activeInterview: cleanInterview,
      queuedInterview: null,
      seenFingerprints: [...state.seenFingerprints, cleanInterview.workflowFingerprint],
      interviewsTriggeredCount: state.interviewsTriggeredCount + 1,
    },
    effects: [{ type: "SHOW_POPUP", interview: cleanInterview }],
  };
}

export function transitionFsm(
  state: FsmState,
  event: FsmEvent,
  nowMs: number
): TransitionResult {
  if (event.type === "RESET") {
    return { state: createInitialFsmState(state.budgets), effects: [] };
  }

  switch (event.type) {
    case "START_REQUESTED": {
      if (state.phase !== "IDLE" && state.phase !== "COMPLETED" && state.phase !== "ERROR") {
        return { state, effects: [] };
      }
      return {
        state: {
          ...createInitialFsmState(state.budgets),
          phase: "STARTING",
        },
        effects: [],
      };
    }

    case "SESSION_STARTED": {
      if (state.phase !== "STARTING") {
        return { state, effects: [] };
      }
      return {
        state: {
          ...state,
          phase: "RECORDING_WATCHING",
          sessionId: event.sessionId,
          startedAtMs: nowMs,
          budgets: event.budgets ? { ...state.budgets, ...event.budgets } : state.budgets,
        },
        effects: [],
      };
    }

    case "START_FAILED": {
      if (state.phase !== "STARTING") {
        return { state, effects: [] };
      }
      return {
        state: {
          ...state,
          phase: "ERROR",
          lastError: event.error,
        },
        effects: [],
      };
    }

    case "WORKFLOW_DETECTED": {
      // Only accept detections during active watching / active / cooldown phases
      if (
        state.phase !== "RECORDING_WATCHING" &&
        state.phase !== "INTERVIEW_ACTIVE" &&
        state.phase !== "INTERVIEW_COOLDOWN"
      ) {
        return { state, effects: [] };
      }

      if (event.confidence < state.budgets.minConfidence) {
        return { state, effects: [] };
      }

      if (hasReachedBudget(state)) {
        return { state, effects: [] };
      }

      const fp = event.interview.workflowFingerprint;
      if (
        state.seenFingerprints.includes(fp) ||
        state.activeInterview?.workflowFingerprint === fp ||
        state.queuedInterview?.workflowFingerprint === fp
      ) {
        return { state, effects: [] };
      }

      // Single-flight lock or cooldown or warmup: queue at most 1 candidate
      if (
        state.phase === "INTERVIEW_ACTIVE" ||
        state.phase === "INTERVIEW_COOLDOWN" ||
        !isWarmupComplete(state, nowMs)
      ) {
        if (state.queuedInterview !== null) {
          return { state, effects: [] };
        }
        return {
          state: {
            ...state,
            queuedInterview: event.interview,
          },
          effects: [],
        };
      }

      return acceptInterview(state, event.interview, nowMs);
    }

    case "SUBMIT_ANSWERS": {
      if (state.phase !== "INTERVIEW_ACTIVE" || !state.activeInterview || !state.sessionId) {
        return { state, effects: [] };
      }
      if (state.activeInterview.interviewId !== event.interviewId) {
        return { state, effects: [] };
      }
      if (state.completedInterviewIds.includes(event.interviewId)) {
        return { state, effects: [] };
      }

      // "Get questions, then done": immediately close popup, enter cooldown, never spawn follow-ups
      return {
        state: {
          ...state,
          phase: "INTERVIEW_COOLDOWN",
          activeInterview: null,
          cooldownEndsAtMs: nowMs + state.budgets.cooldownMs,
          completedInterviewIds: [...state.completedInterviewIds, event.interviewId],
        },
        effects: [
          { type: "CLOSE_POPUP", interviewId: event.interviewId, reason: "submitted" },
          {
            type: "SUBMIT_ANSWERS_API",
            sessionId: state.sessionId,
            interviewId: event.interviewId,
            answers: event.answers,
          },
        ],
      };
    }

    case "SKIP_INTERVIEW": {
      if (state.phase !== "INTERVIEW_ACTIVE" || !state.activeInterview || !state.sessionId) {
        return { state, effects: [] };
      }
      if (state.activeInterview.interviewId !== event.interviewId) {
        return { state, effects: [] };
      }
      if (state.completedInterviewIds.includes(event.interviewId)) {
        return { state, effects: [] };
      }

      return {
        state: {
          ...state,
          phase: "INTERVIEW_COOLDOWN",
          activeInterview: null,
          cooldownEndsAtMs: nowMs + state.budgets.cooldownMs,
          completedInterviewIds: [...state.completedInterviewIds, event.interviewId],
        },
        effects: [
          { type: "CLOSE_POPUP", interviewId: event.interviewId, reason: "skipped" },
          {
            type: "SKIP_INTERVIEW_API",
            sessionId: state.sessionId,
            interviewId: event.interviewId,
            reason: "skipped",
          },
        ],
      };
    }

    case "TICK": {
      if (state.phase === "INTERVIEW_ACTIVE" && state.activeInterview && state.sessionId) {
        const elapsed = nowMs - state.activeInterview.createdAtMs;
        if (elapsed >= state.budgets.interviewAutoExpireMs) {
          const expiredId = state.activeInterview.interviewId;
          return {
            state: {
              ...state,
              phase: "INTERVIEW_COOLDOWN",
              activeInterview: null,
              cooldownEndsAtMs: nowMs + state.budgets.cooldownMs,
              completedInterviewIds: [...state.completedInterviewIds, expiredId],
            },
            effects: [
              { type: "CLOSE_POPUP", interviewId: expiredId, reason: "expired" },
              {
                type: "SKIP_INTERVIEW_API",
                sessionId: state.sessionId,
                interviewId: expiredId,
                reason: "expired",
              },
            ],
          };
        }
        return { state, effects: [] };
      }

      if (state.phase === "INTERVIEW_COOLDOWN") {
        if (state.cooldownEndsAtMs !== null && nowMs < state.cooldownEndsAtMs) {
          return { state, effects: [] };
        }
        const watchingState: FsmState = {
          ...state,
          phase: "RECORDING_WATCHING",
          cooldownEndsAtMs: null,
        };
        if (
          watchingState.queuedInterview &&
          !hasReachedBudget(watchingState) &&
          isWarmupComplete(watchingState, nowMs) &&
          !watchingState.seenFingerprints.includes(watchingState.queuedInterview.workflowFingerprint)
        ) {
          return acceptInterview(watchingState, watchingState.queuedInterview, nowMs);
        }
        return {
          state: { ...watchingState, queuedInterview: null },
          effects: [],
        };
      }

      if (state.phase === "RECORDING_WATCHING" && state.queuedInterview) {
        if (
          !hasReachedBudget(state) &&
          isWarmupComplete(state, nowMs) &&
          !state.seenFingerprints.includes(state.queuedInterview.workflowFingerprint)
        ) {
          return acceptInterview(state, state.queuedInterview, nowMs);
        }
      }

      return { state, effects: [] };
    }

    case "STOP_REQUESTED": {
      if (
        state.phase !== "RECORDING_WATCHING" &&
        state.phase !== "INTERVIEW_ACTIVE" &&
        state.phase !== "INTERVIEW_COOLDOWN" &&
        state.phase !== "STARTING"
      ) {
        return { state, effects: [] };
      }

      const effects: FsmEffect[] = [{ type: "CANCEL_PENDING_DETECTIONS" }];
      let completed = state.completedInterviewIds;

      if (state.activeInterview && state.sessionId) {
        const activeId = state.activeInterview.interviewId;
        effects.push({ type: "CLOSE_POPUP", interviewId: activeId, reason: "stopped" });
        effects.push({
          type: "SKIP_INTERVIEW_API",
          sessionId: state.sessionId,
          interviewId: activeId,
          reason: "stopped",
        });
        completed = [...completed, activeId];
      }

      if (state.sessionId) {
        effects.push({ type: "FLUSH_AND_STOP_API", sessionId: state.sessionId });
      }

      return {
        state: {
          ...state,
          phase: state.sessionId ? "STOPPING" : "COMPLETED",
          activeInterview: null,
          queuedInterview: null,
          cooldownEndsAtMs: null,
          completedInterviewIds: completed,
        },
        effects,
      };
    }

    case "CHUNKS_FLUSHED": {
      if (state.phase !== "STOPPING") {
        return { state, effects: [] };
      }
      return {
        state: {
          ...state,
          phase: "FINALIZING",
        },
        effects: [],
      };
    }

    case "SESSION_FINALIZED": {
      if (state.phase !== "STOPPING" && state.phase !== "FINALIZING") {
        return { state, effects: [] };
      }
      return {
        state: {
          ...state,
          phase: "COMPLETED",
          activeInterview: null,
          queuedInterview: null,
        },
        effects: [],
      };
    }

    case "FATAL_ERROR": {
      const effects: FsmEffect[] = [{ type: "CANCEL_PENDING_DETECTIONS" }];
      if (state.activeInterview) {
        effects.push({
          type: "CLOSE_POPUP",
          interviewId: state.activeInterview.interviewId,
          reason: "stopped",
        });
      }
      return {
        state: {
          ...state,
          phase: "ERROR",
          activeInterview: null,
          queuedInterview: null,
          lastError: event.error,
        },
        effects,
      };
    }
  }
}
