import { describe, expect, it } from "vitest";
import {
  createInitialFsmState,
  transitionFsm,
  type InterviewCard,
} from "@lawdie/shared";

function makeInterview(id: string, fingerprint = `fp_${id}`, createdAtMs = 30_000): InterviewCard {
  return {
    interviewId: id,
    sessionId: "ses_1",
    workflowFingerprint: fingerprint,
    workflowTitle: `Workflow ${id}`,
    detectedSteps: ["Open CRM", "Update status"],
    questions: [
      {
        id: "q1",
        prompt: "How often do you run this workflow?",
        inputType: "single_choice",
        choices: ["Daily", "Weekly"],
      },
      {
        id: "q2",
        prompt: "What is the expected output?",
        inputType: "short_text",
        choices: [],
      },
    ],
    createdAtMs,
    status: "PENDING",
  };
}

describe("Interview FSM invariants", () => {
  it("completes the full happy path: start -> detect -> questions -> done -> cooldown -> stop", () => {
    let state = createInitialFsmState({
      minSecondsBeforeFirstInterview: 20,
      cooldownMs: 60_000,
    });

    let res = transitionFsm(state, { type: "START_REQUESTED" }, 1_000);
    expect(res.state.phase).toBe("STARTING");

    res = transitionFsm(res.state, { type: "SESSION_STARTED", sessionId: "ses_1" }, 1_000);
    expect(res.state.phase).toBe("RECORDING_WATCHING");

    // Detection after warmup
    const card = makeInterview("int_1", "fp_crm", 25_000);
    res = transitionFsm(
      res.state,
      { type: "WORKFLOW_DETECTED", interview: card, confidence: 0.92 },
      25_000
    );
    expect(res.state.phase).toBe("INTERVIEW_ACTIVE");
    expect(res.effects).toEqual([{ type: "SHOW_POPUP", interview: card }]);

    // Submit answers -> immediate popup close + cooldown, NO follow-ups
    res = transitionFsm(
      res.state,
      {
        type: "SUBMIT_ANSWERS",
        interviewId: "int_1",
        answers: [
          { questionId: "q1", answer: "Daily" },
          { questionId: "q2", answer: "Updated record" },
        ],
      },
      35_000
    );
    expect(res.state.phase).toBe("INTERVIEW_COOLDOWN");
    expect(res.state.activeInterview).toBeNull();
    expect(res.effects).toHaveLength(2);
    expect(res.effects[0]).toEqual({
      type: "CLOSE_POPUP",
      interviewId: "int_1",
      reason: "submitted",
    });

    // Duplicate submit is an idempotent no-op
    const dup = transitionFsm(
      res.state,
      { type: "SUBMIT_ANSWERS", interviewId: "int_1", answers: [] },
      36_000
    );
    expect(dup.effects).toEqual([]);

    // Cooldown ends -> back to RECORDING_WATCHING
    res = transitionFsm(res.state, { type: "TICK" }, 96_000);
    expect(res.state.phase).toBe("RECORDING_WATCHING");

    // Stop -> STOPPING -> FINALIZING -> COMPLETED
    res = transitionFsm(res.state, { type: "STOP_REQUESTED" }, 100_000);
    expect(res.state.phase).toBe("STOPPING");
    expect(res.effects.some((e) => e.type === "FLUSH_AND_STOP_API")).toBe(true);

    res = transitionFsm(res.state, { type: "CHUNKS_FLUSHED" }, 101_000);
    expect(res.state.phase).toBe("FINALIZING");

    res = transitionFsm(res.state, { type: "SESSION_FINALIZED" }, 102_000);
    expect(res.state.phase).toBe("COMPLETED");
  });

  it("enforces single-flight popup lock and queues at most one non-duplicate candidate", () => {
    let state = createInitialFsmState({ minSecondsBeforeFirstInterview: 10, cooldownMs: 30_000 });
    state = transitionFsm(state, { type: "START_REQUESTED" }, 0).state;
    state = transitionFsm(state, { type: "SESSION_STARTED", sessionId: "ses_1" }, 0).state;

    const first = makeInterview("int_1", "fp_1", 15_000);
    const second = makeInterview("int_2", "fp_2", 16_000);
    const third = makeInterview("int_3", "fp_3", 17_000);

    let res = transitionFsm(state, { type: "WORKFLOW_DETECTED", interview: first, confidence: 0.9 }, 15_000);
    expect(res.state.phase).toBe("INTERVIEW_ACTIVE");

    // Overlapping second detection -> queued, NOT shown
    res = transitionFsm(res.state, { type: "WORKFLOW_DETECTED", interview: second, confidence: 0.9 }, 16_000);
    expect(res.effects).toEqual([]);
    expect(res.state.queuedInterview?.interviewId).toBe("int_2");

    // Third detection -> dropped because queue capacity is 1
    res = transitionFsm(res.state, { type: "WORKFLOW_DETECTED", interview: third, confidence: 0.9 }, 17_000);
    expect(res.effects).toEqual([]);
    expect(res.state.queuedInterview?.interviewId).toBe("int_2");

    // Complete first -> cooldown -> after cooldown ends, queued second pops cleanly
    res = transitionFsm(res.state, { type: "SKIP_INTERVIEW", interviewId: "int_1" }, 20_000);
    expect(res.state.phase).toBe("INTERVIEW_COOLDOWN");

    res = transitionFsm(res.state, { type: "TICK" }, 51_000);
    expect(res.state.phase).toBe("INTERVIEW_ACTIVE");
    expect(res.state.activeInterview?.interviewId).toBe("int_2");
    expect(res.effects).toEqual([{ type: "SHOW_POPUP", interview: second }]);
  });

  it("deduplicates identical workflow fingerprints and enforces maxInterviewsPerSession", () => {
    let state = createInitialFsmState({
      minSecondsBeforeFirstInterview: 0,
      cooldownMs: 0,
      maxInterviewsPerSession: 2,
    });
    state = transitionFsm(state, { type: "START_REQUESTED" }, 0).state;
    state = transitionFsm(state, { type: "SESSION_STARTED", sessionId: "ses_1" }, 0).state;

    const c1 = makeInterview("int_1", "fp_same", 1_000);
    const c1Dup = makeInterview("int_1b", "fp_same", 2_000);
    const c2 = makeInterview("int_2", "fp_other", 3_000);
    const c3 = makeInterview("int_3", "fp_third", 4_000);

    state = transitionFsm(state, { type: "WORKFLOW_DETECTED", interview: c1, confidence: 0.9 }, 1_000).state;
    state = transitionFsm(state, { type: "SKIP_INTERVIEW", interviewId: "int_1" }, 1_500).state;
    state = transitionFsm(state, { type: "TICK" }, 2_000).state;

    // Same fingerprint ignored
    const dupRes = transitionFsm(
      state,
      { type: "WORKFLOW_DETECTED", interview: c1Dup, confidence: 0.95 },
      2_000
    );
    expect(dupRes.state.phase).toBe("RECORDING_WATCHING");
    expect(dupRes.effects).toEqual([]);

    // Second unique fingerprint allowed
    state = transitionFsm(state, { type: "WORKFLOW_DETECTED", interview: c2, confidence: 0.9 }, 3_000).state;
    expect(state.phase).toBe("INTERVIEW_ACTIVE");
    state = transitionFsm(state, { type: "SKIP_INTERVIEW", interviewId: "int_2" }, 3_500).state;
    state = transitionFsm(state, { type: "TICK" }, 4_000).state;

    // Third blocked by maxInterviewsPerSession = 2
    const overBudget = transitionFsm(
      state,
      { type: "WORKFLOW_DETECTED", interview: c3, confidence: 0.99 },
      4_000
    );
    expect(overBudget.state.phase).toBe("RECORDING_WATCHING");
    expect(overBudget.effects).toEqual([]);
  });

  it("closes active popup and clears queue cleanly when STOP is clicked mid-interview", () => {
    let state = createInitialFsmState({ minSecondsBeforeFirstInterview: 0 });
    state = transitionFsm(state, { type: "START_REQUESTED" }, 0).state;
    state = transitionFsm(state, { type: "SESSION_STARTED", sessionId: "ses_1" }, 0).state;
    state = transitionFsm(
      state,
      { type: "WORKFLOW_DETECTED", interview: makeInterview("int_1", "fp_1", 1_000), confidence: 0.9 },
      1_000
    ).state;
    state = transitionFsm(
      state,
      { type: "WORKFLOW_DETECTED", interview: makeInterview("int_2", "fp_2", 1_500), confidence: 0.9 },
      1_500
    ).state;

    const stopRes = transitionFsm(state, { type: "STOP_REQUESTED" }, 2_000);
    expect(stopRes.state.phase).toBe("STOPPING");
    expect(stopRes.state.activeInterview).toBeNull();
    expect(stopRes.state.queuedInterview).toBeNull();
    expect(stopRes.effects).toContainEqual({
      type: "CLOSE_POPUP",
      interviewId: "int_1",
      reason: "stopped",
    });
    expect(stopRes.effects).toContainEqual({
      type: "SKIP_INTERVIEW_API",
      sessionId: "ses_1",
      interviewId: "int_1",
      reason: "stopped",
    });
    expect(stopRes.effects).toContainEqual({
      type: "FLUSH_AND_STOP_API",
      sessionId: "ses_1",
    });
  });

  it("auto-expires unanswered interviews cleanly after interviewAutoExpireMs", () => {
    let state = createInitialFsmState({
      minSecondsBeforeFirstInterview: 0,
      interviewAutoExpireMs: 30_000,
      cooldownMs: 60_000,
    });
    state = transitionFsm(state, { type: "START_REQUESTED" }, 0).state;
    state = transitionFsm(state, { type: "SESSION_STARTED", sessionId: "ses_1" }, 0).state;
    state = transitionFsm(
      state,
      { type: "WORKFLOW_DETECTED", interview: makeInterview("int_1", "fp_1", 10_000), confidence: 0.9 },
      10_000
    ).state;

    // Before expiry
    let res = transitionFsm(state, { type: "TICK" }, 39_999);
    expect(res.state.phase).toBe("INTERVIEW_ACTIVE");

    // At expiry
    res = transitionFsm(res.state, { type: "TICK" }, 40_000);
    expect(res.state.phase).toBe("INTERVIEW_COOLDOWN");
    expect(res.state.activeInterview).toBeNull();
    expect(res.effects).toContainEqual({
      type: "CLOSE_POPUP",
      interviewId: "int_1",
      reason: "expired",
    });
  });

  it("adopts server-returned budgets on SESSION_STARTED (e.g. 10s warmup, 45s cooldown)", () => {
    // Client starts with stale/legacy budgets
    let state = createInitialFsmState({
      minSecondsBeforeFirstInterview: 20,
      cooldownMs: 120_000,
      minConfidence: 0.78,
    });
    state = transitionFsm(state, { type: "START_REQUESTED" }, 0).state;
    state = transitionFsm(
      state,
      {
        type: "SESSION_STARTED",
        sessionId: "ses_1",
        budgets: { minSecondsBeforeFirstInterview: 10, cooldownMs: 45_000 },
      },
      0
    ).state;

    expect(state.phase).toBe("RECORDING_WATCHING");
    expect(state.budgets.minSecondsBeforeFirstInterview).toBe(10);
    expect(state.budgets.cooldownMs).toBe(45_000);
    // Fields absent from the override are preserved
    expect(state.budgets.minConfidence).toBe(0.78);

    // A detection at 10s is accepted immediately (server warmup, not the stale 20s)
    const res = transitionFsm(
      state,
      { type: "WORKFLOW_DETECTED", interview: makeInterview("int_1", "fp_1", 10_000), confidence: 0.9 },
      10_000
    );
    expect(res.state.phase).toBe("INTERVIEW_ACTIVE");

    // Submitting starts the server-provided 45s cooldown
    const done = transitionFsm(
      res.state,
      {
        type: "SUBMIT_ANSWERS",
        interviewId: "int_1",
        answers: [{ questionId: "q1", answer: "Daily" }],
      },
      11_000
    );
    expect(done.state.phase).toBe("INTERVIEW_COOLDOWN");
    expect(done.state.cooldownEndsAtMs).toBe(11_000 + 45_000);
  });

  it("keeps existing budgets when SESSION_STARTED carries no budgets", () => {
    let state = createInitialFsmState({ minSecondsBeforeFirstInterview: 7, cooldownMs: 1_234 });
    state = transitionFsm(state, { type: "START_REQUESTED" }, 0).state;
    state = transitionFsm(state, { type: "SESSION_STARTED", sessionId: "ses_1" }, 0).state;
    expect(state.budgets.minSecondsBeforeFirstInterview).toBe(7);
    expect(state.budgets.cooldownMs).toBe(1_234);
  });
});
