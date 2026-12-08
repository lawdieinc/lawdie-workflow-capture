import { z } from "zod";

export const SAFE_ID_REGEX = /^[a-zA-Z0-9_-]{1,64}$/;
export const SAFE_FILENAME_REGEX = /^[a-zA-Z0-9_.-]{1,128}$/;

export const SafeIdSchema = z
  .string()
  .regex(SAFE_ID_REGEX, "ID must be 1-64 characters of [a-zA-Z0-9_-]");

export const SafeFilenameSchema = z
  .string()
  .regex(SAFE_FILENAME_REGEX, "Invalid filename")
  .refine((name) => !name.includes(".."), "Path traversal is not allowed");

export const ALLOWED_UPLOAD_EXTENSIONS = [".jpg", ".png", ".webm", ".json"] as const;
export type AllowedUploadExtension = (typeof ALLOWED_UPLOAD_EXTENSIONS)[number];

export const MediaKindSchema = z.enum(["frame", "chunk"]);
export type MediaKind = z.infer<typeof MediaKindSchema>;

export const ContentTypeSchema = z.enum([
  "image/jpeg",
  "image/png",
  "video/webm",
  "application/json",
]);
export type AllowedContentType = z.infer<typeof ContentTypeSchema>;

export const EXTENSION_FOR_CONTENT_TYPE: Record<AllowedContentType, AllowedUploadExtension> = {
  "image/jpeg": ".jpg",
  "image/png": ".png",
  "video/webm": ".webm",
  "application/json": ".json",
};

export function assertSafeId(value: string, label = "id"): string {
  const parsed = SafeIdSchema.safeParse(value);
  if (!parsed.success) {
    throw new Error(`Invalid ${label}: ${parsed.error.issues[0]?.message ?? "invalid format"}`);
  }
  return parsed.data;
}

export function buildRawObjectKey(
  tenantId: string,
  userId: string,
  sessionId: string,
  kind: MediaKind,
  objectId: string,
  ext: AllowedUploadExtension
): string {
  const t = assertSafeId(tenantId, "tenantId");
  const u = assertSafeId(userId, "userId");
  const s = assertSafeId(sessionId, "sessionId");
  const o = assertSafeId(objectId, "objectId");
  if (!ALLOWED_UPLOAD_EXTENSIONS.includes(ext)) {
    throw new Error(`Unsupported extension: ${ext}`);
  }
  const folder = kind === "frame" ? "frames" : "chunks";
  return `raw/${t}/${u}/${s}/${folder}/${o}${ext}`;
}

export function buildProcessedObjectKey(
  tenantId: string,
  userId: string,
  sessionId: string,
  category: "frames" | "interviews" | "workflows",
  objectId: string,
  ext: ".jpg" | ".json"
): string {
  const t = assertSafeId(tenantId, "tenantId");
  const u = assertSafeId(userId, "userId");
  const s = assertSafeId(sessionId, "sessionId");
  const o = assertSafeId(objectId, "objectId");
  return `processed/${t}/${u}/${s}/${category}/${o}${ext}`;
}

export const StartSessionRequestSchema = z
  .object({
    screenResolution: z
      .object({
        width: z.number().int().min(100).max(16384),
        height: z.number().int().min(100).max(16384),
      })
      .strict()
      .optional(),
    platform: z.enum(["darwin", "win32", "linux"]).optional(),
  })
  .strict();

export const SessionStatusEnum = z.enum(["RECORDING", "STOPPING", "COMPLETED", "ERROR"]);
export type SessionStatus = z.infer<typeof SessionStatusEnum>;

export const PresignUploadRequestSchema = z
  .object({
    kind: MediaKindSchema,
    objectId: SafeIdSchema,
    contentType: ContentTypeSchema,
    contentLength: z.number().int().min(1).max(50 * 1024 * 1024),
  })
  .strict();

export const ProcessFrameRequestSchema = z
  .object({
    rawKey: z.string().min(1).max(512),
    capturedAtMs: z.number().int().positive(),
    activeAppName: z.string().max(120).default(""),
    activeWindowTitle: z.string().max(240).default(""),
  })
  .strict();

export const WorkflowQuestionSchema = z
  .object({
    id: SafeIdSchema,
    prompt: z.string().trim().min(5).max(160),
    inputType: z.enum(["short_text", "single_choice"]),
    choices: z.array(z.string().trim().min(1).max(60)).max(4).default([]),
  })
  .strict()
  .superRefine((q, ctx) => {
    if (q.inputType === "single_choice" && q.choices.length < 2) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "single_choice question must include at least 2 choices",
      });
    }
  });

export type WorkflowQuestion = z.infer<typeof WorkflowQuestionSchema>;

export const DetectorOutputSchema = z
  .object({
    workflowDetected: z.boolean(),
    confidence: z.number().min(0).max(1),
    workflowFingerprint: z
      .string()
      .trim()
      .min(1)
      .max(64)
      .regex(/^[a-zA-Z0-9:_-]{1,64}$/),
    workflowTitle: z.string().trim().min(1).max(80),
    detectedSteps: z.array(z.string().trim().min(1).max(140)).max(10),
    questions: z.array(WorkflowQuestionSchema).max(3),
  })
  .strict()
  .superRefine((val, ctx) => {
    if (val.workflowDetected && val.questions.length === 0) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "Detected workflow must include 1-3 interview questions",
      });
    }
  });

export type DetectorOutput = z.infer<typeof DetectorOutputSchema>;

export const InterviewStatusEnum = z.enum(["PENDING", "COMPLETED", "SKIPPED", "EXPIRED", "CANCELLED"]);
export type InterviewStatus = z.infer<typeof InterviewStatusEnum>;

export const InterviewCardSchema = z
  .object({
    interviewId: SafeIdSchema,
    sessionId: SafeIdSchema,
    workflowFingerprint: z.string().min(1).max(64),
    workflowTitle: z.string().min(1).max(80),
    detectedSteps: z.array(z.string().max(140)).max(10),
    questions: z.array(WorkflowQuestionSchema).min(1).max(3),
    createdAtMs: z.number().int().positive(),
    status: InterviewStatusEnum,
  })
  .strict();

export type InterviewCard = z.infer<typeof InterviewCardSchema>;

export const InterviewAnswerItemSchema = z
  .object({
    questionId: SafeIdSchema,
    answer: z.string().trim().max(500),
  })
  .strict();

export const SubmitInterviewAnswersRequestSchema = z
  .object({
    answers: z.array(InterviewAnswerItemSchema).min(1).max(3),
  })
  .strict();

export const WorkflowRecordSchema = z
  .object({
    workflowId: SafeIdSchema,
    sessionId: SafeIdSchema,
    tenantId: SafeIdSchema,
    userId: SafeIdSchema,
    fingerprint: z.string().min(1).max(64),
    title: z.string().min(1).max(80),
    steps: z.array(z.string().max(140)).max(10),
    qaPairs: z
      .array(
        z
          .object({
            questionId: SafeIdSchema,
            prompt: z.string().max(160),
            answer: z.string().max(500),
          })
          .strict()
      )
      .max(10),
    interviewStatus: InterviewStatusEnum,
    createdAtMs: z.number().int().positive(),
    updatedAtMs: z.number().int().positive(),
  })
  .strict();

export type WorkflowRecord = z.infer<typeof WorkflowRecordSchema>;

export interface SessionBudgetConfig {
  minSecondsBeforeFirstInterview: number;
  cooldownMs: number;
  maxInterviewsPerSession: number;
  maxQuestionsPerInterview: number;
  interviewAutoExpireMs: number;
  minConfidence: number;
}

export const DEFAULT_SESSION_BUDGETS: SessionBudgetConfig = {
  minSecondsBeforeFirstInterview: 10,
  cooldownMs: 45_000,
  maxInterviewsPerSession: 5,
  maxQuestionsPerInterview: 3,
  interviewAutoExpireMs: 180_000,
  minConfidence: 0.65,
};

/**
 * Guaranteed check-in: a deterministic, server-authored interview emitted once
 * per session after `minSecondsBeforeFirstInterview`, even if no frames have
 * been processed yet. Its content is static (never LLM-generated).
 */
export const GUARANTEED_CHECKIN_FINGERPRINT = "session:checkin_10s";
export const GUARANTEED_CHECKIN_TITLE = "Quick Workflow Check-In";
export const GUARANTEED_CHECKIN_GOAL_QUESTION_ID = "q_workflow_goal";

export const GUARANTEED_CHECKIN_QUESTIONS: readonly WorkflowQuestion[] = [
  {
    id: "q_workflow_goal",
    prompt: "What task or workflow are you walking through?",
    inputType: "short_text",
    choices: [],
  },
  {
    id: "q_workflow_frequency",
    prompt: "How often do you do this?",
    inputType: "single_choice",
    choices: ["Multiple times a day", "Daily", "Weekly", "Occasionally"],
  },
  {
    id: "q_workflow_trigger",
    prompt: "What triggers this workflow?",
    inputType: "single_choice",
    choices: ["Client email or intake", "Matter / case update", "Scheduled / deadline", "Manual / ad-hoc"],
  },
];

export function buildGuaranteedCheckInInterviewId(sessionId: string): string {
  return `int_chk_${assertSafeId(sessionId, "sessionId")}`;
}

export function buildGuaranteedCheckInInterview(
  sessionId: string,
  createdAtMs: number,
  detectedSteps: string[] = []
): InterviewCard {
  return InterviewCardSchema.parse({
    interviewId: buildGuaranteedCheckInInterviewId(sessionId),
    sessionId: assertSafeId(sessionId, "sessionId"),
    workflowFingerprint: GUARANTEED_CHECKIN_FINGERPRINT,
    workflowTitle: GUARANTEED_CHECKIN_TITLE,
    detectedSteps: detectedSteps.slice(0, 10),
    questions: GUARANTEED_CHECKIN_QUESTIONS.map((q) => ({ ...q, choices: [...q.choices] })),
    createdAtMs,
    status: "PENDING",
  });
}
