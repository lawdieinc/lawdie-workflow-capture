import {
  GetObjectCommand,
  PutObjectCommand,
} from "@aws-sdk/client-s3";
import { SendMessageCommand } from "@aws-sdk/client-sqs";
import {
  GetCommand,
  PutCommand,
  QueryCommand,
  UpdateCommand,
} from "@aws-sdk/lib-dynamodb";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import {
  assertSafeId,
  InterviewCardSchema,
  WorkflowRecordSchema,
  type AllowedContentType,
  type InterviewCard,
  type InterviewStatus,
  type SessionStatus,
  type WorkflowRecord,
} from "@lawdie/shared";
import type { BackendConfig } from "../config.js";
import type { StsAbacClientFactory } from "./abac.js";

export interface SessionRecord {
  tenantId: string;
  userId: string;
  sessionId: string;
  status: SessionStatus;
  startedAtMs: number;
  stoppedAtMs?: number;
  framesProcessed: number;
  interviewsCreated: number;
  seenFingerprints: string[];
  lastInterviewTriggeredAtMs?: number;
  /** Rolling, sanitized app/window transition labels (most recent last, max 8). */
  recentActivity?: string[];
}

export interface AuditEventRecord {
  tenantId: string;
  userId: string;
  sessionId: string;
  eventType: string;
  detail: Record<string, unknown>;
  createdAtMs: number;
}

export interface FrameJobPayload {
  tenantId: string;
  userId: string;
  sessionId: string;
  frameId: string;
  rawKey: string;
  capturedAtMs: number;
  activeAppName: string;
  activeWindowTitle: string;
}

export interface StorageRepository {
  createSession(session: SessionRecord): Promise<void>;
  getSession(tenantId: string, sessionId: string): Promise<SessionRecord | null>;
  updateSession(
    tenantId: string,
    userId: string,
    sessionId: string,
    patch: Partial<SessionRecord>
  ): Promise<SessionRecord>;
  presignRawUpload(
    tenantId: string,
    userId: string,
    rawKey: string,
    contentType: AllowedContentType,
    contentLength: number
  ): Promise<string>;
  putRawObject(tenantId: string, userId: string, rawKey: string, body: Buffer, contentType: string): Promise<void>;
  getRawObject(tenantId: string, userId: string, rawKey: string): Promise<Buffer>;
  putProcessedObject(
    tenantId: string,
    userId: string,
    processedKey: string,
    body: Buffer | string,
    contentType: string
  ): Promise<void>;
  getProcessedObject(tenantId: string, userId: string, processedKey: string): Promise<Buffer | null>;
  enqueueFrameJob(payload: FrameJobPayload): Promise<void>;
  createInterview(tenantId: string, interview: InterviewCard): Promise<boolean>;
  getInterview(tenantId: string, sessionId: string, interviewId: string): Promise<InterviewCard | null>;
  getPendingInterview(tenantId: string, sessionId: string): Promise<InterviewCard | null>;
  updateInterviewStatus(
    tenantId: string,
    sessionId: string,
    interviewId: string,
    status: InterviewStatus,
    answers?: Array<{ questionId: string; answer: string }>
  ): Promise<InterviewCard | null>;
  cancelPendingInterviews(tenantId: string, sessionId: string): Promise<void>;
  putWorkflow(workflow: WorkflowRecord): Promise<void>;
  listWorkflows(tenantId: string): Promise<WorkflowRecord[]>;
  writeAuditEvent(event: AuditEventRecord): Promise<void>;
  listAuditEvents(tenantId: string, sessionId: string): Promise<AuditEventRecord[]>;
}

function tenantPk(tenantId: string): string {
  return `TENANT#${assertSafeId(tenantId, "tenantId")}`;
}

function sessionSk(sessionId: string): string {
  return `SESSION#${assertSafeId(sessionId, "sessionId")}`;
}

function interviewSk(sessionId: string, interviewId: string): string {
  return `SESSION#${assertSafeId(sessionId, "sessionId")}#INTERVIEW#${assertSafeId(interviewId, "interviewId")}`;
}

function workflowSk(workflowId: string): string {
  return `WORKFLOW#${assertSafeId(workflowId, "workflowId")}`;
}

export function toSessionRecord(item: Record<string, unknown>): SessionRecord {
  const rec: SessionRecord = {
    tenantId: String(item.tenantId),
    userId: String(item.userId),
    sessionId: String(item.sessionId),
    status: item.status as SessionStatus,
    startedAtMs: Number(item.startedAtMs),
    framesProcessed: Number(item.framesProcessed ?? 0),
    interviewsCreated: Number(item.interviewsCreated ?? 0),
    seenFingerprints: Array.isArray(item.seenFingerprints)
      ? item.seenFingerprints.map((v) => String(v))
      : [],
    recentActivity: Array.isArray(item.recentActivity)
      ? item.recentActivity.map((v) => String(v)).slice(-8)
      : [],
  };
  if (typeof item.stoppedAtMs === "number") {
    rec.stoppedAtMs = item.stoppedAtMs;
  }
  if (typeof item.lastInterviewTriggeredAtMs === "number") {
    rec.lastInterviewTriggeredAtMs = item.lastInterviewTriggeredAtMs;
  }
  return rec;
}

export function toInterviewCard(item: Record<string, unknown>): InterviewCard {
  return InterviewCardSchema.parse({
    interviewId: item.interviewId,
    sessionId: item.sessionId,
    workflowFingerprint: item.workflowFingerprint,
    workflowTitle: item.workflowTitle,
    detectedSteps: item.detectedSteps,
    questions: item.questions,
    createdAtMs: item.createdAtMs,
    status: item.status,
  });
}

export function toWorkflowRecord(item: Record<string, unknown>): WorkflowRecord {
  return WorkflowRecordSchema.parse({
    workflowId: item.workflowId,
    sessionId: item.sessionId,
    tenantId: item.tenantId,
    userId: item.userId,
    fingerprint: item.fingerprint,
    title: item.title,
    steps: item.steps,
    qaPairs: item.qaPairs,
    interviewStatus: item.interviewStatus,
    createdAtMs: item.createdAtMs,
    updatedAtMs: item.updatedAtMs,
  });
}

export function toAuditEventRecord(item: Record<string, unknown>): AuditEventRecord {
  return {
    tenantId: String(item.tenantId),
    userId: String(item.userId),
    sessionId: String(item.sessionId),
    eventType: String(item.eventType),
    detail:
      item.detail && typeof item.detail === "object" && !Array.isArray(item.detail)
        ? (item.detail as Record<string, unknown>)
        : {},
    createdAtMs: Number(item.createdAtMs),
  };
}

export class AwsStorageRepository implements StorageRepository {
  constructor(
    private readonly config: BackendConfig,
    private readonly abac: StsAbacClientFactory,
    private readonly roleMode: "dual" | "app" | "worker" = "dual"
  ) {}

  private async appClients(tenantId: string, userId: string) {
    const roleArn =
      this.roleMode === "worker" ? this.config.workerRoleArn : this.config.appRoleArn;
    return this.abac.getScopedClients(roleArn, tenantId, userId);
  }

  private async workerClients(tenantId: string, userId: string) {
    const roleArn =
      this.roleMode === "app" ? this.config.appRoleArn : this.config.workerRoleArn;
    return this.abac.getScopedClients(roleArn, tenantId, userId);
  }

  private assertPrefixOwnership(key: string, expectedPrefix: "raw" | "processed", tenantId: string, userId: string) {
    const safeTenant = assertSafeId(tenantId, "tenantId");
    const safeUser = assertSafeId(userId, "userId");
    const requiredPrefix = `${expectedPrefix}/${safeTenant}/${safeUser}/`;
    if (!key.startsWith(requiredPrefix) || key.includes("..")) {
      throw new Error(`Forbidden object key outside tenant/user prefix: ${key}`);
    }
  }

  async createSession(session: SessionRecord): Promise<void> {
    const { ddb } = await this.appClients(session.tenantId, session.userId);
    await ddb.send(
      new PutCommand({
        TableName: this.config.recordingsTable,
        Item: {
          PK: tenantPk(session.tenantId),
          SK: sessionSk(session.sessionId),
          entityType: "SESSION",
          ...session,
        },
        ConditionExpression: "attribute_not_exists(PK)",
      })
    );
  }

  async getSession(tenantId: string, sessionId: string): Promise<SessionRecord | null> {
    // Use system tenant-scoped read with synthetic userId tag for DynamoDB PK enforcement
    const { ddb } = await this.appClients(tenantId, "system");
    const resp = await ddb.send(
      new GetCommand({
        TableName: this.config.recordingsTable,
        Key: { PK: tenantPk(tenantId), SK: sessionSk(sessionId) },
      })
    );
    return resp.Item ? toSessionRecord(resp.Item as Record<string, unknown>) : null;
  }

  async updateSession(
    tenantId: string,
    userId: string,
    sessionId: string,
    patch: Partial<SessionRecord>
  ): Promise<SessionRecord> {
    const { ddb } = await this.appClients(tenantId, userId);
    const existing = await this.getSession(tenantId, sessionId);
    if (!existing) {
      throw new Error("Session not found");
    }
    const merged: SessionRecord = { ...existing, ...patch };
    await ddb.send(
      new PutCommand({
        TableName: this.config.recordingsTable,
        Item: {
          PK: tenantPk(tenantId),
          SK: sessionSk(sessionId),
          entityType: "SESSION",
          ...merged,
        },
      })
    );
    return merged;
  }

  async presignRawUpload(
    tenantId: string,
    userId: string,
    rawKey: string,
    contentType: AllowedContentType,
    contentLength: number
  ): Promise<string> {
    this.assertPrefixOwnership(rawKey, "raw", tenantId, userId);
    const { s3 } = await this.appClients(tenantId, userId);
    const cmd = new PutObjectCommand({
      Bucket: this.config.recordingsBucket,
      Key: rawKey,
      ContentType: contentType,
      ContentLength: contentLength,
    });
    return getSignedUrl(s3, cmd, { expiresIn: 300 });
  }

  async putRawObject(
    tenantId: string,
    userId: string,
    rawKey: string,
    body: Buffer,
    contentType: string
  ): Promise<void> {
    this.assertPrefixOwnership(rawKey, "raw", tenantId, userId);
    const { s3 } = await this.appClients(tenantId, userId);
    await s3.send(
      new PutObjectCommand({
        Bucket: this.config.recordingsBucket,
        Key: rawKey,
        Body: body,
        ContentType: contentType,
      })
    );
  }

  async getRawObject(tenantId: string, userId: string, rawKey: string): Promise<Buffer> {
    this.assertPrefixOwnership(rawKey, "raw", tenantId, userId);
    const { s3 } = await this.workerClients(tenantId, userId);
    const resp = await s3.send(
      new GetObjectCommand({
        Bucket: this.config.recordingsBucket,
        Key: rawKey,
      })
    );
    if (!resp.Body) throw new Error("Empty S3 response body");
    const bytes = await resp.Body.transformToByteArray();
    return Buffer.from(bytes);
  }

  async putProcessedObject(
    tenantId: string,
    userId: string,
    processedKey: string,
    body: Buffer | string,
    contentType: string
  ): Promise<void> {
    this.assertPrefixOwnership(processedKey, "processed", tenantId, userId);
    const { s3 } = await this.workerClients(tenantId, userId);
    await s3.send(
      new PutObjectCommand({
        Bucket: this.config.recordingsBucket,
        Key: processedKey,
        Body: body,
        ContentType: contentType,
      })
    );
  }

  async getProcessedObject(
    tenantId: string,
    userId: string,
    processedKey: string
  ): Promise<Buffer | null> {
    this.assertPrefixOwnership(processedKey, "processed", tenantId, userId);
    const { s3 } = await this.appClients(tenantId, userId);
    try {
      const resp = await s3.send(
        new GetObjectCommand({
          Bucket: this.config.recordingsBucket,
          Key: processedKey,
        })
      );
      if (!resp.Body) return null;
      return Buffer.from(await resp.Body.transformToByteArray());
    } catch {
      return null;
    }
  }

  async enqueueFrameJob(payload: FrameJobPayload): Promise<void> {
    const { sqs } = await this.appClients(payload.tenantId, payload.userId);
    await sqs.send(
      new SendMessageCommand({
        QueueUrl: this.config.jobsQueueUrl,
        MessageBody: JSON.stringify(payload),
      })
    );
  }

  async createInterview(tenantId: string, interview: InterviewCard): Promise<boolean> {
    const { ddb } = await this.workerClients(tenantId, "worker");
    try {
      await ddb.send(
        new PutCommand({
          TableName: this.config.recordingsTable,
          Item: {
            PK: tenantPk(tenantId),
            SK: interviewSk(interview.sessionId, interview.interviewId),
            entityType: "INTERVIEW",
            ...interview,
          },
          ConditionExpression: "attribute_not_exists(PK)",
        })
      );
      return true;
    } catch {
      return false;
    }
  }

  async getInterview(
    tenantId: string,
    sessionId: string,
    interviewId: string
  ): Promise<InterviewCard | null> {
    const { ddb } = await this.appClients(tenantId, "system");
    const resp = await ddb.send(
      new GetCommand({
        TableName: this.config.recordingsTable,
        Key: {
          PK: tenantPk(tenantId),
          SK: interviewSk(sessionId, interviewId),
        },
      })
    );
    return resp.Item ? toInterviewCard(resp.Item as Record<string, unknown>) : null;
  }

  async getPendingInterview(tenantId: string, sessionId: string): Promise<InterviewCard | null> {
    const { ddb } = await this.appClients(tenantId, "system");
    const resp = await ddb.send(
      new QueryCommand({
        TableName: this.config.recordingsTable,
        KeyConditionExpression: "PK = :pk AND begins_with(SK, :prefix)",
        ExpressionAttributeValues: {
          ":pk": tenantPk(tenantId),
          ":prefix": `SESSION#${assertSafeId(sessionId, "sessionId")}#INTERVIEW#`,
        },
      })
    );
    const pending = (resp.Items ?? []).find(
      (item) => (item as { status?: unknown }).status === "PENDING"
    );
    return pending ? toInterviewCard(pending as Record<string, unknown>) : null;
  }

  async updateInterviewStatus(
    tenantId: string,
    sessionId: string,
    interviewId: string,
    status: InterviewStatus,
    answers?: Array<{ questionId: string; answer: string }>
  ): Promise<InterviewCard | null> {
    const { ddb } = await this.appClients(tenantId, "system");
    const resp = await ddb.send(
      new UpdateCommand({
        TableName: this.config.recordingsTable,
        Key: {
          PK: tenantPk(tenantId),
          SK: interviewSk(sessionId, interviewId),
        },
        UpdateExpression: answers
          ? "SET #status = :status, answers = :answers, updatedAtMs = :now"
          : "SET #status = :status, updatedAtMs = :now",
        ExpressionAttributeNames: { "#status": "status" },
        ExpressionAttributeValues: answers
          ? { ":status": status, ":answers": answers, ":now": Date.now() }
          : { ":status": status, ":now": Date.now() },
        ReturnValues: "ALL_NEW",
      })
    );
    return resp.Attributes ? toInterviewCard(resp.Attributes as Record<string, unknown>) : null;
  }

  async cancelPendingInterviews(tenantId: string, sessionId: string): Promise<void> {
    const pending = await this.getPendingInterview(tenantId, sessionId);
    if (pending) {
      await this.updateInterviewStatus(tenantId, sessionId, pending.interviewId, "CANCELLED");
    }
  }

  async putWorkflow(workflow: WorkflowRecord): Promise<void> {
    const { ddb } = await this.appClients(workflow.tenantId, workflow.userId);
    await ddb.send(
      new PutCommand({
        TableName: this.config.recordingsTable,
        Item: {
          PK: tenantPk(workflow.tenantId),
          SK: workflowSk(workflow.workflowId),
          entityType: "WORKFLOW",
          ...workflow,
        },
      })
    );
  }

  async listWorkflows(tenantId: string): Promise<WorkflowRecord[]> {
    const { ddb } = await this.appClients(tenantId, "system");
    const resp = await ddb.send(
      new QueryCommand({
        TableName: this.config.recordingsTable,
        KeyConditionExpression: "PK = :pk AND begins_with(SK, :prefix)",
        ExpressionAttributeValues: {
          ":pk": tenantPk(tenantId),
          ":prefix": "WORKFLOW#",
        },
      })
    );
    return (resp.Items ?? []).map((item) => toWorkflowRecord(item as Record<string, unknown>));
  }

  async writeAuditEvent(event: AuditEventRecord): Promise<void> {
    const { ddb } = await this.workerClients(event.tenantId, event.userId);
    const id = `${event.createdAtMs}#${Math.random().toString(36).slice(2, 10)}`;
    await ddb.send(
      new PutCommand({
        TableName: this.config.recordingsTable,
        Item: {
          PK: tenantPk(event.tenantId),
          SK: `AUDIT#${id}`,
          entityType: "AUDIT",
          ...event,
        },
      })
    );
  }

  async listAuditEvents(tenantId: string, sessionId: string): Promise<AuditEventRecord[]> {
    const { ddb } = await this.appClients(tenantId, "system");
    const resp = await ddb.send(
      new QueryCommand({
        TableName: this.config.recordingsTable,
        KeyConditionExpression: "PK = :pk AND begins_with(SK, :prefix)",
        ExpressionAttributeValues: {
          ":pk": tenantPk(tenantId),
          ":prefix": "AUDIT#",
        },
      })
    );
    return (resp.Items ?? [])
      .map((item) => toAuditEventRecord(item as Record<string, unknown>))
      .filter((e) => e.sessionId === sessionId);
  }
}

export class InMemoryStorageRepository implements StorageRepository {
  private readonly sessions = new Map<string, SessionRecord>();
  private readonly rawObjects = new Map<string, { body: Buffer; contentType: string }>();
  private readonly processedObjects = new Map<string, { body: Buffer; contentType: string }>();
  private readonly interviews = new Map<
    string,
    InterviewCard & { tenantId: string; answers?: Array<{ questionId: string; answer: string }> }
  >();
  private readonly workflows = new Map<string, WorkflowRecord>();
  private readonly audits: AuditEventRecord[] = [];
  public readonly queuedJobs: FrameJobPayload[] = [];

  private assertPrefixOwnership(key: string, expectedPrefix: "raw" | "processed", tenantId: string, userId: string) {
    const safeTenant = assertSafeId(tenantId, "tenantId");
    const safeUser = assertSafeId(userId, "userId");
    const requiredPrefix = `${expectedPrefix}/${safeTenant}/${safeUser}/`;
    if (!key.startsWith(requiredPrefix) || key.includes("..")) {
      throw new Error(`Forbidden object key outside tenant/user prefix: ${key}`);
    }
  }

  async createSession(session: SessionRecord): Promise<void> {
    const key = `${tenantPk(session.tenantId)}::${sessionSk(session.sessionId)}`;
    if (this.sessions.has(key)) throw new Error("Session already exists");
    this.sessions.set(key, { ...session, seenFingerprints: [...session.seenFingerprints] });
  }

  async getSession(tenantId: string, sessionId: string): Promise<SessionRecord | null> {
    const key = `${tenantPk(tenantId)}::${sessionSk(sessionId)}`;
    const s = this.sessions.get(key);
    return s ? { ...s, seenFingerprints: [...s.seenFingerprints] } : null;
  }

  async updateSession(
    tenantId: string,
    _userId: string,
    sessionId: string,
    patch: Partial<SessionRecord>
  ): Promise<SessionRecord> {
    const key = `${tenantPk(tenantId)}::${sessionSk(sessionId)}`;
    const existing = this.sessions.get(key);
    if (!existing) throw new Error("Session not found");
    const updated: SessionRecord = { ...existing, ...patch };
    this.sessions.set(key, updated);
    return { ...updated };
  }

  async presignRawUpload(
    tenantId: string,
    userId: string,
    rawKey: string,
    _contentType: AllowedContentType,
    _contentLength: number
  ): Promise<string> {
    this.assertPrefixOwnership(rawKey, "raw", tenantId, userId);
    return `/api/local-upload?key=${encodeURIComponent(rawKey)}`;
  }

  async putRawObject(
    tenantId: string,
    userId: string,
    rawKey: string,
    body: Buffer,
    contentType: string
  ): Promise<void> {
    this.assertPrefixOwnership(rawKey, "raw", tenantId, userId);
    this.rawObjects.set(rawKey, { body: Buffer.from(body), contentType });
  }

  async getRawObject(tenantId: string, userId: string, rawKey: string): Promise<Buffer> {
    this.assertPrefixOwnership(rawKey, "raw", tenantId, userId);
    const obj = this.rawObjects.get(rawKey);
    if (!obj) throw new Error(`Raw object not found: ${rawKey}`);
    return obj.body;
  }

  async putProcessedObject(
    tenantId: string,
    userId: string,
    processedKey: string,
    body: Buffer | string,
    contentType: string
  ): Promise<void> {
    this.assertPrefixOwnership(processedKey, "processed", tenantId, userId);
    const buf = typeof body === "string" ? Buffer.from(body, "utf8") : Buffer.from(body);
    this.processedObjects.set(processedKey, { body: buf, contentType });
  }

  async getProcessedObject(
    tenantId: string,
    userId: string,
    processedKey: string
  ): Promise<Buffer | null> {
    this.assertPrefixOwnership(processedKey, "processed", tenantId, userId);
    return this.processedObjects.get(processedKey)?.body ?? null;
  }

  async enqueueFrameJob(payload: FrameJobPayload): Promise<void> {
    this.queuedJobs.push(payload);
  }

  async createInterview(tenantId: string, interview: InterviewCard): Promise<boolean> {
    const key = `${tenantPk(tenantId)}::${interviewSk(interview.sessionId, interview.interviewId)}`;
    if (this.interviews.has(key)) return false;
    this.interviews.set(key, { ...interview, tenantId });
    return true;
  }

  async getInterview(
    tenantId: string,
    sessionId: string,
    interviewId: string
  ): Promise<InterviewCard | null> {
    const key = `${tenantPk(tenantId)}::${interviewSk(sessionId, interviewId)}`;
    const item = this.interviews.get(key);
    if (!item) return null;
    const { tenantId: _t, answers: _a, ...card } = item;
    return card;
  }

  async getPendingInterview(tenantId: string, sessionId: string): Promise<InterviewCard | null> {
    const prefix = `${tenantPk(tenantId)}::SESSION#${assertSafeId(sessionId, "sessionId")}#INTERVIEW#`;
    for (const [k, item] of this.interviews.entries()) {
      if (k.startsWith(prefix) && item.status === "PENDING") {
        const { tenantId: _t, answers: _a, ...card } = item;
        return card;
      }
    }
    return null;
  }

  async updateInterviewStatus(
    tenantId: string,
    sessionId: string,
    interviewId: string,
    status: InterviewStatus,
    answers?: Array<{ questionId: string; answer: string }>
  ): Promise<InterviewCard | null> {
    const key = `${tenantPk(tenantId)}::${interviewSk(sessionId, interviewId)}`;
    const existing = this.interviews.get(key);
    if (!existing) return null;
    const updated = { ...existing, status, ...(answers ? { answers } : {}) };
    this.interviews.set(key, updated);
    const { tenantId: _t, answers: _a, ...card } = updated;
    return card;
  }

  async cancelPendingInterviews(tenantId: string, sessionId: string): Promise<void> {
    const pending = await this.getPendingInterview(tenantId, sessionId);
    if (pending) {
      await this.updateInterviewStatus(tenantId, sessionId, pending.interviewId, "CANCELLED");
    }
  }

  async putWorkflow(workflow: WorkflowRecord): Promise<void> {
    const key = `${tenantPk(workflow.tenantId)}::${workflowSk(workflow.workflowId)}`;
    this.workflows.set(key, workflow);
  }

  async listWorkflows(tenantId: string): Promise<WorkflowRecord[]> {
    const prefix = `${tenantPk(tenantId)}::WORKFLOW#`;
    const list: WorkflowRecord[] = [];
    for (const [k, v] of this.workflows.entries()) {
      if (k.startsWith(prefix)) list.push(v);
    }
    return list;
  }

  async writeAuditEvent(event: AuditEventRecord): Promise<void> {
    this.audits.push(event);
  }

  async listAuditEvents(tenantId: string, sessionId: string): Promise<AuditEventRecord[]> {
    return this.audits.filter((a) => a.tenantId === tenantId && a.sessionId === sessionId);
  }
}
