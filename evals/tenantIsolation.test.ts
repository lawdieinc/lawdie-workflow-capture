import { IncomingMessage, ServerResponse } from "node:http";
import { Socket } from "node:net";
import type { Express, Request, Response } from "express";
import sharp from "sharp";
import { beforeAll, describe, expect, it } from "vitest";
import {
  assertSafeId,
  buildRawObjectKey,
  DEFAULT_SESSION_BUDGETS,
} from "@lawdie/shared";
import {
  createApp,
  InMemoryStorageRepository,
  loadConfigFromEnv,
  MockWorkflowDetector,
  processFrameJob,
} from "@lawdie/backend";

interface DispatchResponse {
  status: number;
  bodyText: string;
  json: <T>() => T;
}

async function dispatch(
  app: Express,
  method: string,
  path: string,
  headers: Record<string, string> = {},
  body?: Buffer | string
): Promise<DispatchResponse> {
  return new Promise((resolve, reject) => {
    const socket = new Socket();
    const req = new IncomingMessage(socket);
    req.method = method;
    req.url = path;
    req.headers = {};
    for (const [k, v] of Object.entries(headers)) {
      req.headers[k.toLowerCase()] = v;
    }

    const bodyBuf =
      body === undefined ? undefined : Buffer.isBuffer(body) ? body : Buffer.from(body, "utf8");
    if (bodyBuf && !req.headers["content-length"]) {
      req.headers["content-length"] = String(bodyBuf.byteLength);
    }

    const res = new ServerResponse(req);
    const chunks: Buffer[] = [];
    const origWrite = res.write.bind(res);
    const origEnd = res.end.bind(res);

    res.write = ((chunk: unknown, ...rest: unknown[]) => {
      if (chunk) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
      }
      return origWrite(chunk as never, ...(rest as [never]));
    }) as typeof res.write;

    res.end = ((chunk?: unknown, ...rest: unknown[]) => {
      if (chunk && typeof chunk !== "function") {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
      }
      const result = origEnd(chunk as never, ...(rest as [never]));
      const bodyText = Buffer.concat(chunks).toString("utf8");
      resolve({
        status: res.statusCode,
        bodyText,
        json: <T>() => JSON.parse(bodyText) as T,
      });
      return result;
    }) as typeof res.end;

    app(req as unknown as Request, res as unknown as Response, (err?: unknown) => {
      if (err) reject(err);
    });

    queueMicrotask(() => {
      if (bodyBuf) {
        req.push(bodyBuf);
      }
      req.push(null);
    });
  });
}

describe("Tenant Isolation & End-to-End API Flow", () => {
  let app: Express;
  let storage: InMemoryStorageRepository;

  beforeAll(() => {
    const config = loadConfigFromEnv({
      NODE_ENV: "test",
      STORAGE_MODE: "memory",
      AUTH_MODE: "dev",
      DETECTOR_MODE: "mock",
    });
    storage = new InMemoryStorageRepository();
    const detector = new MockWorkflowDetector();
    app = createApp({
      config,
      storage,
      detector,
      processInlineFrame: processFrameJob,
      budgets: {
        ...DEFAULT_SESSION_BUDGETS,
        minSecondsBeforeFirstInterview: 0,
        cooldownMs: 60_000,
      },
    });
  });

  it("rejects path traversal and DynamoDB key injection characters in IDs", () => {
    expect(() => assertSafeId("../tenant_b", "tenantId")).toThrow();
    expect(() => assertSafeId("tenant_a#evil", "tenantId")).toThrow();
    expect(() => assertSafeId("ses/123", "sessionId")).toThrow();
    expect(() =>
      buildRawObjectKey("tenant_a", "../user_b", "ses_1", "frame", "f1", ".jpg")
    ).toThrow();
  });

  it("enforces strict tenant & user isolation across all API endpoints and executes full recording flow", async () => {
    const tenantAToken = "Bearer dev:tenant_alpha:user_alice";
    const tenantBToken = "Bearer dev:tenant_beta:user_bob";
    const tenantAOtherUserToken = "Bearer dev:tenant_alpha:user_eve";

    // 1. Tenant A starts a recording session
    const startRes = await dispatch(
      app,
      "POST",
      "/api/sessions",
      { Authorization: tenantAToken, "Content-Type": "application/json" },
      JSON.stringify({ platform: "darwin" })
    );
    expect(startRes.status).toBe(201);
    const { sessionId } = startRes.json<{ sessionId: string }>();
    expect(sessionId).toMatch(/^ses_/);

    // 2. Tenant B and another user in Tenant A cannot access Tenant A's session
    for (const badToken of [tenantBToken, tenantAOtherUserToken]) {
      const pollBad = await dispatch(app, "GET", `/api/sessions/${sessionId}/poll`, {
        Authorization: badToken,
      });
      expect(pollBad.status).toBe(404);

      const presignBad = await dispatch(
        app,
        "POST",
        `/api/sessions/${sessionId}/presign`,
        { Authorization: badToken, "Content-Type": "application/json" },
        JSON.stringify({
          kind: "frame",
          objectId: "frm_evil",
          contentType: "image/jpeg",
          contentLength: 100,
        })
      );
      expect(presignBad.status).toBe(404);

      const stopBad = await dispatch(app, "POST", `/api/sessions/${sessionId}/stop`, {
        Authorization: badToken,
      });
      expect(stopBad.status).toBe(404);
    }

    // 3. Tenant A presigns and uploads a real JPEG frame
    const jpeg = await sharp({
      create: { width: 128, height: 72, channels: 3, background: { r: 20, g: 90, b: 140 } },
    })
      .jpeg()
      .toBuffer();

    const presignRes = await dispatch(
      app,
      "POST",
      `/api/sessions/${sessionId}/presign`,
      { Authorization: tenantAToken, "Content-Type": "application/json" },
      JSON.stringify({
        kind: "frame",
        objectId: "frm_001",
        contentType: "image/jpeg",
        contentLength: jpeg.byteLength,
      })
    );
    expect(presignRes.status).toBe(200);
    const { rawKey, uploadUrl } = presignRes.json<{ rawKey: string; uploadUrl: string }>();
    expect(rawKey).toBe(`raw/tenant_alpha/user_alice/${sessionId}/frames/frm_001.jpg`);

    // Tenant B cannot upload to Tenant A's presigned local path
    const badUpload = await dispatch(
      app,
      "PUT",
      uploadUrl,
      { Authorization: tenantBToken, "Content-Type": "image/jpeg" },
      jpeg
    );
    expect(badUpload.status).toBe(403);

    // Tenant A uploads cleanly
    const goodUpload = await dispatch(
      app,
      "PUT",
      uploadUrl,
      { Authorization: tenantAToken, "Content-Type": "image/jpeg" },
      jpeg
    );
    expect(goodUpload.status).toBe(200);

    // 4. Tenant A cannot spoof another tenant's rawKey in process call
    const spoofProcess = await dispatch(
      app,
      "POST",
      `/api/sessions/${sessionId}/frames/frm_001/process`,
      { Authorization: tenantAToken, "Content-Type": "application/json" },
      JSON.stringify({
        rawKey: `raw/tenant_beta/user_bob/${sessionId}/frames/frm_001.jpg`,
        capturedAtMs: Date.now(),
        activeAppName: "Browser",
        activeWindowTitle: "Billing",
      })
    );
    expect(spoofProcess.status).toBe(403);

    // 5. Process valid frame -> Stage 1 + Stage 2 + Stage 3 creates interview
    const procRes = await dispatch(
      app,
      "POST",
      `/api/sessions/${sessionId}/frames/frm_001/process`,
      { Authorization: tenantAToken, "Content-Type": "application/json" },
      JSON.stringify({
        rawKey,
        capturedAtMs: Date.now(),
        activeAppName: "Chrome",
        activeWindowTitle: "Billing Reconciliation",
      })
    );
    expect(procRes.status).toBe(200);
    const procJson = procRes.json<{
      outcome: { interviewCreated: boolean; interviewId: string; blockedByFirewall: boolean };
    }>();
    expect(procJson.outcome.blockedByFirewall).toBe(false);
    expect(procJson.outcome.interviewCreated).toBe(true);

    // 6. Poll returns the pending interview
    const pollRes = await dispatch(app, "GET", `/api/sessions/${sessionId}/poll`, {
      Authorization: tenantAToken,
    });
    expect(pollRes.status).toBe(200);
    const pollJson = pollRes.json<{
      interview: { interviewId: string; questions: Array<{ id: string }> } | null;
    }>();
    expect(pollJson.interview?.interviewId).toBe(procJson.outcome.interviewId);

    // 7. Submit answers ("get questions, then done")
    const interviewId = pollJson.interview!.interviewId;
    const answersRes = await dispatch(
      app,
      "POST",
      `/api/sessions/${sessionId}/interviews/${interviewId}/answers`,
      { Authorization: tenantAToken, "Content-Type": "application/json" },
      JSON.stringify({
        answers: [
          { questionId: "q_trigger", answer: "Client request" },
          { questionId: "q_frequency", answer: "Daily" },
          { questionId: "q_goal", answer: "Invoice marked paid" },
        ],
      })
    );
    expect(answersRes.status).toBe(200);
    const ansJson = answersRes.json<{ ok: boolean; status: string }>();
    expect(ansJson.ok).toBe(true);
    expect(ansJson.status).toBe("COMPLETED");

    // Poll should now return null interview
    const pollAfterDone = await dispatch(app, "GET", `/api/sessions/${sessionId}/poll`, {
      Authorization: tenantAToken,
    });
    expect(pollAfterDone.json<{ interview: unknown }>().interview).toBeNull();

    // 8. Stop session (and verify idempotency)
    const stop1 = await dispatch(app, "POST", `/api/sessions/${sessionId}/stop`, {
      Authorization: tenantAToken,
    });
    expect(stop1.status).toBe(200);
    const stop2 = await dispatch(app, "POST", `/api/sessions/${sessionId}/stop`, {
      Authorization: tenantAToken,
    });
    expect(stop2.status).toBe(200);
    expect(stop2.json<{ idempotent: boolean }>().idempotent).toBe(true);

    // 9. Tenant A sees workflow; Tenant B sees 0 workflows
    const wfA = await dispatch(app, "GET", "/api/workflows", { Authorization: tenantAToken });
    expect(wfA.json<{ workflows: Array<{ workflowId: string }> }>().workflows).toHaveLength(1);

    const wfB = await dispatch(app, "GET", "/api/workflows", { Authorization: tenantBToken });
    expect(wfB.json<{ workflows: Array<{ workflowId: string }> }>().workflows).toHaveLength(0);
  });
});
