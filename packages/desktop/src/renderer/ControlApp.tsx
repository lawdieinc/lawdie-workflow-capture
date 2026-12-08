import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  createInitialFsmState,
  isSensitiveWindowTitle,
  transitionFsm,
  type FsmEffect,
  type FsmEvent,
  type FsmState,
  type InterviewCard,
  type SessionBudgetConfig,
  type WorkflowRecord,
} from "@lawdie/shared";
import lawdieMark from "./assets/lawdie-mark.png";
import lawdieWordmark from "./assets/lawdie-wordmark.png";
import type { DesktopConfig } from "../preload/index.js";

type NavTab = "record" | "workflows";

function makeId(prefix: string): string {
  const rand = Math.random().toString(36).slice(2, 12);
  return `${prefix}_${Date.now().toString(36)}_${rand}`;
}

function formatDuration(totalSeconds: number): string {
  const mins = Math.floor(totalSeconds / 60);
  const secs = totalSeconds % 60;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

export const ControlApp: React.FC = () => {
  const [tab, setTab] = useState<NavTab>("record");
  const [config, setConfig] = useState<DesktopConfig | null>(null);
  const [fsmState, setFsmState] = useState<FsmState>(() => createInitialFsmState());
  const [permissionStatus, setPermissionStatus] = useState<string>("unknown");
  const [privacyPaused, setPrivacyPaused] = useState<boolean>(false);
  const [elapsedSec, setElapsedSec] = useState<number>(0);
  const [workflows, setWorkflows] = useState<WorkflowRecord[]>([]);
  const [statusNote, setStatusNote] = useState<string>("Ready");
  const [signingIn, setSigningIn] = useState<boolean>(false);
  const [authError, setAuthError] = useState<string>("");

  const configRef = useRef<DesktopConfig | null>(null);
  configRef.current = config;

  const fsmRef = useRef<FsmState>(fsmState);
  fsmRef.current = fsmState;

  const streamRef = useRef<MediaStream | null>(null);
  const mediaRecorderRef = useRef<MediaRecorder | null>(null);
  const pollTimerRef = useRef<number | null>(null);
  const frameTimerRef = useRef<number | null>(null);
  const tickTimerRef = useRef<number | null>(null);
  const prevSampleRef = useRef<Uint8ClampedArray | null>(null);
  const uploadQueueRef = useRef<Promise<void>>(Promise.resolve());
  const cancelledRef = useRef<boolean>(false);
  const lastWinKeyRef = useRef<string>("");
  const lastFrameUploadedAtRef = useRef<number>(0);

  // Timers read the latest privacy-pause value via ref (avoids stale closures).
  const privacyPausedRef = useRef<boolean>(false);
  useEffect(() => {
    privacyPausedRef.current = privacyPaused;
  }, [privacyPaused]);

  const apiFetch = useCallback(async (path: string, init: RequestInit = {}) => {
    const cfg = configRef.current;
    if (!cfg) {
      throw new Error("Configuration not loaded yet");
    }

    const requestWithToken = async (forceRefresh: boolean) => {
      const tokenRes = await window.workflowRecorder.getAccessToken(forceRefresh);
      if (!tokenRes.token) {
        setConfig((prev) => (prev ? { ...prev, signedIn: false, user: null } : prev));
        throw new Error("Session expired — please sign in again");
      }
      const url = `${cfg.apiBaseUrl.replace(/\/$/, "")}${path}`;
      const headers = new Headers(init.headers);
      headers.set("Authorization", `Bearer ${tokenRes.token}`);
      if (init.body && typeof init.body === "string" && !headers.has("Content-Type")) {
        headers.set("Content-Type", "application/json");
      }
      return fetch(url, { ...init, headers });
    };

    let res = await requestWithToken(false);
    if (res.status === 401) {
      res = await requestWithToken(true);
    }
    if (res.status === 401) {
      setConfig((prev) => (prev ? { ...prev, signedIn: false, user: null } : prev));
      setStatusNote("Session expired — please sign in again");
      throw new Error("Session expired — please sign in again");
    }
    if (!res.ok) {
      const text = await res.text();
      throw new Error(`HTTP ${res.status}: ${text}`);
    }
    return res.json();
  }, []);

  const uploadToPresignedUrl = useCallback(
    async (uploadUrl: string, blob: Blob, contentType: string) => {
      const cfg = configRef.current;
      if (!cfg) {
        throw new Error("Configuration not loaded yet");
      }
      const isLocalRelative = uploadUrl.startsWith("/");
      const targetUrl = isLocalRelative
        ? `${cfg.apiBaseUrl.replace(/\/$/, "")}${uploadUrl}`
        : uploadUrl;

      const headers: Record<string, string> = { "Content-Type": contentType };
      if (isLocalRelative) {
        const tokenRes = await window.workflowRecorder.getAccessToken(false);
        if (!tokenRes.token) {
          throw new Error("Session expired — please sign in again");
        }
        headers.Authorization = `Bearer ${tokenRes.token}`;
      }
      const res = await fetch(targetUrl, {
        method: "PUT",
        headers,
        body: blob,
      });
      if (!res.ok) {
        throw new Error(`Upload failed (${res.status})`);
      }
    },
    []
  );

  const fetchWorkflows = useCallback(async () => {
    if (!configRef.current?.signedIn) return;
    try {
      const data = (await apiFetch("/api/workflows")) as { workflows: WorkflowRecord[] };
      setWorkflows(data.workflows ?? []);
    } catch {
      // Ignore offline fetch during initial mount
    }
  }, [apiFetch]);

  const stopMediaAndTimers = useCallback(() => {
    cancelledRef.current = true;
    if (pollTimerRef.current !== null) {
      window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
    if (frameTimerRef.current !== null) {
      window.clearInterval(frameTimerRef.current);
      frameTimerRef.current = null;
    }
    if (tickTimerRef.current !== null) {
      window.clearInterval(tickTimerRef.current);
      tickTimerRef.current = null;
    }
    if (mediaRecorderRef.current && mediaRecorderRef.current.state !== "inactive") {
      mediaRecorderRef.current.stop();
    }
    mediaRecorderRef.current = null;
    if (streamRef.current) {
      for (const track of streamRef.current.getTracks()) {
        track.stop();
      }
      streamRef.current = null;
    }
    prevSampleRef.current = null;
    lastWinKeyRef.current = "";
    lastFrameUploadedAtRef.current = 0;
  }, []);

  const runEffect = useCallback(
    async (effect: FsmEffect) => {
      switch (effect.type) {
        case "SHOW_POPUP":
          await window.workflowRecorder.showPopup(effect.interview);
          setStatusNote("Interview open");
          break;
        case "CLOSE_POPUP":
          await window.workflowRecorder.closePopup(effect.interviewId);
          break;
        case "SUBMIT_ANSWERS_API":
          await apiFetch(
            `/api/sessions/${effect.sessionId}/interviews/${effect.interviewId}/answers`,
            {
              method: "POST",
              body: JSON.stringify({ answers: effect.answers }),
            }
          );
          setStatusNote("Workflow saved");
          await fetchWorkflows();
          break;
        case "SKIP_INTERVIEW_API":
          await apiFetch(
            `/api/sessions/${effect.sessionId}/interviews/${effect.interviewId}/skip`,
            {
              method: "POST",
              body: JSON.stringify({ reason: effect.reason }),
            }
          );
          setStatusNote("Recording");
          break;
        case "CANCEL_PENDING_DETECTIONS":
          stopMediaAndTimers();
          break;
        case "FLUSH_AND_STOP_API":
          await uploadQueueRef.current.catch(() => undefined);
          dispatchEvent({ type: "CHUNKS_FLUSHED" });
          await apiFetch(`/api/sessions/${effect.sessionId}/stop`, { method: "POST" });
          dispatchEvent({ type: "SESSION_FINALIZED" });
          setElapsedSec(0);
          setStatusNote("Saved");
          await fetchWorkflows();
          break;
      }
    },
    [apiFetch, fetchWorkflows, stopMediaAndTimers]
  );

  const dispatchEvent = useCallback(
    (event: FsmEvent) => {
      const result = transitionFsm(fsmRef.current, event, Date.now());
      fsmRef.current = result.state;
      setFsmState(result.state);
      for (const eff of result.effects) {
        void runEffect(eff).catch((err) => {
          console.error("FSM effect failed:", eff.type, err);
          if (eff.type === "SHOW_POPUP") {
            setStatusNote(err instanceof Error ? `Popup error: ${err.message}` : "Popup failed");
          }
        });
      }
    },
    [runEffect]
  );

  useEffect(() => {
    const refreshPermission = () => {
      void window.workflowRecorder.checkScreenPermission().then(setPermissionStatus);
    };

    void window.workflowRecorder.getConfig().then((cfg) => {
      configRef.current = cfg;
      setConfig(cfg);
      if (cfg.signedIn) {
        void fetchWorkflows();
      }
    });
    const unsubAuth = window.workflowRecorder.onAuthChanged((status) => {
      configRef.current = status;
      setConfig(status);
      if (status.signedIn) {
        setAuthError("");
        setStatusNote("Ready");
        void fetchWorkflows();
      } else {
        setWorkflows([]);
      }
    });
    refreshPermission();
    window.addEventListener("focus", refreshPermission);

    const unsubSub = window.workflowRecorder.onPopupSubmitted(({ interviewId, answers }) => {
      dispatchEvent({ type: "SUBMIT_ANSWERS", interviewId, answers });
    });
    const unsubSkip = window.workflowRecorder.onPopupSkipped(({ interviewId }) => {
      dispatchEvent({ type: "SKIP_INTERVIEW", interviewId });
    });
    return () => {
      window.removeEventListener("focus", refreshPermission);
      unsubAuth();
      unsubSub();
      unsubSkip();
      stopMediaAndTimers();
    };
  }, [dispatchEvent, fetchWorkflows, stopMediaAndTimers]);

  const startRecording = useCallback(async () => {
    try {
      cancelledRef.current = false;
      dispatchEvent({ type: "START_REQUESTED" });
      setStatusNote("Starting...");

      const perm = await window.workflowRecorder.checkScreenPermission();
      setPermissionStatus(perm);
      if (perm === "denied" || perm === "restricted") {
        throw new Error("Screen Recording permission is disabled in System Settings");
      }

      const screens = await window.workflowRecorder.listScreens();
      const primary = screens[0];
      if (!primary) {
        throw new Error("No display source available");
      }

      const stream = await navigator.mediaDevices.getUserMedia({
        audio: false,
        video: {
          mandatory: {
            chromeMediaSource: "desktop",
            chromeMediaSourceId: primary.id,
          },
        } as unknown as MediaTrackConstraints,
      });
      streamRef.current = stream;

      const videoTrack = stream.getVideoTracks()[0];
      const settings = videoTrack?.getSettings();

      const started = (await apiFetch("/api/sessions", {
        method: "POST",
        body: JSON.stringify({
          screenResolution:
            settings?.width && settings?.height
              ? { width: settings.width, height: settings.height }
              : undefined,
        }),
      })) as { sessionId: string; budgets?: Partial<SessionBudgetConfig> };

      const sessionId = started.sessionId;
      dispatchEvent({ type: "SESSION_STARTED", sessionId, budgets: started.budgets });
      setStatusNote("Recording");

      const recorder = new MediaRecorder(stream, {
        mimeType: MediaRecorder.isTypeSupported("video/webm;codecs=vp9")
          ? "video/webm;codecs=vp9"
          : "video/webm",
      });
      mediaRecorderRef.current = recorder;

      recorder.ondataavailable = (ev) => {
        if (!ev.data || ev.data.size === 0 || cancelledRef.current) return;
        const chunkBlob = ev.data;
        const chunkId = makeId("chk");
        uploadQueueRef.current = uploadQueueRef.current.then(async () => {
          const { uploadUrl } = (await apiFetch(`/api/sessions/${sessionId}/presign`, {
            method: "POST",
            body: JSON.stringify({
              kind: "chunk",
              objectId: chunkId,
              contentType: "video/webm",
              contentLength: chunkBlob.size,
            }),
          })) as { uploadUrl: string };
          await uploadToPresignedUrl(uploadUrl, chunkBlob, "video/webm");
        });
      };
      recorder.start(10_000);

      const video = document.createElement("video");
      video.srcObject = stream;
      await video.play();
      const canvas = document.createElement("canvas");
      const ctx = canvas.getContext("2d");

      frameTimerRef.current = window.setInterval(() => {
        void (async () => {
          if (cancelledRef.current || privacyPausedRef.current || !ctx) return;
          const activeWin = await window.workflowRecorder
            .getActiveWindow()
            .catch(() => ({ appName: "Desktop", title: "" }));
          if (isSensitiveWindowTitle(activeWin.appName, activeWin.title)) return;
          if (video.videoWidth === 0 || video.videoHeight === 0) return;

          const targetW = Math.min(video.videoWidth, 1280);
          const targetH = Math.round((video.videoHeight / video.videoWidth) * targetW);
          canvas.width = targetW;
          canvas.height = targetH;
          ctx.drawImage(video, 0, 0, targetW, targetH);

          const small = ctx.getImageData(0, 0, Math.min(64, targetW), Math.min(36, targetH)).data;
          const winKey = `${activeWin.appName}\u0000${activeWin.title}`;
          const windowChanged = winKey !== lastWinKeyRef.current;
          const heartbeatDue = Date.now() - lastFrameUploadedAtRef.current >= 12_000;
          if (prevSampleRef.current && prevSampleRef.current.length === small.length) {
            let diff = 0;
            for (let i = 0; i < small.length; i += 16) {
              diff += Math.abs((small[i] ?? 0) - (prevSampleRef.current[i] ?? 0));
            }
            // Upload on visual change, app/window switch, or periodic heartbeat
            if (diff < 80 && !windowChanged && !heartbeatDue) return;
          }
          prevSampleRef.current = new Uint8ClampedArray(small);
          lastWinKeyRef.current = winKey;
          lastFrameUploadedAtRef.current = Date.now();

          canvas.toBlob(
            (blob) => {
              if (!blob || cancelledRef.current) return;
              const frameId = makeId("frm");
              uploadQueueRef.current = uploadQueueRef.current.then(async () => {
                const { rawKey, uploadUrl } = (await apiFetch(
                  `/api/sessions/${sessionId}/presign`,
                  {
                    method: "POST",
                    body: JSON.stringify({
                      kind: "frame",
                      objectId: frameId,
                      contentType: "image/jpeg",
                      contentLength: blob.size,
                    }),
                  }
                )) as { rawKey: string; uploadUrl: string };
                await uploadToPresignedUrl(uploadUrl, blob, "image/jpeg");
                await apiFetch(`/api/sessions/${sessionId}/frames/${frameId}/process`, {
                  method: "POST",
                  body: JSON.stringify({
                    rawKey,
                    capturedAtMs: Date.now(),
                    activeAppName: activeWin.appName,
                    activeWindowTitle: activeWin.title,
                  }),
                });
              });
            },
            "image/jpeg",
            0.8
          );
        })();
      }, 4_000);

      pollTimerRef.current = window.setInterval(async () => {
        if (cancelledRef.current || privacyPausedRef.current) return;
        try {
          const data = (await apiFetch(`/api/sessions/${sessionId}/poll`)) as {
            interview: InterviewCard | null;
          };
          if (data.interview) {
            dispatchEvent({
              type: "WORKFLOW_DETECTED",
              interview: data.interview,
              confidence: 0.9,
            });
          }
        } catch {
          // Ignore transient poll errors
        }
      }, 2_000);

      tickTimerRef.current = window.setInterval(() => {
        dispatchEvent({ type: "TICK" });
        if (fsmRef.current.startedAtMs) {
          setElapsedSec(Math.floor((Date.now() - fsmRef.current.startedAtMs) / 1000));
        }
      }, 1_000);
    } catch (err) {
      stopMediaAndTimers();
      const msg = err instanceof Error ? err.message : "Failed to start recording";
      dispatchEvent({ type: "START_FAILED", error: msg });
      setStatusNote(msg);
      // Surface errors (e.g. missing permission) when recording was started from the hidden tray
      void window.workflowRecorder.showControlWindow();
    }
  }, [apiFetch, dispatchEvent, stopMediaAndTimers, uploadToPresignedUrl]);

  const stopRecording = useCallback(() => {
    setStatusNote("Stopping...");
    dispatchEvent({ type: "STOP_REQUESTED" });
  }, [dispatchEvent]);

  const isRecording =
    fsmState.phase === "STARTING" ||
    fsmState.phase === "RECORDING_WATCHING" ||
    fsmState.phase === "INTERVIEW_ACTIVE" ||
    fsmState.phase === "INTERVIEW_COOLDOWN";

  // Keep the tray menu (Start/Stop Recording + recording indicator) in sync
  useEffect(() => {
    window.workflowRecorder.setRecordingState(isRecording);
  }, [isRecording]);

  useEffect(() => {
    return window.workflowRecorder.onToggleRecording(() => {
      if (isRecording) {
        stopRecording();
      } else {
        void startRecording();
      }
    });
  }, [isRecording, startRecording, stopRecording]);

  const needsScreenPermission =
    permissionStatus !== "granted" && permissionStatus !== "unknown";

  const openScreenSettings = useCallback(() => {
    void window.workflowRecorder.openScreenSettings();
  }, []);

  const handleSignIn = useCallback(async () => {
    try {
      setAuthError("");
      setSigningIn(true);
      await window.workflowRecorder.signIn();
      setStatusNote("Ready");
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "Sign-in failed");
    } finally {
      setSigningIn(false);
    }
  }, []);

  const handleSignOut = useCallback(async () => {
    if (isRecording) {
      stopRecording();
    }
    await window.workflowRecorder.signOut();
    setStatusNote("Signed out");
  }, [isRecording, stopRecording]);

  return (
    <div className="compact-shell">
      <header className="compact-header">
        <div className="row between">
          <div className="marks-compact">
            <img className="brand-mark-sm" src={lawdieMark} alt="Lawdie" />
            <img className="wordmark-sm" src={lawdieWordmark} alt="Lawdie" />
          </div>
          <div className="status-chip">
            <span className={`dot ${isRecording ? (privacyPaused ? "paused" : "on") : ""}`} />
            <span className="mono tiny">
              {isRecording ? formatDuration(elapsedSec) : "Idle"}
            </span>
          </div>
        </div>
        <h1 className="display compact-title">Workflow Capture</h1>
      </header>

      <div className="compact-body">
        {!config ? (
          <section className="panel">
            <div className="small muted">Loading…</div>
          </section>
        ) : !config.signedIn ? (
          <section className="panel signin-panel">
            <div>
              <div className="strong">Sign in required</div>
              <div className="small muted">Connect your Lawdie workspace to start capturing.</div>
            </div>
            {authError && <div className="banner danger">{authError}</div>}
            <button
              type="button"
              className="primary full"
              disabled={signingIn}
              onClick={() => void handleSignIn()}
            >
              {signingIn ? "Waiting for browser sign-in…" : "Sign in with Lawdie"}
            </button>
          </section>
        ) : (
          <>
            <div className="segmented" role="tablist">
              <button
                type="button"
                className={tab === "record" ? "active" : ""}
                onClick={() => setTab("record")}
              >
                Record
              </button>
              <button
                type="button"
                className={tab === "workflows" ? "active" : ""}
                onClick={() => {
                  setTab("workflows");
                  void fetchWorkflows();
                }}
              >
                Workflows{workflows.length > 0 ? ` (${workflows.length})` : ""}
              </button>
            </div>

            {tab === "record" ? (
              <>
                {needsScreenPermission && (
                  <div className="banner danger">
                    <span>Screen Recording permission is required.</span>
                    <button type="button" className="quiet banner-btn" onClick={openScreenSettings}>
                      Open Settings
                    </button>
                  </div>
                )}

                <section className="panel">
                  <div className="row between">
                    <div>
                      <div className="strong">Full-screen capture</div>
                      <div className="small muted">{statusNote}</div>
                    </div>
                    {isRecording && (
                      <span className="mono timer-readout">{formatDuration(elapsedSec)}</span>
                    )}
                  </div>

                  {!isRecording ? (
                    <button
                      type="button"
                      className="primary full"
                      disabled={!config.signedIn}
                      onClick={startRecording}
                    >
                      Start Recording
                    </button>
                  ) : (
                    <button type="button" className="primary stop full" onClick={stopRecording}>
                      Stop Recording
                    </button>
                  )}

                  <div className="setting">
                    <div>
                      <div className="strong small">Privacy pause</div>
                      <div className="tiny muted">Hold frame analysis without stopping</div>
                    </div>
                    <button
                      type="button"
                      aria-label="Toggle privacy pause"
                      className={`toggle ${privacyPaused ? "on" : ""}`}
                      onClick={() => setPrivacyPaused((v) => !v)}
                    >
                      <span />
                    </button>
                  </div>
                </section>
              </>
            ) : (
              <section className="panel workflows-panel">
                {workflows.length === 0 ? (
                  <div className="empty">
                    <div className="strong">No workflows captured yet</div>
                    <p className="small muted">
                      Start a recording and answer the brief prompt when a workflow is detected.
                    </p>
                  </div>
                ) : (
                  <div className="workflow-list">
                    {[...workflows]
                      .sort((a, b) => b.updatedAtMs - a.updatedAtMs)
                      .map((wf) => {
                        const statusLabel =
                          wf.interviewStatus === "COMPLETED"
                            ? "Saved"
                            : wf.interviewStatus === "PENDING"
                              ? "Needs answers"
                              : "Skipped";
                        return (
                          <div key={wf.workflowId} className="workflow-row">
                            <div className="row between">
                              <span className="strong">{wf.title}</span>
                              <span className={`wf-badge wf-${wf.interviewStatus.toLowerCase()}`}>
                                {statusLabel}
                              </span>
                            </div>
                            {wf.steps.length > 0 && (
                              <div className="tiny muted">
                                {wf.steps.slice(0, 3).join(" → ")}
                              </div>
                            )}
                            {wf.qaPairs.length > 0 && (
                              <div className="qa-list">
                                {wf.qaPairs.map((qa) => (
                                  <div key={qa.questionId} className="tiny">
                                    <span className="muted">{qa.prompt}: </span>
                                    <span>{qa.answer}</span>
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                        );
                      })}
                  </div>
                )}
              </section>
            )}

            <div className="account-strip">
              <div className="account-info">
                <span className="tiny strong">{config.user?.orgName ?? "Lawdie"}</span>
                {config.user?.email && <span className="tiny muted">{config.user.email}</span>}
              </div>
              <button
                type="button"
                className="quiet account-btn"
                onClick={() => void handleSignOut()}
              >
                Sign out
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
};
