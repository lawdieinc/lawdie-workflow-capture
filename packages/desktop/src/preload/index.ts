import { contextBridge, ipcRenderer } from "electron";
import type { InterviewCard } from "@lawdie/shared";

export interface ScreenSourceInfo {
  id: string;
  name: string;
  displayId: string;
  thumbnailDataUrl: string;
}

export interface ActiveWindowInfo {
  appName: string;
  title: string;
}

export interface DesktopUserInfo {
  userId: string;
  email: string;
  name: string;
  orgId: string;
  orgName: string;
}

export interface DesktopConfig {
  apiBaseUrl: string;
  signedIn: boolean;
  user: DesktopUserInfo | null;
}

export interface AccessTokenResult {
  token: string;
  signedIn: boolean;
  user: DesktopUserInfo | null;
}

export interface WorkflowRecorderBridge {
  getConfig: () => Promise<DesktopConfig>;
  getAccessToken: (forceRefresh?: boolean) => Promise<AccessTokenResult>;
  signIn: () => Promise<{ ok: boolean; user: DesktopUserInfo }>;
  signOut: () => Promise<{ ok: boolean }>;
  onAuthChanged: (cb: (status: DesktopConfig) => void) => () => void;
  checkScreenPermission: () => Promise<string>;
  openScreenSettings: () => Promise<{ ok: boolean }>;
  getActiveWindow: () => Promise<ActiveWindowInfo>;
  listScreens: () => Promise<ScreenSourceInfo[]>;
  showPopup: (card: InterviewCard) => Promise<{ ok: boolean }>;
  closePopup: (interviewId?: string) => Promise<{ ok: boolean }>;
  submitFromPopup: (
    interviewId: string,
    answers: Array<{ questionId: string; answer: string }>
  ) => Promise<{ ok: boolean }>;
  skipFromPopup: (interviewId: string) => Promise<{ ok: boolean }>;
  onPopupInterview: (cb: (card: InterviewCard) => void) => () => void;
  onPopupSubmitted: (
    cb: (payload: { interviewId: string; answers: Array<{ questionId: string; answer: string }> }) => void
  ) => () => void;
  onPopupSkipped: (cb: (payload: { interviewId: string }) => void) => () => void;
  onToggleRecording: (cb: () => void) => () => void;
  setRecordingState: (isRecording: boolean) => void;
  showControlWindow: () => Promise<{ ok: boolean }>;
}

const bridge: WorkflowRecorderBridge = {
  getConfig: () => ipcRenderer.invoke("app:get-config"),
  getAccessToken: (forceRefresh = false) =>
    ipcRenderer.invoke("auth:get-access-token", Boolean(forceRefresh)),
  signIn: () => ipcRenderer.invoke("auth:sign-in"),
  signOut: () => ipcRenderer.invoke("auth:sign-out"),
  onAuthChanged: (cb) => {
    const listener = (_e: unknown, status: DesktopConfig) => cb(status);
    ipcRenderer.on("control:auth-changed", listener);
    return () => ipcRenderer.removeListener("control:auth-changed", listener);
  },
  checkScreenPermission: () => ipcRenderer.invoke("capture:check-permission"),
  openScreenSettings: () => ipcRenderer.invoke("capture:open-screen-settings"),
  getActiveWindow: () => ipcRenderer.invoke("capture:get-active-window"),
  listScreens: () => ipcRenderer.invoke("capture:list-screens"),
  showPopup: (card) => ipcRenderer.invoke("interview:show-popup", card),
  closePopup: (interviewId) => ipcRenderer.invoke("interview:close-popup", interviewId),
  submitFromPopup: (interviewId, answers) =>
    ipcRenderer.invoke("interview:submit-from-popup", { interviewId, answers }),
  skipFromPopup: (interviewId) => ipcRenderer.invoke("interview:skip-from-popup", interviewId),
  onPopupInterview: (cb) => {
    const listener = (_e: unknown, card: InterviewCard) => cb(card);
    ipcRenderer.on("popup:set-interview", listener);
    return () => ipcRenderer.removeListener("popup:set-interview", listener);
  },
  onPopupSubmitted: (cb) => {
    const listener = (
      _e: unknown,
      payload: { interviewId: string; answers: Array<{ questionId: string; answer: string }> }
    ) => cb(payload);
    ipcRenderer.on("control:popup-submitted", listener);
    return () => ipcRenderer.removeListener("control:popup-submitted", listener);
  },
  onPopupSkipped: (cb) => {
    const listener = (_e: unknown, payload: { interviewId: string }) => cb(payload);
    ipcRenderer.on("control:popup-skipped", listener);
    return () => ipcRenderer.removeListener("control:popup-skipped", listener);
  },
  onToggleRecording: (cb) => {
    const listener = () => cb();
    ipcRenderer.on("control:toggle-recording", listener);
    return () => ipcRenderer.removeListener("control:toggle-recording", listener);
  },
  setRecordingState: (isRecording) => {
    ipcRenderer.send("recorder:set-state", Boolean(isRecording));
  },
  showControlWindow: () => ipcRenderer.invoke("app:show-control-window"),
};

contextBridge.exposeInMainWorld("workflowRecorder", bridge);
