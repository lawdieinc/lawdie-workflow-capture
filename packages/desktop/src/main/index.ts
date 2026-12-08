import path from "node:path";
import {
  app,
  BrowserWindow,
  desktopCapturer,
  ipcMain,
  Menu,
  nativeImage,
  powerMonitor,
  screen,
  session,
  shell,
  systemPreferences,
  Tray,
} from "electron";
import { InterviewCardSchema, SubmitInterviewAnswersRequestSchema } from "@lawdie/shared";
import { DesktopAuthManager, type DesktopAuthStatus } from "./authFlow.js";
import { EncryptedTokenStore } from "./tokenStore.js";
import { initAutoUpdater } from "./updater.js";

app.setAppUserModelId("co.lawdie.workflowcapture.desktop");

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
}

let controlWindow: BrowserWindow | null = null;
let popupWindow: BrowserWindow | null = null;
let tray: Tray | null = null;
let isQuitting = false;
let currentActiveInterviewId: string | null = null;
let tokenStore: EncryptedTokenStore | null = null;
let authManager: DesktopAuthManager | null = null;
let isRecordingActive = false;

const POPUP_WIDTH = 420;
const POPUP_HEIGHT = 480;

function broadcastAuthStatus(status: DesktopAuthStatus): void {
  if (controlWindow && !controlWindow.isDestroyed()) {
    controlWindow.webContents.send("control:auth-changed", status);
  }
  rebuildTrayMenu();
}

// Preserve native ESM dynamic import when main is compiled under CommonJS
const importGetWindows = new Function("return import('get-windows')") as () => Promise<
  typeof import("get-windows")
>;

function createTrayIcon() {
  const trayPath = path.join(__dirname, "..", "..", "resources", "brand", "tray.png");
  const img = nativeImage.createFromPath(trayPath);
  if (img.isEmpty()) {
    throw new Error(`Failed to load tray icon from ${trayPath}`);
  }
  return img.resize({ width: 18, height: 18 });
}

function getRendererEntry(page: "control.html" | "popup.html"): string {
  return path.join(__dirname, "..", "renderer", page);
}

function isAllowedNavigation(targetUrl: string): boolean {
  const devUrl = process.env.VITE_DEV_SERVER_URL;
  if (devUrl && targetUrl.startsWith(devUrl)) {
    return true;
  }
  if (targetUrl.startsWith("file://")) {
    const rendererDir = path.resolve(__dirname, "..", "renderer");
    try {
      const parsed = new URL(targetUrl);
      const decodedPath = path.resolve(decodeURIComponent(parsed.pathname));
      return decodedPath.startsWith(rendererDir + path.sep);
    } catch {
      return false;
    }
  }
  return false;
}

function hardenWebContents(win: BrowserWindow): void {
  win.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  win.webContents.on("will-navigate", (event, url) => {
    if (!isAllowedNavigation(url)) {
      event.preventDefault();
    }
  });
}

function createControlWindow(): BrowserWindow {
  const win = new BrowserWindow({
    width: 390,
    height: 500,
    resizable: false,
    title: "Lawdie Workflow Capture",
    backgroundColor: "#F9F6F2",
    autoHideMenuBar: true,
    titleBarStyle: process.platform === "darwin" ? "hiddenInset" : "default",
    webPreferences: {
      preload: path.join(__dirname, "..", "preload", "index.js"),
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      webSecurity: true,
      // Keep capture/poll timers running at full speed while hidden in the tray
      backgroundThrottling: false,
    },
  });

  hardenWebContents(win);

  win.on("close", (event) => {
    if (!isQuitting) {
      event.preventDefault();
      hideToTray();
    }
  });

  const devUrl = process.env.VITE_DEV_SERVER_URL;
  if (devUrl) {
    void win.loadURL(`${devUrl}/control.html`);
  } else {
    void win.loadFile(getRendererEntry("control.html"));
  }

  return win;
}

function showControlWindow(): void {
  if (process.platform === "darwin") {
    void app.dock?.show();
  }
  if (!controlWindow || controlWindow.isDestroyed()) {
    controlWindow = createControlWindow();
  }
  if (controlWindow.isMinimized()) {
    controlWindow.restore();
  }
  controlWindow.show();
  controlWindow.focus();
}

function hideToTray(): void {
  if (controlWindow && !controlWindow.isDestroyed()) {
    controlWindow.hide();
  }
  if (process.platform === "darwin") {
    app.dock?.hide();
  }
}

function createPopupWindow(): BrowserWindow {
  const display = screen.getPrimaryDisplay();
  const workArea = display.workArea;
  const width = POPUP_WIDTH;
  const height = POPUP_HEIGHT;
  const x = Math.max(workArea.x + workArea.width - width - 20, workArea.x);
  const y = Math.max(workArea.y + workArea.height - height - 20, workArea.y);

  const win = new BrowserWindow({
    width,
    height,
    x,
    y,
    frame: false,
    resizable: false,
    alwaysOnTop: true,
    skipTaskbar: true,
    show: false,
    hasShadow: true,
    backgroundColor: "#F9F6F2",
    webPreferences: {
      preload: path.join(__dirname, "..", "preload", "index.js"),
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      webSecurity: true,
    },
  });

  hardenWebContents(win);
  win.setVisibleOnAllWorkspaces(true, { visibleOnFullScreen: true });

  win.on("close", (event) => {
    if (!isQuitting) {
      event.preventDefault();
      win.hide();
    }
  });

  const devUrl = process.env.VITE_DEV_SERVER_URL;
  if (devUrl) {
    void win.loadURL(`${devUrl}/popup.html`);
  } else {
    void win.loadFile(getRendererEntry("popup.html"));
  }

  return win;
}

function setupSessionSecurity(): void {
  session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
    callback({
      responseHeaders: {
        ...details.responseHeaders,
        "Content-Security-Policy": [
          "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data: blob:; connect-src 'self' http://localhost:* http://127.0.0.1:* https://*.amazonaws.com https://*.lawdie.co https://*.lawdie.ai;",
        ],
      },
    });
  });

  session.defaultSession.setPermissionRequestHandler((webContents, permission, callback) => {
    const url = webContents.getURL();
    const isOwnOrigin = isAllowedNavigation(url);
    const allowedPermission =
      permission === "media" ||
      (permission as string) === "display-capture" ||
      (permission as string) === "desktopCapture";
    callback(isOwnOrigin && allowedPermission);
  });
}

function registerIpcHandlers(): void {
  ipcMain.handle("app:get-config", () => {
    if (!authManager) {
      return { apiBaseUrl: "https://workflow.lawdie.ai", signedIn: false, user: null };
    }
    return authManager.getStatus();
  });

  ipcMain.handle("auth:get-access-token", async (_event, forceRefresh?: boolean) => {
    if (!authManager) {
      return { token: "", signedIn: false, user: null };
    }
    const token = await authManager.getAccessToken(Boolean(forceRefresh));
    const status = authManager.getStatus();
    return {
      token,
      signedIn: Boolean(token) && status.signedIn,
      user: status.user,
    };
  });

  ipcMain.handle("auth:sign-in", async () => {
    if (!authManager) {
      throw new Error("Auth manager not initialized");
    }
    const user = await authManager.signIn();
    if (controlWindow) {
      if (controlWindow.isMinimized()) controlWindow.restore();
      controlWindow.show();
      controlWindow.focus();
    }
    return { ok: true, user };
  });

  ipcMain.handle("auth:sign-out", async () => {
    if (!authManager) {
      return { ok: true };
    }
    await authManager.signOut();
    return { ok: true };
  });

  ipcMain.handle("capture:check-permission", () => {
    if (process.platform === "darwin") {
      return systemPreferences.getMediaAccessStatus("screen");
    }
    return "granted";
  });

  ipcMain.handle("capture:open-screen-settings", async () => {
    if (process.platform === "darwin") {
      await desktopCapturer
        .getSources({ types: ["screen"], thumbnailSize: { width: 1, height: 1 } })
        .catch(() => undefined);
      await shell.openExternal(
        "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"
      );
    }
    return { ok: true };
  });

  ipcMain.handle("capture:get-active-window", async () => {
    try {
      const { activeWindow } = await importGetWindows();
      const win = await activeWindow({
        accessibilityPermission: false,
        screenRecordingPermission: false,
      });
      return {
        appName: (win?.owner?.name ?? "Desktop").slice(0, 120),
        title: (win?.title ?? "").slice(0, 240),
      };
    } catch {
      return { appName: "Desktop", title: "" };
    }
  });

  ipcMain.handle("capture:list-screens", async () => {
    const sources = await desktopCapturer.getSources({
      types: ["screen"],
      thumbnailSize: { width: 320, height: 180 },
    });
    return sources.map((s) => ({
      id: s.id,
      name: s.name,
      displayId: s.display_id,
      thumbnailDataUrl: s.thumbnail.toDataURL(),
    }));
  });

  ipcMain.handle("interview:show-popup", (_event, rawCard: unknown) => {
    const parsed = InterviewCardSchema.safeParse(rawCard);
    if (!parsed.success) {
      throw new Error("Rejected invalid interview card payload");
    }
    if (!popupWindow || popupWindow.isDestroyed()) {
      popupWindow = createPopupWindow();
    }
    const cursorPoint = screen.getCursorScreenPoint();
    const display = screen.getDisplayNearestPoint(cursorPoint);
    const workArea = display.workArea;
    const width = POPUP_WIDTH;
    const height = POPUP_HEIGHT;
    const x = Math.max(workArea.x + workArea.width - width - 20, workArea.x);
    const y = Math.max(workArea.y + workArea.height - height - 20, workArea.y);
    popupWindow.setBounds({ x, y, width, height });
    popupWindow.setAlwaysOnTop(true, "floating");
    popupWindow.setVisibleOnAllWorkspaces(true, { visibleOnFullScreen: true });

    currentActiveInterviewId = parsed.data.interviewId;
    const deliver = () => {
      if (!popupWindow || popupWindow.isDestroyed()) return;
      popupWindow.webContents.send("popup:set-interview", parsed.data);
      popupWindow.showInactive();
      popupWindow.moveTop();
    };

    if (popupWindow.webContents.isLoading()) {
      popupWindow.webContents.once("did-finish-load", deliver);
    } else {
      deliver();
    }
    return { ok: true };
  });

  ipcMain.handle("interview:close-popup", (_event, interviewId?: string) => {
    if (interviewId && currentActiveInterviewId && interviewId !== currentActiveInterviewId) {
      return { ok: true, ignored: true };
    }
    currentActiveInterviewId = null;
    if (popupWindow && popupWindow.isVisible()) {
      popupWindow.hide();
    }
    return { ok: true };
  });

  ipcMain.handle("interview:submit-from-popup", (_event, payload: unknown) => {
    const parsed = SubmitInterviewAnswersRequestSchema.safeParse(
      typeof payload === "object" && payload !== null && "answers" in payload
        ? { answers: (payload as { answers: unknown }).answers }
        : {}
    );
    const interviewId =
      typeof payload === "object" &&
      payload !== null &&
      "interviewId" in payload &&
      typeof (payload as { interviewId: unknown }).interviewId === "string"
        ? (payload as { interviewId: string }).interviewId
        : "";

    if (!parsed.success || !interviewId) {
      throw new Error("Invalid popup answer submission");
    }

    currentActiveInterviewId = null;
    popupWindow?.hide();
    controlWindow?.webContents.send("control:popup-submitted", {
      interviewId,
      answers: parsed.data.answers,
    });
    return { ok: true };
  });

  ipcMain.handle("interview:skip-from-popup", (_event, interviewId: unknown) => {
    if (typeof interviewId !== "string" || !interviewId) {
      throw new Error("Invalid interviewId");
    }
    currentActiveInterviewId = null;
    popupWindow?.hide();
    controlWindow?.webContents.send("control:popup-skipped", { interviewId });
    return { ok: true };
  });

  ipcMain.on("recorder:set-state", (_event, active: unknown) => {
    isRecordingActive = Boolean(active);
    rebuildTrayMenu();
  });

  ipcMain.handle("app:show-control-window", () => {
    showControlWindow();
    return { ok: true };
  });
}

/**
 * Starts/stops recording straight from the tray menu without forcing the
 * control window to show (its renderer keeps running hidden).
 */
function triggerToggleRecordingFromTray(): void {
  if (!authManager?.getStatus().signedIn) {
    showControlWindow();
    return;
  }
  if (!controlWindow || controlWindow.isDestroyed()) {
    controlWindow = createControlWindow();
  }
  if (controlWindow.webContents.isLoading()) {
    controlWindow.webContents.once("did-finish-load", () => {
      controlWindow?.webContents.send("control:toggle-recording");
    });
  } else {
    controlWindow.webContents.send("control:toggle-recording");
  }
}

function rebuildTrayMenu(): void {
  if (!tray) return;
  const signedIn = Boolean(authManager?.getStatus().signedIn);

  if (process.platform === "darwin") {
    tray.setTitle(isRecordingActive ? " ●" : "");
  }
  tray.setToolTip(
    isRecordingActive ? "Lawdie Workflow Capture — Recording" : "Lawdie Workflow Capture"
  );

  const quitItem: Electron.MenuItemConstructorOptions = {
    label: "Quit",
    click: () => {
      isQuitting = true;
      app.quit();
    },
  };

  const template: Electron.MenuItemConstructorOptions[] = signedIn
    ? [
        {
          label: isRecordingActive ? "Stop Recording" : "Start Recording",
          click: () => triggerToggleRecordingFromTray(),
        },
        {
          label: "Open Lawdie Workflow Capture",
          click: () => showControlWindow(),
        },
        { type: "separator" },
        quitItem,
      ]
    : [
        {
          label: "Sign in to Lawdie...",
          click: () => showControlWindow(),
        },
        { type: "separator" },
        quitItem,
      ];

  const contextMenu = Menu.buildFromTemplate(template);
  tray.setContextMenu(contextMenu);
}

function setupTray(): void {
  tray = new Tray(createTrayIcon());
  rebuildTrayMenu();
  // On macOS, clicking the menu-bar icon opens the context menu (Start/Stop Recording)
  // directly, so only non-mac platforms open the control window on click.
  if (process.platform !== "darwin") {
    tray.on("click", () => {
      showControlWindow();
    });
  }
}

if (gotLock) {
  app.on("second-instance", () => {
    showControlWindow();
  });

  for (const sig of ["SIGTERM", "SIGINT"] as const) {
    process.on(sig, () => {
      isQuitting = true;
      app.quit();
    });
  }

  app.whenReady().then(() => {
    tokenStore = new EncryptedTokenStore();
    authManager = new DesktopAuthManager(tokenStore, broadcastAuthStatus);
    setupSessionSecurity();
    registerIpcHandlers();
    controlWindow = createControlWindow();
    popupWindow = createPopupWindow();
    setupTray();

    if (app.isPackaged && (process.platform === "darwin" || process.platform === "win32")) {
      try {
        const login = app.getLoginItemSettings();
        if (!login.openAtLogin) {
          app.setLoginItemSettings({ openAtLogin: true, openAsHidden: true });
        }
      } catch {
        // Ignore login item permission failures in restricted environments
      }
    }

    const wasOpenedHidden =
      process.platform === "darwin" && app.getLoginItemSettings().wasOpenedAsHidden;
    if (wasOpenedHidden) {
      hideToTray();
    } else {
      showControlWindow();
    }

    initAutoUpdater(() => {
      isQuitting = true;
    });

    powerMonitor.on("shutdown", () => {
      isQuitting = true;
      app.quit();
    });

    app.on("activate", () => {
      showControlWindow();
    });
  });
}

app.on("before-quit", (event) => {
  if (!isQuitting) {
    event.preventDefault();
    hideToTray();
  }
});

app.on("window-all-closed", () => {
  // Keep running in the menu bar / tray when windows are closed
});
