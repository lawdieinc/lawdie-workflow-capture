import { app, autoUpdater as electronAutoUpdater } from "electron";
import { autoUpdater } from "electron-updater";

const CHECK_INTERVAL_MS = 6 * 60 * 60 * 1000;

export function initAutoUpdater(onBeforeQuitForUpdate?: () => void): void {
  if (!app.isPackaged) {
    return;
  }

  autoUpdater.autoDownload = true;
  autoUpdater.autoInstallOnAppQuit = true;

  electronAutoUpdater.on("before-quit-for-update", () => {
    onBeforeQuitForUpdate?.();
  });

  autoUpdater.on("error", (err) => {
    console.warn("[updater] check failed:", err instanceof Error ? err.message : String(err));
  });

  const check = () => {
    void autoUpdater.checkForUpdatesAndNotify().catch(() => undefined);
  };

  setTimeout(check, 5_000);
  setInterval(check, CHECK_INTERVAL_MS).unref();
}
