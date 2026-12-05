import fs from "node:fs";
import path from "node:path";
import { app, safeStorage } from "electron";

export interface DesktopUserInfo {
  userId: string;
  email: string;
  name: string;
  orgId: string;
  orgName: string;
}

export interface StoredDesktopSession {
  accessToken: string;
  refreshToken: string;
  expiresAtMs: number;
  user: DesktopUserInfo;
}

export class EncryptedTokenStore {
  private readonly filePath: string;

  constructor(userDataDir = app.getPath("userData")) {
    this.filePath = path.join(userDataDir, "auth-session.bin");
  }

  saveSession(session: StoredDesktopSession): void {
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const serialized = JSON.stringify(session);
    const payload = safeStorage.isEncryptionAvailable()
      ? safeStorage.encryptString(serialized)
      : Buffer.from(serialized, "utf8");
    fs.writeFileSync(this.filePath, payload, { mode: 0o600 });
  }

  loadSession(): StoredDesktopSession | null {
    if (!fs.existsSync(this.filePath)) {
      return null;
    }
    try {
      const raw = fs.readFileSync(this.filePath);
      const decoded = safeStorage.isEncryptionAvailable()
        ? safeStorage.decryptString(raw)
        : raw.toString("utf8");
      const parsed = JSON.parse(decoded) as Partial<StoredDesktopSession>;
      if (
        typeof parsed.accessToken !== "string" ||
        typeof parsed.refreshToken !== "string" ||
        typeof parsed.expiresAtMs !== "number" ||
        !parsed.user ||
        typeof parsed.user.userId !== "string" ||
        typeof parsed.user.orgId !== "string"
      ) {
        return null;
      }
      return parsed as StoredDesktopSession;
    } catch {
      return null;
    }
  }

  loadDevToken(): string {
    if (app.isPackaged) {
      return "";
    }
    if (process.env.LAWDIE_AUTH_TOKEN) {
      return process.env.LAWDIE_AUTH_TOKEN.trim();
    }
    if (process.env.LAWDIE_DEV_AUTH === "1") {
      return "dev:tenant_demo:user_demo";
    }
    return "";
  }

  clear(): void {
    if (fs.existsSync(this.filePath)) {
      fs.unlinkSync(this.filePath);
    }
  }
}
