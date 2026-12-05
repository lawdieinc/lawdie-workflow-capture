import fs from "node:fs";
import path from "node:path";
import { app, safeStorage } from "electron";

export class EncryptedTokenStore {
  private readonly filePath: string;

  constructor(userDataDir = app.getPath("userData")) {
    this.filePath = path.join(userDataDir, "auth.bin");
  }

  save(token: string): void {
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const payload = safeStorage.isEncryptionAvailable()
      ? safeStorage.encryptString(token)
      : Buffer.from(token, "utf8");
    fs.writeFileSync(this.filePath, payload, { mode: 0o600 });
  }

  load(): string {
    if (fs.existsSync(this.filePath)) {
      try {
        const raw = fs.readFileSync(this.filePath);
        if (safeStorage.isEncryptionAvailable()) {
          return safeStorage.decryptString(raw).trim();
        }
        return raw.toString("utf8").trim();
      } catch {
        // Fall through on unreadable/corrupt token blob
      }
    }

    if (process.env.LAWDIE_AUTH_TOKEN) {
      return process.env.LAWDIE_AUTH_TOKEN.trim();
    }

    // Never ship a dev bearer token as active auth in packaged production builds
    if (!app.isPackaged) {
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
