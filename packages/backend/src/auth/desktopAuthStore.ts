import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import {
  DeleteCommand,
  DynamoDBDocumentClient,
  GetCommand,
  PutCommand,
} from "@aws-sdk/lib-dynamodb";

export interface DesktopUserProfile {
  userId: string;
  email: string;
  name: string;
  orgId: string;
  orgName: string;
}

export interface AuthCodeRecord {
  codeHash: string;
  codeChallenge: string;
  redirectUri: string;
  state: string;
  user: DesktopUserProfile;
  expiresAtMs: number;
}

export interface DesktopSessionRecord {
  tokenHash: string;
  sessionId: string;
  user: DesktopUserProfile;
  createdAtMs: number;
  expiresAtMs: number;
}

export interface DesktopAuthStore {
  putAuthCode(record: AuthCodeRecord): Promise<void>;
  consumeAuthCode(codeHash: string, nowMs?: number): Promise<AuthCodeRecord | null>;
  putDesktopSession(record: DesktopSessionRecord): Promise<void>;
  getDesktopSession(tokenHash: string, nowMs?: number): Promise<DesktopSessionRecord | null>;
  rotateDesktopSession(oldTokenHash: string, next: DesktopSessionRecord): Promise<boolean>;
  deleteDesktopSession(tokenHash: string): Promise<void>;
}

const AUTH_CODE_PK = "AUTH_CODE";
const DESKTOP_SESSION_PK = "DESKTOP_SESSION";

export class InMemoryDesktopAuthStore implements DesktopAuthStore {
  private readonly codes = new Map<string, AuthCodeRecord>();
  private readonly sessions = new Map<string, DesktopSessionRecord>();

  async putAuthCode(record: AuthCodeRecord): Promise<void> {
    if (this.codes.has(record.codeHash)) {
      throw new Error("Duplicate authorization code");
    }
    this.codes.set(record.codeHash, { ...record, user: { ...record.user } });
  }

  async consumeAuthCode(codeHash: string, nowMs = Date.now()): Promise<AuthCodeRecord | null> {
    const existing = this.codes.get(codeHash);
    if (!existing) return null;
    this.codes.delete(codeHash);
    if (existing.expiresAtMs <= nowMs) return null;
    return existing;
  }

  async putDesktopSession(record: DesktopSessionRecord): Promise<void> {
    this.sessions.set(record.tokenHash, { ...record, user: { ...record.user } });
  }

  async getDesktopSession(
    tokenHash: string,
    nowMs = Date.now()
  ): Promise<DesktopSessionRecord | null> {
    const existing = this.sessions.get(tokenHash);
    if (!existing) return null;
    if (existing.expiresAtMs <= nowMs) {
      this.sessions.delete(tokenHash);
      return null;
    }
    return existing;
  }

  async rotateDesktopSession(oldTokenHash: string, next: DesktopSessionRecord): Promise<boolean> {
    if (!this.sessions.has(oldTokenHash)) {
      return false;
    }
    this.sessions.delete(oldTokenHash);
    this.sessions.set(next.tokenHash, { ...next, user: { ...next.user } });
    return true;
  }

  async deleteDesktopSession(tokenHash: string): Promise<void> {
    this.sessions.delete(tokenHash);
  }
}

export class DynamoDesktopAuthStore implements DesktopAuthStore {
  private readonly ddb: DynamoDBDocumentClient;

  constructor(
    private readonly tableName: string,
    region: string,
    ddbClient?: DynamoDBDocumentClient
  ) {
    this.ddb =
      ddbClient ??
      DynamoDBDocumentClient.from(new DynamoDBClient({ region }), {
        marshallOptions: { removeUndefinedValues: true },
      });
  }

  async putAuthCode(record: AuthCodeRecord): Promise<void> {
    await this.ddb.send(
      new PutCommand({
        TableName: this.tableName,
        Item: {
          PK: AUTH_CODE_PK,
          SK: record.codeHash,
          entityType: AUTH_CODE_PK,
          ...record,
          expiresAt: Math.ceil(record.expiresAtMs / 1000),
        },
        ConditionExpression: "attribute_not_exists(SK)",
      })
    );
  }

  async consumeAuthCode(codeHash: string, nowMs = Date.now()): Promise<AuthCodeRecord | null> {
    const resp = await this.ddb.send(
      new DeleteCommand({
        TableName: this.tableName,
        Key: { PK: AUTH_CODE_PK, SK: codeHash },
        ReturnValues: "ALL_OLD",
      })
    );
    const attrs = resp.Attributes as AuthCodeRecord | undefined;
    if (!attrs) return null;
    if (attrs.expiresAtMs <= nowMs) return null;
    return {
      codeHash: attrs.codeHash,
      codeChallenge: attrs.codeChallenge,
      redirectUri: attrs.redirectUri,
      state: attrs.state,
      user: attrs.user,
      expiresAtMs: attrs.expiresAtMs,
    };
  }

  async putDesktopSession(record: DesktopSessionRecord): Promise<void> {
    await this.ddb.send(
      new PutCommand({
        TableName: this.tableName,
        Item: {
          PK: DESKTOP_SESSION_PK,
          SK: record.tokenHash,
          entityType: DESKTOP_SESSION_PK,
          ...record,
          expiresAt: Math.ceil(record.expiresAtMs / 1000),
        },
      })
    );
  }

  async getDesktopSession(
    tokenHash: string,
    nowMs = Date.now()
  ): Promise<DesktopSessionRecord | null> {
    const resp = await this.ddb.send(
      new GetCommand({
        TableName: this.tableName,
        Key: { PK: DESKTOP_SESSION_PK, SK: tokenHash },
      })
    );
    const item = resp.Item as DesktopSessionRecord | undefined;
    if (!item) return null;
    if (item.expiresAtMs <= nowMs) {
      await this.deleteDesktopSession(tokenHash).catch(() => undefined);
      return null;
    }
    return {
      tokenHash: item.tokenHash,
      sessionId: item.sessionId,
      user: item.user,
      createdAtMs: item.createdAtMs,
      expiresAtMs: item.expiresAtMs,
    };
  }

  async rotateDesktopSession(oldTokenHash: string, next: DesktopSessionRecord): Promise<boolean> {
    try {
      await this.ddb.send(
        new DeleteCommand({
          TableName: this.tableName,
          Key: { PK: DESKTOP_SESSION_PK, SK: oldTokenHash },
          ConditionExpression: "attribute_exists(SK)",
        })
      );
    } catch (err) {
      if (err instanceof Error && err.name === "ConditionalCheckFailedException") {
        return false;
      }
      throw err;
    }
    await this.putDesktopSession(next);
    return true;
  }

  async deleteDesktopSession(tokenHash: string): Promise<void> {
    await this.ddb.send(
      new DeleteCommand({
        TableName: this.tableName,
        Key: { PK: DESKTOP_SESSION_PK, SK: tokenHash },
      })
    );
  }
}
