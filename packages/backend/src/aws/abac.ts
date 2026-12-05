import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { S3Client } from "@aws-sdk/client-s3";
import { SQSClient } from "@aws-sdk/client-sqs";
import { AssumeRoleCommand, STSClient } from "@aws-sdk/client-sts";
import { DynamoDBDocumentClient } from "@aws-sdk/lib-dynamodb";
import { assertSafeId } from "@lawdie/shared";

interface CachedCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken: string;
  expiresAtMs: number;
}

export interface ScopedAwsClients {
  s3: S3Client;
  ddb: DynamoDBDocumentClient;
  sqs: SQSClient;
}

const EXPIRY_MARGIN_MS = 60_000;

export class StsAbacClientFactory {
  private readonly sts: STSClient;
  private readonly cache = new Map<string, CachedCredentials>();

  constructor(private readonly region: string) {
    this.sts = new STSClient({ region });
  }

  async getCredentials(
    roleArn: string,
    tenantId: string,
    userId: string
  ): Promise<CachedCredentials> {
    const safeTenant = assertSafeId(tenantId, "tenantId");
    const safeUser = assertSafeId(userId, "userId");
    const cacheKey = `${roleArn}::${safeTenant}::${safeUser}`;

    const cached = this.cache.get(cacheKey);
    if (cached && cached.expiresAtMs - EXPIRY_MARGIN_MS > Date.now()) {
      return cached;
    }

    const resp = await this.sts.send(
      new AssumeRoleCommand({
        RoleArn: roleArn,
        RoleSessionName: `wf-${safeTenant.slice(0, 20)}-${safeUser.slice(0, 20)}`.replace(
          /[^a-zA-Z0-9+=,.@_-]/g,
          "_"
        ),
        DurationSeconds: 900,
        Tags: [
          { Key: "tenantId", Value: safeTenant },
          { Key: "userId", Value: safeUser },
        ],
      })
    );

    const creds = resp.Credentials;
    if (!creds?.AccessKeyId || !creds.SecretAccessKey || !creds.SessionToken || !creds.Expiration) {
      throw new Error("STS AssumeRole returned incomplete credentials");
    }

    const entry: CachedCredentials = {
      accessKeyId: creds.AccessKeyId,
      secretAccessKey: creds.SecretAccessKey,
      sessionToken: creds.SessionToken,
      expiresAtMs: creds.Expiration.getTime(),
    };
    this.cache.set(cacheKey, entry);
    return entry;
  }

  async getScopedClients(
    roleArn: string,
    tenantId: string,
    userId: string
  ): Promise<ScopedAwsClients> {
    const creds = await this.getCredentials(roleArn, tenantId, userId);
    const awsCreds = {
      accessKeyId: creds.accessKeyId,
      secretAccessKey: creds.secretAccessKey,
      sessionToken: creds.sessionToken,
    };

    const s3 = new S3Client({ region: this.region, credentials: awsCreds });
    const ddbRaw = new DynamoDBClient({ region: this.region, credentials: awsCreds });
    const ddb = DynamoDBDocumentClient.from(ddbRaw, {
      marshallOptions: { removeUndefinedValues: true },
    });
    const sqs = new SQSClient({ region: this.region, credentials: awsCreds });

    return { s3, ddb, sqs };
  }
}
