import { GetParametersByPathCommand, SSMClient } from "@aws-sdk/client-ssm";

export type StorageMode = "aws" | "memory";
export type AuthMode = "clerk" | "dev";
export type DetectorMode = "vertex" | "mock";

export interface BackendConfig {
  port: number;
  nodeEnv: string;
  awsRegion: string;
  storageMode: StorageMode;
  authMode: AuthMode;
  detectorMode: DetectorMode;
  recordingsBucket: string;
  recordingsTable: string;
  jobsQueueUrl: string;
  appRoleArn: string;
  workerRoleArn: string;
  vertexProjectId: string;
  vertexLocation: string;
  vertexModel: string;
  googleCredentialsJson: string;
  clerkSecretKey: string;
  clerkPublishableKey: string;
  desktopTokenSigningSecret: string;
  publicBaseUrl: string;
  ssmPrefix: string;
  corsOrigins: string[];
}

export function loadConfigFromEnv(env: NodeJS.ProcessEnv = process.env): BackendConfig {
  const nodeEnv = env.NODE_ENV ?? "development";
  const storageMode = (env.STORAGE_MODE as StorageMode | undefined) ?? "memory";
  const authMode = (env.AUTH_MODE as AuthMode | undefined) ?? "dev";
  const detectorMode = (env.DETECTOR_MODE as DetectorMode | undefined) ?? "mock";

  if (nodeEnv === "production" && authMode === "dev") {
    throw new Error("AUTH_MODE=dev is forbidden when NODE_ENV=production");
  }

  return {
    port: Number(env.PORT ?? 4310),
    nodeEnv,
    awsRegion: env.AWS_REGION ?? "us-east-2",
    storageMode,
    authMode,
    detectorMode,
    recordingsBucket: env.RECORDINGS_BUCKET ?? "lawdie-workflow-recordings",
    recordingsTable: env.RECORDINGS_TABLE ?? "lawdie-workflow-recordings",
    jobsQueueUrl: env.JOBS_QUEUE_URL ?? "",
    appRoleArn: env.APP_ROLE_ARN ?? "",
    workerRoleArn: env.WORKER_ROLE_ARN ?? "",
    vertexProjectId: env.VERTEX_PROJECT_ID ?? "",
    vertexLocation: env.VERTEX_LOCATION ?? "us-central1",
    vertexModel: env.VERTEX_MODEL ?? "gemini-2.5-flash",
    googleCredentialsJson: env.GOOGLE_CREDENTIALS_JSON ?? "",
    clerkSecretKey: env.CLERK_SECRET_KEY ?? "",
    clerkPublishableKey: env.CLERK_PUBLISHABLE_KEY ?? "",
    desktopTokenSigningSecret: env.DESKTOP_TOKEN_SIGNING_SECRET ?? "",
    publicBaseUrl: env.PUBLIC_BASE_URL ?? "https://workflow.lawdie.ai",
    ssmPrefix: env.SSM_PREFIX ?? "/workflow-recorder/prod/backend",
    corsOrigins: (env.CORS_ORIGINS ?? "http://localhost:5173,app://-").split(",").map((s) => s.trim()),
  };
}

export async function hydrateConfigFromSsm(base: BackendConfig): Promise<BackendConfig> {
  if (process.env.LOAD_SSM !== "1") {
    return base;
  }

  const ssm = new SSMClient({ region: base.awsRegion });
  const map = new Map<string, string>();
  let nextToken: string | undefined;

  do {
    const resp = await ssm.send(
      new GetParametersByPathCommand({
        Path: base.ssmPrefix,
        Recursive: false,
        WithDecryption: true,
        NextToken: nextToken,
      })
    );

    for (const param of resp.Parameters ?? []) {
      if (param.Name && param.Value) {
        const key = param.Name.slice(base.ssmPrefix.length + 1);
        map.set(key, param.Value);
      }
    }
    nextToken = resp.NextToken;
  } while (nextToken);

  return {
    ...base,
    awsRegion: map.get("AWS_REGION") ?? base.awsRegion,
    recordingsBucket: map.get("RECORDINGS_BUCKET") ?? base.recordingsBucket,
    recordingsTable: map.get("RECORDINGS_TABLE") ?? base.recordingsTable,
    jobsQueueUrl: map.get("JOBS_QUEUE_URL") ?? base.jobsQueueUrl,
    appRoleArn: map.get("APP_ROLE_ARN") ?? base.appRoleArn,
    workerRoleArn: map.get("WORKER_ROLE_ARN") ?? base.workerRoleArn,
    vertexProjectId: map.get("VERTEX_PROJECT_ID") ?? base.vertexProjectId,
    vertexLocation: map.get("VERTEX_LOCATION") ?? base.vertexLocation,
    vertexModel: map.get("VERTEX_MODEL") ?? base.vertexModel,
    googleCredentialsJson: map.get("GOOGLE_CREDENTIALS_JSON") ?? base.googleCredentialsJson,
    clerkSecretKey: map.get("CLERK_SECRET_KEY") ?? base.clerkSecretKey,
    clerkPublishableKey: map.get("CLERK_PUBLISHABLE_KEY") ?? base.clerkPublishableKey,
    desktopTokenSigningSecret:
      map.get("DESKTOP_TOKEN_SIGNING_SECRET") ?? base.desktopTokenSigningSecret,
    publicBaseUrl: map.get("PUBLIC_BASE_URL") ?? base.publicBaseUrl,
  };
}
