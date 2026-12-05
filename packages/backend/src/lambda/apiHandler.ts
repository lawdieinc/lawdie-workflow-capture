import serverless from "serverless-http";
import { LiveClerkDirectoryVerifier } from "../auth/clerkVerifier.js";
import { DynamoDesktopAuthStore } from "../auth/desktopAuthStore.js";
import { StsAbacClientFactory } from "../aws/abac.js";
import { AwsStorageRepository } from "../aws/storage.js";
import { hydrateConfigFromSsm, loadConfigFromEnv } from "../config.js";
import { createApp } from "../routes/api.js";

type LambdaHttpHandler = (event: unknown, context: unknown) => Promise<unknown>;

let handlerPromise: Promise<LambdaHttpHandler> | null = null;

async function buildApiHandler(): Promise<LambdaHttpHandler> {
  const baseConfig = loadConfigFromEnv();
  const config = await hydrateConfigFromSsm(baseConfig);
  const storage = new AwsStorageRepository(
    config,
    new StsAbacClientFactory(config.awsRegion),
    "app"
  );
  const desktopAuthStore = new DynamoDesktopAuthStore(config.recordingsTable, config.awsRegion);
  const clerkVerifier = new LiveClerkDirectoryVerifier(config.clerkSecretKey);

  const app = createApp({
    config,
    storage,
    desktopAuthStore,
    clerkVerifier,
  });

  return serverless(app) as LambdaHttpHandler;
}

export const handler: LambdaHttpHandler = async (event, context) => {
  if (!handlerPromise) {
    handlerPromise = buildApiHandler().catch((err) => {
      handlerPromise = null;
      throw err;
    });
  }
  const fn = await handlerPromise;
  return fn(event, context);
};
