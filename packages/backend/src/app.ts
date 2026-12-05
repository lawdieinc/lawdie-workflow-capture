import {
  DynamoDesktopAuthStore,
  InMemoryDesktopAuthStore,
  type DesktopAuthStore,
} from "./auth/desktopAuthStore.js";
import { LiveClerkDirectoryVerifier, StaticClerkDirectoryVerifier } from "./auth/clerkVerifier.js";
import { StsAbacClientFactory } from "./aws/abac.js";
import {
  AwsStorageRepository,
  InMemoryStorageRepository,
  type StorageRepository,
} from "./aws/storage.js";
import { hydrateConfigFromSsm, loadConfigFromEnv, type BackendConfig } from "./config.js";
import {
  MockWorkflowDetector,
  VertexGeminiDetector,
  type WorkflowDetector,
} from "./pipeline/stage2Detector.js";
import { processFrameJob } from "./pipeline/stage3Pipeline.js";
import { createApp } from "./routes/api.js";

export interface BackendRuntime {
  config: BackendConfig;
  storage: StorageRepository;
  detector: WorkflowDetector;
  desktopAuthStore: DesktopAuthStore;
}

export async function createBackendRuntime(): Promise<BackendRuntime> {
  const baseConfig = loadConfigFromEnv();
  const config = await hydrateConfigFromSsm(baseConfig);

  const storage: StorageRepository =
    config.storageMode === "aws"
      ? new AwsStorageRepository(config, new StsAbacClientFactory(config.awsRegion))
      : new InMemoryStorageRepository();

  const detector: WorkflowDetector =
    config.detectorMode === "vertex"
      ? new VertexGeminiDetector(config)
      : new MockWorkflowDetector();

  const desktopAuthStore: DesktopAuthStore =
    config.storageMode === "aws"
      ? new DynamoDesktopAuthStore(config.recordingsTable, config.awsRegion)
      : new InMemoryDesktopAuthStore();

  return { config, storage, detector, desktopAuthStore };
}

export async function startServer(): Promise<void> {
  const { config, storage, detector, desktopAuthStore } = await createBackendRuntime();
  const clerkVerifier =
    config.authMode === "clerk"
      ? new LiveClerkDirectoryVerifier(config.clerkSecretKey)
      : new StaticClerkDirectoryVerifier();
  const app = createApp({
    config,
    storage,
    detector,
    processInlineFrame: processFrameJob,
    desktopAuthStore,
    clerkVerifier,
  });
  app.listen(config.port, () => {
    console.log(
      `[workflow-recorder-backend] listening on :${config.port} (storage=${config.storageMode}, auth=${config.authMode}, detector=${config.detectorMode}, region=${config.awsRegion})`
    );
  });
}
