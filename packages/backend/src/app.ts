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
import { createApp } from "./routes/api.js";

export interface BackendRuntime {
  config: BackendConfig;
  storage: StorageRepository;
  detector: WorkflowDetector;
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

  return { config, storage, detector };
}

export async function startServer(): Promise<void> {
  const { config, storage, detector } = await createBackendRuntime();
  const app = createApp({ config, storage, detector });
  app.listen(config.port, () => {
    console.log(
      `[workflow-recorder-backend] listening on :${config.port} (storage=${config.storageMode}, auth=${config.authMode}, detector=${config.detectorMode}, region=${config.awsRegion})`
    );
  });
}
