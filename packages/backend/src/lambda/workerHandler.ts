import { StsAbacClientFactory } from "../aws/abac.js";
import { AwsStorageRepository, type FrameJobPayload } from "../aws/storage.js";
import { hydrateConfigFromSsm, loadConfigFromEnv } from "../config.js";
import { VertexGeminiDetector } from "../pipeline/stage2Detector.js";
import { processFrameJob } from "../pipeline/stage3Pipeline.js";

interface WorkerRuntime {
  storage: AwsStorageRepository;
  detector: VertexGeminiDetector;
}

interface SqsEventRecord {
  messageId: string;
  body: string;
}

interface SqsEvent {
  Records?: SqsEventRecord[];
}

let runtimePromise: Promise<WorkerRuntime> | null = null;

async function getWorkerRuntime(): Promise<WorkerRuntime> {
  const baseConfig = loadConfigFromEnv();
  const config = await hydrateConfigFromSsm(baseConfig);
  const storage = new AwsStorageRepository(
    config,
    new StsAbacClientFactory(config.awsRegion),
    "worker"
  );
  const detector = new VertexGeminiDetector(config);
  return { storage, detector };
}

export async function handler(event: SqsEvent) {
  if (!runtimePromise) {
    runtimePromise = getWorkerRuntime().catch((err) => {
      runtimePromise = null;
      throw err;
    });
  }
  const { storage, detector } = await runtimePromise;

  const batchItemFailures: Array<{ itemIdentifier: string }> = [];

  for (const record of event.Records ?? []) {
    try {
      const payload = JSON.parse(record.body) as FrameJobPayload;
      await processFrameJob(storage, detector, payload);
    } catch (err) {
      console.error(`[workflow-recorder-worker] failed messageId=${record.messageId}:`, err);
      batchItemFailures.push({ itemIdentifier: record.messageId });
    }
  }

  return { batchItemFailures };
}
