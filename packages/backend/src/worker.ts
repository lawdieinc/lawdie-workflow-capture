import { DeleteMessageCommand, ReceiveMessageCommand, SQSClient } from "@aws-sdk/client-sqs";
import { createBackendRuntime } from "./app.js";
import type { FrameJobPayload } from "./aws/storage.js";
import { processFrameJob } from "./pipeline/stage3Pipeline.js";

async function runWorker(): Promise<void> {
  const { config, storage, detector } = await createBackendRuntime();
  if (!config.jobsQueueUrl) {
    throw new Error("JOBS_QUEUE_URL is required to run the SQS worker");
  }

  const sqs = new SQSClient({ region: config.awsRegion });
  console.log(`[workflow-recorder-worker] polling ${config.jobsQueueUrl}`);

  while (true) {
    const resp = await sqs.send(
      new ReceiveMessageCommand({
        QueueUrl: config.jobsQueueUrl,
        MaxNumberOfMessages: 5,
        WaitTimeSeconds: 20,
      })
    );

    for (const msg of resp.Messages ?? []) {
      if (!msg.Body || !msg.ReceiptHandle) continue;
      try {
        const job = JSON.parse(msg.Body) as FrameJobPayload;
        await processFrameJob(storage, detector, job);
        await sqs.send(
          new DeleteMessageCommand({
            QueueUrl: config.jobsQueueUrl,
            ReceiptHandle: msg.ReceiptHandle,
          })
        );
      } catch (err) {
        console.error("[workflow-recorder-worker] failed job:", err);
      }
    }
  }
}

runWorker().catch((err) => {
  console.error("[workflow-recorder-worker] fatal error:", err);
  process.exit(1);
});
