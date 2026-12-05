import type { WorkflowRecorderBridge } from "../preload/index.js";

declare global {
  interface Window {
    workflowRecorder: WorkflowRecorderBridge;
  }
}
