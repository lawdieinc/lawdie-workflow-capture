import { startServer } from "./app.js";

startServer().catch((err) => {
  console.error("[workflow-recorder-backend] fatal startup error:", err);
  process.exit(1);
});
