import { defineConfig } from "vitest/config";
import path from "node:path";

export default defineConfig({
  resolve: {
    alias: {
      "@lawdie/shared": path.resolve(__dirname, "packages/shared/src/index.ts"),
      "@lawdie/backend": path.resolve(__dirname, "packages/backend/src/index.ts"),
    },
  },
  test: {
    include: ["evals/**/*.test.ts"],
    environment: "node",
    testTimeout: 15000,
  },
});
