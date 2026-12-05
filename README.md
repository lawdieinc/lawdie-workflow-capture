# Lawdie Workflow Recorder

Multi-tenant full-screen workflow recording desktop app with mid-session popup interviews, prompt-injection-hardened processing pipeline, and isolated AWS `us-east-2` ABAC storage.

## Architecture

- **Desktop (`packages/desktop`)**: Electron + React + Vite app with a compact recording control bar, macOS/desktop full-screen capture (`desktopCapturer` + `MediaRecorder`), pixel-diff keyframe deduplication, and an always-on-top notification popup (`PopupApp`) driven by a deterministic Finite State Machine (`interviewFsm.ts`).
- **Shared (`packages/shared`)**:
  - `schemas.ts`: Strict Zod contracts, `SAFE_ID_REGEX`, and S3 prefix key builders.
  - `interviewFsm.ts`: Deterministic popup FSM enforcing single-flight popup lock, fingerprint deduplication, cooldowns, max interviews per session, auto-expiry, and race-free Stop.
  - `sanitizer.ts`: Stage 1 magic-byte validation, BiDi/zero-width Unicode stripping, PII/secret redaction, and sensitive-window blocklists.
  - `outputFirewall.ts`: Stage 3 deterministic prompt-injection, URL/XSS, shell-command, and credential-solicitation firewall.
- **Backend (`packages/backend`)**:
  - Clerk JWT (`AUTH_MODE=clerk`) or local dev bearer (`AUTH_MODE=dev`) middleware extracting verified `(tenantId, userId)`.
  - STS AssumeRole ABAC client (`aws/abac.ts`) tagging every AWS session with `tenantId` & `userId`.
  - 3-stage pipeline:
    1. `stage1Sanitizer.ts`: `sharp` re-encoding (strips EXIF/polyglots), magic-byte validation, window metadata PII redaction.
    2. `stage2Detector.ts`: Zero-tool Vertex AI Gemini detector (`gemini-2.5-flash`) with randomized boundary nonces and strict JSON `responseSchema` (plus `MockWorkflowDetector` for local dev).
    3. `stage3Pipeline.ts`: Runs `outputFirewall` and logs `SECURITY_PROMPT_INJECTION_BLOCKED` audit events on any violation.
- **AWS Infrastructure (`infra/provision-us-east-2.sh`)**:
  - Isolated S3 bucket `lawdie-workflow-recordings` (`us-east-2`) with `raw/` (14-day expiry) and `processed/` prefixes, Block Public Access, versioning, `AES256` + `BucketKeyEnabled`, `DenyInsecureTransport`, and access logs to `lawdie-s3-access-logs-<account-id>-us-east-2`.
  - DynamoDB table `lawdie-workflow-recordings` (`PK`/`SK`, `PAY_PER_REQUEST`, KMS SSE, PITR, TTL).
  - SQS `lawdie-workflow-recordings-jobs` + DLQ + CloudWatch alarms.
  - ABAC IAM roles `lawdie-workflow-recordings-app` and `lawdie-workflow-recordings-worker`.
  - AWS Resource Group `lawdie-workflow-recorder` and SSM config under `/workflow-recorder/prod/backend/*`.

## Local Development

```bash
npm run typecheck
npm test
npm run build

# Terminal 1: Start local backend (in-memory storage + mock detector + dev auth)
npm run dev:backend

# Terminal 2: Launch Electron desktop app
npm run start --workspace=@lawdie/desktop
```

## AWS Production Environment (`us-east-2`)

```bash
export NODE_ENV=production
export AWS_REGION=us-east-2
export STORAGE_MODE=aws
export AUTH_MODE=clerk
export DETECTOR_MODE=vertex
export LOAD_SSM=1
export CLERK_SECRET_KEY=...        # set from secret manager
export VERTEX_PROJECT_ID=...       # GCP project with Vertex AI enabled
```
