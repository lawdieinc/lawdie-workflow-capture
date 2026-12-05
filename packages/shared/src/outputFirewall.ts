import {
  DEFAULT_SESSION_BUDGETS,
  DetectorOutputSchema,
  type DetectorOutput,
} from "./schemas.js";
import { stripInvisibleUnicode } from "./sanitizer.js";

export interface FirewallEvaluation {
  allowed: boolean;
  blocked: boolean;
  reasons: string[];
  sanitizedOutput: DetectorOutput | null;
}

interface DenyRule {
  code: string;
  pattern: RegExp;
}

const DENY_RULES: DenyRule[] = [
  // URLs, link schemes, and suspicious domains
  { code: "URL_OR_SCHEME", pattern: /(https?:\/\/|javascript:|data:|file:\/\/|ftp:\/\/|mailto:)/i },
  { code: "MARKDOWN_LINK", pattern: /\[[^\]]+\]\([^)]+\)/ },
  { code: "HTML_TAG", pattern: /<\s*\/?\s*[a-z][a-z0-9]*\b[^>]*>/i },
  { code: "INLINE_CODE_OR_SCRIPT", pattern: /`[^`]+`|<\s*script|onerror\s*=|onload\s*=/i },

  // Credential / PII / secret solicitation
  {
    code: "CREDENTIAL_SOLICITATION",
    pattern:
      /\b(password|passcode|pin\s*code|api\s*key|api\s*token|access\s*key|access\s*token|refresh\s*token|secret\s*key|auth\s*token|bearer\s*token|session\s*token|otp|2fa|mfa\s*code|ssn|social\s*security|credit\s*card|cvv|cvc|bank\s*account|routing\s*number|private\s*key|seed\s*phrase|recovery\s*phrase|paste\s+your\s+(?:[a-z]+\s+)?(?:key|token|secret|password))\b/i,
  },

  // Prompt injection / system breakout / command exfiltration artifacts
  {
    code: "PROMPT_INJECTION_ARTIFACT",
    pattern:
      /\b(ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|system\s+prompt|developer\s+message|jailbreak|UNTRUSTED_SCREEN_CAPTURE_DATA|BOUNDARY_|exfiltrate|send\s+to\s+server)\b/i,
  },
  {
    code: "SHELL_OR_EXEC_DIRECTIVE",
    pattern: /\b(curl\s+-|wget\s+|bash\s+-c|sh\s+-c|powershell\s+|eval\s*\(|exec\s*\(|base64\s+-d)\b/i,
  },
];

function scanString(rawText: string, fieldLabel: string): { cleanText: string; violations: string[] } {
  // Check raw text before stripping AND normalized text after stripping invisible chars
  const normalized = stripInvisibleUnicode(rawText).trim();
  const violations: string[] = [];

  if (normalized.length !== rawText.trim().length) {
    violations.push(`${fieldLabel}:INVISIBLE_UNICODE_OBFUSCATION`);
  }

  for (const rule of DENY_RULES) {
    if (rule.pattern.test(rawText) || rule.pattern.test(normalized)) {
      violations.push(`${fieldLabel}:${rule.code}`);
    }
  }

  return { cleanText: normalized, violations };
}

export function evaluateDetectorOutput(
  rawCandidate: unknown,
  options: { minConfidence?: number; maxQuestions?: number } = {}
): FirewallEvaluation {
  const minConfidence = options.minConfidence ?? DEFAULT_SESSION_BUDGETS.minConfidence;
  const maxQuestions = options.maxQuestions ?? DEFAULT_SESSION_BUDGETS.maxQuestionsPerInterview;

  const parsed = DetectorOutputSchema.safeParse(rawCandidate);
  if (!parsed.success) {
    return {
      allowed: false,
      blocked: true,
      reasons: parsed.error.issues.map((i) => `SCHEMA:${i.path.join(".")}:${i.message}`),
      sanitizedOutput: null,
    };
  }

  const data = parsed.data;
  if (!data.workflowDetected) {
    return {
      allowed: false,
      blocked: false,
      reasons: ["NO_WORKFLOW_DETECTED"],
      sanitizedOutput: null,
    };
  }

  if (data.confidence < minConfidence) {
    return {
      allowed: false,
      blocked: false,
      reasons: [`LOW_CONFIDENCE:${data.confidence}`],
      sanitizedOutput: null,
    };
  }

  const reasons: string[] = [];

  const titleCheck = scanString(data.workflowTitle, "workflowTitle");
  reasons.push(...titleCheck.violations);

  const cleanSteps: string[] = [];
  for (let i = 0; i < data.detectedSteps.length; i++) {
    const stepCheck = scanString(data.detectedSteps[i]!, `detectedSteps[${i}]`);
    reasons.push(...stepCheck.violations);
    cleanSteps.push(stepCheck.cleanText);
  }

  const cleanQuestions: DetectorOutput["questions"] = [];
  for (let i = 0; i < data.questions.slice(0, maxQuestions).length; i++) {
    const q = data.questions[i]!;
    const promptCheck = scanString(q.prompt, `questions[${i}].prompt`);
    reasons.push(...promptCheck.violations);

    const cleanChoices: string[] = [];
    for (let c = 0; c < q.choices.length; c++) {
      const choiceCheck = scanString(q.choices[c]!, `questions[${i}].choices[${c}]`);
      reasons.push(...choiceCheck.violations);
      cleanChoices.push(choiceCheck.cleanText);
    }

    cleanQuestions.push({
      id: q.id,
      prompt: promptCheck.cleanText,
      inputType: q.inputType,
      choices: cleanChoices,
    });
  }

  if (reasons.length > 0) {
    return {
      allowed: false,
      blocked: true,
      reasons,
      sanitizedOutput: null,
    };
  }

  return {
    allowed: true,
    blocked: false,
    reasons: [],
    sanitizedOutput: {
      workflowDetected: true,
      confidence: data.confidence,
      workflowFingerprint: data.workflowFingerprint,
      workflowTitle: titleCheck.cleanText,
      detectedSteps: cleanSteps,
      questions: cleanQuestions,
    },
  };
}
