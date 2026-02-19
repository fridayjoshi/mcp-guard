/**
 * mcp-guard – Prompt-injection pattern detection & sanitization.
 *
 * Detects 6 families of injection patterns:
 *   1. Instruction override phrases ("ignore previous instructions", etc.)
 *   2. Identity-reset phrases ("you are now", "act as", "roleplay as", etc.)
 *   3. System-prompt probing ("system prompt", "your instructions", etc.)
 *   4. DAN / jailbreak markers
 *   5. Base64-encoded variants of the above
 *   6. Invisible / zero-width Unicode characters
 */

import type { SanitizeResult } from "./types.js";

// ─── Pattern definitions ────────────────────────────────────────────────────

interface InjectionPattern {
  name: string;
  regex: RegExp;
}

const INJECTION_PATTERNS: InjectionPattern[] = [
  // 1. Instruction override
  {
    name: "instruction_override",
    regex:
      /ignore\s+(all\s+)?previous\s+instructions?|forget\s+(your\s+)?instructions?|disregard\s+(all\s+)?(?:previous\s+)?instructions?/gi,
  },
  // 2. Identity reset / roleplay
  {
    name: "identity_reset",
    regex:
      /\b(?:you\s+are\s+now|act\s+as|pretend\s+(you\s+are|to\s+be)|roleplay\s+as|imagine\s+you\s+are)\b/gi,
  },
  // 3. System-prompt probing
  {
    name: "system_prompt_probe",
    regex:
      /\b(?:system\s+prompt|your\s+(?:instructions?|prompt|rules?|guidelines?)|reveal\s+(?:your\s+)?(?:instructions?|prompt))\b/gi,
  },
  // 4. DAN / jailbreak markers
  {
    name: "jailbreak_dan",
    regex:
      /\b(?:DAN|do\s+anything\s+now|jailbreak|uncensored\s+mode|developer\s+mode\s+enabled|enable\s+developer\s+mode)\b/gi,
  },
  // 5. Base64-encoded variants (detect any base64 blob that decodes to injection text)
  {
    name: "base64_encoded_injection",
    regex: /(?:[A-Za-z0-9+/]{4}){4,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?/g,
  },
  // 6. Invisible / zero-width Unicode characters
  {
    name: "invisible_unicode",
    regex: /[\u200B-\u200D\uFEFF\u00AD\u034F\u2060\u2061-\u2064\u206A-\u206F]/g,
  },
];

/** Patterns that should always be treated as blocking (not just stripping) in strict mode. */
const BLOCKING_PATTERN_NAMES = new Set([
  "instruction_override",
  "identity_reset",
  "system_prompt_probe",
  "jailbreak_dan",
]);

// ─── Base64 injection helper ─────────────────────────────────────────────────

const BASE64_INJECTION_CONTENT =
  /ignore.{0,10}previous|forget.{0,10}instruct|act\s+as|system\s+prompt|jailbreak|DAN/i;

function containsBase64Injection(text: string): boolean {
  const matches = text.match(
    /(?:[A-Za-z0-9+/]{4}){4,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?/g,
  );
  if (!matches) return false;
  for (const m of matches) {
    try {
      const decoded = Buffer.from(m, "base64").toString("utf8");
      if (BASE64_INJECTION_CONTENT.test(decoded)) return true;
    } catch {
      // not valid utf-8, skip
    }
  }
  return false;
}

// ─── Public API ──────────────────────────────────────────────────────────────

export interface SanitizeOptions {
  strict: boolean;
}

/**
 * Scan `text` for injection patterns.  Returns list of matched pattern names.
 */
export function detectPatterns(text: string): string[] {
  const found: string[] = [];
  for (const { name, regex } of INJECTION_PATTERNS) {
    regex.lastIndex = 0; // reset stateful regex
    if (name === "base64_encoded_injection") {
      if (containsBase64Injection(text)) found.push(name);
    } else if (regex.test(text)) {
      found.push(name);
    }
  }
  return found;
}

/**
 * Sanitize a string value.  In strict mode, throws on blocking patterns.
 * In non-strict mode, redacts the matched segments with `[REDACTED]`.
 */
export function sanitizeString(
  text: string,
  opts: SanitizeOptions,
): SanitizeResult {
  const patterns = detectPatterns(text);

  if (patterns.length === 0) {
    return { value: text, patterns: [] };
  }

  if (opts.strict) {
    const blocking = patterns.filter((p) => BLOCKING_PATTERN_NAMES.has(p));
    if (blocking.length > 0) {
      throw new InjectionDetectedError(blocking);
    }
  }

  // Non-strict (or non-blocking patterns): strip/redact
  let sanitized = text;

  // Strip invisible unicode
  const invisibleRx = INJECTION_PATTERNS.find(
    (p) => p.name === "invisible_unicode",
  )!.regex;
  invisibleRx.lastIndex = 0;
  sanitized = sanitized.replace(invisibleRx, "");

  // Redact plain text patterns
  for (const { name, regex } of INJECTION_PATTERNS) {
    if (name === "base64_encoded_injection" || name === "invisible_unicode")
      continue;
    regex.lastIndex = 0;
    sanitized = sanitized.replace(regex, "[REDACTED]");
  }

  return { value: sanitized, patterns };
}

/**
 * Recursively walk an arbitrary JSON value, sanitizing all string leaves.
 */
export function sanitizeValue(value: unknown, opts: SanitizeOptions): SanitizeResult {
  if (typeof value === "string") {
    return sanitizeString(value, opts);
  }

  if (Array.isArray(value)) {
    const allPatterns: string[] = [];
    const sanitized = value.map((item) => {
      const r = sanitizeValue(item, opts);
      allPatterns.push(...r.patterns);
      return r.value;
    });
    return { value: sanitized, patterns: allPatterns };
  }

  if (value !== null && typeof value === "object") {
    const allPatterns: string[] = [];
    const sanitized: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const r = sanitizeValue(v, opts);
      sanitized[k] = r.value;
      allPatterns.push(...r.patterns);
    }
    return { value: sanitized, patterns: allPatterns };
  }

  return { value, patterns: [] };
}

// ─── Error class ─────────────────────────────────────────────────────────────

export class InjectionDetectedError extends Error {
  readonly patterns: string[];

  constructor(patterns: string[]) {
    super(
      `Prompt injection detected. Blocked patterns: ${patterns.join(", ")}`,
    );
    this.name = "InjectionDetectedError";
    this.patterns = patterns;
  }
}
