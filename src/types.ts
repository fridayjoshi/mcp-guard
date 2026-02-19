/**
 * mcp-guard – TypeScript interfaces and types.
 */

export interface GuardOptions {
  /**
   * Reject tool calls that fail schema validation or contain injection patterns.
   * When false, violations are logged but the call proceeds (with sanitization).
   * @default false
   */
  strict?: boolean;

  /**
   * Maximum allowed byte length of JSON.stringify(arguments).
   * Calls exceeding this limit are rejected regardless of `strict`.
   * @default undefined (no limit)
   */
  maxInputBytes?: number;

  /**
   * Strip/block prompt-injection patterns from all string arguments.
   * In strict mode, any detected pattern throws instead of stripping.
   * @default false
   */
  sanitize?: boolean;

  /**
   * Write a tamper-evident, HMAC-chained audit log for every tool call.
   * @default false
   */
  audit?: boolean;

  /**
   * Path to the audit log file.
   * @default "mcp-guard-audit.log"
   */
  auditLogPath?: string;

  /**
   * HMAC secret for the audit log.  A random 32-byte secret is generated
   * per session when this is omitted.
   */
  auditSecret?: string;
}

export interface ValidationResult {
  valid: boolean;
  errors?: ValidationError[];
}

export interface ValidationError {
  field: string;
  message: string;
  value?: unknown;
}

export interface SanitizeResult {
  value: unknown;
  patterns: string[];   // list of detected pattern names
}

export type AuditOutcome = "pass" | "blocked_bytes" | "blocked_validation" | "blocked_injection" | "error";

export interface AuditEntry {
  timestamp: string;        // ISO-8601
  tool: string;
  input_hash: string;       // SHA-256 of the original arguments JSON
  outcome: AuditOutcome;
  hmac: string;             // HMAC-SHA256 of (entry fields + prev_hmac)
  prev_hmac: string;        // chain integrity
}
