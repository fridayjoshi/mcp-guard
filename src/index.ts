/**
 * mcp-guard – Runtime contract enforcement for MCP servers.
 *
 * @example
 * ```typescript
 * import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
 * import { guard } from "mcp-guard";
 *
 * const myServer = new McpServer({ name: "my-server", version: "1.0.0" });
 * myServer.tool("echo", { message: z.string() }, async ({ message }) => ({
 *   content: [{ type: "text", text: message }],
 * }));
 *
 * const server = guard(myServer, {
 *   strict: true,
 *   maxInputBytes: 4096,
 *   sanitize: true,
 *   audit: true,
 * });
 * ```
 */

export { guard } from "./guard.js";
export { AuditLog } from "./audit.js";
export { validate, registerSchema, evictSchema, hasSchema } from "./validator.js";
export {
  detectPatterns,
  sanitizeString,
  sanitizeValue,
  InjectionDetectedError,
} from "./sanitizer.js";
export type {
  GuardOptions,
  ValidationResult,
  ValidationError,
  SanitizeResult,
  AuditEntry,
  AuditOutcome,
} from "./types.js";
