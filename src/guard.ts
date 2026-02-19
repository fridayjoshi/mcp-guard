/**
 * mcp-guard – Core middleware that wraps an McpServer.
 *
 * Intercepts every tools/call request and applies, in order:
 *   1. Byte-limit check (maxInputBytes)
 *   2. JSON Schema validation (ajv, via schema from tools/list)
 *   3. Prompt-injection sanitization
 *   4. Audit logging (HMAC-chained)
 *
 * Usage:
 *   const server = guard(myMcpServer, { strict: true, maxInputBytes: 4096, sanitize: true, audit: true });
 */

import { McpError, ErrorCode } from "@modelcontextprotocol/sdk/types.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { registerSchema, validate } from "./validator.js";
import { sanitizeValue, InjectionDetectedError } from "./sanitizer.js";
import { AuditLog } from "./audit.js";
import type { GuardOptions, AuditOutcome } from "./types.js";

// ─── Internal type helpers ───────────────────────────────────────────────────

// The raw JSON-RPC request shape that lands in _requestHandlers
interface RawCallToolRequest {
  method: "tools/call";
  params?: {
    name?: string;
    arguments?: Record<string, unknown>;
    _meta?: Record<string, unknown>;
  };
}

interface RawListToolsResponse {
  tools: Array<{
    name: string;
    inputSchema?: object;
  }>;
}

type RawHandler = (req: unknown, extra: unknown) => Promise<unknown>;

// ─── Guard function ──────────────────────────────────────────────────────────

/**
 * Wrap `mcpServer` with runtime contract enforcement.
 * Mutates the server's internal request handler and returns the same instance.
 */
export function guard(mcpServer: McpServer, options: GuardOptions = {}): McpServer {
  const {
    strict = false,
    maxInputBytes,
    sanitize = false,
    audit = false,
    auditLogPath = "mcp-guard-audit.log",
    auditSecret,
  } = options;

  const auditLog = audit ? new AuditLog(auditLogPath, auditSecret) : null;

  // Access the low-level Protocol server
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const server = (mcpServer as any).server as { _requestHandlers: Map<string, RawHandler> };
  const handlers = server._requestHandlers;

  // tools/call may not be registered yet if no tools have been registered.
  // We defer interception until after guard() returns by using a proxy approach.
  patchHandlers(handlers, { strict, maxInputBytes, sanitize }, auditLog);

  return mcpServer;
}

// ─── Internals ───────────────────────────────────────────────────────────────

interface ResolvedOptions {
  strict: boolean;
  maxInputBytes?: number;
  sanitize: boolean;
}

function patchHandlers(
  handlers: Map<string, RawHandler>,
  opts: ResolvedOptions,
  auditLog: AuditLog | null,
): void {
  // We use a Proxy on the Map so we intercept future .set() calls too
  // (McpServer sets the tools/call handler lazily on first tool registration).
  const originalSet = handlers.set.bind(handlers);

  handlers.set = function (key: string, handler: RawHandler): Map<string, RawHandler> {
    if (key === "tools/call") {
      // Wrap the handler being registered
      const wrapped = buildInterceptor(handler, handlers, opts, auditLog);
      return originalSet(key, wrapped);
    }
    return originalSet(key, handler);
  };

  // If tools/call is already registered (tools were added before guard() call), wrap it now
  const existing = handlers.get("tools/call");
  if (existing) {
    const wrapped = buildInterceptor(existing, handlers, opts, auditLog);
    originalSet("tools/call", wrapped);
  }
}

/** Build the interceptor closure for a given original tools/call handler. */
function buildInterceptor(
  originalHandler: RawHandler,
  handlers: Map<string, RawHandler>,
  opts: ResolvedOptions,
  auditLog: AuditLog | null,
): RawHandler {
  // Schema cache: populated lazily from tools/list on first call per tool
  const schemaLoaded = new Set<string>();

  return async function interceptor(req: unknown, extra: unknown): Promise<unknown> {
    const request = req as RawCallToolRequest;
    const toolName = request?.params?.name ?? "<unknown>";
    const args = request?.params?.arguments ?? {};

    let outcome: AuditOutcome = "pass";

    try {
      // ── 1. Byte limit ──────────────────────────────────────────────────────
      if (opts.maxInputBytes !== undefined) {
        const byteLen = Buffer.byteLength(JSON.stringify(args), "utf8");
        if (byteLen > opts.maxInputBytes) {
          outcome = "blocked_bytes";
          throw new McpError(
            ErrorCode.InvalidRequest,
            `Input exceeds maxInputBytes limit (${byteLen} > ${opts.maxInputBytes})`,
          );
        }
      }

      // ── 2. Schema validation ───────────────────────────────────────────────
      if (!schemaLoaded.has(toolName)) {
        await loadSchemasFromList(toolName, handlers);
        schemaLoaded.add(toolName);
      }

      const validation = validate(toolName, args);
      if (!validation.valid) {
        if (opts.strict) {
          outcome = "blocked_validation";
          const errSummary = (validation.errors ?? [])
            .map((e) => `${e.field}: ${e.message}`)
            .join("; ");
          throw new McpError(
            ErrorCode.InvalidRequest,
            `Schema validation failed: ${errSummary}`,
          );
        }
        // Non-strict: log and continue
        console.warn(`[mcp-guard] Validation warnings for "${toolName}":`, validation.errors);
      }

      // ── 3. Sanitize ────────────────────────────────────────────────────────
      let sanitizedArgs = args;
      if (opts.sanitize) {
        const result = sanitizeValue(args, { strict: opts.strict });
        sanitizedArgs = result.value as Record<string, unknown>;
        if (result.patterns.length > 0 && opts.strict) {
          // InjectionDetectedError would have been thrown inside sanitizeValue already
          // in strict mode; this branch handles the case where we still want to block.
          outcome = "blocked_injection";
        }
      }

      // ── 4. Forward to original handler ─────────────────────────────────────
      const mutatedRequest: RawCallToolRequest = {
        ...request,
        params: {
          ...request.params,
          arguments: sanitizedArgs,
        },
      };

      const result = await originalHandler(mutatedRequest, extra);
      outcome = "pass";
      return result;

    } catch (err) {
      if (err instanceof McpError) {
        // Already typed — rethrow
        throw err;
      }
      if (err instanceof InjectionDetectedError) {
        outcome = "blocked_injection";
        throw new McpError(
          ErrorCode.InvalidRequest,
          err.message,
        );
      }
      outcome = "error";
      throw err;
    } finally {
      auditLog?.log(toolName, args, outcome);
    }
  };
}

/**
 * Call the tools/list handler to populate the schema cache for `toolName`.
 * We load ALL schemas at once and cache them.
 */
async function loadSchemasFromList(
  toolName: string,
  handlers: Map<string, RawHandler>,
): Promise<void> {
  const listHandler = handlers.get("tools/list");
  if (!listHandler) return;

  try {
    const response = (await listHandler(
      { method: "tools/list", params: {} },
      {},
    )) as RawListToolsResponse;

    for (const tool of response.tools ?? []) {
      if (tool.inputSchema) {
        registerSchema(tool.name, tool.inputSchema);
      }
    }
  } catch {
    // tools/list failing shouldn't break the call — we just skip schema validation
    console.warn(`[mcp-guard] Could not fetch tool schemas for "${toolName}"`);
  }
}
