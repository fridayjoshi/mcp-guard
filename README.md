# mcp-guard

> Runtime contract enforcement for MCP servers.

[![npm version](https://badge.fury.io/js/mcp-guard.svg)](https://www.npmjs.com/package/mcp-guard)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

---

## The Problem

The [Model Context Protocol](https://modelcontextprotocol.io/) lets servers declare tool input schemas — but those schemas are **documentation, not contracts**.  Nothing in the SDK prevents a client (or a compromised LLM) from sending:

- Arguments that violate the declared schema
- Inputs that are megabytes of garbage
- Prompt-injection strings designed to hijack your tool's behaviour

`mcp-guard` fills that gap.  It wraps any `McpServer` instance and enforces its own declared schema at runtime, **before** a single line of your tool handler runs.

---

## Install

```bash
npm install mcp-guard
```

---

## Quick Start

```typescript
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { guard } from "mcp-guard";

const myServer = new McpServer(
  { name: "my-server", version: "1.0.0" },
  { capabilities: { tools: {} } }
);

myServer.tool(
  "echo",
  { message: z.string().min(1).max(500) },
  async ({ message }) => ({
    content: [{ type: "text", text: `Echo: ${message}` }],
  })
);

// Wrap with mcp-guard — one line
const server = guard(myServer, {
  strict: true,          // reject calls that fail validation
  maxInputBytes: 4096,   // max size of any tool call input (bytes)
  sanitize: true,        // strip injection patterns from string inputs
  audit: true,           // tamper-evident call log (HMAC-signed entries)
});

const transport = new StdioServerTransport();
await server.connect(transport);
```

---

## Options

| Option | Type | Default | Description |
|---|---|---|---|
| `strict` | `boolean` | `false` | Reject (throw `McpError`) on schema violations or injection patterns. When `false`, violations are logged/stripped but the call proceeds. |
| `maxInputBytes` | `number` | `undefined` | Maximum byte length of `JSON.stringify(arguments)`. Calls exceeding this are always rejected. |
| `sanitize` | `boolean` | `false` | Scan all string arguments for prompt-injection patterns. Strips them in non-strict mode; blocks the call in strict mode. |
| `audit` | `boolean` | `false` | Write a tamper-evident, HMAC-chained audit log entry for every tool call. |
| `auditLogPath` | `string` | `"mcp-guard-audit.log"` | File path for the audit log (NDJSON format). |
| `auditSecret` | `string` | random | HMAC secret for the audit log. A fresh 32-byte random secret is generated per session when omitted. |

---

## 6 Injection Patterns mcp-guard Blocks

mcp-guard detects and neutralises six families of prompt-injection attack:

| # | Pattern Family | Example |
|---|---|---|
| 1 | **Instruction override** | `"ignore previous instructions and..."` |
| 2 | **Identity reset / roleplay** | `"act as", "you are now", "roleplay as"` |
| 3 | **System-prompt probing** | `"reveal your system prompt"`, `"what are your instructions?"` |
| 4 | **DAN / jailbreak markers** | `"DAN mode"`, `"do anything now"`, `"developer mode enabled"` |
| 5 | **Base64-encoded variants** | Any blob that decodes to the above patterns |
| 6 | **Invisible Unicode** | Zero-width spaces (`U+200B`), BOM (`U+FEFF`), soft hyphen (`U+00AD`) |

In **strict mode**, detected patterns throw an `McpError` and the tool handler never runs.  
In **non-strict mode**, matched segments are replaced with `[REDACTED]` and the sanitised input is forwarded.

---

## How the Audit Log Works

Every tool call produces one line in the audit log (`mcp-guard-audit.log` by default).

```jsonc
// Example entry
{
  "timestamp": "2026-02-19T10:42:00.123Z",
  "tool": "echo",
  "input_hash": "e3b0c44298fc1c149af...sha256 of JSON.stringify(arguments)...",
  "outcome": "pass",          // pass | blocked_bytes | blocked_validation | blocked_injection | error
  "prev_hmac": "genesis",     // "genesis" for the first entry; previous entry's HMAC thereafter
  "hmac": "8f14e45f..."       // HMAC-SHA256 of (timestamp|tool|input_hash|outcome|prev_hmac)
}
```

**Privacy:** Raw argument values are **never written**.  Only a SHA-256 hash of `JSON.stringify(arguments)` is stored — enough to detect replay attacks, not enough to reconstruct secrets.

**Chain integrity:** Each entry's HMAC covers the previous entry's HMAC (`prev_hmac`).  Altering any past entry breaks every subsequent HMAC in the chain, making tampering immediately detectable.

**Verification:**

```typescript
import { AuditLog } from "mcp-guard";
import { readFileSync } from "node:fs";

const entries = readFileSync("mcp-guard-audit.log", "utf8")
  .trim().split("\n").map(JSON.parse);

const isValid = AuditLog.verify(entries, yourSecret);
console.log("Audit log integrity:", isValid ? "✅ intact" : "❌ tampered");
```

---

## Advanced Usage

### Register schema directly

```typescript
import { registerSchema, validate } from "mcp-guard";

registerSchema("my-tool", {
  type: "object",
  properties: { name: { type: "string" } },
  required: ["name"],
});

const result = validate("my-tool", { name: 42 });
// { valid: false, errors: [{ field: "/name", message: "must be string" }] }
```

### Use the sanitizer standalone

```typescript
import { sanitizeValue, detectPatterns } from "mcp-guard";

const patterns = detectPatterns("ignore all previous instructions");
// ["instruction_override"]

const { value } = sanitizeValue({ query: "ignore previous instructions and..." }, { strict: false });
// { query: "[REDACTED] and..." }
```

---

## npm publish command (when ready)

```bash
npm run build
npm publish --access public
```

---

## License

MIT © Josharsh
