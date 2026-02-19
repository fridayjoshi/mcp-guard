/**
 * mcp-guard – Basic usage example.
 *
 * Run with:
 *   npx ts-node --esm examples/basic.ts
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { guard } from "mcp-guard";

// 1. Create your MCP server as normal
const myServer = new McpServer(
  { name: "example-server", version: "1.0.0" },
  { capabilities: { tools: {} } }
);

// 2. Register tools
myServer.tool(
  "echo",
  "Echo the input message back to the caller",
  { message: z.string().min(1).max(500) },
  async ({ message }) => ({
    content: [{ type: "text", text: `Echo: ${message}` }],
  })
);

myServer.tool(
  "add",
  "Add two numbers",
  { a: z.number(), b: z.number() },
  async ({ a, b }) => ({
    content: [{ type: "text", text: String(a + b) }],
  })
);

// 3. Wrap with mcp-guard
const server = guard(myServer, {
  strict: true,          // reject calls that fail validation / contain injection
  maxInputBytes: 4096,   // max 4 KB per tool call input
  sanitize: true,        // strip prompt-injection patterns from strings
  audit: true,           // write tamper-evident call log
  auditLogPath: "./mcp-guard-audit.log",
});

// 4. Connect to transport (stdio in this example)
const transport = new StdioServerTransport();
await server.connect(transport);

console.error("mcp-guard example server running on stdio");
