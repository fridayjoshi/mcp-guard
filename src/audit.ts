/**
 * mcp-guard – Append-only, HMAC-chained audit log.
 *
 * Each entry covers:
 *   { timestamp, tool, input_hash, outcome, prev_hmac }
 * and is signed with HMAC-SHA256.  The chain is tamper-evident: altering any
 * past entry breaks all subsequent HMACs.
 *
 * Raw argument values are NEVER written; only a SHA-256 hash of the JSON.
 */

import { createHmac, createHash, randomBytes } from "node:crypto";
import { appendFileSync } from "node:fs";
import type { AuditEntry, AuditOutcome } from "./types.js";

export class AuditLog {
  private readonly secret: string;
  private readonly logPath: string;
  private prevHmac: string;

  constructor(logPath = "mcp-guard-audit.log", secret?: string) {
    this.logPath = logPath;
    this.secret = secret ?? randomBytes(32).toString("hex");
    this.prevHmac = "genesis"; // sentinel for the first entry
  }

  /**
   * Append a signed entry to the log.
   *
   * @param tool  - Name of the tool that was called.
   * @param args  - Raw arguments object (hashed, not stored).
   * @param outcome - Result of the guard checks.
   */
  log(tool: string, args: unknown, outcome: AuditOutcome): void {
    const timestamp = new Date().toISOString();
    const inputJson = JSON.stringify(args ?? null);
    const input_hash = createHash("sha256").update(inputJson).digest("hex");
    const prev_hmac = this.prevHmac;

    // Sign: HMAC over canonical string of all fields + prev_hmac
    const payload = `${timestamp}|${tool}|${input_hash}|${outcome}|${prev_hmac}`;
    const hmac = createHmac("sha256", this.secret).update(payload).digest("hex");

    const entry: AuditEntry = { timestamp, tool, input_hash, outcome, hmac, prev_hmac };

    // Append as NDJSON (one JSON object per line)
    try {
      appendFileSync(this.logPath, JSON.stringify(entry) + "\n", "utf8");
    } catch (err) {
      console.error("[mcp-guard] Failed to write audit log:", err);
    }

    this.prevHmac = hmac;
  }

  /**
   * Verify the integrity of a sequence of log entries.
   * Returns `true` if every entry's HMAC is consistent with the chain.
   */
  static verify(entries: AuditEntry[], secret: string): boolean {
    let prev = "genesis";
    for (const e of entries) {
      if (e.prev_hmac !== prev) return false;
      const payload = `${e.timestamp}|${e.tool}|${e.input_hash}|${e.outcome}|${e.prev_hmac}`;
      const expected = createHmac("sha256", secret).update(payload).digest("hex");
      if (expected !== e.hmac) return false;
      prev = e.hmac;
    }
    return true;
  }
}
