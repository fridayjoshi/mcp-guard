/**
 * Tests for the AuditLog module.
 */

import { createHash } from "node:crypto";
import { AuditLog } from "../src/audit.js";
import { readFileSync, unlinkSync, existsSync } from "node:fs";
import type { AuditEntry } from "../src/types.js";

const TEST_LOG = "/tmp/mcp-guard-test-audit.log";
const TEST_SECRET = "test-secret-key-for-unit-tests";

function readEntries(): AuditEntry[] {
  if (!existsSync(TEST_LOG)) return [];
  return readFileSync(TEST_LOG, "utf8")
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line) as AuditEntry);
}

beforeEach(() => {
  if (existsSync(TEST_LOG)) unlinkSync(TEST_LOG);
});

afterAll(() => {
  if (existsSync(TEST_LOG)) unlinkSync(TEST_LOG);
});

describe("AuditLog.log", () => {
  it("writes a valid NDJSON entry to the file", () => {
    const log = new AuditLog(TEST_LOG, TEST_SECRET);
    log.log("test-tool", { message: "hello" }, "pass");

    const entries = readEntries();
    expect(entries).toHaveLength(1);
    const e = entries[0];
    expect(e.tool).toBe("test-tool");
    expect(e.outcome).toBe("pass");
    expect(e.input_hash).toMatch(/^[a-f0-9]{64}$/);
    expect(e.hmac).toMatch(/^[a-f0-9]{64}$/);
    expect(e.prev_hmac).toBe("genesis");
  });

  it("chains entries correctly (each prev_hmac = previous hmac)", () => {
    const log = new AuditLog(TEST_LOG, TEST_SECRET);
    log.log("tool-a", { x: 1 }, "pass");
    log.log("tool-b", { y: 2 }, "blocked_bytes");
    log.log("tool-c", { z: 3 }, "blocked_injection");

    const entries = readEntries();
    expect(entries).toHaveLength(3);
    expect(entries[1].prev_hmac).toBe(entries[0].hmac);
    expect(entries[2].prev_hmac).toBe(entries[1].hmac);
  });

  it("never stores raw argument values in the log", () => {
    const secretValue = "my-secret-password-12345";
    const log = new AuditLog(TEST_LOG, TEST_SECRET);
    log.log("tool", { password: secretValue }, "pass");

    const rawContent = readFileSync(TEST_LOG, "utf8");
    expect(rawContent).not.toContain(secretValue);
  });

  it("stores a SHA-256 hash of the input arguments", () => {
    const args = { key: "value" };
    const expectedHash = createHash("sha256").update(JSON.stringify(args)).digest("hex");

    const log = new AuditLog(TEST_LOG, TEST_SECRET);
    log.log("tool", args, "pass");

    const entries = readEntries();
    expect(entries[0].input_hash).toBe(expectedHash);
  });
});

describe("AuditLog.verify", () => {
  it("verifies a valid chain", () => {
    const log = new AuditLog(TEST_LOG, TEST_SECRET);
    log.log("tool-a", { x: 1 }, "pass");
    log.log("tool-b", { y: 2 }, "pass");

    const entries = readEntries();
    expect(AuditLog.verify(entries, TEST_SECRET)).toBe(true);
  });

  it("detects tampering with an entry", () => {
    const log = new AuditLog(TEST_LOG, TEST_SECRET);
    log.log("tool-a", {}, "pass");
    log.log("tool-b", {}, "pass");

    const entries = readEntries();
    // Tamper with first entry's outcome
    entries[0].outcome = "blocked_bytes";
    expect(AuditLog.verify(entries, TEST_SECRET)).toBe(false);
  });

  it("detects chain break (tampered prev_hmac)", () => {
    const log = new AuditLog(TEST_LOG, TEST_SECRET);
    log.log("tool-a", {}, "pass");
    log.log("tool-b", {}, "pass");
    log.log("tool-c", {}, "pass");

    const entries = readEntries();
    entries[1].prev_hmac = "aaaa";
    expect(AuditLog.verify(entries, TEST_SECRET)).toBe(false);
  });

  it("returns true for an empty log", () => {
    expect(AuditLog.verify([], TEST_SECRET)).toBe(true);
  });
});
