/**
 * mcp-guard – JSON Schema runtime validation using ajv.
 *
 * Maintains a per-tool cache of compiled validators so schema compilation
 * only happens once per distinct tool.
 */

import Ajv, { type ValidateFunction, type ErrorObject } from "ajv";
import type { ValidationResult, ValidationError } from "./types.js";

const ajv = new Ajv({ allErrors: true, coerceTypes: false });

// Cache: tool name → compiled validator function
const validatorCache = new Map<string, ValidateFunction>();

/**
 * Register (or replace) the JSON Schema for a named tool.
 * Called lazily when the first call for that tool arrives.
 */
export function registerSchema(toolName: string, schema: object): void {
  try {
    const validate = ajv.compile(schema);
    validatorCache.set(toolName, validate);
  } catch (err) {
    // If the schema itself is invalid, skip caching — tool gets no extra validation
    console.warn(`[mcp-guard] Could not compile schema for tool "${toolName}":`, err);
  }
}

/**
 * Validate `data` against the registered schema for `toolName`.
 * Returns `{ valid: true }` if no schema is registered (pass-through).
 */
export function validate(toolName: string, data: unknown): ValidationResult {
  const fn = validatorCache.get(toolName);
  if (!fn) {
    return { valid: true };  // no schema → nothing to validate
  }

  const valid = fn(data) as boolean;
  if (valid) {
    return { valid: true };
  }

  const errors: ValidationError[] = (fn.errors ?? []).map((e: ErrorObject) => ({
    field: e.instancePath || e.schemaPath,
    message: e.message ?? "validation error",
    value: e.data,
  }));

  return { valid: false, errors };
}

/**
 * Remove a cached validator (e.g., when a tool is updated).
 */
export function evictSchema(toolName: string): void {
  validatorCache.delete(toolName);
}

/** Expose for testing */
export function hasSchema(toolName: string): boolean {
  return validatorCache.has(toolName);
}
