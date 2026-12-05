/**
 * Validates request input against an `InputValidator` schema and throws
 * `INVALID_INPUT` (carrying the per-field errors) when it fails. A body that
 * isn't an object, such as a JSON array or string, is validated as `{}`, so its
 * required fields fail instead of being read off the wrong type.
 *
 * @param {unknown} input
 * @param {Record<string, {required?: boolean, type?: string, minLength?: number, maxLength?: number, pattern?: RegExp, min?: number, max?: number, integer?: boolean, equals?: string, schema?: object, items?: object, maxItems?: number}>} schema
 * @param {{validator?: InputValidator, allowUnknownFields?: boolean, unknownKeys?: "allow"|"reject"|"strip"}} [options]
 *   `allowUnknownFields: false` is kept for compatibility and maps to
 *   `unknownKeys: "reject"`. `unknownKeys: "strip"` returns only the fields the
 *   schema lists — at the top level and inside every nested `schema`. A bare
 *   `type: "object"` rule is pass-through, so treat the result as model-safe
 *   only when each object rule carries a nested schema. Top-level stripping is
 *   what stops mass assignment (`{"role": "admin"}`) from being persisted.
 *
 *   When a caller supplies its own `validator`, the adapter applies the mode
 *   itself. That scan is bounded at 32 container levels — an object or array
 *   actually present in the payload counts one, and an object item is the
 *   array's own level rather than another one — and reports a `maxDepth` error
 *   beyond it, so a deeply nested body cannot exhaust the stack. The bound is
 *   fixed rather than configurable.
 */
export function assertValidInput(input: unknown, schema: Record<string, {
    required?: boolean;
    type?: string;
    minLength?: number;
    maxLength?: number;
    pattern?: RegExp;
    min?: number;
    max?: number;
    integer?: boolean;
    equals?: string;
    schema?: object;
    items?: object;
    maxItems?: number;
}>, { validator, allowUnknownFields, unknownKeys }?: {
    validator?: InputValidator;
    allowUnknownFields?: boolean;
    unknownKeys?: "allow" | "reject" | "strip";
}): unknown;
/**
 * A shallow copy of `input` with the listed string fields run through
 * `InputSanitizer.sanitizeHTML()`. Other fields are copied unchanged.
 *
 * @param {unknown} input
 * @param {string[]} fields
 * @param {{sanitizer?: InputSanitizer}} [options] defaults to the "strict" profile
 */
export function sanitizeFields(input: unknown, fields: string[], { sanitizer }?: {
    sanitizer?: InputSanitizer;
}): any;
import { InputValidator } from "@owasp-webshield/core";
import { InputSanitizer } from "@owasp-webshield/core";
