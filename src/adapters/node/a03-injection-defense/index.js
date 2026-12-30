import { InputSanitizer, InputValidator, SecurityError, SecurityErrorCode } from "@owasp-webshield/core";

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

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
 *   A caller-supplied `validator` receives `{ unknownKeys: mode }` and must
 *   implement the same option. The adapter forwards the mode and relies on the
 *   validator, so the checks live in one place.
 */
export function assertValidInput(
  input,
  schema,
  { validator = new InputValidator(), allowUnknownFields = true, unknownKeys } = {},
) {
  const data = isPlainObject(input) ? input : {};
  const mode = unknownKeys ?? (allowUnknownFields ? "allow" : "reject");
  if (mode !== "allow" && mode !== "reject" && mode !== "strip") {
    throw new TypeError('unknownKeys must be "allow", "reject" or "strip"');
  }
  const result = validator.validateSchema(data, schema, { unknownKeys: mode });
  const errors = [...(result.errors ?? [])];
  if (errors.length) {
    throw new SecurityError(SecurityErrorCode.INVALID_INPUT, "Request failed validation", { errors });
  }

  if (mode !== "strip") return data;
  return isPlainObject(result.data) ? result.data : data;
}

/**
 * A shallow copy of `input` with the listed string fields run through
 * `InputSanitizer.sanitizeHTML()`. Other fields are copied unchanged.
 *
 * @param {unknown} input
 * @param {string[]} fields
 * @param {{sanitizer?: InputSanitizer}} [options] defaults to the "strict" profile
 */
export function sanitizeFields(input, fields, { sanitizer = new InputSanitizer("strict") } = {}) {
  if (!isPlainObject(input)) return input;
  const output = { ...input };
  for (const field of fields) {
    if (typeof output[field] === "string") output[field] = sanitizer.sanitizeHTML(output[field]);
  }
  return output;
}
