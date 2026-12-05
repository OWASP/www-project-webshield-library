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
 *   schema lists, so the result is safe to hand to a model as a whole — that is
 *   what stops mass assignment (`{"role": "admin"}`) from being persisted.
 *   Stripping is as deep as the schema: an object rule needs a nested `schema`
 *   for its inner keys to be dropped, and a bare `type: "object"` is
 *   pass-through.
 */
export function assertValidInput(
  input,
  schema,
  { validator = new InputValidator(), allowUnknownFields = true, unknownKeys } = {},
) {
  const data = isPlainObject(input) ? input : {};
  const mode = unknownKeys ?? (allowUnknownFields ? "allow" : "reject");
  const result = validator.validateSchema(data, schema, { unknownKeys: mode });
  const errors = [...(result.errors ?? [])];

  if (mode === "reject") {
    // Backstop for a caller-supplied validator written against the old
    // two-argument contract: it ignores the options object, so the adapter
    // would otherwise silently lose the protection this option promises.
    for (const key of Object.keys(data)) {
      if (Object.hasOwn(schema, key)) continue;
      if (errors.some((error) => error.field === key && error.code === "unknown")) continue;
      errors.push({ field: key, code: "unknown", message: `${key} is not allowed` });
    }
  }

  if (errors.length) {
    throw new SecurityError(SecurityErrorCode.INVALID_INPUT, "Request failed validation", { errors });
  }

  if (mode !== "strip") return data;
  // Filter the result against the schema even when a validator returned
  // `data`: a legacy validator ignores the options object and hands back the
  // original object, unknown keys included.
  const produced = isPlainObject(result.data) ? result.data : data;
  const cleaned = {};
  for (const key of Object.keys(schema)) {
    if (Object.hasOwn(produced, key)) cleaned[key] = produced[key];
  }
  return cleaned;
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
