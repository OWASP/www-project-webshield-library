import { InputSanitizer, InputValidator, SecurityError, SecurityErrorCode } from "@owasp-webshield/core";

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

// Backstop helpers for a caller-supplied validator written against the old
// two-argument contract: it ignores the options object, so strip and reject
// have to be applied here, at every depth the schema describes.
function collectUnknownPaths(input, schema, path, target) {
  for (const key of Object.keys(input)) {
    const field = path ? `${path}.${key}` : key;
    if (!Object.hasOwn(schema, key)) {
      target.push(field);
      continue;
    }
    const rule = schema[key] ?? {};
    if (rule.type === "object" && rule.schema && isPlainObject(input[key])) {
      collectUnknownPaths(input[key], rule.schema, field, target);
    } else if (rule.type === "array" && rule.items && Array.isArray(input[key])) {
      walkCollection(input[key], rule.items, field, target);
    }
  }
  return target;
}

// Arrays can nest arbitrarily, so descend through every array layer rather than
// only the first one: a matrix of grouped lines is still a schema path.
function walkCollection(items, rule, field, target) {
  items.forEach((item, index) => {
    const itemPath = `${field}[${index}]`;
    if (rule.type === "object" && rule.schema && isPlainObject(item)) {
      collectUnknownPaths(item, rule.schema, itemPath, target);
    } else if (rule.type === "array" && rule.items && Array.isArray(item)) {
      walkCollection(item, rule.items, itemPath, target);
    }
  });
}

function stripItem(value, rule) {
  if (rule.type === "object" && rule.schema && isPlainObject(value)) {
    return stripUnknown(value, rule.schema);
  }
  if (rule.type === "array" && rule.items && Array.isArray(value)) {
    return value.map((item) => stripItem(item, rule.items));
  }
  return value;
}

function stripUnknown(input, schema) {
  const cleaned = {};
  for (const key of Object.keys(schema)) {
    if (Object.hasOwn(input, key)) cleaned[key] = stripItem(input[key], schema[key] ?? {});
  }
  return cleaned;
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

  if (mode === "reject" && errors.length === 0) {
    // Backstop for a caller-supplied validator written against the old
    // two-argument contract: it ignores the options object, so the adapter
    // would otherwise silently lose the protection this option promises.
    // Only run it on a payload the validator already accepted: walking a
    // payload that failed the depth cap would traverse attacker-controlled
    // nesting past maxDepth and exhaust the stack before we can throw.
    for (const field of collectUnknownPaths(data, schema, "", [])) {
      if (errors.some((error) => error.field === field && error.code === "unknown")) continue;
      errors.push({ field, code: "unknown", message: `${field} is not allowed` });
    }
  }

  if (errors.length) {
    throw new SecurityError(SecurityErrorCode.INVALID_INPUT, "Request failed validation", { errors });
  }

  if (mode !== "strip") return data;
  // Apply the strip here too, at the same depth the schema describes: a legacy
  // validator hands back the original object, unknown keys included.
  return stripUnknown(isPlainObject(result.data) ? result.data : data, schema);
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
