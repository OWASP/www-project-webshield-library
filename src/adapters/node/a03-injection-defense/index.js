import { InputSanitizer, InputValidator, SecurityError, SecurityErrorCode } from "@owasp-webshield/core";

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

// Backstop helpers for a caller-supplied validator written against the old
// two-argument contract: it ignores the options object, so strip and reject
// have to be applied here, at every depth the schema describes. The walk needs
// its own bound: a validator that ignores maxDepth must not let a deep body
// exhaust the stack before the adapter can throw.
const BACKSTOP_MAX_DEPTH = 32;

function maxDepthIssue(field) {
  return {
    field: field || "input",
    code: "maxDepth",
    message: `${field || "input"} is nested more than ${BACKSTOP_MAX_DEPTH} levels deep`,
  };
}

function tooDeep() {
  return new SecurityError(SecurityErrorCode.INVALID_INPUT, "Request failed validation", {
    errors: [maxDepthIssue("")],
  });
}

function collectUnknownPaths(input, schema, path, depth, target) {
  if (depth > BACKSTOP_MAX_DEPTH) {
    target.push(maxDepthIssue(path));
    return target;
  }
  for (const key of Object.keys(input)) {
    const field = path ? `${path}.${key}` : key;
    if (!Object.hasOwn(schema, key)) {
      target.push({ field, code: "unknown", message: `${field} is not allowed` });
      continue;
    }
    const rule = schema[key] ?? {};
    if (rule.type === "object" && rule.schema && isPlainObject(input[key])) {
      collectUnknownPaths(input[key], rule.schema, field, depth + 1, target);
    } else if (rule.type === "array" && rule.items && Array.isArray(input[key])) {
      walkCollection(input[key], rule.items, field, depth + 1, target);
    }
  }
  return target;
}

// Arrays can nest arbitrarily, so descend through every array layer rather than
// only the first one: a matrix of grouped lines is still a schema path.
function walkCollection(items, rule, field, depth, target) {
  if (depth > BACKSTOP_MAX_DEPTH) {
    target.push(maxDepthIssue(field));
    return;
  }
  items.forEach((item, index) => {
    const itemPath = `${field}[${index}]`;
    if (rule.type === "object" && rule.schema && isPlainObject(item)) {
      // An object item is the array's own payload: it occupies the array's
      // level, not another one. Core counts it the same way.
      collectUnknownPaths(item, rule.schema, itemPath, depth, target);
    } else if (rule.type === "array" && rule.items && Array.isArray(item)) {
      walkCollection(item, rule.items, itemPath, depth + 1, target);
    }
  });
}

function stripItem(value, rule, depth) {
  if (depth > BACKSTOP_MAX_DEPTH) throw tooDeep();
  if (rule.type === "object" && rule.schema && isPlainObject(value)) {
    return stripUnknown(value, rule.schema, depth);
  }
  if (rule.type === "array" && rule.items && Array.isArray(value)) {
    // Object items stay at the array's level, and a nested array only adds one
    // when the payload item really is an array. Charging on the rule alone made
    // a type-mismatched leaf throw in strip while reject walked past it.
    return value.map((item) => {
      const itemDepth = rule.items.type === "array" && Array.isArray(item) ? depth + 1 : depth;
      return stripItem(item, rule.items, itemDepth);
    });
  }
  return value;
}

function stripUnknown(input, schema, depth = 0) {
  if (depth > BACKSTOP_MAX_DEPTH) throw tooDeep();
  const cleaned = {};
  for (const key of Object.keys(schema)) {
    if (!Object.hasOwn(input, key)) continue;
    const rule = schema[key] ?? {};
    const value = input[key];
    // Only a container occupies a level. Charging one for the scalar leaf made
    // strip reject at 32 what reject accepted, because reject never counts it.
    const container =
      (rule.type === "object" && rule.schema && isPlainObject(value)) ||
      (rule.type === "array" && rule.items && Array.isArray(value));
    cleaned[key] = stripItem(value, rule, container ? depth + 1 : depth);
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
 *
 *   When a caller supplies its own `validator`, the adapter applies the mode
 *   itself. That scan is bounded at 32 container levels — an object or array
 *   actually present in the payload counts one, and an object item is the
 *   array's own level rather than another one — and reports a `maxDepth` error
 *   beyond it, so a deeply nested body cannot exhaust the stack. The bound is
 *   fixed rather than configurable.
 */
export function assertValidInput(
  input,
  schema,
  { validator = new InputValidator(), allowUnknownFields = true, unknownKeys } = {},
) {
  const data = isPlainObject(input) ? input : {};
  const mode = unknownKeys ?? (allowUnknownFields ? "allow" : "reject");
  // The core validator refuses an unknown mode, but a caller-supplied validator
  // ignores the options object: `"Strip"` would silently fall through to allow.
  if (mode !== "allow" && mode !== "reject" && mode !== "strip") {
    throw new TypeError('unknownKeys must be "allow", "reject" or "strip"');
  }
  const result = validator.validateSchema(data, schema, { unknownKeys: mode });
  const errors = [...(result.errors ?? [])];

  if (mode === "reject" && errors.length === 0) {
    // Backstop for a caller-supplied validator written against the old
    // two-argument contract: it ignores the options object, so the adapter
    // would otherwise silently lose the protection this option promises.
    // Only run it on a payload the validator already accepted: walking a
    // payload that failed the depth cap would traverse attacker-controlled
    // nesting past maxDepth and exhaust the stack before we can throw.
    for (const entry of collectUnknownPaths(data, schema, "", 0, [])) {
      if (errors.some((error) => error.field === entry.field && error.code === entry.code)) continue;
      errors.push(entry);
    }
  }

  if (errors.length) {
    throw new SecurityError(SecurityErrorCode.INVALID_INPUT, "Request failed validation", { errors });
  }

  if (mode !== "strip") return data;
  // Apply the strip here too, at the same depth the schema describes: a legacy
  // validator hands back the original object, unknown keys included.
  return stripUnknown(isPlainObject(result.data) ? result.data : data, schema, 0);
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
