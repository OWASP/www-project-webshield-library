const UNKNOWN_KEY_MODES = new Set(["allow", "reject", "strip"]);
const DEFAULT_MAX_DEPTH = 8;
const DEFAULT_MAX_ITEMS = 1000;

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function join(path, key) {
  return path ? `${path}.${key}` : key;
}

function resolveOptions({ unknownKeys = "allow", maxDepth = DEFAULT_MAX_DEPTH, maxItems = DEFAULT_MAX_ITEMS } = {}) {
  if (!UNKNOWN_KEY_MODES.has(unknownKeys)) {
    throw new TypeError(`unknownKeys must be one of ${[...UNKNOWN_KEY_MODES].join(", ")}`);
  }
  if (!Number.isInteger(maxDepth) || maxDepth < 1) throw new TypeError("maxDepth must be a positive integer");
  if (!Number.isInteger(maxItems) || maxItems < 1) throw new TypeError("maxItems must be a positive integer");
  return { unknownKeys, maxDepth, maxItems };
}

export class InputValidator {
  /**
   * Validates `input` against a schema of per-field rules.
   *
   * Rules may be flat (`minLength`, `pattern`, `type`, ...) or structural:
   * `min`/`max`/`integer` for numbers, `equals` to require another field's
   * value, `type: "object"` with a nested `schema`, and `type: "array"` with
   * `items` plus an optional `maxItems`.
   *
   * `options.unknownKeys` decides what happens to fields the schema never
   * mentions — the mass-assignment hole behind Juice Shop's "Admin
   * Registration" attack: `"allow"` keeps today's behaviour, `"reject"` adds an
   * `unknown` error, `"strip"` drops them from the returned `data`.
   *
   * Stripping reaches only what the schema describes: give an object rule a
   * nested `schema` to strip its inner keys. A bare `type: "object"` rule is
   * pass-through, because without a schema the validator cannot know which
   * inner keys are allowed.
   *
   * @param {unknown} input
   * @param {Record<string, {
   *   required?: boolean,
   *   type?: "string" | "number" | "boolean" | "object" | "array",
   *   minLength?: number,
   *   maxLength?: number,
   *   pattern?: RegExp,
   *   min?: number,
   *   max?: number,
   *   integer?: boolean,
   *   equals?: string,
   *   schema?: Record<string, any>,
   *   items?: Record<string, any>,
   *   maxItems?: number,
   * }>} schema
   * @param {{unknownKeys?: "allow" | "reject" | "strip", maxDepth?: number, maxItems?: number}} [options]
   * @returns {{valid: boolean, errors: {field: string, code: string, message: string}[], data?: Record<string, any>}}
   */
  validateSchema(input, schema, options = {}) {
    const config = resolveOptions(options);
    const source = isPlainObject(input) ? input : {};
    const errors = [];
    const data = this.#validateObject(source, schema, config, "", 1, errors);
    const result = { valid: errors.length === 0, errors };
    // Callers using "strip" pass `data` straight to a model, so it must hold
    // only the fields the schema listed. Existing modes keep the old result shape.
    if (config.unknownKeys === "strip") result.data = data;
    return result;
  }

  #validateObject(input, schema, config, path, level, errors) {
    // `level` is this object's own nesting level (top level is 1), so an array
    // of objects costs the same as the equivalent nested object: the array is
    // one container and its item objects are not counted again.
    if (level > config.maxDepth) {
      errors.push({
        field: path || "input",
        code: "maxDepth",
        message: `${path || "input"} is nested more than ${config.maxDepth} levels deep`,
      });
      return {};
    }

    const cleaned = {};
    for (const [key, rule] of Object.entries(schema)) {
      const field = join(path, key);
      const value = input[key];
      if (rule.required && (value === undefined || value === null || value === "")) {
        errors.push({ field, code: "required", message: `${field} is required` });
        continue;
      }
      // `equals` means "must match that field", so an omitted value is a
      // mismatch whenever the field it must match is present. Without this the
      // issue's own password/repeat schema accepts a missing repeat.
      if (
        (value === undefined || value === null) &&
        rule.equals !== undefined &&
        input[rule.equals] != null
      ) {
        errors.push({ field, code: "equals", message: `${field} must match ${rule.equals}` });
        continue;
      }
      if (value === undefined) continue;
      if (value === null) {
        // Keep an explicit null for a schema-listed field: "clear this value"
        // and "field absent" are different requests, and strip must not turn
        // one into the other.
        if (Object.hasOwn(input, key)) cleaned[key] = null;
        continue;
      }
      cleaned[key] = this.#validateValue(value, rule, config, field, level + 1, errors, input);
    }

    if (config.unknownKeys !== "allow") {
      for (const key of Object.keys(input)) {
        if (Object.hasOwn(schema, key)) continue;
        const field = join(path, key);
        if (config.unknownKeys === "reject") {
          errors.push({ field, code: "unknown", message: `${field} is not allowed` });
        }
      }
    }

    return cleaned;
  }

  #validateValue(value, rule, config, field, level, errors, siblings) {
    // typeof [] is "object" and typeof null is "object", so containers get an
    // explicit check before the generic typeof comparison.
    if (rule.type) {
      const matches =
        rule.type === "array"
          ? Array.isArray(value)
          : rule.type === "object"
            // Compatibility: a bare object rule accepted arrays on `main`
            // (typeof [] === "object"). Only the new nested form is strict,
            // because it has inner keys to check.
            ? isPlainObject(value) || (!rule.schema && Array.isArray(value))
            : typeof value === rule.type;
      if (!matches) {
        errors.push({ field, code: "type", message: `${field} must be ${rule.type}` });
        // Containers can't be checked or descended into once their shape is
        // wrong; scalars keep going so a caller sees the length error too.
        if (rule.type === "array" || rule.type === "object") return value;
      }
    }

    const errorCount = errors.length;
    if (typeof value === "number") {
      if (rule.min !== undefined && value < rule.min) {
        errors.push({ field, code: "min", message: `${field} must be at least ${rule.min}` });
      }
      if (rule.max !== undefined && value > rule.max) {
        errors.push({ field, code: "max", message: `${field} must be at most ${rule.max}` });
      }
      if (rule.integer === true && !Number.isInteger(value)) {
        errors.push({ field, code: "integer", message: `${field} must be a whole number` });
      }
    }

    // Truthiness keeps the pre-existing behaviour for a zero bound: `main`
    // skipped `minLength: 0` / `maxLength: 0`, and existing schemas must not
    // start failing because this branch touched the line.
    if (rule.minLength && String(value).length < rule.minLength) {
      errors.push({ field, code: "minLength", message: `${field} must be at least ${rule.minLength}` });
    }
    if (rule.maxLength && String(value).length > rule.maxLength) {
      errors.push({ field, code: "maxLength", message: `${field} must be at most ${rule.maxLength}` });
    }
    // A pattern only runs after the scalar checks pass, so a long value is
    // stopped by maxLength before it reaches a slow (backtracking) regex.
    if (errors.length === errorCount) {
      // A copy without the g/y flags: those make RegExp#test() stateful (lastIndex),
      // so the same valid value would alternately pass and fail.
      const pattern = rule.pattern && new RegExp(rule.pattern.source, rule.pattern.flags.replace(/[gy]/g, ""));
      if (pattern && !pattern.test(String(value))) {
        errors.push({ field, code: "pattern", message: `${field} format is invalid` });
      }
    }

    if (rule.equals !== undefined && value !== siblings[rule.equals]) {
      errors.push({ field, code: "equals", message: `${field} must match ${rule.equals}` });
    }

    if (rule.type === "object" && rule.schema && isPlainObject(value)) {
      return this.#validateObject(value, rule.schema, config, field, level, errors);
    }

    if (rule.type === "array" && Array.isArray(value)) {
      const limit = rule.maxItems ?? config.maxItems;
      if (level > config.maxDepth) {
        errors.push({
          field,
          code: "maxDepth",
          message: `${field} is nested more than ${config.maxDepth} levels deep`,
        });
        return value;
      }
      if (value.length > limit) {
        // Reject without walking the payload: the cap is meant to bound the
        // work an untrusted array can cause, not just its validity.
        errors.push({ field, code: "maxItems", message: `${field} must have at most ${limit} items` });
        return value;
      }
      if (!rule.items) return value;
      // A nested array is another container and must advance the level, or a
      // recursive array rule never reaches the cap. An object item is the
      // array's own payload and keeps the current level (see F-5e1b2785).
      const itemLevel = rule.items.type === "array" ? level + 1 : level;
      return value.map((item, index) =>
        this.#validateValue(item, rule.items, config, `${field}[${index}]`, itemLevel, errors, value),
      );
    }

    return value;
  }

  // Same acceptance as /^[^\s@]+@[^\s@]+\.[^\s@]+$/ (one "@", non-empty local part,
  // a dot inside the domain, no whitespace), checked in linear time: that regex
  // backtracks quadratically on domains with many dots ("a@a.a.a.a...@").
  validateEmail(value) {
    const input = String(value || "");
    if (/\s/.test(input)) return false;
    const at = input.indexOf("@");
    if (at <= 0 || input.indexOf("@", at + 1) !== -1) return false;
    const domain = input.slice(at + 1);
    return domain.slice(1, -1).includes(".");
  }

  validateUrl(value) {
    try {
      const url = new URL(String(value || ""));
      return ["http:", "https:"].includes(url.protocol);
    } catch {
      return false;
    }
  }

  validateLength(value, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
    const len = String(value ?? "").length;
    return len >= min && len <= max;
  }
}
