import { describe, expect, test } from "@jest/globals";
import { InputValidator } from "../../core/a03-injection-defense/index.js";
import { assertValidInput } from "../../adapters/node/a03-injection-defense/index.js";

describe("R10 validateSchema: unknown keys", () => {
  const schema = { email: { type: "string", required: true } };

  test("allow (default) keeps unknown fields, so existing schemas behave the same", () => {
    const input = { email: "a@b.co", role: "admin" };
    const result = new InputValidator().validateSchema(input, schema);
    expect(result.valid).toBe(true);
    expect(result.data).toBe(input);
  });

  test("reject fails the Admin Registration payload", () => {
    const result = new InputValidator().validateSchema({ email: "a@b.co", role: "admin" }, schema, {
      unknownKeys: "reject",
    });
    expect(result.valid).toBe(false);
    expect(result.errors).toEqual([{ field: "role", code: "unknown", message: "role is not allowed" }]);
  });

  test("strip drops unknown fields and leaves the caller's object untouched", () => {
    const input = { email: "a@b.co", role: "admin", isAdmin: true };
    const result = new InputValidator().validateSchema(input, schema, { unknownKeys: "strip" });
    expect(result.valid).toBe(true);
    expect(result.data).toEqual({ email: "a@b.co" });
    expect(input.role).toBe("admin");
  });

  test("strip removes unknown keys inside nested objects and array items", () => {
    const result = new InputValidator().validateSchema(
      { order: { total: 5, internal: "x" }, items: [{ sku: "A1", cost: 2 }] },
      {
        order: { type: "object", schema: { total: { type: "number" } } },
        items: { type: "array", items: { type: "object", schema: { sku: { type: "string" } } } },
      },
      { unknownKeys: "strip" },
    );
    expect(result.valid).toBe(true);
    expect(result.data).toEqual({ order: { total: 5 }, items: [{ sku: "A1" }] });
  });

  test("rejects an unknown mode instead of silently allowing", () => {
    expect(() => new InputValidator().validateSchema({}, {}, { unknownKeys: "REJECT" })).toThrow(TypeError);
  });
});

describe("R10 validateSchema: number limits", () => {
  const schema = {
    rating: { required: true, type: "number", min: 1, max: 5, integer: true },
    quantity: { type: "number", min: 1, max: 100 },
  };

  test("Zero Stars and Payback Time are rejected", () => {
    const zero = new InputValidator().validateSchema({ rating: 0, quantity: 1 }, schema);
    expect(zero.errors).toEqual([{ field: "rating", code: "min", message: "rating must be at least 1" }]);

    const negative = new InputValidator().validateSchema({ rating: 3, quantity: -100 }, schema);
    expect(negative.errors).toEqual([{ field: "quantity", code: "min", message: "quantity must be at least 1" }]);
  });

  test("rejects above the maximum and non-whole numbers", () => {
    expect(new InputValidator().validateSchema({ rating: 6 }, schema).errors).toEqual([
      { field: "rating", code: "max", message: "rating must be at most 5" },
    ]);
    expect(new InputValidator().validateSchema({ rating: 4.5 }, schema).errors).toEqual([
      { field: "rating", code: "integer", message: "rating must be a whole number" },
    ]);
  });

  test("accepts the boundaries", () => {
    expect(new InputValidator().validateSchema({ rating: 1, quantity: 100 }, schema).valid).toBe(true);
    expect(new InputValidator().validateSchema({ rating: 5, quantity: 1 }, schema).valid).toBe(true);
  });
});

describe("R10 validateSchema: cross-field equality", () => {
  const schema = { password: { type: "string" }, passwordRepeat: { equals: "password" } };

  test("Repetitive Registration is rejected when the two values differ", () => {
    const result = new InputValidator().validateSchema({ password: "one", passwordRepeat: "two" }, schema);
    expect(result.errors).toEqual([{ field: "passwordRepeat", code: "equals", message: "passwordRepeat must match password" }]);
  });

  test("matching values pass, and a comparison against a missing field fails", () => {
    expect(new InputValidator().validateSchema({ password: "same", passwordRepeat: "same" }, schema).valid).toBe(true);
    expect(new InputValidator().validateSchema({ passwordRepeat: "same" }, schema).valid).toBe(false);
  });

  test("an omitted value is a mismatch when the field it must match is present", () => {
    // The issue's own schema does not mark passwordRepeat required, so without
    // this an omitted repeat would slip through untouched.
    const result = new InputValidator().validateSchema({ password: "same" }, schema);
    expect(result.errors).toEqual([
      { field: "passwordRepeat", code: "equals", message: "passwordRepeat must match password" },
    ]);
    // Both absent: nothing to compare, and `required` is the rule for presence.
    expect(new InputValidator().validateSchema({}, schema).valid).toBe(true);
  });

  test("two nulls are equal, and a null sibling counts as absent", () => {
    const result = new InputValidator().validateSchema({ password: null, passwordRepeat: null }, schema);
    expect(result.valid).toBe(true);
    expect(new InputValidator().validateSchema({ password: null }, schema).valid).toBe(true);
    // Null against a real value is still a mismatch and must stay one.
    expect(new InputValidator().validateSchema({ password: "x", passwordRepeat: null }, schema).valid).toBe(false);
  });
});

describe("R10 validateSchema: nested data", () => {
  test("validates objects inside objects with a dotted field path", () => {
    const schema = {
      address: { required: true, type: "object", schema: { zip: { type: "string", pattern: /^\d{5}$/ } } },
    };
    const bad = new InputValidator().validateSchema({ address: { zip: "abc" } }, schema);
    expect(bad.errors).toEqual([{ field: "address.zip", code: "pattern", message: "address.zip format is invalid" }]);

    const notAnObject = new InputValidator().validateSchema({ address: "x" }, schema);
    expect(notAnObject.errors[0]).toMatchObject({ field: "address", code: "type" });

    expect(new InputValidator().validateSchema({ address: { zip: "12345" } }, schema).valid).toBe(true);
  });

  test("validates lists of objects and enforces maxItems", () => {
    const schema = {
      items: { type: "array", maxItems: 2, items: { type: "object", schema: { sku: { type: "string", required: true } } } },
    };
    const bad = new InputValidator().validateSchema({ items: [{ sku: "A" }, { sku: 7 }] }, schema);
    expect(bad.errors).toEqual([{ field: "items[1].sku", code: "type", message: "items[1].sku must be string" }]);

    const tooMany = new InputValidator().validateSchema({ items: [{ sku: "A" }, { sku: "B" }, { sku: "C" }] }, schema);
    expect(tooMany.errors).toContainEqual({ field: "items", code: "maxItems", message: "items must have at most 2 items" });
  });

  test("validates scalar arrays", () => {
    const schema = { tags: { type: "array", items: { type: "string", maxLength: 3 } } };
    const result = new InputValidator().validateSchema({ tags: ["ok", "toolong"] }, schema);
    expect(result.errors).toEqual([{ field: "tags[1]", code: "maxLength", message: "tags[1] must be at most 3" }]);
  });

  test("stops at the depth limit instead of recursing forever", () => {
    let schema = { value: { type: "string" } };
    let payload = { value: "x" };
    for (let i = 0; i < 6; i += 1) {
      schema = { child: { type: "object", schema } };
      payload = { child: payload };
    }
    const result = new InputValidator().validateSchema(payload, schema, { maxDepth: 3 });
    expect(result.valid).toBe(false);
    expect(result.errors.at(-1).code).toBe("maxDepth");
  });

  test("applies the global item cap when a rule sets no maxItems", () => {
    const result = new InputValidator().validateSchema({ ids: new Array(1001).fill(1) }, {
      ids: { type: "array", items: { type: "number" } },
    });
    expect(result.errors).toContainEqual({ field: "ids", code: "maxItems", message: "ids must have at most 1000 items" });
  });

  test("an over-limit array is rejected without walking its items", () => {
    const schema = { items: { type: "array", maxItems: 2, items: { type: "string", maxLength: 1 } } };
    // The third element is an invalid number: if the cap short-circuits, the
    // only error is maxItems; if it walks the array, a type error appears too.
    const result = new InputValidator().validateSchema({ items: ["ok", 12345, "x"] }, schema);
    expect(result.errors).toEqual([{ field: "items", code: "maxItems", message: "items must have at most 2 items" }]);
  });

  test("an array of objects costs the same depth as the equivalent nested object", () => {
    const nested = { a: { type: "object", schema: { x: { type: "string" } } } };
    const listed = { a: { type: "array", items: { type: "object", schema: { x: { type: "string" } } } } };
    const validator = new InputValidator();
    expect(validator.validateSchema({ a: { x: "1" } }, nested, { maxDepth: 2 }).valid).toBe(true);
    expect(validator.validateSchema({ a: [{ x: "1" }] }, listed, { maxDepth: 2 }).valid).toBe(true);
  });

  test("a recursive array rule hits the depth cap instead of overflowing the stack", () => {
    const rule = { type: "array" };
    rule.items = rule;
    let payload = [];
    for (let i = 0; i < 1000; i += 1) payload = [payload];
    const result = new InputValidator().validateSchema({ items: payload }, { items: rule }, { maxDepth: 3 });
    expect(result.valid).toBe(false);
    expect(result.errors.some((error) => error.code === "maxDepth")).toBe(true);
  });
});

describe("R10 validateSchema: strip is as deep as the schema", () => {
  test("a bare object rule is pass-through, because its inner keys are unknown", () => {
    const result = new InputValidator().validateSchema(
      { profile: { name: "a", role: "admin" } },
      { profile: { type: "object" } },
      { unknownKeys: "strip" },
    );
    expect(result.data).toEqual({ profile: { name: "a", role: "admin" } });
  });
});

describe("R10 adapter: assertValidInput", () => {
  const schema = { title: { type: "string", required: true } };

  test("unknownKeys: strip returns a model-safe object", () => {
    expect(assertValidInput({ title: "ok", role: "admin" }, schema, { unknownKeys: "strip" })).toEqual({ title: "ok" });
  });

  test("allowUnknownFields: false still throws, now via unknownKeys: reject", () => {
    expect(() => assertValidInput({ title: "ok", role: "admin" }, schema, { allowUnknownFields: false })).toThrow();
    expect(assertValidInput({ title: "ok", role: "admin" }, schema, { unknownKeys: "strip" })).not.toHaveProperty("role");
  });

  test("a validator written against the old two-argument contract cannot disable reject or strip", () => {
    // The `validator` option is public, so a subclass may predate the options
    // object and ignore it. The adapter keeps its own backstop for both modes.
    class LegacyValidator {
      validateSchema(input, ruleSchema) {
        return new InputValidator().validateSchema(input, ruleSchema);
      }
    }
    const legacy = new LegacyValidator();
    expect(() => assertValidInput({ title: "ok", role: "admin" }, schema, { allowUnknownFields: false, validator: legacy })).toThrow();
    expect(assertValidInput({ title: "ok", role: "admin" }, schema, { unknownKeys: "strip", validator: legacy })).toEqual({
      title: "ok",
    });
  });

  test("the backstops reach nested unknown keys with a legacy validator", () => {
    class LegacyValidator {
      validateSchema(input, ruleSchema) {
        return new InputValidator().validateSchema(input, ruleSchema);
      }
    }
    const legacy = new LegacyValidator();
    const nested = {
      order: { type: "object", schema: { total: { type: "number" } } },
      lines: { type: "array", items: { type: "object", schema: { sku: { type: "string" } } } },
      matrix: {
        type: "array",
        items: { type: "array", items: { type: "object", schema: { sku: { type: "string" } } } },
      },
    };
    const payload = {
      order: { total: 5, internal: "x" },
      lines: [{ sku: "a", cost: 1 }],
      matrix: [[{ sku: "a", cost: 7 }]],
    };
    expect(assertValidInput(payload, nested, { unknownKeys: "strip", validator: legacy })).toEqual({
      order: { total: 5 },
      lines: [{ sku: "a" }],
      matrix: [[{ sku: "a" }]],
    });
    // The rejection must name the whole path, including both array indices.
    try {
      assertValidInput(payload, nested, { allowUnknownFields: false, validator: legacy });
      throw new Error("expected the nested payload to be rejected");
    } catch (error) {
      expect(error.details.errors).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ field: "order.internal", code: "unknown" }),
          expect.objectContaining({ field: "lines[0].cost", code: "unknown" }),
          expect.objectContaining({ field: "matrix[0][0].cost", code: "unknown" }),
        ]),
      );
    }
  });

  test("strip keeps an explicit null for a schema-listed field", () => {
    expect(
      assertValidInput({ bio: null, name: "n" }, { bio: { type: "string" }, name: { type: "string" } }, { unknownKeys: "strip" }),
    ).toEqual({ bio: null, name: "n" });
  });

  test("a payload past maxDepth is rejected instead of walked", () => {
    const rule = { type: "array" };
    rule.items = rule;
    let payload = [];
    for (let i = 0; i < 3000; i += 1) payload = [payload];
    try {
      assertValidInput({ items: payload }, { items: rule }, { unknownKeys: "reject" });
      throw new Error("expected the deep payload to be rejected");
    } catch (error) {
      // A SecurityError reaches errorHandler as a 400; a RangeError is a 500.
      expect(error.name).toBe("SecurityError");
      expect(error.details.errors.some((entry) => entry.code === "maxDepth")).toBe(true);
    }
  });

  test("a validator that ignores maxDepth cannot push the backstops past their bound", () => {
    class StubValidator {
      validateSchema() {
        return { valid: true, errors: [] };
      }
    }
    const stub = new StubValidator();
    const rule = { type: "array" };
    rule.items = rule;
    let deep = [];
    for (let i = 0; i < 3000; i += 1) deep = [deep];
    for (const options of [{ unknownKeys: "reject" }, { unknownKeys: "strip" }]) {
      try {
        assertValidInput({ items: deep }, { items: rule }, { ...options, validator: stub });
        throw new Error(`expected ${options.unknownKeys} to reject the deep payload`);
      } catch (error) {
        expect(error.name).toBe("SecurityError");
        expect(error.details.errors[0].code).toBe("maxDepth");
      }
    }
  });

  test("reject and strip agree exactly at the 32-level boundary", () => {
    class StubValidator {
      validateSchema() {
        return { valid: true, errors: [] };
      }
    }
    const stub = new StubValidator();
    const build = (containers) => {
      let rule = { type: "string" };
      let payload = "leaf";
      for (let i = 0; i < containers; i += 1) {
        rule = { type: "object", schema: { v: rule } };
        payload = { v: payload };
      }
      return { schema: { root: rule }, payload: { root: payload } };
    };
    const outcome = (containers, mode) => {
      const { schema, payload } = build(containers);
      try {
        assertValidInput(payload, schema, { unknownKeys: mode, validator: stub });
        return "pass";
      } catch (error) {
        expect(error.name).toBe("SecurityError");
        return "throw";
      }
    };
    // 32 containers plus the scalar leaf: both modes must accept. The scalar
    // leaf must not be charged, or strip throws while reject does not.
    for (const mode of ["reject", "strip"]) {
      expect(`${mode}:32:${outcome(32, mode)}`).toBe(`${mode}:32:pass`);
      expect(`${mode}:33:${outcome(33, mode)}`).toBe(`${mode}:33:throw`);
    }

    // Same bound with array shapes, including the type-mismatched leaf: the
    // innermost rule is one array deeper than the payload, and reject walks
    // only the arrays that exist. Strip must not charge on the rule alone.
    const buildArrays = (arrays) => {
      let rule = { type: "string" };
      let payload = "leaf";
      for (let i = 0; i <= arrays; i += 1) rule = { type: "array", items: rule };
      for (let i = 0; i < arrays; i += 1) payload = [payload];
      return { schema: { root: rule }, payload: { root: payload } };
    };
    const arrayOutcome = (arrays, mode) => {
      const { schema, payload } = buildArrays(arrays);
      try {
        assertValidInput(payload, schema, { unknownKeys: mode, validator: stub });
        return "pass";
      } catch (error) {
        expect(error.name).toBe("SecurityError");
        return "throw";
      }
    };
    for (const mode of ["reject", "strip"]) {
      expect(`${mode}:array32:${arrayOutcome(32, mode)}`).toBe(`${mode}:array32:pass`);
      expect(`${mode}:array33:${arrayOutcome(33, mode)}`).toBe(`${mode}:array33:throw`);
    }

    // An object item shares the array's level. If either walk charged it, this
    // shape would throw one level early and contradict the documented unit.
    const buildArrayOfObjects = (chain) => {
      let item = { type: "string" };
      let payload = "leaf";
      for (let i = 0; i < chain; i += 1) {
        item = { type: "object", schema: { v: item } };
        payload = { v: payload };
      }
      return { schema: { root: { type: "array", items: item } }, payload: { root: [payload] } };
    };
    const arrayOfObjectsOutcome = (chain, mode) => {
      const { schema, payload } = buildArrayOfObjects(chain);
      try {
        assertValidInput(payload, schema, { unknownKeys: mode, validator: stub });
        return "pass";
      } catch (error) {
        expect(error.name).toBe("SecurityError");
        return "throw";
      }
    };
    for (const mode of ["reject", "strip"]) {
      expect(`${mode}:obj32:${arrayOfObjectsOutcome(32, mode)}`).toBe(`${mode}:obj32:pass`);
      expect(`${mode}:obj33:${arrayOfObjectsOutcome(33, mode)}`).toBe(`${mode}:obj33:throw`);
    }
  });

  test("an unknown unknownKeys mode is refused even with a custom validator", () => {
    class StubValidator {
      validateSchema() {
        return { valid: true, errors: [] };
      }
    }
    expect(() => assertValidInput({ a: "x" }, { a: { type: "string" } }, {
      unknownKeys: "Strip",
      validator: new StubValidator(),
    })).toThrow(TypeError);
  });
});

describe("R10: existing schemas behave exactly as before", () => {
  test("a bare object rule still accepts an array", () => {
    expect(new InputValidator().validateSchema({ profile: [] }, { profile: { type: "object" } }).valid).toBe(true);
  });

  test("a zero length bound is still skipped", () => {
    expect(new InputValidator().validateSchema({ name: "abc" }, { name: { maxLength: 0 } }).valid).toBe(true);
  });

  test("the nested object form is new, so it is strict about arrays", () => {
    const result = new InputValidator().validateSchema(
      { profile: [] },
      { profile: { type: "object", schema: { role: { type: "string" } } } },
    );
    expect(result.errors).toEqual([{ field: "profile", code: "type", message: "profile must be object" }]);
  });
});
