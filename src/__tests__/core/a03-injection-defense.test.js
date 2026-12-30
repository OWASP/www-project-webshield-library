import { describe, expect, jest, test } from "@jest/globals";
import { InputSanitizer, InputValidator } from "../../core/a03-injection-defense/index.js";

describe("A03 injection defense", () => {
  test("validateLength measures falsy values after string conversion", () => {
    const validator = new InputValidator();
    expect(validator.validateLength(0, { min: 1, max: 1 })).toBe(true);
    expect(validator.validateLength(0, { max: 0 })).toBe(false);
    expect(validator.validateLength(false, { min: 5, max: 5 })).toBe(true);
    expect(validator.validateLength(false, { max: 4 })).toBe(false);
    for (const empty of [null, undefined, ""]) {
      expect(validator.validateLength(empty, { max: 0 })).toBe(true);
      expect(validator.validateLength(empty, { min: 1 })).toBe(false);
    }
  });

  test("sanitizes malicious payload", () => {
    const sanitizer = new InputSanitizer("strict");
    const result = sanitizer.sanitizeHTML('<img src=x onerror=alert(1)><script>alert(1)</script>safe');
    expect(result.includes("script")).toBe(false);
    expect(result.includes("onerror")).toBe(false);
  });

  test("moderate profile keeps markup while stripping active content", () => {
    const sanitizer = new InputSanitizer("moderate");
    const result = sanitizer.sanitizeHTML('<a href="javascript:alert(1)" onclick="alert(1)">safe</a>');

    expect(result).toContain("<a>safe</a>");
    expect(result.includes("onclick")).toBe(false);
    expect(result.includes("javascript:")).toBe(false);
  });

  test("moderate profile drops unclosed script tags and their content entirely", () => {
    const sanitizer = new InputSanitizer("moderate");
    const result = sanitizer.sanitizeHTML('<script src="//evil.example/x.js">');
    expect(result.includes("<script")).toBe(false);
    expect(result.includes("evil.example")).toBe(false);
  });

  test("moderate profile blocks attribute-separator event handlers (no whitespace before 'on*')", () => {
    const sanitizer = new InputSanitizer("moderate");
    const result = sanitizer.sanitizeHTML("<svg/onload=alert(document.domain)>");
    expect(/on\w+\s*=/i.test(result)).toBe(false);
    expect(result.includes("<svg")).toBe(false);
  });

  test("moderate profile blocks obfuscated javascript: protocol (case, whitespace, entities)", () => {
    const sanitizer = new InputSanitizer("moderate");
    const mixedCase = sanitizer.sanitizeHTML('<a href="jAvAsCrIpT:alert(1)">x</a>');
    const whitespace = sanitizer.sanitizeHTML('<a href="java\tscript:alert(1)">x</a>');
    const entityEncoded = sanitizer.sanitizeHTML('<a href="&#106;avascript:alert(1)">x</a>');
    for (const result of [mixedCase, whitespace, entityEncoded]) {
      expect(result.includes("href")).toBe(false);
      expect(/javascript\s*:/i.test(result)).toBe(false);
    }
  });

  test("moderate profile allows safe links and formatting tags through", () => {
    const sanitizer = new InputSanitizer("moderate");
    const result = sanitizer.sanitizeHTML('<a href="https://example.com">safe</a> <strong>bold</strong>');
    expect(result).toBe('<a href="https://example.com">safe</a> <strong>bold</strong>');
  });

  test("strict profile blocks tags not anticipated by a fixed allowlist (e.g. custom/unknown tags)", () => {
    const sanitizer = new InputSanitizer("strict");
    const result = sanitizer.sanitizeHTML("<x-evil onclick=alert(1)>text</x-evil>");
    expect(result).toBe("text");
  });

  test("returns structured validation failures", () => {
    const validator = new InputValidator();
    const output = validator.validateSchema(
      { email: "bad", password: "x" },
      {
        email: { required: true, pattern: /^[^\s@]+@[^\s@]+\.[^\s@]+$/ },
        password: { required: true, minLength: 8 }
      }
    );
    expect(output.valid).toBe(false);
    expect(output.errors[0]).toHaveProperty("field");
    expect(output.errors[0]).toHaveProperty("code");
    expect(output.errors[0]).toHaveProperty("message");
  });

  test("validates helper rules for email, url, and length", () => {
    const validator = new InputValidator();

    expect(validator.validateEmail("user@example.com")).toBe(true);
    expect(validator.validateEmail("bad-email")).toBe(false);
    expect(validator.validateUrl("https://example.com/api")).toBe(true);
    expect(validator.validateUrl("ftp://example.com")).toBe(false);
    expect(validator.validateLength("secret", { min: 6, max: 10 })).toBe(true);
    expect(validator.validateLength("x", { min: 2 })).toBe(false);
  });

  test("moderate profile strips javascript: URLs hidden behind control characters", () => {
    const sanitizer = new InputSanitizer("moderate");
    for (const prefix of ["&#1;", "\u0001", "&#x1f;", "\u0000", " \t\n"]) {
      const clean = sanitizer.sanitizeHTML('<a href="' + prefix + 'javascript:alert(1)">x</a>');
      expect(clean).toBe("<a>x</a>");
    }
    // Checked with the browser's own parser: none of these may yield a javascript: link.
    for (const prefix of ["&#1;", "&#0;", "&#x1f;", "&#x80;", "&Tab;"]) {
      const container = document.createElement("div");
      container.innerHTML = sanitizer.sanitizeHTML('<a href="' + prefix + 'javascript:alert(1)">x</a>');
      expect(container.querySelector("a").protocol).not.toBe("javascript:");
    }
    expect(sanitizer.sanitizeHTML('<a href="https://example.com/">x</a>')).toBe('<a href="https://example.com/">x</a>');
  });

  test("out-of-range and surrogate numeric entities become U+FFFD instead of throwing", () => {
    const sanitizer = new InputSanitizer("moderate");
    expect(sanitizer.sanitizeHTML('<a title="&#99999999;&#xD800;">x</a>')).toBe('<a title="\uFFFD\uFFFD">x</a>');
  });

  test("moderate output is always balanced", () => {
    const sanitizer = new InputSanitizer("moderate");
    expect(sanitizer.sanitizeHTML("<div/>text</p></div></li>")).toBe("<div>text</div>");
    expect(sanitizer.sanitizeHTML("<b><i>x</b>y")).toBe("<b><i>x</i></b>y");
    expect(sanitizer.sanitizeHTML("<ul><li>a<li>b</ul>")).toBe("<ul><li>a<li>b</li></li></ul>");
    expect(sanitizer.sanitizeHTML("a<br>b<img src=x.png>")).toBe('a<br />b<img src="x.png" />');
  });

  test("validateSchema is stable with global/sticky patterns", () => {
    const validator = new InputValidator();
    const schema = { code: { pattern: /^[A-Z]{3}$/g } };
    const results = [1, 2, 3].map(() => validator.validateSchema({ code: "ABC" }, schema).valid);
    expect(results).toEqual([true, true, true]);
    expect(schema.code.pattern.lastIndex).toBe(0);
  });

  describe("validateSchema skips the pattern once a field failed its type or length check (R2)", () => {
    // Shaped like NodeGoat's routing-number rule. Theirs nests the repeat, so it backtracks
    // exponentially on a long run of digits; this linear form keeps the suite free of a
    // ReDoS pattern. The RegExp#test spy is what shows the pattern is never reached.
    const schema = { routing: { type: "string", maxLength: 9, pattern: /^[0-9]+#$/ } };

    test("an oversized value gets only the maxLength error and the regex never runs", () => {
      const validator = new InputValidator();
      const testSpy = jest.spyOn(RegExp.prototype, "test");
      let output;
      try {
        output = validator.validateSchema({ routing: "0".repeat(50_000) }, schema);
      } finally {
        testSpy.mockRestore();
      }
      expect(testSpy).not.toHaveBeenCalled();
      expect(output).toEqual({
        valid: false,
        errors: [{ field: "routing", code: "maxLength", message: "routing must be at most 9" }]
      });
    });

    test("a value within the length limit is still checked against the pattern", () => {
      const validator = new InputValidator();
      expect(validator.validateSchema({ routing: "12345678#" }, schema)).toEqual({ valid: true, errors: [] });
      expect(validator.validateSchema({ routing: "123456789" }, schema).errors).toEqual([
        { field: "routing", code: "pattern", message: "routing format is invalid" }
      ]);
    });

    test("a type or minLength failure also skips the pattern", () => {
      const validator = new InputValidator();
      const codeSchema = { code: { type: "string", minLength: 3, pattern: /^[A-Z]+$/ } };
      expect(validator.validateSchema({ code: 12 }, codeSchema).errors.map((error) => error.code)).toEqual([
        "type",
        "minLength"
      ]);
      expect(validator.validateSchema({ code: "ab" }, codeSchema).errors.map((error) => error.code)).toEqual([
        "minLength"
      ]);
    });

    test("other fields are still checked when one field stops early", () => {
      const validator = new InputValidator();
      const output = validator.validateSchema(
        { routing: "0".repeat(50_000), email: "bad", name: "" },
        {
          ...schema,
          email: { required: true, pattern: /^[^@\s]+@[^@\s]+$/ },
          name: { required: true }
        }
      );
      expect(output.errors).toEqual([
        { field: "routing", code: "maxLength", message: "routing must be at most 9" },
        { field: "email", code: "pattern", message: "email format is invalid" },
        { field: "name", code: "required", message: "name is required" }
      ]);
    });
  });

  test("moderate profile drops class unless the class name is allowlisted", () => {
    const overlay = '<div class="fixed inset-0 z-50 bg-white">Session expired</div>';
    expect(new InputSanitizer("moderate").sanitizeHTML(overlay)).toBe("<div>Session expired</div>");

    const sanitizer = new InputSanitizer("moderate", { allowedClasses: ["highlight", "muted"] });
    expect(sanitizer.sanitizeHTML('<span class="highlight fixed inset-0 highlight">x</span>')).toBe('<span class="highlight">x</span>');
    expect(sanitizer.sanitizeHTML('<span class="fixed">x</span>')).toBe("<span>x</span>");
    expect(sanitizer.sanitizeHTML('<span class="muted&#x20;highlight">x</span>')).toBe('<span class="muted highlight">x</span>');
  });

  test("validateEmail keeps its rules and runs in linear time on many dots (no ReDoS)", () => {
    const validator = new InputValidator();
    for (const ok of ["user@example.com", "a@b.c", "first.last+tag@sub.example.co.uk"]) expect(validator.validateEmail(ok)).toBe(true);
    for (const bad of ["", null, "@b.c", "a@.c", "a@b.", "a@bc", "a@@b.c", "a@b.c@d", "a b@c.d", "a@b.c\n"]) {
      expect(validator.validateEmail(bad)).toBe(false);
    }
    const start = performance.now();
    expect(validator.validateEmail("a@" + "a.".repeat(200000) + "@")).toBe(false);
    expect(performance.now() - start).toBeLessThan(500);
  });
});

describe("A03 sanitizer: character references in text", () => {
  const inputs = [
    "Tom & Jerry <b>bold</b>",
    "&lt;script&gt;alert(1)&lt;/script&gt;",
    "a &amp; b &nbsp; &#60;img src=x onerror=alert(1)&#62; &#x3c;svg onload=1&#x3e;",
    "<a href=\"https://x.example/?a=1&b=2\">link</a> &copy; 2026",
    "&amp without semicolon & < > \" '"
  ];

  test.each(["strict", "moderate"])("%s output is idempotent: sanitizing twice gives the same result", (profile) => {
    const sanitizer = new InputSanitizer(profile);
    for (const input of inputs) {
      const once = sanitizer.sanitizeHTML(input);
      expect(sanitizer.sanitizeHTML(once)).toBe(once);
    }
  });

  test("keeps existing character references and encodes bare & < >", () => {
    const sanitizer = new InputSanitizer("moderate");
    expect(sanitizer.sanitizeHTML("Tom &amp; Jerry &nbsp; &#38; &#x26;")).toBe("Tom &amp; Jerry &nbsp; &#38; &#x26;");
    expect(sanitizer.sanitizeHTML("Tom & Jerry")).toBe("Tom &amp; Jerry");
    expect(sanitizer.sanitizeHTML("&amp")).toBe("&amp;amp");
  });

  test("encoded markup in text stays text", () => {
    const sanitizer = new InputSanitizer("moderate");
    const result = sanitizer.sanitizeHTML("&lt;img src=x onerror=alert(1)&gt; &#60;script&#62;");
    expect(result).not.toMatch(/<img|<script/i);
    expect(result).toBe("&lt;img src=x onerror=alert(1)&gt; &#60;script&#62;");
  });
});
