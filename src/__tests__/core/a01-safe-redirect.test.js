import { describe, expect, test } from "@jest/globals";
import { resolveSafeRedirect } from "../../core/a01-access-control/index.js";
import { SecurityError, SecurityErrorCode } from "../../core/error/index.js";

const options = {
  allowOrigins: ["https://docs.example", "https://good.example"],
  allowUrls: ["https://github.com/juice-shop/juice-shop"],
  fallback: "/home"
};

// What a browser does with a Location header sent from https://app.example/page.
const followFrom = (location) => new URL(location, "https://app.example/page");

describe("A01 resolveSafeRedirect: allowed targets", () => {
  test.each([
    ["/account", "/account"],
    ["/", "/"],
    ["/search?q=owasp#results", "/search?q=owasp#results"],
    ["/a/../account", "/account"],
    ["/café", "/caf%C3%A9"],
    // Encoded values in the query or fragment are data, not part of the path.
    ["/search?q=%2F%2Fevil.example", "/search?q=%2F%2Fevil.example"],
    ["/compose?body=a%0Ab", "/compose?body=a%0Ab"],
    // Encoded twice: after one decode this is still a path on this site.
    ["/%252F%252Fevil.example", "/%252F%252Fevil.example"],
    ["/100%", "/100%"],
    ["/files/a%2Fb", "/files/a%2Fb"]
  ])("internal path %j is kept as %j", (target, url) => {
    expect(resolveSafeRedirect(target, options)).toEqual({ url, allowed: true, reason: "internal_path" });
    expect(followFrom(url).origin).toBe("https://app.example");
  });

  test("allows any page on an allowed origin", () => {
    expect(resolveSafeRedirect("https://docs.example/guide?x=1#top", options)).toEqual({
      url: "https://docs.example/guide?x=1#top",
      allowed: true,
      reason: "allowed_origin"
    });
  });

  test.each(["HTTPS://Docs.Example", "https://DOCS.example/Guide", "https://docs.example:443/guide"])(
    "compares the origin of %j case-insensitively and without the default port",
    (target) => {
      const decision = resolveSafeRedirect(target, options);
      expect(decision).toMatchObject({ allowed: true, reason: "allowed_origin" });
      expect(new URL(decision.url).origin).toBe("https://docs.example");
    }
  );

  test("allows an exact URL from allowUrls", () => {
    expect(resolveSafeRedirect("https://github.com/juice-shop/juice-shop", options)).toEqual({
      url: "https://github.com/juice-shop/juice-shop",
      allowed: true,
      reason: "allowed_url"
    });
    expect(resolveSafeRedirect("https://GitHub.com:443/juice-shop/juice-shop", options)).toMatchObject({
      allowed: true,
      reason: "allowed_url"
    });
  });

  test.each([
    "https://github.com/juice-shop/juice-shop/",
    "https://github.com/juice-shop/juice-shop?x=1",
    "https://github.com/juice-shop/juice-shop#readme",
    "https://github.com/juice-shop",
    "https://github.com/juice-shop/juice-shop/issues",
    "http://github.com/juice-shop/juice-shop"
  ])("allowUrls matches the whole URL, so %j is not allowed", (target) => {
    expect(resolveSafeRedirect(target, options)).toEqual({ url: "/home", allowed: false, reason: "not_allowed" });
  });

  test("defaults the fallback to /", () => {
    expect(resolveSafeRedirect("https://evil.example")).toEqual({ url: "/", allowed: false, reason: "not_allowed" });
  });
});

describe("A01 resolveSafeRedirect: blocked targets go to the fallback", () => {
  test.each([
    // The trick table from the R5 issue.
    ["//evil.example", "protocol_relative"],
    ["/\\evil.example", "protocol_relative"],
    ["\\evil.example", "protocol_relative"],
    ["\\\\evil.example", "protocol_relative"],
    ["/\t/evil.example", "control_character"],
    ["/\n/evil.example", "control_character"],
    ["/\r/evil.example", "control_character"],
    ["/account\r\nSet-Cookie: a=b", "control_character"],
    ["/\u0000/evil.example", "control_character"],
    ["https://good.example@evil.example", "credentials"],
    ["https://user@docs.example/", "credentials"],
    ["javascript:alert(1)", "disallowed_scheme"],
    ["JavaScript:alert(1)", "disallowed_scheme"],
    ["data:text/html,<script>alert(1)</script>", "disallowed_scheme"],
    ["blob:https://docs.example/1234", "disallowed_scheme"],
    ["ftp://docs.example/file", "disallowed_scheme"],
    // Leading or trailing spaces are stripped by browsers.
    [" //evil.example", "whitespace"],
    ["/account ", "whitespace"],
    // Percent-encoded variants that become `//evil.example` after one more decode.
    ["/%2F%2Fevil.example", "encoded_redirect"],
    ["/%2f%2fevil.example", "encoded_redirect"],
    ["/%5Cevil.example", "encoded_redirect"],
    ["/%09/evil.example", "encoded_redirect"],
    ["/x/%2e%2e/%2Fevil.example", "encoded_redirect"],
    ["/x/%2e%2e%2F%2Fevil.example", "encoded_redirect"],
    ["/x/..%5C%5Cevil.example", "encoded_redirect"],
    // A malformed escape or invalid UTF-8 elsewhere doesn't stop the decoding.
    ["/%2F%2Fevil.example/%FF", "encoded_redirect"],
    ["/%2F%2Fevil.example%", "encoded_redirect"],
    // Dot segments that collapse into a leading `//`.
    ["/a/..//evil.example", "protocol_relative"],
    ["/.//evil.example", "protocol_relative"],
    ["/%2e%2e//evil.example", "protocol_relative"],
    ["/a/../\\evil.example", "protocol_relative"],
    // Not a URL, or not an allowed site.
    ["https://evil.example", "not_allowed"],
    ["https://docs.example.evil.example/", "not_allowed"],
    ["https://docs.example%2eevil.example/", "not_allowed"],
    ["http://docs.example/", "not_allowed"],
    ["https://docs.example:8443/", "not_allowed"],
    ["evil.example", "not_allowed"],
    ["account", "not_allowed"],
    ["", "empty"]
  ])("%j is blocked (%s)", (target, reason) => {
    expect(resolveSafeRedirect(target, options)).toEqual({ url: "/home", allowed: false, reason });
  });

  test.each([[undefined], [null], [42], [["/a", "/b"]], [{ to: "/a" }]])(
    "a non-string target such as %j goes to the fallback without throwing",
    (target) => {
      expect(resolveSafeRedirect(target, options)).toEqual({ url: "/home", allowed: false, reason: "not_a_string" });
    }
  );

  test("NodeGoat /learn?url=https://evil.example goes to the fallback", () => {
    // NodeGoat redirects to req.query.url with no check at all.
    expect(resolveSafeRedirect("https://evil.example", { fallback: "/learn" })).toEqual({
      url: "/learn",
      allowed: false,
      reason: "not_allowed"
    });
  });

  test("Juice Shop allowlist bypass goes to the fallback", () => {
    // Juice Shop accepts any value that contains an allowed URL; here it sits in the query string.
    const target = "https://evil.example?x=https://github.com/juice-shop/juice-shop";
    expect(resolveSafeRedirect(target, options)).toEqual({ url: "/home", allowed: false, reason: "not_allowed" });
    expect(resolveSafeRedirect("https://evil.example/https://github.com/juice-shop/juice-shop", options).allowed).toBe(false);
  });

  test("every blocked decision is safe to follow and to send as a header", () => {
    for (const target of ["//evil.example", "/\\evil.example", "/\t/evil.example", "/a/..//evil.example", "/%2F%2Fevil.example"]) {
      const { url } = resolveSafeRedirect(target, options);
      expect(followFrom(url).origin).toBe("https://app.example");
      expect(url).not.toMatch(/[\r\n]/);
    }
  });
});

describe("A01 resolveSafeRedirect: options are validated", () => {
  const expectMisconfiguration = (badOptions, option) => {
    let error;
    try {
      resolveSafeRedirect("/account", badOptions);
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(SecurityError);
    expect(error.code).toBe(SecurityErrorCode.MISCONFIGURATION);
    expect(error.details).toMatchObject({ option });
  };

  test.each(["//evil.example", "https://evil.example", "javascript:alert(1)", "/\t/x", "", "home"])(
    "rejects fallback %j that is neither internal nor allowed",
    (fallback) => expectMisconfiguration({ fallback }, "fallback")
  );

  test("rejects a non-string fallback", () => expectMisconfiguration({ fallback: null }, "fallback"));

  test("accepts a fallback on an allowed origin or URL", () => {
    expect(resolveSafeRedirect("//evil.example", { allowOrigins: ["https://docs.example"], fallback: "https://docs.example/" }).url).toBe(
      "https://docs.example/"
    );
    expect(
      resolveSafeRedirect("//evil.example", { allowUrls: ["https://docs.example/start"], fallback: "https://docs.example/start" }).url
    ).toBe("https://docs.example/start");
  });

  test("rejects an allowOrigins entry with a path, so it can't silently allow the whole site", () => {
    expectMisconfiguration({ allowOrigins: ["https://github.com/juice-shop"] }, "allowOrigins");
    expectMisconfiguration({ allowOrigins: ["https://docs.example/?x=1"] }, "allowOrigins");
  });

  test.each([
    [{ allowOrigins: "https://docs.example" }, "allowOrigins"],
    [{ allowOrigins: [42] }, "allowOrigins"],
    [{ allowOrigins: ["docs.example"] }, "allowOrigins"],
    [{ allowOrigins: ["javascript:alert(1)"] }, "allowOrigins"],
    [{ allowOrigins: ["https://user:pass@docs.example"] }, "allowOrigins"],
    [{ allowUrls: ["/relative"] }, "allowUrls"],
    [{ allowUrls: ["data:text/html,x"] }, "allowUrls"],
    [{ allowUrls: "https://docs.example/x" }, "allowUrls"]
  ])("rejects %j", (badOptions, option) => expectMisconfiguration(badOptions, option));
});
