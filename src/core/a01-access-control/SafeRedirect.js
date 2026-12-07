import { SecurityError, SecurityErrorCode } from "../error/SecurityError.js";

// Base for resolving internal paths. Its origin is compared after resolution,
// so a value that escapes to another host is detected.
const INTERNAL_BASE = "https://owl-redirect.invalid";
const INTERNAL_ORIGIN = new URL(INTERNAL_BASE).origin;
const WEB_PROTOCOLS = new Set(["http:", "https:"]);

/**
 * True when `value` contains a C0 control character or DEL. Browsers remove
 * tab, CR and LF from URLs before parsing them, which turns `/\t/evil.example`
 * into `//evil.example`, and CR/LF in a `Location` header can start a new header.
 * @param {string} value
 */
function hasControlCharacter(value) {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

/**
 * True when `value` starts with exactly one `/` that is not followed by `/` or
 * `\`. Browsers read `//host` as a link to another site and treat `\` like `/`.
 * @param {string} value
 */
function startsWithSingleSlash(value) {
  return value[0] === "/" && value[1] !== "/" && value[1] !== "\\";
}

/**
 * Decodes every `%XX` escape into the character with that code, one byte at a
 * time. Unlike `decodeURIComponent()` it never throws, so invalid UTF-8 or a
 * stray `%` elsewhere in the value can't stop the escapes from being decoded.
 * @param {string} value
 */
function decodeEscapes(value) {
  return value.replace(/%([0-9a-f]{2})/gi, (_match, hex) => String.fromCharCode(parseInt(hex, 16)));
}

/**
 * True when `path` would not stay on the current site: it contains a control
 * character, does not start with a single `/`, or resolves (after dot segments)
 * to a pathname starting with `//` or `/\`.
 * @param {string} path
 */
function leavesSite(path) {
  if (hasControlCharacter(path) || !startsWithSingleSlash(path)) return true;
  const resolved = new URL(path, INTERNAL_BASE);
  return resolved.origin !== INTERNAL_ORIGIN || !startsWithSingleSlash(resolved.pathname);
}

/**
 * Checks a same-site path and returns its normalized form, or the reason it is
 * rejected.
 * @param {string} value
 * @returns {{url: string} | {reason: string}}
 */
function checkInternalPath(value) {
  if (!startsWithSingleSlash(value)) return { reason: "protocol_relative" };

  const resolved = new URL(value, INTERNAL_BASE);
  // Dot segments can collapse into a leading `//` (`/a/..//evil.example` has the
  // pathname `//evil.example`); sent as a `Location`, that leaves the site.
  const url = resolved.pathname + resolved.search + resolved.hash;
  if (resolved.origin !== INTERNAL_ORIGIN || !startsWithSingleSlash(url)) {
    return { reason: "protocol_relative" };
  }

  // The path part (before `?` or `#`) is checked again after one more round of
  // percent-decoding: a proxy or framework that decodes it again would otherwise
  // turn `/%2F%2Fevil.example` into `//evil.example`. The query and fragment are
  // left alone, since they legitimately carry encoded values.
  const pathEnd = value.search(/[?#]/);
  const path = pathEnd === -1 ? value : value.slice(0, pathEnd);
  if (leavesSite(decodeEscapes(path)) || leavesSite(decodeEscapes(resolved.pathname))) {
    return { reason: "encoded_redirect" };
  }
  return { url };
}

/**
 * Parses an absolute http(s) URL, or returns the reason it is rejected.
 * @param {string} value
 * @returns {{url: URL} | {reason: string}}
 */
function parseWebUrl(value) {
  if (!URL.canParse(value)) return { reason: "not_allowed" };
  const url = new URL(value);
  if (!WEB_PROTOCOLS.has(url.protocol)) return { reason: "disallowed_scheme" };
  if (url.username || url.password) return { reason: "credentials" };
  return { url };
}

function misconfigured(option, message, entry) {
  return new SecurityError(SecurityErrorCode.MISCONFIGURATION, message, entry === undefined ? { option } : { option, entry });
}

/**
 * @param {unknown} list
 * @param {string} option
 * @returns {string[]}
 */
function stringList(list, option) {
  if (list === undefined) return [];
  if (!Array.isArray(list) || list.some((entry) => typeof entry !== "string")) {
    throw misconfigured(option, `${option} must be an array of URL strings`);
  }
  return list;
}

/**
 * Validates `resolveSafeRedirect()` options and returns them normalized: origins
 * as `URL.origin` strings, exact URLs as `URL.href` strings.
 *
 * @param {SafeRedirectOptions} [options]
 * @returns {{allowOrigins: Set<string>, allowUrls: Set<string>, fallback: string}}
 */
function normalizeRedirectOptions({ allowOrigins, allowUrls, fallback = "/" } = {}) {
  const origins = new Set();
  for (const entry of stringList(allowOrigins, "allowOrigins")) {
    const parsed = parseWebUrl(entry);
    if (!("url" in parsed)) {
      throw misconfigured("allowOrigins", "allowOrigins entries must be http(s) origins without credentials", entry);
    }
    const { url } = parsed;
    // An origin with a path would read as "only these pages" but allow the whole site.
    if (url.pathname !== "/" || url.search || url.hash) {
      throw misconfigured("allowOrigins", "allowOrigins entries must be origins only; use allowUrls for specific pages", entry);
    }
    origins.add(url.origin);
  }

  const urls = new Set();
  for (const entry of stringList(allowUrls, "allowUrls")) {
    const parsed = parseWebUrl(entry);
    if (!("url" in parsed)) {
      throw misconfigured("allowUrls", "allowUrls entries must be absolute http(s) URLs without credentials", entry);
    }
    urls.add(parsed.url.href);
  }

  if (typeof fallback !== "string") throw misconfigured("fallback", "fallback must be a string");
  const checked = { allowOrigins: origins, allowUrls: urls, fallback };
  const decision = decide(fallback, checked);
  if (!decision.allowed) {
    throw misconfigured("fallback", "fallback must be an internal path or an allowed URL", fallback);
  }
  checked.fallback = decision.url;
  return checked;
}

/**
 * @param {unknown} target
 * @param {{allowOrigins: Set<string>, allowUrls: Set<string>}} policy
 * @returns {{allowed: true, url: string, reason: string} | {allowed: false, reason: string}}
 */
function decide(target, { allowOrigins, allowUrls }) {
  if (typeof target !== "string") return { allowed: false, reason: "not_a_string" };
  if (target === "") return { allowed: false, reason: "empty" };
  if (hasControlCharacter(target)) return { allowed: false, reason: "control_character" };
  // Browsers strip leading and trailing spaces, so ` //evil.example` is `//evil.example`.
  if (target.trim() !== target) return { allowed: false, reason: "whitespace" };

  if (target[0] === "/" || target[0] === "\\") {
    const internal = checkInternalPath(target);
    return "url" in internal ? { allowed: true, url: internal.url, reason: "internal_path" } : { allowed: false, ...internal };
  }

  const parsed = parseWebUrl(target);
  if (!("url" in parsed)) return { allowed: false, reason: parsed.reason };
  const { url } = parsed;
  if (allowUrls.has(url.href)) return { allowed: true, url: url.href, reason: "allowed_url" };
  if (allowOrigins.has(url.origin)) return { allowed: true, url: url.href, reason: "allowed_origin" };
  return { allowed: false, reason: "not_allowed" };
}

/**
 * @typedef {Object} SafeRedirectOptions
 * @property {string[]} [allowOrigins] origins (scheme, host and port) whose
 *   pages may be redirected to, e.g. `"https://docs.example"`
 * @property {string[]} [allowUrls] exact absolute URLs that may be redirected to
 * @property {string} [fallback] used when the target is not allowed; must
 *   itself be an internal path or allowed. Defaults to `"/"`.
 */

/**
 * @typedef {Object} SafeRedirectDecision
 * @property {string} url the value to send in the `Location` header: the
 *   normalized target when it is allowed, otherwise the fallback
 * @property {boolean} allowed whether the target itself was allowed
 * @property {string} reason `internal_path`, `allowed_origin` or `allowed_url`
 *   when allowed; otherwise why the target was rejected (`not_a_string`, `empty`,
 *   `control_character`, `whitespace`, `protocol_relative`, `encoded_redirect`,
 *   `disallowed_scheme`, `credentials` or `not_allowed`)
 */

/**
 * Decides where to send a user who asked to be redirected to `target` (for
 * example `req.query.to`). Allowed are internal paths (exactly one leading `/`
 * not followed by `/` or `\`), URLs whose origin is in `allowOrigins`, and URLs
 * equal to an entry of `allowUrls`. Everything else resolves to `fallback`.
 *
 * Origins and URLs are compared exactly after parsing with the WHATWG URL
 * parser, so host case and default ports don't matter, and an allowed URL that
 * merely appears inside another URL (`https://evil.example?x=https://docs.example`)
 * does not match. `allowUrls` entries match the whole URL, including its query
 * and fragment; `https://a.example/x` and `https://a.example/x/` are different.
 *
 * The returned `url` contains no control characters, so it is safe to put in a
 * `Location` header. Throws `MISCONFIGURATION` for invalid options.
 *
 * @param {unknown} target
 * @param {SafeRedirectOptions} [options]
 * @returns {SafeRedirectDecision}
 */
export function resolveSafeRedirect(target, options) {
  const policy = normalizeRedirectOptions(options);
  const decision = decide(target, policy);
  if (decision.allowed) return { url: decision.url, allowed: true, reason: decision.reason };
  return { url: policy.fallback, allowed: false, reason: decision.reason };
}
