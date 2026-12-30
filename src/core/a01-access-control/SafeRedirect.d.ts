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
export function resolveSafeRedirect(target: unknown, options?: SafeRedirectOptions): SafeRedirectDecision;
export type SafeRedirectOptions = {
    /**
     * origins (scheme, host and port) whose
     * pages may be redirected to, e.g. `"https://docs.example"`
     */
    allowOrigins?: string[];
    /**
     * exact absolute URLs that may be redirected to
     */
    allowUrls?: string[];
    /**
     * used when the target is not allowed; must
     * itself be an internal path or allowed. Defaults to `"/"`.
     */
    fallback?: string;
};
export type SafeRedirectDecision = {
    /**
     * the value to send in the `Location` header: the
     * normalized target when it is allowed, otherwise the fallback
     */
    url: string;
    /**
     * whether the target itself was allowed
     */
    allowed: boolean;
    /**
     * `internal_path`, `allowed_origin` or `allowed_url`
     * when allowed; otherwise why the target was rejected (`not_a_string`, `empty`,
     * `control_character`, `whitespace`, `protocol_relative`, `encoded_redirect`,
     * `disallowed_scheme`, `credentials` or `not_allowed`)
     */
    reason: string;
};
