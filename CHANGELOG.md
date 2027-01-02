# Changelog

<p align="center">
  <a href="https://github.com/OWASP/www-project-webshield-library/releases"><img src="https://img.shields.io/github/v/release/OWASP/www-project-webshield-library?sort=semver" alt="Latest Release" /></a>
  &nbsp;
  <img src="https://img.shields.io/badge/versioning-semver-blue" alt="Semver" />
</p>

All notable changes to this project are documented in this file.
This project follows [Semantic Versioning](https://semver.org/).

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

---

## [Unreleased]

### Added

- A01: `resolveSafeRedirect(target, { allowOrigins, allowUrls, fallback })` in core, `checkRedirect()` in `@owasp-webshield/node` and `safeRedirect(res, target, options)` in `@owasp-webshield/express`, against open redirects. Only internal paths, origins in `allowOrigins` (compared exactly after URL parsing, so host case doesn't matter) and exact URLs in `allowUrls` are followed; protocol-relative and backslash paths, control characters, credentials in the URL, non-http(s) schemes and paths that turn protocol-relative after dot-segment resolution or one more percent-decode go to the fallback, and the server helpers log the attempt as `security.redirect_blocked`.
- A07: `createJwtVerifier({ algorithms, key, issuer, audience, clockToleranceSeconds, requireExp, maxTokenLength, toSession })` in `@owasp-webshield/node` (re-exported by `@owasp-webshield/express`), for `requireAuth({ verifyToken: (token) => verifier.verify(token) })`. The server's `algorithms` list decides which signing methods are accepted, never the token: `alg: "none"` in any casing is rejected (and can't be listed), PEM text is always parsed as an asymmetric key, so an RSA public key can't be used as an HS256 secret, and each listed algorithm must fit the key at startup (`MISCONFIGURATION` otherwise, which stops `["RS256", "HS256"]` with an RSA key). The signature is checked with `node:crypto` against the configured key only, then `exp` (required by default), `nbf`, `iss` and `aud`, with an optional clock skew. Every rejection is the same `AUTH_REQUIRED` 401 with the message "Invalid or expired token"; the cause is in `details.reason`, which `errorHandler({ logger })` logs and never sends.
- A10: `SSRFGuard` accepts an `allowHosts` option supporting exact and single-level wildcard host matching (`*.domain.com`), and enforces HTTPS by default.
- A10: public `isAllowedUrl(url, options)` utility for synchronous SSRF policy checks with hostname normalization (case, trailing dots, IDN/IDNA).
- A10: `SSRFGuard.createPinnedLookup()` and `createSafeLookup(pinned)` support pinning connections to validated IP addresses to prevent DNS rebinding while preserving TLS SNI and hostname verification.
- A06: `NpmAuditProvider`, a `DependencyRiskScanner` provider backed by `npm audit --json` that normalizes audit reports into `{ name, severity, currentVersion, range, fixedVersion }` findings and fails closed on malformed output or subprocess failures.
- `validateSchema` accepts `unknownKeys: "allow" | "reject" | "strip"` for
  fields the schema does not list, `min` / `max` / `integer` on number rules,
  `equals` for cross-field equality, and nested `type: "object"` / `type:
  "array"` rules with `schema`, `items` and `maxItems`. Depth (`maxDepth`) and
  item (`maxItems`) caps bound the work a payload can cause, and errors carry
  dotted paths (`items[1].sku`). The Node adapter's `allowUnknownFields: false`
  now maps to `unknownKeys: "reject"`, and the Express `validate()` middleware
  writes a stripped body back to `req.body`.

`type: "object"` without a nested `schema` still accepts arrays, as it did
before; only the new nested form is strict.

- **Runtime security benchmark (issue #54):** 16 attack scenarios reproducing weaknesses documented in the Juice Shop and NodeGoat traceability matrices run against isolated local targets in two modes — upstream wiring (baseline) and the same route with OWL wired in — covering every OWASP A01–A10 category, with a legitimate-traffic check per scenario. Run by `npm test`; results, gaps (SQL injection, IDOR, brute force) and reproduction steps are documented in `docs/benchmarks/runtime-verification.md`. 13 of the 16 attacks are blocked under OWL, 3 are recorded as coverage gaps.
- **Actual-application benchmark (issue #54):** the same 16 scenarios additionally run against the real pinned applications — OWASP Juice Shop v20.2.0 (`1618a61`) and OWASP NodeGoat (`c5cb68a`) — each started twice: as shipped (baseline) and through `scripts/benchmark-apps/wiring` preloads that apply the documented OWL control to the upstream routes. `npm run benchmark:apps:setup` prepares the environment (pinned source downloads, builds, a `mongo:4.4` container); `npm run benchmark:apps` runs 32 checks (16 probes × 2 modes) with per-probe evidence and exits non-zero on any mismatch or failed legitimate-flow check. Results: 13 blocked, 3 documented gaps, 0 mismatches, all 22 runnable legitimate checks passing — see `docs/benchmarks/upstream-verification.md`.

### Security

- A03: `InputValidator.validateSchema` no longer tests a field's `pattern` once the value has failed its `type`, `minLength` or `maxLength` check. Before, a `maxLength` rule reported the oversized value and then still ran the regex on all of it, so a backtracking pattern such as `/^([0-9]+)+#$/` could block the event loop for seconds even with a length limit in place (roadmap R2). Behavior change: a value that fails its type or length check no longer also gets a `pattern` error. The check order is documented in the API reference.
### Fixed

- A08/A10: `HTTPClient` and `SafeFetcher` follow only Fetch redirect statuses, leaving other 3xx responses unchanged even when they have a `Location` header.
- A03: `InputValidator.validateLength()` measures `0` and `false` as their string values instead of treating them as empty input.
### Security

- A07: the React adapter's `AuthProvider` and the Vue adapter's `createOwl()` no longer miss a token's expiry. Their expiry timer could fire a millisecond before `Date.now()` reached `expiresAt`, when the token still counted as valid, and no further check was scheduled, so `isAuthenticated` stayed `true` and `installOwlRouterGuard()` left the user on a protected page with an expired token. The timer now checks again and waits out the remainder.

## [2.0.0] — 2026-10-04

### Added

- **`@owasp-webshield/node` (new package, first release):** framework-neutral server functions for a Node `IncomingMessage` or a Fetch `Request`: per-request `authenticate()` (the app's `verifyToken` looks up the session), `assertPermission()` (any role, with ACL deny-overrides), `verifyCsrf()` (synchronizer token, or a double-submit cookie that is rejected when sent twice), `assertValidInput()` (with an optional unknown-field check against mass assignment), `sanitizeFields()`, `securityHeaders()`, the `assertHardened()` startup gate, `assertSafeOutboundUrl()`, `toErrorResponse()` (5xx messages are never exposed) and `logRequestError()`.
- **`@owasp-webshield/express` (new package, first release):** Express 4/5 middleware over `@owasp-webshield/node`: `securityHeaders`, `requireAuth`, `requirePermission`, `csrfProtection`/`issueCsrfToken`, `validate`, `sanitizeBody`, `guardOutboundUrl` and `errorHandler`. Async failures reach `errorHandler` on Express 4 too.
- **`@owasp-webshield/vue` (new package, first release):** Vue 3.3+ adapter mirroring the React adapter. `createOwl()` plugin (and `provideOwl()` for a subtree) instead of `<OwlProvider>`; reactive `useAuth()`/`useAuthToken()` that follow login, logout, refresh and token expiry; `usePermission()` taking refs or getters; composables for every A01–A10 category; `AuthGate`, `PermissionGate`, `SanitizedText` and `SecurityAlert`. Two Vue-only additions: `v-safe-html`, a sanitizing replacement for `v-html` (also in server-side rendering, Vue 3.4.36+), and `installOwlRouterGuard()`/`createOwlRouterGuard()` for Vue Router 4+, driven by `meta.requiresAuth` and `meta.permission`; `installOwlRouterGuard()` also leaves a protected page when the session ends, the token expires or the permission is lost. Ships TypeScript declarations.
- **`@owasp-webshield/next` (new package, first release):** Next.js 14+ App Router adapter over `@owasp-webshield/node` and `@owasp-webshield/react`. `withOwl(handler, options)` wraps a route handler with `auth`, `csrf`, `permission` (with resources computed from the awaited `params`), `query`/`body` validation (JSON body with a 100 KB streaming limit, 413/415 for oversized or non-JSON bodies, optional sanitizing and an unknown-field check), an `outboundUrl` SSRF check and security headers. Failures become JSON error responses, and Next.js's `redirect()`/`notFound()` errors pass through. Also: `guardCsrf()` and `ensureCsrfCookie()` for middleware, `issueCsrfToken()` (through `NextResponse.cookies`, so later cookie changes don't drop it), `securityHeadersConfig()` for `next.config.js` with a CSP that Next.js pages can run under, `cookieToken()` for cookie sessions, `createServerAuth()` in `@owasp-webshield/next/server` for Server Components and Server Actions, and `@owasp-webshield/next/client`, the React adapter as a `"use client"` module. Ships TypeScript declarations.
- Examples: **`owl-enabled-nextjs-expense-portal`**, an expense-claims portal on the Next.js App Router and `@owasp-webshield/next`, covering the bugs such apps typically ship with: claim scopes that return 404 for someone else's claim (IDOR), segregation of duties and a manager approval limit, the claim lifecycle and duplicate detection, mass-assignment-proof schemas, sanitized rich-text comments, login CSRF and session-bound CSRF tokens, Server Actions that check their caller, PBKDF2 sign-in with lockout and a per-IP throttle, AES-256-GCM payout accounts with audited reveals, an SSRF-guarded receipt import with magic-byte checks and sandboxed downloads, and a startup hardening check that stops the process. Covered by service tests and HTTP tests against the production build, including Server Actions posted without JavaScript.
- Examples: **`owl-enabled-vue-express-incident-desk`**, a full-stack reference app (Vue 3 on `@owasp-webshield/vue`, Express 5 on `@owasp-webshield/express`) with every category A01–A10 enforced end to end: PBKDF2 sign-in with lockout, per-IP rate limits and no user enumeration, server-side sessions, per-session CSRF tokens delivered in the `XSRF-TOKEN` cookie, per-incident ACL locks, encrypted private notes, an SSRF-guarded webhook test, a redacted audit log and API tests for each control.
- Examples: `owl-enabled-node-secrets-app`'s server uses `@owasp-webshield/node` for authentication, CSRF, security headers, error responses and the boot-time hardening check, instead of its own helpers.

### Security

- Examples: `owl-enabled-node-secrets-app`, `owl-enabled-vue-express-incident-desk` and `owl-enabled-nextjs-expense-portal` only accept connections from the local machine (`127.0.0.1`) by default. They listened on every network interface, so anyone on the same network could reach a demo whose login is password-free or whose passwords are published; set `HOST` (or `-H` for Next.js) to expose one deliberately.
- Releases: `npm publish` runs with `--ignore-scripts`, so no lifecycle script (and no third-party dev dependency) runs while the npm token is in the environment. The release workflow runs the checks and the build in earlier steps without the token.
- A03: `InputSanitizer` no longer re-encodes character references already present in text. `Tom &amp; Jerry` used to come out as `Tom &amp;amp; Jerry` (displayed as "Tom &amp; Jerry"), and sanitizing twice, on input and again on output, changed the result every time. Bare `&`, `<` and `>` are still encoded, and encoded markup such as `&lt;script&gt;` still renders as text. Output is now idempotent: sanitizing it again returns it unchanged.
- Examples: `owl-enabled-node-secrets-app`'s API no longer lets the request body override the caller's role. `POST /secrets` spread the body after the session's role, so a `viewer` sending `"role": "admin"` could create secrets. It also kept one global session shared by every caller; each login now gets its own server-side session and CSRF token, with logout, expiry, a 64 KB body limit and URL-decoded route parameters, covered by `npm test`.
- A10: `SSRFGuard.createSafeLookup()` validates resolved addresses at socket-connect time, and `SafeFetcher` accepts a `dispatcher` to pin connections to them. This closes the DNS-rebinding race between `assertResolvedSafe()` and `fetch`'s own lookup.
- A08: `HTTPClient` with an `outboundRequestPolicy` no longer lets `fetch` auto-follow redirects. Every hop is DNS-validated, the policy's hop limit applies, and `Authorization`/`X-CSRF-Token`/`Cookie` are stripped on cross-origin redirects.
- A03: `InputSanitizer` (moderate profile) no longer allows `javascript:` URLs preceded by control characters (e.g. `&#1;javascript:`), which browsers ignore when reading the scheme. Out-of-range numeric entities no longer throw a `RangeError`; they decode to U+FFFD as in browsers.
- A08: `HTTPClient` resolves request URLs the way `fetch` does before attaching credentials. URLs such as `" https://evil"`, `//evil` or `/\evil` previously passed as "relative" when `baseUrl` was empty (the `useSecureHttpClient` default) and received the Bearer and CSRF tokens.
- A10: `SafeFetcher` strips `Authorization`/`Proxy-Authorization`/`Cookie`/`X-CSRF-Token` when a redirect leaves the current origin, and turns a 303 (or a 301/302 after POST) into a bodiless GET, as native `fetch` does.
- A01: `ACLManager` now enforces deny-overrides across rules: a wildcard `deny` beats a direct `allow`. Rule keys can no longer collide through `:` in action or resource names, and `RBACManager.can()` rejects actions containing `:`.
- A06: `DependencyRiskScanner.passesPolicy()` normalizes severities (case-insensitive, npm's `moderate`/`info`) and blocks findings whose severity is still unrecognized. `ComponentPolicy` compares versions by semver precedence and blocks missing or unparsable versions (`v1.0.0`, `2.0.0-beta.1` and `undefined` previously passed a `2.0.0` minimum).
- A08: credentialed `HTTPClient` requests (with `Authorization` or `X-CSRF-Token`) no longer let `fetch` auto-follow redirects, even without an `outboundRequestPolicy`. `fetch` forwards custom headers such as `X-CSRF-Token` to a cross-origin redirect target; redirects are now followed manually, with credentials stripped when the origin changes.
- A07: a token refresh that is still in flight when `clearTokens()` (logout) or `setTokens()` (a new login) runs no longer writes its result back. Previously a logout during a refresh signed the user back in. The stale refresh rejects with `AUTH_REQUIRED`.
- React: the adapter imports `@owasp-webshield/core` from its package root instead of `modules/*` paths, so apps bundle one copy of the library instead of two. Previously `instanceof SecurityError` returned `false` for errors thrown through adapter hooks such as `useSecureHttpClient`. `SecurityError` also matches `instanceof` across copies of the package (e.g. two installed versions) through a `Symbol.for` brand.
- A03: `InputValidator.validateEmail()` no longer uses a regex that backtracks quadratically on domains with many dots (about 1 s for a 40,000-character input). It is now a linear check that accepts exactly the same strings.
- A10: `SSRFGuard.assertResolvedSafe()` fails closed when a resolver returns no addresses. `validateUrl()` also blocks `localhost.`, `*.localhost`, IPv4-compatible `::a.b.c.d`, IPv6 multicast (`ff00::/8`), site-local (`fec0::/10`), local-use NAT64 (`64:ff9b:1::/48`) and 6to4 addresses that embed a blocked IPv4 address.

### Changed

- A08/A10: under Node, `HTTPClient` with an `SSRFGuard` policy resolves DNS before each request, so hostnames that don't resolve (such as fake domains in tests) now fail with `SSRF_BLOCKED: Host could not be resolved`. Pass a `resolveHost` option in tests. Browsers are unaffected.
- A10: a custom `resolveHost` that returns `[]`, `null` or a non-array now blocks the request instead of allowing it.
- **A02 (breaking for stored data):** the default PBKDF2 work factor is now 600,000 iterations of HMAC-SHA256, per the OWASP Password Storage Cheat Sheet (210,000 is its figure for SHA-512). A key derived from the same password and salt with default settings is different from 1.0.x. To decrypt existing data, pass `new CryptoManager({ iterations: 210000 })`, then re-encrypt under the new default.
- **React (breaking): `useSecureHttpClient()` no longer makes up a CSRF token in the browser.** The server couldn't validate it. The hook now sends the server's `XSRF-TOKEN` cookie (double-submit, read on every request; `csrfCookieName` renames it, `null` disables it) or the token in a `csrfManager` you pass. It also accepts `allowedOrigins` and `outboundRequestPolicy`. New in core: `CSRFTokenManager.prototype.setToken()` for server-issued tokens and `CSRFTokenManager.fromCookie()`.
- A03: the moderate sanitizer profile no longer keeps `class` attributes, which let user content borrow the page's CSS (for example a full-page overlay). Allow specific class names with `new InputSanitizer("moderate", { allowedClasses: [...] })`, or the `allowedClasses` prop on `SanitizedText`.
- A08: in browsers, a credentialed `HTTPClient` request that gets redirected now fails with `CREDENTIAL_LEAK_BLOCKED`, because the browser hides the redirect target. Pass `redirect: "follow"` in the request options to accept forwarding the credentials, or request the final URL directly.
- A07: `refreshIfNeeded()` rejects with `AUTH_REQUIRED` when the session was cleared or replaced while the refresh was in flight.
- A06: `passesPolicy()` throws `INVALID_INPUT` for an unknown threshold (previously every finding was blocked). `ComponentPolicy` throws `MISCONFIGURATION` for a `minVersions` entry that isn't a valid version, and returns `reason: "unparsable_version"` for a package version it can't parse.
- A01: `ACLManager.setPolicy()` throws `INVALID_INPUT` for an effect other than `"allow"` or `"deny"`. It still replaces the rule for the exact same resource/action pair, so toggling a rule (freeze/unfreeze) keeps working.
- A02: `SecretPolicy.minimumEntropyBits()` scores predictable segments (common passwords, years, character sequences, keyboard runs) at a small fixed cost instead of per character, so `Password123!` now scores 23 bits instead of 72. Scores for random-looking secrets are unchanged; existing thresholds may now reject secrets they used to accept.
- A05: `SecurityConfigManager` defaults `cookies.httpOnly` to `true` and reports new findings: `reflected_cors` (`cors.origin: true`), `credentialed_any_origin_cors` (wildcard or reflected origin with `credentials: true`), `wildcard_cors` for an origin array containing `"*"`, and `cookie_not_httponly`.
- A09: `SecurityLogger` also redacts fields named like `passwd`, `pwd`, `apiKey`/`api_key`, `privateKey`, `accessKey`, `credential`, `session` and `bearer`, plus `Bearer`/`Basic` authorization values and URLs with a credential in the query or fragment (`?code=`, `#access_token=`, ...).
- A08: `CSRFTokenManager.validate()` rejects tokens that aren't printable ASCII. Previously non-ASCII lookalikes of the real token could compare equal.
- A08: `HTTPClient` with an `outboundRequestPolicy` throws `SSRF_BLOCKED` for a browser `opaqueredirect` response, instead of returning a blank status-0 response with an `INVALID_INPUT` error.
- React: `SanitizedText` renders the sanitizer's output as HTML. It was passed as a text child, so it was escaped twice (`Tom &amp; Jerry`) and moderate-profile tags showed up as literal text.

### Fixed

- A08: `HTTPClient` keeps request headers passed as a `Headers` object or an array of `[name, value]` pairs. They were spread like a plain object, so a `Headers` object lost every header (only the CSRF and `Authorization` headers OWL adds were sent) and pairs became numbered keys. Requests went out without the caller's `Content-Type` or custom auth headers.
- React: `withSecurityHeaders()` keeps headers passed as a `Headers` object or an array of `[name, value]` pairs. They were spread like a plain object, so a `Headers` object lost every header (including `Authorization`) and an array became numeric keys. Its TypeScript declaration now returns `RequestInit`.
- Workspaces: `src/adapters/node` and `src/adapters/express` are registered as npm workspaces again. They were dropped from `package.json`, so a fresh `npm ci` didn't link `@owasp-webshield/node`, and `@owasp-webshield/express` couldn't resolve it outside Jest.
- A07: `TokenManager.refreshIfNeeded()` shares one in-flight refresh between concurrent callers, so a rotating refresh token is presented once. It keeps the current refresh token when `onRefresh` doesn't return a new one.
- A03: `InputSanitizer` output is always balanced: stray closing tags are dropped, non-void `<tag/>` opens the tag as browsers do, and unclosed tags are closed.
- A03: `InputValidator.validateSchema()` gives stable results for patterns with the `g`/`y` flag.
- A04: `ThreatModelGuard` no longer throws for state names such as `constructor` or `__proto__`.
- React: `usePermission()` and `PermissionGate` allow when any of the session's roles grants the permission (previously only `roles[0]` was checked).
- React: `useSafeFetcher()`, `useCryptoManager()` and `useHardeningReport()` keep their instance across renders when the config is structurally equal, instead of rebuilding it on every render for inline config objects.
- CI: every GitHub Action is pinned to a commit SHA, checkouts don't persist the `GITHUB_TOKEN`, the todo-app deploy uses `npm ci`, and `netlify-cli` is pinned to an exact version in the step that holds the Netlify token.
- Demos: the Netlify sites for both example apps send a strict Content-Security-Policy plus `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, HSTS and COOP. The docs site gets the same headers with a CSP that allows VitePress's inline scripts.
- Docs: `PermissionGate`, `usePermission` and `AuthGate` are documented as UI-only; the server must authorize every request. The docs now explain where CSRF tokens have to come from.
- Docs: the pinned `Agent` must be dedicated to untrusted URLs (pooled sockets skip the lookup), and the Node example warns that its `/login` route issues sessions without credentials.
- A08: `HTTPClient` and `withSecurityHeaders()` no longer send `X-Frame-Options`/`X-Content-Type-Options` as *request* headers (they only apply to responses). `withSecurityHeaders()` now sets `credentials: "same-origin"` and `referrerPolicy: "strict-origin-when-cross-origin"`.
- A08/A10: the default `fetch` is now called unbound, avoiding "Illegal invocation" errors in browsers.
- Docs: removed links to non-existent deployment, CI-gate, and docs-site pages.
- Types: `@owasp-webshield/node` and `@owasp-webshield/express` ship TypeScript declarations (`types` in `package.json`). TypeScript projects importing them previously failed with TS7016, even with `skipLibCheck`. The Express declarations also add `req.owl` (`session`, `outboundUrl`) to Express's `Request` type.
- Types: `@owasp-webshield/react`'s declarations no longer import `../../core/...` paths that only exist inside this repository, and `useSecureHttpClient()` declares all of its options (`fetchImpl`, `allowedOrigins` and `outboundRequestPolicy` were missing) and returns `HTTPClient`.
- A02: the browser build exports `DEFAULT_PBKDF2_ITERATIONS`, like the Node build, so shared client/server code can import it from the package root.
- Packaging: `@owasp-webshield/core` no longer includes the adapters' declaration files (`dist/react`, `dist/vue`).
- Packaging: `@owasp-webshield/node` and `@owasp-webshield/express` are ESM-only and now declare `engines: "^20.19.0 || >=22.12.0"`, the versions where `require()` can load them from CommonJS.

## [1.0.0] — 2026-09-21 (first release as `@owasp-webshield/core` / `@owasp-webshield/react`)

This is the first published version under the current package names. The project was
previously developed and published as `@owasp-core/owl`/`@owasp-core/owl-react`
(versions `0.1.0`–`1.0.4`) under a different package identity. Starting at `1.0.0` rather
than `0.1.0` reflects that the code itself is already mature (full A01–A10 coverage, real
security fixes, 87 tests) — this is a fresh package identity, not an immature first cut.


### What this release includes

**Core (`@owasp-webshield/core`)** — full A01–A10 API:
- A01: `RBACManager`, `ACLManager`, `PermissionChecker` with deny-overrides conflict resolution.
- A02: `CryptoManager` (AES-256-GCM), `PBKDF2Adapter`, `Argon2Adapter` plugin pattern, `SecretPolicy`, `generateSalt`. `CryptoManager`/`KDFAdapters` are genuinely Node-only (no synchronous, browser-portable AES-GCM/PBKDF2 exists) — see the browser bundling note below.
- A03: `InputSanitizer` (tokenizer-based allowlist, strict/moderate profiles — closes bypasses via unclosed `<script>` tags, `/`-separated event handlers, and obfuscated `javascript:` URLs), `InputValidator` (schema, email, URL, length).
- A04: `ThreatModelGuard` (state transitions + abuse rules), `DesignChecklist`.
- A05: `SecurityConfigManager`, `HardeningReporter`.
- A06: `DependencyRiskScanner`, `ComponentPolicy`.
- A07: `AuthManager`, `TokenManager` (refresh hook, expiry scheduling, event emission).
- A08: `CSRFTokenManager` (Web Crypto-based — `globalThis.crypto.getRandomValues` + a hand-written constant-time comparison, no `node:crypto` dependency, works identically in Node and browsers), `HTTPClient` (async `tokenProvider`, SSRF policy wiring, interceptors, cross-origin credential-leak protection via `allowedOrigins`).
- A09: `SecurityLogger` (redaction-first, sink-configurable, cycle-safe with a max recursion depth, JWT-shaped value-pattern redaction regardless of field name), `EventEmitter`.
- A10: `SSRFGuard` (private-IP + protocol allowlist, IPv4-mapped/expanded-IPv6 and DNS-rebinding protection via `assertResolvedSafe()`), `SafeFetcher` (manually re-validates every redirect hop instead of trusting `fetch`'s auto-follow).
- `SecurityError`/`SecurityErrorCode` — typed error surface across all modules.
- **`createOwlClient(config)`** — builds and wires `TokenManager`, `AuthManager`, `RBACManager`, `ACLManager`, `EventEmitter`, and `SecurityLogger` from one declarative config object instead of constructing and threading each manager by hand.

**React adapter (`@owasp-webshield/react`)** — category-aligned providers, hooks, and guards for A01–A10 (`AuthProvider`/`AuthGate`/`useAuth`/`useAuthToken`, `ACLProvider`/`RBACProvider`/`useACL`/`usePermission`/`PermissionGate`, `useCryptoManager`, `useInputSanitizer`/`SanitizedText`, `useThreatModelGuard`, `useHardeningReport`, `useDependencyRiskScanner`, `useSecureHttpClient`/`withSecurityHeaders`, `SecurityProvider`/`useSecurityMonitoring`/`SecurityAlert`, `useSafeFetcher`), plus:
- **`<OwlProvider>`** — composes `SecurityProvider`/`AuthProvider`/`ACLProvider`/`RBACProvider` into one component, paired with `createOwlClient()`. Validated by collapsing 4 nested providers to 1 and a dozen manual manager constructions to one call in both `owl-enabled-react-todo-app` (React) and `owl-enabled-node-secrets-app` (plain Node, proving `createOwlClient` isn't React-specific) — re-verified end to end in a real browser afterward.

**Browser bundling** — the package root works for every export, including `CryptoManager`:
- `CSRFTokenManager` (A08) has no Node-specific import at all, so it's fully real in a browser build.
- `CryptoManager`/`KDFAdapters` (A02) remain Node-only for actual encryption, but both packages ship a `"browser"`-conditioned build (respected by Vite/webpack 5+/Rollup-with-node-resolve) where they're a same-shaped stub: construction works, `.encrypt()`/`.decrypt()`/`.deriveKey()` throw a clear `SecurityError` instead of the whole bundle failing to build. `Argon2Adapter`/`generateSalt` (no `pbkdf2Sync` dependency) are fully real in the browser build.
- A `./modules/*` subpath export (mapped to unbundled `src/core/*` source) is available as an additional way to import individual files directly.
- Verified against real published tarballs (not monorepo-relative paths) for both packages: installed fresh into a scratch project, built with a real `vite build`, and executed in a real headless browser.

**Known limitation:** `CryptoManager` cannot perform real, synchronous encryption/key-derivation in a browser build — Web Crypto's encryption/derivation APIs are async-only everywhere, including in Node, so this isn't something the browser-bundling fix works around. A genuinely functional browser-side `CryptoManager` would need an async API and would be a breaking change whenever it ships.

**Examples** — `examples/owl-enabled-react-todo-app` (React, every category in one product) and `examples/owl-enabled-node-secrets-app` (plain Node, CLI + HTTP API, includes a real `npm audit`-backed `DependencyRiskScanner` provider).

**Quality gates** — `npm run check` (lint + 87 tests across 15 suites), CI matrix on Node 20/22, CodeQL + dependency review + npm audit workflows, provenance-signed npm publishes for both packages.

---
