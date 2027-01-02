---
render_with_liquid: false
---

# OWASP Webshield Library API Reference

This page documents the public runtime API exported by `@owasp-webshield/core` and `@owasp-webshield/react`.

## End-to-End Composition

```jsx
import React from "react";
import {
  ACLManager,
  AuthManager,
  CSRFTokenManager,
  HTTPClient,
  RBACManager,
  SSRFGuard,
  TokenManager
} from "@owasp-webshield/core";
import {
  ACLProvider,
  AuthGate,
  AuthProvider,
  PermissionGate,
  RBACProvider,
  SecurityAlert,
  SecurityProvider,
  useSafeFetcher,
  useSecureHttpClient
} from "@owasp-webshield/react";

const tokenManager = new TokenManager({
  onRefresh: async (refreshToken) => ({
    accessToken: `rotated-${refreshToken}`,
    refreshToken,
    expiresAt: Date.now() + 60_000
  })
});

const authManager = new AuthManager({ tokenManager });
authManager.setSession({ userId: "u1", roles: ["editor"] });

const aclManager = new ACLManager();
const rbacManager = new RBACManager();
rbacManager.defineRole("editor", ["read:articles", "update:articles"]);
aclManager.setPolicy("articles", "delete", "deny");

function SecureArticleList() {
  const client = useSecureHttpClient({
    baseUrl: "https://api.example.com",
    tokenProvider: () => tokenManager.getAccessToken()
  });
  const safeFetcher = useSafeFetcher({ allowProtocols: ["https:"] });

  async function loadArticles() {
    const response = await client.request("/articles", { method: "GET" });
    await safeFetcher.fetch("https://cdn.example.com/articles.json");
    return response.data;
  }

  return <button onClick={loadArticles}>Load articles</button>;
}

export function App() {
  return (
    <SecurityProvider logger={logger} events={events}>
      <AuthProvider authManager={authManager}>
        <ACLProvider aclManager={aclManager}>
          <RBACProvider rbacManager={rbacManager}>
            <AuthGate fallback={<SecurityAlert level="warn" message="Please sign in" />}>
              <PermissionGate
                action="read"
                resource="articles"
                fallback={<SecurityAlert level="error" message="Access denied" />}
              >
                <SecureArticleList />
              </PermissionGate>
            </AuthGate>
          </RBACProvider>
        </ACLProvider>
      </AuthProvider>
    </SecurityProvider>
  );
}
```

## Core API

### A01 Access Control

```js
import {
  ACLManager,
  ACCESS_CONTROL_TYPES,
  PermissionChecker,
  RBACManager
} from "@owasp-webshield/core";

const rbac = new RBACManager();
rbac.defineRole("viewer", ["read:reports"]);
rbac.defineRole("analyst", ["export:reports"], ["viewer"]);
rbac.defineRole("support", ["read:*"]);

const acl = new ACLManager();
acl.setPolicy("reports", "delete", "deny");
acl.setPolicy("*", "read", "allow");

const checker = new PermissionChecker({ rbacManager: rbac, aclManager: acl });

checker.check({ role: "analyst", action: "read", resource: "reports" });
checker.check({ role: "support", action: "read", resource: "tickets" });
console.log(ACCESS_CONTROL_TYPES);
```

- `RBACManager` resolves inherited permissions and wildcard grants.
- `ACLManager` applies direct or wildcard policies with deterministic deny overrides.
- `PermissionChecker` combines RBAC and ACL and returns `{ allowed, reason, metadata }`.
- `ACCESS_CONTROL_TYPES` is a reserved runtime placeholder for category-local type exports.

#### Safe redirects

```js
import { resolveSafeRedirect } from "@owasp-webshield/core";

const options = {
  allowOrigins: ["https://docs.example"],
  allowUrls: ["https://github.com/juice-shop/juice-shop"],
  fallback: "/"
};

resolveSafeRedirect("/account", options);
// { url: "/account", allowed: true, reason: "internal_path" }
resolveSafeRedirect("HTTPS://Docs.Example/guide", options);
// { url: "https://docs.example/guide", allowed: true, reason: "allowed_origin" }
resolveSafeRedirect("https://evil.example?x=https://github.com/juice-shop/juice-shop", options);
// { url: "/", allowed: false, reason: "not_allowed" }
resolveSafeRedirect("//evil.example", options);
// { url: "/", allowed: false, reason: "protocol_relative" }
```

- `resolveSafeRedirect(target, { allowOrigins?, allowUrls?, fallback? })` returns the URL to put in the `Location` header: the normalized target if it is allowed, otherwise `fallback` (default `"/"`). It never throws for a bad target, including non-strings such as a repeated query parameter.
- Internal paths start with exactly one `/` that is not followed by `/` or `\`. A path that becomes `//host` or `/\host` after resolving dot segments, or after one more round of percent-decoding (`/%2F%2Fevil.example`), is rejected, since a proxy or framework that decodes it again would send the user off-site.
- `allowOrigins` entries are origins only (`https://docs.example`); an entry with a path throws, so it can't be mistaken for a page allowlist. Targets are parsed with the WHATWG URL parser and their origin compared exactly, so host case and default ports don't matter.
- `allowUrls` entries match the whole normalized URL, including query and fragment; `https://a.example/x` and `https://a.example/x/` differ.
- Blocked regardless of the allowlists: control characters (tab, CR, LF and others) and leading or trailing spaces, credentials in the URL (`https://good.example@evil.example`), and every scheme other than `http:` and `https:`.
- Invalid options, including a `fallback` that is neither internal nor allowed, throw `SecurityError` with code `MISCONFIGURATION` and `details.option`.
- On the server, use `safeRedirect()` from `@owasp-webshield/express` or `checkRedirect()` from `@owasp-webshield/node`, which also log blocked attempts. Prefer short names mapped on the server (`/redirect?to=docs`) to URLs taken from the request.

### A02 Crypto Integrity

```js
import {
  Argon2Adapter,
  CryptoManager,
  PBKDF2Adapter,
  SecretPolicy,
  generateSalt
} from "@owasp-webshield/core";

const salt = generateSalt();
const crypto = new CryptoManager({
  kdfAdapter: new PBKDF2Adapter({ iterations: 600000, keyLength: 32, digest: "sha256" })
});

const { key } = crypto.deriveKey("correct-horse-battery-staple", salt);
const encrypted = crypto.encrypt("sensitive payload", key);
const decrypted = crypto.decrypt(encrypted, key);

const argon2 = new Argon2Adapter({
  deriveFn: (_password, deriveSalt) => Buffer.concat([deriveSalt, Buffer.alloc(32)]).subarray(0, 32)
});
argon2.deriveKey("password", salt, { memoryCost: 19456 });

SecretPolicy.isEntropySufficient("correct-horse-battery-staple", 60);
SecretPolicy.isRotationWindowExceeded(Date.now() - 86_500_000, 86_400_000);
```

### A03 Injection Defense

```js
import {
  INJECTION_DEFENSE_TYPES,
  InputSanitizer,
  InputValidator
} from "@owasp-webshield/core";

const sanitizer = new InputSanitizer("moderate");
const cleanHtml = sanitizer.sanitizeHTML('<a href="javascript:alert(1)" onclick="alert(1)">safe</a>');

const validator = new InputValidator();
const validation = validator.validateSchema(
  {
    email: "user@example.com",
    password: "secret-123",
    passwordRepeat: "secret-123",
    profile: { name: "Ada", bio: null },
    items: [{ sku: "A-1", quantity: 2 }],
    role: "admin" // not in the schema: stripped instead of persisted
  },
  {
    email: { required: true, pattern: /^[^\s@]+@[^\s@]+\.[^\s@]+$/ },
    password: { required: true, minLength: 8 },
    passwordRepeat: { required: true, equals: "password" },
    profile: { type: "object", schema: { name: { type: "string" } } },
    items: {
      type: "array",
      maxItems: 10,
      items: {
        type: "object",
        schema: {
          sku: { type: "string" },
          quantity: { type: "number", integer: true, min: 1 }
        }
      }
    }
  },
  { unknownKeys: "strip" }
);
// validation.data has no `role`; errors carry dotted paths such as items[0].quantity.
// Depth and item caps default to maxDepth: 8 and maxItems: 1000.
// A caller-supplied validator receives { unknownKeys } and must implement it.

validator.validateEmail("user@example.com");
validator.validateUrl("https://example.com/profile");
validator.validateLength("secret-123", { min: 8, max: 64 });
console.log(cleanHtml, validation.valid, INJECTION_DEFENSE_TYPES);
```

`validateSchema` checks each field in this order: `required`, `type`, `minLength`, `maxLength`, `pattern`. A field's `pattern` is only tested when the value passed its `type` and length checks, so a value that fails those gets no `pattern` error. Give a field with a complex `pattern` a `maxLength`: an oversized value is then rejected before the regex runs, which keeps a slow (backtracking) pattern from blocking the event loop. The other fields are still checked.

### A04 Insecure Design Guard

```js
import { DesignChecklist, ThreatModelGuard } from "@owasp-webshield/core";

const guard = new ThreatModelGuard({
  transitions: { draft: ["review"], review: ["approved"] },
  abuseRules: [
    { id: "mfa", message: "MFA required", check: (context) => context.mfaVerified === true },
    { id: "rate-limit", message: "Too many attempts", check: (context) => context.attempts < 5 }
  ]
});

guard.validateTransition("draft", "review");
guard.evaluateAbuseCase({ mfaVerified: false, attempts: 7 });

const checklist = new DesignChecklist(["2fa", "audit-log", "csrf"]);
checklist.validate(["2fa", "audit-log"]);
```

### A05 Security Misconfiguration

```js
import { HardeningReporter, SecurityConfigManager } from "@owasp-webshield/core";

const configManager = new SecurityConfigManager({
  debug: true,
  cors: { origin: "*" },
  cookies: { secure: false, sameSite: "None" }
});

configManager.validateSchema();
const findings = configManager.detectUnsafeSettings();
const report = new HardeningReporter(configManager).generate();

console.log(findings, report);
```

### A06 Vulnerable Components

```js
import { ComponentPolicy, DependencyRiskScanner, NpmAuditProvider } from "@owasp-webshield/core";

// Shipped provider: runs `npm audit --json` in `cwd` (defaults to process.cwd())
// and normalizes the report into { name, severity, currentVersion, range,
// fixedVersion } findings. Note: npm audit output does not reliably provide the
// installed package version, so currentVersion may be null.
const provider = new NpmAuditProvider();
const findings = await provider.scan();

// Drops straight into DependencyRiskScanner and passesPolicy().
const scanner = new DependencyRiskScanner(provider);
const results = await scanner.scan();
const gate = await scanner.passesPolicy("high");

const policy = new ComponentPolicy({
  allowlist: ["left-pad", "react"],
  denylist: ["unsafe-lib"],
  minVersions: { react: "18.3.1" }
});

policy.evaluate({ name: "react", version: "18.3.1" });
console.log(findings, results, gate.pass);
```

`NpmAuditProvider` is Node-only (it shells out to `npm`). Because npm audit output does not reliably provide the installed package version, `currentVersion` may be `null`. Any object with an async
`scan()` returning that same finding shape still works as a custom provider — for a
vulnerability feed, an SBOM, or a browser app that cannot spawn a subprocess.

### A07 Auth Session

```js
import { AuthManager, AUTH_TYPES, TokenManager } from "@owasp-webshield/core";

const tokenManager = new TokenManager({
  onRefresh: async (refreshToken, currentAccess) => ({
    accessToken: `${currentAccess}-next`,
    refreshToken,
    expiresAt: Date.now() + 60_000
  })
});

tokenManager.setTokens({
  accessToken: "access-1",
  refreshToken: "refresh-1",
  expiresAt: Date.now() + 30_000
});

const authManager = new AuthManager({ tokenManager });
authManager.setSession({ userId: "u1", roles: ["editor"], metadata: { tenant: "acme" } });

await tokenManager.refreshIfNeeded();
tokenManager.getAccessToken();
authManager.isAuthenticated();
authManager.clearSession();
console.log(AUTH_TYPES);
```

#### Verifying JWTs on the server

Server only: `createJwtVerifier` lives in `@owasp-webshield/node` (and is re-exported by `@owasp-webshield/express`), because it uses `node:crypto`.

```js
import { createJwtVerifier } from "@owasp-webshield/node";

const verifier = createJwtVerifier({
  algorithms: ["RS256"],        // required: the only signing methods accepted
  key: publicKeyPem,            // checks every signature; never taken from the token
  issuer: "juice-shop",         // optional
  audience: "juice-shop-api",   // optional
  clockToleranceSeconds: 30     // optional, default 0
});

verifier.verify(token); // { userId: claims.sub, roles: claims.roles ?? [], metadata: { claims } }
// With Express: app.use(requireAuth({ verifyToken: (token) => verifier.verify(token) }));
```

- `verify(token)` returns the session for `requireAuth()`/`authenticate()`, or throws `SecurityError` with code `AUTH_REQUIRED` and the message "Invalid or expired token" for every kind of bad token, so a client can't tell which check failed. The cause is in `details.reason`, which `logRequestError()` and `errorHandler({ logger })` log and `toErrorResponse()` never sends.
- Reasons: `not_a_string`; `too_large` (over `maxTokenLength`, default 8192 characters); `malformed` (not three parts of canonical base64url, or a header or payload that isn't a JSON object, or a non-numeric `exp`/`nbf`); `alg_none` (`alg` is `none` in any casing); `alg_not_allowed` (`alg` is not exactly one of `algorithms`); `unsupported_header` (a `crit` header); `bad_signature`; `missing_exp`; `expired`; `not_yet_valid`; `issuer_mismatch`; `audience_mismatch`; `no_subject` (the session has no `userId`). The payload is only read after the signature has been checked.
- The signature is checked only against `key`. `jwk`, `jku`, `x5u` and `kid` in the token header are ignored.
- `key` is a `KeyObject`, PEM text (a private key is reduced to its public half) or an HMAC secret. PEM text is always parsed as an asymmetric key, so a public key can never become an HMAC secret. At startup, every algorithm in `algorithms` must fit the key, or `MISCONFIGURATION` is thrown with `details.option: "key"`: `HS*` needs a secret at least as long as the hash (32, 48 or 64 bytes), `RS*` an RSA key of 2048 bits or more, `PS*` an RSA or RSA-PSS key, `ES256`/`ES384`/`ES512` a P-256/P-384/P-521 key and `EdDSA` an Ed25519 or Ed448 key. This is what stops the RS256 → HS256 trick even when both are listed.
- `none` can't be listed: it throws `MISCONFIGURATION` with `details.option: "algorithms"`, like an unknown name.
- `exp` is required unless `requireExp: false`. A token is expired from the second of its `exp` on, and not valid before its `nbf`, each with `clockToleranceSeconds` of slack. When `issuer` or `audience` is set, a token without a matching `iss` or `aud` is rejected; `aud` may be a string or a list in the token and in the options.
- `toSession(claims)` maps the verified claims to the session. Juice Shop keeps the user in `data`, for example: `toSession: (claims) => ({ userId: claims.data.id, roles: [claims.data.role] })`.
- Invalid options throw `MISCONFIGURATION` with `details.option`.

### A08 Data Integrity

```js
import { CSRFTokenManager, DATA_INTEGRITY_TYPES, HTTPClient, SSRFGuard } from "@owasp-webshield/core";

const csrf = new CSRFTokenManager();
csrf.rotateToken();
csrf.attach({});
csrf.validate(csrf.getToken());

const client = new HTTPClient({
  baseUrl: "https://api.example.com",
  csrfManager: csrf,
  tokenProvider: async () => "access-token",
  outboundRequestPolicy: new SSRFGuard()
});

client.addRequestInterceptor(async (config) => ({
  ...config,
  headers: { ...config.headers, "X-Request-Id": "req-1" }
}));

const response = await client.request("/profile", { method: "GET" });
console.log(response.ok, response.data, DATA_INTEGRITY_TYPES);
```

- `HTTPClient` accepts a `tokenProvider` function that may return a string, `null`, or a promise for either value. The client always awaits it before sending the request.

### A09 Logging Monitoring

```js
import { EventEmitter, SecurityLogger } from "@owasp-webshield/core";

const events = new EventEmitter();
const logger = new SecurityLogger({
  sink: (entry) => {
    console.log(entry.level, entry.event, entry.details);
  }
});

const unsubscribe = events.on("auth:changed", (payload) => {
  logger.info("auth.changed", payload);
});

events.emit("auth:changed", {
  userId: "u1",
  authorization: "Bearer abc",
  password: "secret"
});

logger.warn("security.warning", { token: "abc", keep: "value" });
logger.error("security.error", { cookie: "session=1" });
unsubscribe();
```

### A10 SSRF Defense

```js
import { SSRFGuard, SafeFetcher } from "@owasp-webshield/core";

const guard = new SSRFGuard({ allowProtocols: ["https:"], maxRedirectHops: 2 });
guard.validateUrl("https://api.example.com/users");
guard.validateRedirectChain(["https://a.example.com", "https://b.example.com"]);

const safeFetcher = new SafeFetcher({
  guard,
  fetchImpl: fetch
});

await safeFetcher.fetch("https://api.example.com/users", { method: "GET" });
// Node: pin the connection to the validated address (closes the DNS-rebinding race).
// Use this Agent only for untrusted URLs: pooled keep-alive sockets skip the lookup,
// so every socket in the pool must have been opened through createSafeLookup().
import { Agent } from "undici";
const pinned = new SafeFetcher({
  guard,
  dispatcher: new Agent({ connect: { lookup: guard.createSafeLookup() } })
});
```

### createOwlClient (convenience bootstrap)

Builds and wires `TokenManager`, `AuthManager`, `RBACManager`, `ACLManager`, `EventEmitter`, and `SecurityLogger` from one declarative config, instead of constructing and threading each manager by hand. Pairs with `OwlProvider` in the React adapter.

```js
import { createOwlClient } from "@owasp-webshield/core";

const owl = createOwlClient({
  roles: {
    viewer: { permissions: ["read:articles"] },
    editor: { permissions: ["update:articles"], inherits: ["viewer"] }
  },
  acl: [{ resource: "articles", action: "delete", effect: "deny" }],
  token: { onRefresh: async (refreshToken) => ({ accessToken: `rotated-${refreshToken}`, refreshToken, expiresAt: Date.now() + 60_000 }) },
  logger: { sink: (entry) => console.log(entry) }
});
// owl = { tokenManager, authManager, rbacManager, aclManager, events, logger }

owl.authManager.setSession({ userId: "u1", roles: ["editor"] });
```

Every returned manager is the same real class you'd get by constructing it directly — anything not covered by this config shape (interceptors, a custom `TokenManager` storage adapter, etc.) can still be set via its normal API on the returned instance. `createOwlClient` only covers A01/A07/A09; `CSRFTokenManager`/`HTTPClient`/`SSRFGuard` and the rest are still constructed directly since their config (base URLs, fetch implementations) is too app-specific to generalize.

### Typed Errors

```js
import { SecurityError, SecurityErrorCode } from "@owasp-webshield/core";

throw new SecurityError(SecurityErrorCode.ACCESS_DENIED, "Report access denied", {
  action: "read",
  resource: "reports"
});
```

## React Adapter API

### A07 Provider Composition

```jsx
import React from "react";
import {
  ACLProvider,
  AuthContext,
  AuthGate,
  AuthProvider,
  PermissionGate,
  RBACProvider,
  SecurityProvider,
  useAuth,
  useAuthToken
} from "@owasp-webshield/react";

function SessionSummary() {
  const { session, isAuthenticated } = useAuth();
  const accessToken = useAuthToken();
  const authContext = React.useContext(AuthContext);

  return (
    <pre>
      {JSON.stringify({
        isAuthenticated,
        userId: session?.userId,
        tokenPreview: accessToken?.slice(0, 8),
        sameContext: authContext.session?.userId === session?.userId
      })}
    </pre>
  );
}

export function AuthTree({ authManager, aclManager, rbacManager, logger, events }) {
  return (
    <SecurityProvider logger={logger} events={events}>
      <AuthProvider authManager={authManager}>
        <ACLProvider aclManager={aclManager}>
          <RBACProvider rbacManager={rbacManager}>
            <AuthGate fallback={<div>Please sign in</div>}>
              <PermissionGate action="read" resource="reports" fallback={<div>Denied</div>}>
                <SessionSummary />
              </PermissionGate>
            </AuthGate>
          </RBACProvider>
        </ACLProvider>
      </AuthProvider>
    </SecurityProvider>
  );
}
```

- `useAuthToken()` updates when the underlying `TokenManager` emits `token:changed`, `token:cleared`, or `token:rotated`.
- `AuthProvider` also schedules an auth-state recheck at `expiresAt`, so `AuthGate` falls back automatically once the token expires.

### OwlProvider (simplified provider composition)

`OwlProvider` composes the four providers above into one component — equivalent to the nested tree in `AuthTree` above, just less of it:

```jsx
import { AuthGate, OwlProvider, PermissionGate } from "@owasp-webshield/react";
import { owl } from "./security.js"; // owl = createOwlClient({ ... })

export function AuthTree({ children }) {
  return (
    <OwlProvider client={owl}>
      <AuthGate fallback={<div>Please sign in</div>}>
        <PermissionGate action="read" resource="reports" fallback={<div>Denied</div>}>
          {children}
        </PermissionGate>
      </AuthGate>
    </OwlProvider>
  );
}
```

`client` accepts anything with `authManager`/`aclManager`/`rbacManager`/`logger`/`events` properties (typically the return value of `createOwlClient()`, but a plain object works too). Individual `authManager`/`aclManager`/`rbacManager`/`logger`/`events` props override the same-named property on `client`.

### A01 Access Control Adapter

```jsx
import React from "react";
import {
  ACLContext,
  ACLProvider,
  PermissionGate,
  RBACContext,
  RBACProvider,
  useACL,
  usePermission
} from "@owasp-webshield/react";

function DeleteButton() {
  const aclManager = useACL();
  const permission = usePermission("delete", "reports");
  const aclContext = React.useContext(ACLContext);
  const rbacContext = React.useContext(RBACContext);

  return (
    <button disabled={!permission.allowed} data-acl={Boolean(aclContext)} data-rbac={Boolean(rbacContext)}>
      {aclManager.evaluate("reports", "delete").effect}
    </button>
  );
}

export function AccessControlExample({ aclManager, rbacManager }) {
  return (
    <ACLProvider aclManager={aclManager}>
      <RBACProvider rbacManager={rbacManager}>
        <PermissionGate action="delete" resource="reports" fallback={<span>Denied</span>}>
          <DeleteButton />
        </PermissionGate>
      </RBACProvider>
    </ACLProvider>
  );
}
```

### A02 Crypto Adapter

```jsx
import React from "react";
import { useCryptoManager } from "@owasp-webshield/react";

export function PasswordPreview() {
  const crypto = useCryptoManager();

  function handleDerive() {
    const { key, salt } = crypto.deriveKey("correct-horse-battery-staple");
    console.log(key.length, salt.toString("base64"));
  }

  return <button onClick={handleDerive}>Derive key</button>;
}
```

> **Browser bundle note:** `useSecureHttpClient` wraps `CSRFTokenManager`, which now uses the Web Crypto API and works fine in a browser build. `useCryptoManager` wraps `CryptoManager`, which is still genuinely Node-only for real encryption (no synchronous browser-portable AES-GCM/PBKDF2 exists) — but both packages now ship a `"browser"`-conditioned build where it's a same-shaped stub instead of a build-breaking import, so `import { useCryptoManager } from "@owasp-webshield/react"` builds fine in a browser bundle; only calling `.encrypt()`/`.decrypt()`/`.deriveKey()` there throws. See the [FAQ](https://owasp.org/www-project-webshield-library/faq#can-i-use-owl-in-a-browser-bundle) for the full explanation.

### A03 Injection Defense Adapter

```jsx
import React from "react";
import { SanitizedText, useInputSanitizer } from "@owasp-webshield/react";

export function CommentPreview({ rawHtml }) {
  const sanitizer = useInputSanitizer("moderate");
  const clean = sanitizer.sanitizeHTML(rawHtml);

  return (
    <div>
      <div>{clean}</div>
      <SanitizedText profile="strict" html={rawHtml} />
    </div>
  );
}
```

### A04 Insecure Design Adapter

```jsx
import React from "react";
import { useThreatModelGuard } from "@owasp-webshield/react";

export function WorkflowActions() {
  const guard = useThreatModelGuard({ transitions: { draft: ["review"], review: ["approved"] } });
  const transition = guard.validateTransition("draft", "review");

  return <button disabled={!transition.valid}>Submit for review</button>;
}
```

### A05 Misconfiguration Adapter

```jsx
import React from "react";
import { useHardeningReport } from "@owasp-webshield/react";

export function ConfigDashboard({ config }) {
  const findings = useHardeningReport(config);

  return (
    <ul>
      {findings.map((finding) => (
        <li key={finding.id}>{finding.recommendation}</li>
      ))}
    </ul>
  );
}
```

### A06 Vulnerable Components Adapter

```jsx
import React from "react";
import { useDependencyRiskScanner } from "@owasp-webshield/react";

export function DependencyPanel({ provider }) {
  const { loading, results, error, runScan } = useDependencyRiskScanner(provider);

  React.useEffect(() => {
    runScan().catch(() => {});
  }, [runScan]);

  if (loading) return <div>Scanning...</div>;
  if (error) return <div>{error.message}</div>;
  return <pre>{JSON.stringify(results, null, 2)}</pre>;
}
```

- `runScan` is stable for a stable mounted hook instance and always uses the latest provider supplied to the hook.
- The hook state shape is `{ loading, results, error, runScan, scanner }`.

### A08 Data Integrity Adapter

```jsx
import React from "react";
import { useSecureHttpClient, withSecurityHeaders } from "@owasp-webshield/react";

export function ProfileLoader({ tokenManager }) {
  const client = useSecureHttpClient({
    baseUrl: "https://api.example.com",
    tokenProvider: async () => tokenManager.getAccessToken()
  });

  async function loadProfile() {
    const response = await client.request(
      "/profile",
      withSecurityHeaders({
        method: "GET",
        headers: { "X-Feature": "profile-view" }
      })
    );

    console.log(response.data);
  }

  return <button onClick={loadProfile}>Load profile</button>;
}
```

- `useSecureHttpClient()` sends a CSRF token that your server issued, because only the server can validate it. By default it reads the `XSRF-TOKEN` cookie on every request (double-submit pattern; `csrfCookieName` changes the name). Alternatively, pass `csrfManager` with a token from your server (`csrfManager.setToken(token)`, e.g. from the login response). It also accepts `allowedOrigins` and `outboundRequestPolicy`.
- `withSecurityHeaders()` applies request-side defaults (`credentials: "same-origin"`, `referrerPolicy: "strict-origin-when-cross-origin"`) and preserves caller-supplied options and headers. Response headers such as `X-Frame-Options` must be set by your server.

### A09 Logging Monitoring Adapter

```jsx
import React from "react";
import {
  SecurityAlert,
  SecurityContext,
  SecurityProvider,
  useSecurityMonitoring
} from "@owasp-webshield/react";

function SecurityStatus() {
  const { logger, events } = useSecurityMonitoring();
  const securityContext = React.useContext(SecurityContext);

  React.useEffect(() => {
    logger?.info("security.status.rendered", { hasEvents: Boolean(events) });
  }, [logger, events]);

  return (
    <div>
      <div>{securityContext.logger ? "monitoring-enabled" : "monitoring-disabled"}</div>
      <SecurityAlert level="warn" message="Review recent security events" />
    </div>
  );
}

export function MonitoringExample({ logger, events }) {
  return (
    <SecurityProvider logger={logger} events={events}>
      <SecurityStatus />
    </SecurityProvider>
  );
}
```

- `useSecurityMonitoring()` is safe to call without a provider and returns `{ logger: null, events: null }`.
- `SecurityAlert` is a simple presentational component that renders a role=`alert` container with a `data-level` attribute.

### A10 SSRF Defense Adapter

```jsx
import React from "react";
import { useSafeFetcher } from "@owasp-webshield/react";

export function RemoteConfigLoader() {
  const safeFetcher = useSafeFetcher({ allowProtocols: ["https:"] }, fetch);

  async function loadConfig() {
    const response = await safeFetcher.fetch("https://config.example.com/runtime.json");
    console.log(response.ok);
  }

  return <button onClick={loadConfig}>Load config</button>;
}
```

## Vue Adapter API

`@owasp-webshield/vue` mirrors the React adapter for Vue 3.3+. Composable arguments can be plain
values, refs or getters; composables that build a core object return a `ComputedRef` that is
rebuilt when a reactive argument changes. See [vue-adapter-usage.md](./vue-adapter-usage.md).

### Setup

| Export | Signature | Notes |
|---|---|---|
| `createOwl` | `createOwl({ client?, authManager?, aclManager?, rbacManager?, logger?, events? })` → plugin | `app.use(plugin)`; `plugin.context` holds the managers and reactive auth state |
| `provideOwl` | `provideOwl(options)` → context | Call in `setup()` to give a subtree its own managers |
| `useOwl` | `useOwl()` → context | Throws when OWL isn't installed |

### Composables and components

| Category | Export | Returns / renders |
|---|---|---|
| A01 | `usePermission(action, resource)` | `ComputedRef<{ allowed, reason }>` |
| A01 | `useACL()` | `ACLManager` |
| A01 | `<PermissionGate action resource>` | default slot or `#fallback` |
| A02 | `useCryptoManager(options?)` | `ComputedRef<CryptoManager>` |
| A03 | `useInputSanitizer(profile?, options?)` | `ComputedRef<InputSanitizer>` |
| A03 | `<SanitizedText html profile allowedClasses>` | sanitized HTML in a `<span>` |
| A03 | `vSafeHtml` | directive: `v-safe-html`, `v-safe-html:moderate`, or `{ html, profile, allowedClasses }` |
| A04 | `useThreatModelGuard(config?)` | `ComputedRef<ThreatModelGuard>` |
| A05 | `useHardeningReport(config?)` | `ComputedRef<Finding[]>` |
| A06 | `useDependencyRiskScanner(provider)` | `{ loading, results, error, runScan, scanner }` |
| A07 | `useAuth()` | `{ authManager, session, isAuthenticated }` |
| A07 | `useAuthToken()` | `Ref<string | null>` |
| A07 | `<AuthGate>` | default slot or `#fallback` |
| A08 | `useSecureHttpClient(options?)` | `ComputedRef<HTTPClient>`; same options as the React hook |
| A08 | `withSecurityHeaders(init?)` | `RequestInit` |
| A09 | `useSecurityMonitoring()` | `{ logger, events }` |
| A09 | `<SecurityAlert message level>` | `role="alert"` element |
| A10 | `useSafeFetcher(config?, fetchImpl?)` | `ComputedRef<SafeFetcher>` |

### Router guard

```js
installOwlRouterGuard(router, owl, { loginRoute: "/login", forbiddenRoute: "/403" }); // returns an uninstall function
// or, for the navigation check alone:
router.beforeEach(createOwlRouterGuard(owl, { loginRoute: "/login", forbiddenRoute: "/403" }));
```

Reads `meta.requiresAuth` and `meta.permission: { action, resource }` (`resource` may be a function
of the target route) from every matched route record. Signed-out users are redirected to
`loginRoute` with `?redirect=`; denied navigations go to `forbiddenRoute` or are cancelled, and
are logged as `navigation.denied`. `installOwlRouterGuard()` also re-checks the open page when the
session changes (logout, token expiry, role change) and leaves it if it's no longer allowed.

## Next.js Adapter API

`@owasp-webshield/next` covers the App Router. See [nextjs-integration.md](./nextjs-integration.md)
for the full setup.

### `@owasp-webshield/next` (route handlers, middleware, next.config.js)

| Category | Export | Returns / does |
|---|---|---|
| A01/A03/A07/A08/A10 | `withOwl(handler, { auth, csrf, permission, query, body, outboundUrl, securityHeaders, logger, exposeMessages })` | Route handler; runs the checks in that order and calls `handler(request, context, { params, session, query, body, outboundUrl })` |
| A07 | `cookieToken(name)` | `getToken` that reads the token from a cookie (`null` if sent twice) |
| A08 | `guardCsrf(request, options?)` | `Promise<Response \| null>`: a 403 response, or `null` to continue (middleware) |
| A08 | `issueCsrfToken(response, options?)` | Sets a fresh `XSRF-TOKEN` cookie (through `NextResponse.cookies` when present), returns the token |
| A08 | `ensureCsrfCookie(request, response, options?)` | The request's token, issuing one when it has none |
| A03 | `readJsonBody(request, { limit? })` | Parsed JSON or `undefined`; 413 / 415 / 400 errors |
| A05 | `securityHeadersConfig(overrides?, { source?, dev? })` | `headers()` entries for `next.config.js`, with a CSP that Next.js pages can run under |
| A05 | `applySecurityHeaders(response, overrides?)` | Adds the missing `DEFAULT_SECURITY_HEADERS` (copies a response with immutable headers) |
| A09 | `errorResponse(error, { request?, logger?, exposeMessages?, securityHeaders? })` | JSON `Response` for any thrown value; 5xx messages are never sent |

Also re-exported from `@owasp-webshield/node`: `authenticate`, `assertPermission`,
`checkPermission`, `verifyCsrf`, `generateCsrfToken`, `assertValidInput`, `sanitizeFields`,
`assertSafeOutboundUrl`, `assertHardened`, `toErrorResponse`, `statusForSecurityError` and
`DEFAULT_SECURITY_HEADERS`.

### `@owasp-webshield/next/server`

| Export | Returns |
|---|---|
| `createServerAuth({ verifyToken, getToken?, checker? })` | `{ getSession(), requireSession(), requirePermission(action, resource) }`, reading the current request through `headers()` |

`getSession()` resolves to the session or `null`; `requireSession()` throws `AUTH_REQUIRED`;
`requirePermission()` also throws `ACCESS_DENIED` and resolves to the session.

### `@owasp-webshield/next/client`

Every component and hook of the [React adapter](#react-adapter-api), re-exported from a
`"use client"` module. The `A01AccessControl` … `A10SSRFDefense` namespaces are left out.
