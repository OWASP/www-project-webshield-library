/**
 * The token from an `Authorization: Bearer <token>` header, or null.
 * @param {any} req
 * @returns {string | null}
 */
export function extractBearerToken(req: any): string | null;
/**
 * Authenticates one request. The server holds no session state of its own:
 * `verifyToken` is where the app checks the token (JWT verification, a session
 * store lookup, token introspection) and returns that user's session, or null.
 * Unlike `AuthManager`, which holds the single session of a browser tab, every
 * call here is independent, so concurrent requests from different users never
 * share state.
 *
 * @param {any} req a Node IncomingMessage, an Express request or a Fetch Request
 * @param {{
 *   verifyToken: (token: string, req: any) => ({userId: string|number, roles?: string[], metadata?: Record<string, any>} | null | Promise<{userId: string|number, roles?: string[], metadata?: Record<string, any>} | null>),
 *   getToken?: (req: any) => string|null
 * }} options
 * @returns {Promise<{userId: string, roles: string[], metadata: Record<string, any>}>}
 */
export function authenticate(req: any, { verifyToken, getToken }?: {
    verifyToken: (token: string, req: any) => ({
        userId: string | number;
        roles?: string[];
        metadata?: Record<string, any>;
    } | null | Promise<{
        userId: string | number;
        roles?: string[];
        metadata?: Record<string, any>;
    } | null>);
    getToken?: (req: any) => string | null;
}): Promise<{
    userId: string;
    roles: string[];
    metadata: Record<string, any>;
}>;
/**
 * Creates a JWT verifier where the server, not the token, decides which signing
 * algorithms are accepted. `verify(token)` checks, in order: the token's size and
 * shape (three canonical base64url parts), that its `alg` is not `none` (in any
 * casing) and is in `algorithms`, that it has no `crit` header, the signature
 * (against `key` only; `jwk`, `jku`, `x5u` and `kid` in the header are ignored),
 * then `exp`, `nbf`, `iss` and `aud`. Any failure throws `SecurityError`
 * `AUTH_REQUIRED` with the same message, and the cause in `details.reason`.
 *
 * Every algorithm in `algorithms` must fit `key`, checked here: PEM text is
 * always an asymmetric key, so listing `HS256` next to `RS256` with an RSA
 * public key throws `MISCONFIGURATION` instead of letting a token signed with
 * the public key as an HMAC secret through.
 *
 * Use it with `requireAuth()`: `requireAuth({ verifyToken: (token) => verifier.verify(token) })`.
 *
 * @param {{
 *   algorithms: Array<"HS256"|"HS384"|"HS512"|"RS256"|"RS384"|"RS512"|"PS256"|"PS384"|"PS512"|"ES256"|"ES384"|"ES512"|"EdDSA">,
 *   key: import("node:crypto").KeyObject | string | Uint8Array,
 *   issuer?: string | string[],
 *   audience?: string | string[],
 *   clockToleranceSeconds?: number,
 *   requireExp?: boolean,
 *   maxTokenLength?: number,
 *   toSession?: (claims: Record<string, any>) => ({userId: string|number, roles?: string[], metadata?: Record<string, any>} | null),
 *   now?: () => number
 * }} options `key` is a KeyObject, PEM text (public, or private, whose public
 *   half is used) or an HMAC secret of at least the hash size. `clockToleranceSeconds`
 *   (default 0) is the allowed clock skew for `exp` and `nbf`. `requireExp` (default
 *   true) rejects tokens without `exp`. `maxTokenLength` defaults to 8192 characters.
 *   `toSession` maps verified claims to the session `requireAuth()` stores; the
 *   default uses `sub` as `userId`, a `roles` array, and keeps the claims in
 *   `metadata.claims`. `now` returns the time in milliseconds (for tests).
 * @returns {{verify: (token: unknown) => {userId: string|number, roles?: string[], metadata?: Record<string, any>}}}
 */
export function createJwtVerifier({ algorithms, key, issuer, audience, clockToleranceSeconds, requireExp, maxTokenLength, toSession, now }?: {
    algorithms: Array<"HS256" | "HS384" | "HS512" | "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" | "ES256" | "ES384" | "ES512" | "EdDSA">;
    key: import("node:crypto").KeyObject | string | Uint8Array;
    issuer?: string | string[];
    audience?: string | string[];
    clockToleranceSeconds?: number;
    requireExp?: boolean;
    maxTokenLength?: number;
    toSession?: (claims: Record<string, any>) => ({
        userId: string | number;
        roles?: string[];
        metadata?: Record<string, any>;
    } | null);
    now?: () => number;
}): {
    verify: (token: unknown) => {
        userId: string | number;
        roles?: string[];
        metadata?: Record<string, any>;
    };
};
