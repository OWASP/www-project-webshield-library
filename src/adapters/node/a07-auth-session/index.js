import {
  constants as cryptoConstants,
  createHmac,
  createPublicKey,
  createSecretKey,
  KeyObject,
  timingSafeEqual,
  verify as cryptoVerify
} from "node:crypto";
import { SecurityError, SecurityErrorCode } from "@owasp-webshield/core";
import { getHeader } from "../http/request.js";

// RFC 6750 b64token, which also covers JWTs and opaque session ids.
const BEARER_PATTERN = /^Bearer +([A-Za-z0-9\-._~+/]+=*) *$/i;

/**
 * The token from an `Authorization: Bearer <token>` header, or null.
 * @param {any} req
 * @returns {string | null}
 */
export function extractBearerToken(req) {
  const header = getHeader(req, "authorization");
  if (typeof header !== "string") return null;
  const match = BEARER_PATTERN.exec(header);
  return match ? match[1] : null;
}

/**
 * Same shape `AuthManager.setSession()` stores, so session objects look the
 * same on the server as they do in the browser adapters.
 */
function normalizeSession(session) {
  return {
    userId: String(session.userId),
    roles: Array.isArray(session.roles) ? session.roles.map(String) : [],
    metadata: session.metadata || {}
  };
}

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
export async function authenticate(req, { verifyToken, getToken = extractBearerToken } = {}) {
  if (typeof verifyToken !== "function") {
    throw new SecurityError(SecurityErrorCode.MISCONFIGURATION, "authenticate() requires a verifyToken function");
  }
  const token = getToken(req);
  if (!token) {
    throw new SecurityError(SecurityErrorCode.AUTH_REQUIRED, "Missing bearer token");
  }
  const session = await verifyToken(token, req);
  if (!session || session.userId === undefined || session.userId === null) {
    throw new SecurityError(SecurityErrorCode.AUTH_REQUIRED, "Invalid or expired token");
  }
  return normalizeSession(session);
}

// --- JWT verification ------------------------------------------------------------

// Each JWS algorithm (RFC 7518 section 3.1) this verifier supports, the key it
// needs and how its signature is checked. "none" is deliberately absent.
const JWT_ALGORITHMS = Object.freeze({
  HS256: { family: "hmac", hash: "sha256", minSecretBytes: 32 },
  HS384: { family: "hmac", hash: "sha384", minSecretBytes: 48 },
  HS512: { family: "hmac", hash: "sha512", minSecretBytes: 64 },
  RS256: { family: "rsa", hash: "sha256" },
  RS384: { family: "rsa", hash: "sha384" },
  RS512: { family: "rsa", hash: "sha512" },
  PS256: { family: "rsa-pss", hash: "sha256" },
  PS384: { family: "rsa-pss", hash: "sha384" },
  PS512: { family: "rsa-pss", hash: "sha512" },
  ES256: { family: "ec", hash: "sha256", curve: "prime256v1" },
  ES384: { family: "ec", hash: "sha384", curve: "secp384r1" },
  ES512: { family: "ec", hash: "sha512", curve: "secp521r1" },
  EdDSA: { family: "eddsa", hash: null }
});

const MIN_RSA_BITS = 2048;
const DEFAULT_MAX_TOKEN_LENGTH = 8192;
// Every rejection carries the same code and message, so a client can't tell an
// expired token from a forged one. The reason is in `details.reason`, which
// `logRequestError()` (and so `errorHandler()`) logs and `toErrorResponse()` never sends.
const JWT_REJECTED_MESSAGE = "Invalid or expired token";

function jwtRejected(reason) {
  return new SecurityError(SecurityErrorCode.AUTH_REQUIRED, JWT_REJECTED_MESSAGE, { reason });
}

function jwtMisconfigured(option, message) {
  return new SecurityError(SecurityErrorCode.MISCONFIGURATION, message, { option });
}

function isPem(value) {
  return value.includes("-----BEGIN");
}

/**
 * Turns the `key` option into a KeyObject. PEM text always becomes an asymmetric
 * public key (a private key is reduced to its public half), so a public key can
 * never end up as an HMAC secret. Anything else that is a string or bytes is an
 * HMAC secret.
 */
function toJwtKey(key) {
  if (key instanceof KeyObject) {
    if (key.type === "private") return createPublicKey(key);
    if (key.type === "secret" && isPem(key.export().toString("latin1"))) {
      throw jwtMisconfigured("key", "key is PEM text wrapped as a secret; pass the PEM itself");
    }
    return key;
  }
  const isBytes = key instanceof Uint8Array;
  if (typeof key !== "string" && !isBytes) {
    throw jwtMisconfigured("key", "key must be a KeyObject, a PEM string or an HMAC secret");
  }
  const text = isBytes ? Buffer.from(key).toString("latin1") : key;
  if (isPem(text)) {
    try {
      return createPublicKey(isBytes ? Buffer.from(key) : key);
    } catch {
      throw jwtMisconfigured("key", "key looks like PEM but could not be parsed");
    }
  }
  if (text.length === 0) throw jwtMisconfigured("key", "key must not be empty");
  return createSecretKey(isBytes ? Buffer.from(key) : Buffer.from(key, "utf8"));
}

/**
 * Throws MISCONFIGURATION unless `key` is the right kind for `alg`. This is what
 * blocks the RS256 -> HS256 trick even when `algorithms` lists both: an RSA
 * public key is never accepted as an HMAC secret.
 */
function assertKeyFits(alg, key) {
  const spec = JWT_ALGORITHMS[alg];
  const type = key.type === "secret" ? "secret" : key.asymmetricKeyType;
  const details = key.asymmetricKeyDetails || {};
  let fits;
  switch (spec.family) {
    case "hmac":
      fits = type === "secret";
      if (fits && key.symmetricKeySize < spec.minSecretBytes) {
        throw jwtMisconfigured("key", `${alg} needs a secret of at least ${spec.minSecretBytes} bytes`);
      }
      break;
    case "rsa":
    case "rsa-pss":
      fits = type === "rsa" || (spec.family === "rsa-pss" && type === "rsa-pss");
      if (fits && details.modulusLength < MIN_RSA_BITS) {
        throw jwtMisconfigured("key", `${alg} needs an RSA key of at least ${MIN_RSA_BITS} bits`);
      }
      break;
    case "ec":
      fits = type === "ec" && details.namedCurve === spec.curve;
      break;
    default:
      fits = type === "ed25519" || type === "ed448";
  }
  if (!fits) {
    throw jwtMisconfigured("key", `${alg} can't be used with a ${type} key`);
  }
}

function toAlgorithmList(algorithms) {
  if (!Array.isArray(algorithms) || algorithms.length === 0) {
    throw jwtMisconfigured("algorithms", 'algorithms is required, e.g. ["RS256"]');
  }
  for (const alg of algorithms) {
    if (typeof alg === "string" && alg.toLowerCase() === "none") {
      throw jwtMisconfigured("algorithms", '"none" is never accepted: it means the token has no signature');
    }
    if (typeof alg !== "string" || !Object.hasOwn(JWT_ALGORITHMS, alg)) {
      throw jwtMisconfigured("algorithms", `Unsupported algorithm: ${String(alg)}`);
    }
  }
  return new Set(algorithms);
}

function toStringList(value, option) {
  if (value === undefined) return null;
  const list = Array.isArray(value) ? value : [value];
  if (list.length === 0 || !list.every((item) => typeof item === "string" && item !== "")) {
    throw jwtMisconfigured(option, `${option} must be a non-empty string or list of strings`);
  }
  return list;
}

function toNonNegativeNumber(value, option, fallback) {
  if (value === undefined) return fallback;
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    throw jwtMisconfigured(option, `${option} must be a non-negative number`);
  }
  return value;
}

/**
 * Decodes one base64url segment, or returns null. Only the canonical encoding is
 * accepted (no padding, no stray characters, no non-zero trailing bits), because
 * Buffer's decoder skips what it doesn't understand, and two different strings
 * would otherwise decode to the same signature.
 */
function decodeSegment(segment) {
  const bytes = Buffer.from(segment, "base64url");
  return bytes.length > 0 && bytes.toString("base64url") === segment ? bytes : null;
}

function parseJsonObject(bytes) {
  try {
    const value = JSON.parse(bytes.toString("utf8"));
    return value !== null && typeof value === "object" && !Array.isArray(value) ? value : null;
  } catch {
    return null;
  }
}

function signatureMatches(alg, key, signingInput, signature) {
  const spec = JWT_ALGORITHMS[alg];
  const data = Buffer.from(signingInput, "ascii");
  try {
    switch (spec.family) {
      case "hmac": {
        const expected = createHmac(spec.hash, key).update(data).digest();
        return signature.length === expected.length && timingSafeEqual(signature, expected);
      }
      case "rsa":
        return cryptoVerify(spec.hash, data, { key, padding: cryptoConstants.RSA_PKCS1_PADDING }, signature);
      case "rsa-pss":
        return cryptoVerify(
          spec.hash,
          data,
          { key, padding: cryptoConstants.RSA_PKCS1_PSS_PADDING, saltLength: cryptoConstants.RSA_PSS_SALTLEN_DIGEST },
          signature
        );
      case "ec":
        return cryptoVerify(spec.hash, data, { key, dsaEncoding: "ieee-p1363" }, signature);
      default:
        return cryptoVerify(null, data, key, signature);
    }
  } catch {
    // Current Node versions return false for a bad signature rather than
    // throwing; this keeps an unexpected OpenSSL error a rejection, not a 500.
    return false;
  }
}

function isNumericDate(value) {
  return typeof value === "number" && Number.isFinite(value);
}

function defaultToSession(claims) {
  return {
    userId: claims.sub,
    roles: Array.isArray(claims.roles) ? claims.roles.filter((role) => typeof role === "string") : [],
    metadata: { claims }
  };
}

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
export function createJwtVerifier({
  algorithms,
  key,
  issuer,
  audience,
  clockToleranceSeconds,
  requireExp = true,
  maxTokenLength,
  toSession = defaultToSession,
  now = Date.now
} = {}) {
  const allowed = toAlgorithmList(algorithms);
  const keyObject = toJwtKey(key);
  for (const alg of allowed) assertKeyFits(alg, keyObject);
  const issuers = toStringList(issuer, "issuer");
  const audiences = toStringList(audience, "audience");
  const tolerance = toNonNegativeNumber(clockToleranceSeconds, "clockToleranceSeconds", 0);
  const maxLength = toNonNegativeNumber(maxTokenLength, "maxTokenLength", DEFAULT_MAX_TOKEN_LENGTH);
  if (maxLength === 0) throw jwtMisconfigured("maxTokenLength", "maxTokenLength must be greater than 0");
  if (typeof requireExp !== "boolean") throw jwtMisconfigured("requireExp", "requireExp must be true or false");
  if (typeof toSession !== "function") throw jwtMisconfigured("toSession", "toSession must be a function");
  if (typeof now !== "function") throw jwtMisconfigured("now", "now must be a function");

  function verifyClaims(claims) {
    if (
      (claims.exp !== undefined && !isNumericDate(claims.exp)) ||
      (claims.nbf !== undefined && !isNumericDate(claims.nbf))
    ) {
      throw jwtRejected("malformed");
    }
    const seconds = now() / 1000;
    if (claims.exp === undefined) {
      if (requireExp) throw jwtRejected("missing_exp");
    } else if (seconds >= claims.exp + tolerance) {
      throw jwtRejected("expired");
    }
    if (claims.nbf !== undefined && seconds < claims.nbf - tolerance) throw jwtRejected("not_yet_valid");
    if (issuers && !issuers.includes(claims.iss)) throw jwtRejected("issuer_mismatch");
    if (audiences) {
      const tokenAudiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
      if (!tokenAudiences.some((aud) => typeof aud === "string" && audiences.includes(aud))) {
        throw jwtRejected("audience_mismatch");
      }
    }
  }

  function verify(token) {
    if (typeof token !== "string") throw jwtRejected("not_a_string");
    if (token.length > maxLength) throw jwtRejected("too_large");
    const parts = token.split(".");
    if (parts.length !== 3) throw jwtRejected("malformed");
    const [headerBytes, payloadBytes, signature] = parts.map(decodeSegment);
    const header = headerBytes && parseJsonObject(headerBytes);
    if (!header || typeof header.alg !== "string") throw jwtRejected("malformed");

    // Checked before the allow-list, so the log says what was attempted.
    if (header.alg.toLowerCase() === "none") throw jwtRejected("alg_none");
    if (!allowed.has(header.alg)) throw jwtRejected("alg_not_allowed");
    // RFC 7515 section 4.1.11: extensions listed in "crit" must be understood; none are.
    if (header.crit !== undefined) throw jwtRejected("unsupported_header");
    if (!signature || !signatureMatches(header.alg, keyObject, `${parts[0]}.${parts[1]}`, signature)) {
      throw jwtRejected("bad_signature");
    }

    // The payload is only parsed once the signature is known to be good.
    const claims = payloadBytes && parseJsonObject(payloadBytes);
    if (!claims) throw jwtRejected("malformed");
    verifyClaims(claims);

    const session = toSession(claims);
    if (!session || session.userId === undefined || session.userId === null) throw jwtRejected("no_subject");
    return session;
  }

  return { verify };
}
