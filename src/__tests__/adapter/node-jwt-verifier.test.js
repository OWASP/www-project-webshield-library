/**
 * @jest-environment node
 */
import { beforeAll, describe, expect, test } from "@jest/globals";
import { constants, createHmac, createSecretKey, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { SecurityError, SecurityErrorCode } from "@owasp-webshield/core";
import { createJwtVerifier } from "@owasp-webshield/node";

// All keys are generated here; none are committed.
const keys = {};
const hmacSecret = randomBytes(32);
const NOW = Date.UTC(2026, 0, 1, 12, 0, 0);
const nowSeconds = NOW / 1000;
const now = () => NOW;

beforeAll(() => {
  const pem = (pair) => ({
    ...pair,
    publicPem: pair.publicKey.export({ type: "spki", format: "pem" }),
    privatePem: pair.privateKey.export({ type: "pkcs8", format: "pem" })
  });
  keys.rsa = pem(generateKeyPairSync("rsa", { modulusLength: 2048 }));
  keys.attacker = pem(generateKeyPairSync("rsa", { modulusLength: 2048 }));
  keys.rsaPss = pem(generateKeyPairSync("rsa-pss", { modulusLength: 2048 }));
  keys.rsa1024 = pem(generateKeyPairSync("rsa", { modulusLength: 1024 }));
  keys.p256 = pem(generateKeyPairSync("ec", { namedCurve: "prime256v1" }));
  keys.p384 = pem(generateKeyPairSync("ec", { namedCurve: "secp384r1" }));
  keys.p521 = pem(generateKeyPairSync("ec", { namedCurve: "secp521r1" }));
  keys.ed25519 = pem(generateKeyPairSync("ed25519"));
  keys.ed448 = pem(generateKeyPairSync("ed448"));
});

const b64 = (value) => Buffer.from(typeof value === "string" ? value : JSON.stringify(value)).toString("base64url");

const HASH = { 256: "sha256", 384: "sha384", 512: "sha512" };

/** Signs `header.payload` the way a JWT library would, for any supported alg. */
function signInput(alg, input, key) {
  const bits = alg.slice(2);
  switch (alg.slice(0, 2)) {
    case "HS":
      return createHmac(HASH[bits], key).update(input).digest();
    case "RS":
      return sign(HASH[bits], Buffer.from(input), { key, padding: constants.RSA_PKCS1_PADDING });
    case "PS":
      return sign(HASH[bits], Buffer.from(input), {
        key,
        padding: constants.RSA_PKCS1_PSS_PADDING,
        saltLength: constants.RSA_PSS_SALTLEN_DIGEST
      });
    case "ES":
      return sign(HASH[bits], Buffer.from(input), { key, dsaEncoding: "ieee-p1363" });
    default:
      return sign(null, Buffer.from(input), key);
  }
}

function makeToken({ alg = "RS256", header = {}, payload = {}, key } = {}) {
  const input = `${b64({ alg, typ: "JWT", ...header })}.${b64(payload)}`;
  return `${input}.${signInput(alg, input, key ?? keys.rsa.privateKey).toString("base64url")}`;
}

const claims = (extra = {}) => ({ sub: "42", iat: nowSeconds - 60, exp: nowSeconds + 3600, ...extra });

const rsVerifier = (options = {}) => createJwtVerifier({ algorithms: ["RS256"], key: keys.rsa.publicPem, now, ...options });

function rejection(fn) {
  try {
    fn();
  } catch (error) {
    return error;
  }
  throw new Error("expected a rejection");
}

// Every rejection must be the same AUTH_REQUIRED with the same message; only
// details.reason (logged, never sent) says what failed.
function reasonFor(verifier, token) {
  const error = rejection(() => verifier.verify(token));
  expect(error).toBeInstanceOf(SecurityError);
  expect(error.code).toBe(SecurityErrorCode.AUTH_REQUIRED);
  expect(error.message).toBe("Invalid or expired token");
  expect(Object.keys(error.details)).toEqual(["reason"]);
  return error.details.reason;
}

function misconfiguredOption(options) {
  const error = rejection(() => createJwtVerifier({ now, ...options }));
  expect(error).toBeInstanceOf(SecurityError);
  expect(error.code).toBe(SecurityErrorCode.MISCONFIGURATION);
  return error.details.option;
}

describe("createJwtVerifier: valid tokens", () => {
  test.each([
    ["HS256", () => hmacSecret, () => hmacSecret],
    ["HS384", () => randomBytes(48), null],
    ["HS512", () => randomBytes(64), null],
    ["RS256", () => keys.rsa.publicPem, () => keys.rsa.privateKey],
    ["RS384", () => keys.rsa.publicKey, () => keys.rsa.privateKey],
    ["RS512", () => keys.rsa.privatePem, () => keys.rsa.privateKey],
    ["PS256", () => keys.rsa.publicPem, () => keys.rsa.privateKey],
    ["PS384", () => keys.rsaPss.publicPem, () => keys.rsaPss.privateKey],
    ["PS512", () => keys.rsaPss.publicKey, () => keys.rsaPss.privateKey],
    ["ES256", () => keys.p256.publicPem, () => keys.p256.privateKey],
    ["ES384", () => keys.p384.publicPem, () => keys.p384.privateKey],
    ["ES512", () => keys.p521.publicPem, () => keys.p521.privateKey],
    ["EdDSA", () => keys.ed25519.publicPem, () => keys.ed25519.privateKey],
    ["EdDSA", () => Buffer.from(keys.ed448.publicPem), () => keys.ed448.privateKey]
  ])("%s verifies and returns the session", (alg, verifyKey, signingKey) => {
    const key = verifyKey();
    const token = makeToken({ alg, payload: claims({ roles: ["admin", 7] }), key: signingKey ? signingKey() : key });
    const session = createJwtVerifier({ algorithms: [alg], key, now }).verify(token);
    expect(session).toEqual({ userId: "42", roles: ["admin"], metadata: { claims: claims({ roles: ["admin", 7] }) } });
  });

  test("a string HMAC secret works", () => {
    const secret = "a".repeat(32);
    const token = makeToken({ alg: "HS256", payload: claims(), key: secret });
    expect(createJwtVerifier({ algorithms: ["HS256"], key: secret, now }).verify(token).userId).toBe("42");
  });

  test("a secret KeyObject works, and roles default to []", () => {
    const token = makeToken({ alg: "HS256", payload: claims(), key: hmacSecret });
    const session = createJwtVerifier({ algorithms: ["HS256"], key: createSecretKey(hmacSecret), now }).verify(token);
    expect(session.roles).toEqual([]);
  });

  test("the real clock is used when now is not given", () => {
    const token = makeToken({ payload: { sub: "1", exp: Math.floor(Date.now() / 1000) + 60 } });
    expect(createJwtVerifier({ algorithms: ["RS256"], key: keys.rsa.publicPem }).verify(token).userId).toBe("1");
  });

  test("toSession maps Juice Shop's claims (no sub; the user is in data)", () => {
    const verifier = rsVerifier({
      toSession: (c) => ({ userId: c.data.id, roles: [c.data.role], metadata: { email: c.data.email } })
    });
    const token = makeToken({ payload: { status: "success", data: { id: 1, email: "admin@juice-sh.op", role: "admin" }, exp: nowSeconds + 60 } });
    expect(verifier.verify(token)).toEqual({ userId: 1, roles: ["admin"], metadata: { email: "admin@juice-sh.op" } });
  });
});

describe("createJwtVerifier: Juice Shop's JWT challenges", () => {
  const juiceShopClaims = (email) => ({ status: "success", data: { id: 99, email, role: "customer" }, iat: nowSeconds, exp: nowSeconds + 6 * 3600 });

  // Unsigned JWT: alg "none", signature deleted, another user's email.
  test.each(["none", "None", "NONE", "nOnE"])('alg "%s" with no signature is rejected (alg_none)', (alg) => {
    const token = `${b64({ alg, typ: "JWT" })}.${b64(juiceShopClaims("jwtn3d@juice-sh.op"))}.`;
    expect(reasonFor(rsVerifier(), token)).toBe("alg_none");
  });

  test('alg "none" is rejected even with something in the signature part', () => {
    const token = `${b64({ alg: "none" })}.${b64(juiceShopClaims("jwtn3d@juice-sh.op"))}.${b64("x")}`;
    expect(reasonFor(rsVerifier(), token)).toBe("alg_none");
    expect(reasonFor(createJwtVerifier({ algorithms: ["HS256"], key: hmacSecret, now }), token)).toBe("alg_none");
  });

  // Forged Signed JWT: header switched to HS256, signed with the server's public key as the HMAC secret.
  test("HS256 signed with the RSA public key is rejected (alg_not_allowed)", () => {
    const forged = makeToken({ alg: "HS256", payload: juiceShopClaims("rsa_lord@juice-sh.op"), key: keys.rsa.publicPem });
    expect(reasonFor(rsVerifier(), forged)).toBe("alg_not_allowed");
  });

  test.each([
    ["the PEM string", () => keys.rsa.publicPem],
    ["the PEM as bytes", () => Buffer.from(keys.rsa.publicPem)],
    ["the public KeyObject", () => keys.rsa.publicKey],
    ["the private PEM", () => keys.rsa.privatePem]
  ])("listing HS256 next to RS256 with %s fails at setup", (_label, key) => {
    expect(misconfiguredOption({ algorithms: ["RS256", "HS256"], key: key() })).toBe("key");
  });

  test("a secret KeyObject holding PEM text is refused, so the public key can't become an HMAC secret", () => {
    expect(misconfiguredOption({ algorithms: ["HS256"], key: createSecretKey(Buffer.from(keys.rsa.publicPem)) })).toBe("key");
  });

  test("a genuine token from the same server still verifies", () => {
    const token = makeToken({ payload: juiceShopClaims("admin@juice-sh.op") });
    expect(rsVerifier({ toSession: (c) => ({ userId: c.data.id }) }).verify(token)).toEqual({ userId: 99 });
  });
});

describe("createJwtVerifier: forged and tampered tokens", () => {
  test("an edited payload is rejected (bad_signature), RS256 and HS256", () => {
    const rs = makeToken({ payload: claims() }).split(".");
    rs[1] = b64(claims({ sub: "1", roles: ["admin"] }));
    expect(reasonFor(rsVerifier(), rs.join("."))).toBe("bad_signature");

    const hs = makeToken({ alg: "HS256", payload: claims(), key: hmacSecret }).split(".");
    hs[1] = b64(claims({ sub: "1" }));
    expect(reasonFor(createJwtVerifier({ algorithms: ["HS256"], key: hmacSecret, now }), hs.join("."))).toBe("bad_signature");
  });

  test("an edited header is rejected (bad_signature)", () => {
    const parts = makeToken({ payload: claims() }).split(".");
    parts[0] = b64({ alg: "RS256", typ: "JWT", kid: "other" });
    expect(reasonFor(rsVerifier(), parts.join("."))).toBe("bad_signature");
  });

  test("a changed signature character is rejected (bad_signature)", () => {
    for (const [alg, key, verifyKey] of [
      ["RS256", () => keys.rsa.privateKey, () => keys.rsa.publicPem],
      ["HS256", () => hmacSecret, () => hmacSecret]
    ]) {
      const parts = makeToken({ alg, payload: claims(), key: key() }).split(".");
      const middle = Math.floor(parts[2].length / 2);
      parts[2] = parts[2].slice(0, middle) + (parts[2][middle] === "A" ? "B" : "A") + parts[2].slice(middle + 1);
      expect(reasonFor(createJwtVerifier({ algorithms: [alg], key: verifyKey(), now }), parts.join("."))).toBe("bad_signature");
    }
  });

  test("a second spelling of the same signature bytes is rejected (only canonical base64url)", () => {
    // An HS256 signature is 43 characters; the last one carries 2 unused bits.
    const parts = makeToken({ alg: "HS256", payload: claims(), key: hmacSecret }).split(".");
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const last = alphabet.indexOf(parts[2].at(-1));
    const sameBytes = parts[2].slice(0, -1) + alphabet[last ^ 1];
    expect(Buffer.from(sameBytes, "base64url")).toEqual(Buffer.from(parts[2], "base64url"));
    const verifier = createJwtVerifier({ algorithms: ["HS256"], key: hmacSecret, now });
    expect(reasonFor(verifier, `${parts[0]}.${parts[1]}.${sameBytes}`)).toBe("bad_signature");
    expect(reasonFor(verifier, `${parts.join(".")}=`)).toBe("bad_signature");
  });

  test("a token signed by another key is rejected (bad_signature)", () => {
    expect(reasonFor(rsVerifier(), makeToken({ payload: claims(), key: keys.attacker.privateKey }))).toBe("bad_signature");
  });

  test("a key embedded in the header (jwk, jku, x5u, kid) is ignored", () => {
    const jwk = keys.attacker.publicKey.export({ format: "jwk" });
    const token = makeToken({
      payload: claims(),
      key: keys.attacker.privateKey,
      header: { jwk, jku: "https://evil.example/jwks.json", x5u: "https://evil.example/cert.pem", kid: "attacker" }
    });
    expect(reasonFor(rsVerifier(), token)).toBe("bad_signature");
  });

  test("a missing, empty or truncated signature is rejected (bad_signature)", () => {
    const [h, p, s] = makeToken({ payload: claims() }).split(".");
    expect(reasonFor(rsVerifier(), `${h}.${p}.`)).toBe("bad_signature");
    expect(reasonFor(rsVerifier(), `${h}.${p}.${s.slice(0, 40)}`)).toBe("bad_signature");
    const hs = makeToken({ alg: "HS256", payload: claims(), key: hmacSecret }).split(".");
    expect(reasonFor(createJwtVerifier({ algorithms: ["HS256"], key: hmacSecret, now }), `${hs[0]}.${hs[1]}.${hs[2].slice(0, 40)}`)).toBe(
      "bad_signature"
    );
    const es = makeToken({ alg: "ES256", payload: claims(), key: keys.p256.privateKey }).split(".");
    expect(reasonFor(createJwtVerifier({ algorithms: ["ES256"], key: keys.p256.publicPem, now }), `${es[0]}.${es[1]}.${b64("short")}`)).toBe(
      "bad_signature"
    );
  });

  test.each([
    ["HS512 when only HS256 is listed", "HS512", () => randomBytes(64), () => ({ algorithms: ["HS256"], key: hmacSecret })],
    ["RS256 against an HMAC verifier", "RS256", () => keys.rsa.privateKey, () => ({ algorithms: ["HS256"], key: hmacSecret })],
    ["PS256 when only RS256 is listed", "PS256", () => keys.rsa.privateKey, () => ({ algorithms: ["RS256"], key: keys.rsa.publicPem })]
  ])("%s is rejected (alg_not_allowed)", (_label, alg, key, options) => {
    expect(reasonFor(createJwtVerifier({ ...options(), now }), makeToken({ alg, payload: claims(), key: key() }))).toBe("alg_not_allowed");
  });

  test("alg must match the list exactly, case included", () => {
    const input = `${b64({ alg: "rs256" })}.${b64(claims())}`;
    const token = `${input}.${signInput("RS256", input, keys.rsa.privateKey).toString("base64url")}`;
    expect(reasonFor(rsVerifier(), token)).toBe("alg_not_allowed");
  });

  test("a crit header is rejected (unsupported_header)", () => {
    const token = makeToken({ payload: claims(), header: { crit: ["b64"], b64: false } });
    expect(reasonFor(rsVerifier(), token)).toBe("unsupported_header");
  });
});

describe("createJwtVerifier: expiry and not-before", () => {
  test.each([
    ["one second ago", nowSeconds - 1],
    ["exactly now", nowSeconds],
    ["a day ago", nowSeconds - 86400]
  ])("a token that expired %s is rejected (expired)", (_label, exp) => {
    expect(reasonFor(rsVerifier(), makeToken({ payload: claims({ exp }) }))).toBe("expired");
  });

  test("clockToleranceSeconds allows a small skew, and no more", () => {
    const verifier = rsVerifier({ clockToleranceSeconds: 30 });
    expect(verifier.verify(makeToken({ payload: claims({ exp: nowSeconds - 29 }) })).userId).toBe("42");
    expect(reasonFor(verifier, makeToken({ payload: claims({ exp: nowSeconds - 30 }) }))).toBe("expired");
    expect(verifier.verify(makeToken({ payload: claims({ nbf: nowSeconds + 30 }) })).userId).toBe("42");
    expect(reasonFor(verifier, makeToken({ payload: claims({ nbf: nowSeconds + 31 }) }))).toBe("not_yet_valid");
  });

  test("a token used before its nbf is rejected (not_yet_valid)", () => {
    expect(reasonFor(rsVerifier(), makeToken({ payload: claims({ nbf: nowSeconds + 1 }) }))).toBe("not_yet_valid");
    expect(rsVerifier().verify(makeToken({ payload: claims({ nbf: nowSeconds }) })).userId).toBe("42");
  });

  test("a token without exp is rejected (missing_exp) unless requireExp is false", () => {
    const token = makeToken({ payload: { sub: "42" } });
    expect(reasonFor(rsVerifier(), token)).toBe("missing_exp");
    expect(rsVerifier({ requireExp: false }).verify(token).userId).toBe("42");
  });

  test.each([
    ["exp as a string", { exp: String(nowSeconds + 3600) }],
    ["exp as null", { exp: null }],
    ["nbf as a string", { nbf: "0" }],
    ["nbf as an object", { nbf: {} }]
  ])("%s is rejected (malformed), not treated as absent", (_label, extra) => {
    expect(reasonFor(rsVerifier({ requireExp: false }), makeToken({ payload: claims(extra) }))).toBe("malformed");
  });
});

describe("createJwtVerifier: issuer and audience", () => {
  test("the issuer must match when configured (issuer_mismatch)", () => {
    const verifier = rsVerifier({ issuer: "juice-shop" });
    expect(verifier.verify(makeToken({ payload: claims({ iss: "juice-shop" }) })).userId).toBe("42");
    expect(reasonFor(verifier, makeToken({ payload: claims({ iss: "evil-shop" }) }))).toBe("issuer_mismatch");
    expect(reasonFor(verifier, makeToken({ payload: claims({ iss: "Juice-Shop" }) }))).toBe("issuer_mismatch");
    expect(reasonFor(verifier, makeToken({ payload: claims() }))).toBe("issuer_mismatch");
  });

  test("a list of issuers accepts any one of them", () => {
    const verifier = rsVerifier({ issuer: ["a", "b"] });
    expect(verifier.verify(makeToken({ payload: claims({ iss: "b" }) })).userId).toBe("42");
    expect(reasonFor(verifier, makeToken({ payload: claims({ iss: ["a"] }) }))).toBe("issuer_mismatch");
  });

  test("the audience must match when configured (audience_mismatch)", () => {
    const verifier = rsVerifier({ audience: "juice-shop-api" });
    expect(verifier.verify(makeToken({ payload: claims({ aud: "juice-shop-api" }) })).userId).toBe("42");
    expect(verifier.verify(makeToken({ payload: claims({ aud: ["other", "juice-shop-api"] }) })).userId).toBe("42");
    expect(reasonFor(verifier, makeToken({ payload: claims({ aud: "other-api" }) }))).toBe("audience_mismatch");
    expect(reasonFor(verifier, makeToken({ payload: claims({ aud: ["other-api", 5] }) }))).toBe("audience_mismatch");
    expect(reasonFor(verifier, makeToken({ payload: claims() }))).toBe("audience_mismatch");
  });

  test("a list of audiences accepts any one of them", () => {
    const verifier = rsVerifier({ audience: ["web", "mobile"] });
    expect(verifier.verify(makeToken({ payload: claims({ aud: "mobile" }) })).userId).toBe("42");
  });

  test("issuer and audience are not checked when not configured", () => {
    expect(rsVerifier().verify(makeToken({ payload: claims({ iss: "anyone", aud: "anything" }) })).userId).toBe("42");
  });
});

describe("createJwtVerifier: malformed input", () => {
  test.each([undefined, null, 42, {}, ["a.b.c"]])("%j is rejected (not_a_string)", (token) => {
    expect(reasonFor(rsVerifier(), token)).toBe("not_a_string");
  });

  test("an oversized token is rejected before it is parsed (too_large)", () => {
    const big = makeToken({ payload: claims({ padding: "x".repeat(9000) }) });
    expect(reasonFor(rsVerifier(), big)).toBe("too_large");
    expect(rsVerifier({ maxTokenLength: big.length }).verify(big).userId).toBe("42");
    const small = makeToken({ payload: claims() });
    expect(reasonFor(rsVerifier({ maxTokenLength: small.length - 1 }), small)).toBe("too_large");
  });

  test.each([
    ["an empty string", () => ""],
    ["one part", () => "abc"],
    ["two parts", () => "abc.def"],
    ["four parts", () => "a.b.c.d"],
    ["five parts (JWE)", () => "a.b.c.d.e"],
    ["an empty header", () => `.${b64(claims())}.${b64("sig")}`],
    ["a header that isn't JSON", () => `${b64("not json")}.${b64(claims())}.${b64("sig")}`],
    ["a header that is an array", () => `${b64([])}.${b64(claims())}.${b64("sig")}`],
    ["a header that is null", () => `${b64("null")}.${b64(claims())}.${b64("sig")}`],
    ["a header without alg", () => `${b64({ typ: "JWT" })}.${b64(claims())}.${b64("sig")}`],
    ["a numeric alg", () => `${b64({ alg: 256 })}.${b64(claims())}.${b64("sig")}`],
    ["a padded header", () => `${b64({ alg: "RS256" })}==.${b64(claims())}.${b64("sig")}`],
    ["a header with invalid characters", () => `${b64({ alg: "RS256" })}*.${b64(claims())}.${b64("sig")}`],
    ["standard base64 instead of base64url", () => `${Buffer.from('{"alg":"RS256","x":"~~~"}').toString("base64")}.${b64(claims())}.${b64("sig")}`]
  ])("%s is rejected (malformed)", (_label, token) => {
    expect(reasonFor(rsVerifier(), token())).toBe("malformed");
  });

  test.each([
    ["isn't JSON", "not json"],
    ["is an array", "[1]"],
    ["is a string", '"sub"']
  ])("a correctly signed payload that %s is rejected (malformed)", (_label, payload) => {
    const input = `${b64({ alg: "RS256" })}.${b64(payload)}`;
    const token = `${input}.${signInput("RS256", input, keys.rsa.privateKey).toString("base64url")}`;
    expect(reasonFor(rsVerifier(), token)).toBe("malformed");
  });

  test("a token with no user id is rejected (no_subject)", () => {
    expect(reasonFor(rsVerifier(), makeToken({ payload: { exp: nowSeconds + 60 } }))).toBe("no_subject");
    expect(reasonFor(rsVerifier({ toSession: () => null }), makeToken({ payload: claims() }))).toBe("no_subject");
    expect(reasonFor(rsVerifier({ toSession: () => ({ userId: null }) }), makeToken({ payload: claims() }))).toBe("no_subject");
  });
});

describe("createJwtVerifier: options", () => {
  test.each([
    ["no options at all", undefined, "algorithms"],
    ["algorithms missing", { key: hmacSecret }, "algorithms"],
    ["algorithms empty", { algorithms: [], key: hmacSecret }, "algorithms"],
    ["algorithms a string", { algorithms: "HS256", key: hmacSecret }, "algorithms"],
    ['"none" listed', { algorithms: ["HS256", "none"], key: hmacSecret }, "algorithms"],
    ['"NONE" listed', { algorithms: ["NONE"], key: hmacSecret }, "algorithms"],
    ["an unknown algorithm", { algorithms: ["HS1"], key: hmacSecret }, "algorithms"],
    ["a lowercase algorithm", { algorithms: ["hs256"], key: hmacSecret }, "algorithms"],
    ["a non-string algorithm", { algorithms: [256], key: hmacSecret }, "algorithms"],
    ["an inherited property name", { algorithms: ["toString"], key: hmacSecret }, "algorithms"],
    ["key missing", { algorithms: ["HS256"] }, "key"],
    ["key a number", { algorithms: ["HS256"], key: 42 }, "key"],
    ["key a plain object", { algorithms: ["HS256"], key: { kty: "oct" } }, "key"],
    ["key empty", { algorithms: ["HS256"], key: "" }, "key"],
    ["key unparseable PEM", { algorithms: ["RS256"], key: "-----BEGIN PUBLIC KEY-----\nnope\n-----END PUBLIC KEY-----" }, "key"],
    ["HS256 secret of 31 bytes", { algorithms: ["HS256"], key: randomBytes(31) }, "key"],
    ["HS512 secret of 32 bytes", { algorithms: ["HS512"], key: randomBytes(32) }, "key"],
    ["issuer empty", { algorithms: ["HS256"], key: hmacSecret, issuer: "" }, "issuer"],
    ["issuer an empty list", { algorithms: ["HS256"], key: hmacSecret, issuer: [] }, "issuer"],
    ["issuer a number", { algorithms: ["HS256"], key: hmacSecret, issuer: 1 }, "issuer"],
    ["audience with a non-string", { algorithms: ["HS256"], key: hmacSecret, audience: ["api", null] }, "audience"],
    ["clockToleranceSeconds negative", { algorithms: ["HS256"], key: hmacSecret, clockToleranceSeconds: -1 }, "clockToleranceSeconds"],
    ["clockToleranceSeconds NaN", { algorithms: ["HS256"], key: hmacSecret, clockToleranceSeconds: NaN }, "clockToleranceSeconds"],
    ["clockToleranceSeconds a string", { algorithms: ["HS256"], key: hmacSecret, clockToleranceSeconds: "30" }, "clockToleranceSeconds"],
    ["maxTokenLength 0", { algorithms: ["HS256"], key: hmacSecret, maxTokenLength: 0 }, "maxTokenLength"],
    ["maxTokenLength Infinity", { algorithms: ["HS256"], key: hmacSecret, maxTokenLength: Infinity }, "maxTokenLength"],
    ["requireExp a string", { algorithms: ["HS256"], key: hmacSecret, requireExp: "yes" }, "requireExp"],
    ["toSession not a function", { algorithms: ["HS256"], key: hmacSecret, toSession: {} }, "toSession"],
    ["now not a function", { algorithms: ["HS256"], key: hmacSecret, now: 5 }, "now"]
  ])("%s throws MISCONFIGURATION", (_label, options, option) => {
    const error = rejection(() => createJwtVerifier(options));
    expect(error).toBeInstanceOf(SecurityError);
    expect(error.code).toBe(SecurityErrorCode.MISCONFIGURATION);
    expect(error.details).toEqual({ option });
  });

  test.each([
    ["RS256 with an HMAC secret", ["RS256"], () => hmacSecret],
    ["HS256 with an RSA public key", ["HS256"], () => keys.rsa.publicKey],
    ["RS256 with a 1024-bit key", ["RS256"], () => keys.rsa1024.publicPem],
    ["PS256 with a 1024-bit key", ["PS256"], () => keys.rsa1024.publicPem],
    ["RS256 with an RSA-PSS key", ["RS256"], () => keys.rsaPss.publicPem],
    ["ES256 with a P-384 key", ["ES256"], () => keys.p384.publicPem],
    ["ES384 with an RSA key", ["ES384"], () => keys.rsa.publicPem],
    ["EdDSA with an EC key", ["EdDSA"], () => keys.p256.publicPem],
    ["EdDSA with a secret", ["EdDSA"], () => hmacSecret],
    ["ES256 and ES384 with one P-256 key", ["ES256", "ES384"], () => keys.p256.publicPem]
  ])("%s fails at setup (key)", (_label, algorithms, key) => {
    expect(misconfiguredOption({ algorithms, key: key() })).toBe("key");
  });

  test('the error for a listed "none" says why', () => {
    expect(() => createJwtVerifier({ algorithms: ["nOnE"], key: hmacSecret })).toThrow(/never accepted/);
  });

  test("a private KeyObject is reduced to its public half", () => {
    const token = makeToken({ payload: claims() });
    expect(createJwtVerifier({ algorithms: ["RS256"], key: keys.rsa.privateKey, now }).verify(token).userId).toBe("42");
  });

  test("RS256 and PS256 can share one RSA key", () => {
    const verifier = createJwtVerifier({ algorithms: ["RS256", "PS256"], key: keys.rsa.publicPem, now });
    expect(verifier.verify(makeToken({ alg: "PS256", payload: claims() })).userId).toBe("42");
    expect(verifier.verify(makeToken({ alg: "RS256", payload: claims() })).userId).toBe("42");
  });
});
