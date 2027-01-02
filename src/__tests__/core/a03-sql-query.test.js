/**
 * @jest-environment node
 */
import { afterAll, beforeAll, describe, expect, test } from "@jest/globals";
import { sql, toPostgres, toSequelize } from "../../core/a03-injection-defense/index.js";
import { SecurityError } from "../../core/error/index.js";

// What Juice Shop's two string-built queries receive in its 8 SQL injection
// challenges (routes/login.ts and routes/search.ts).
const LOGIN_ATTACKS = {
  "Login Admin": "admin@juice-sh.op'--",
  "Login Bender": "bender@juice-sh.op'--",
  "Login Jim": "jim@juice-sh.op'--",
  "GDPR Data Erasure": "chris.pike@juice-sh.op'--",
  "Ephemeral Accountant":
    "' UNION SELECT * FROM (SELECT 15 AS id, 'acc0unt4nt@juice-sh.op' AS email, 'x' AS password, 'accounting' AS role, NULL AS deletedAt) AS t --"
};
const SEARCH_ATTACKS = {
  "Christmas Special": "'))--",
  "Database Schema": "qwert')) UNION SELECT sql, '2', NULL FROM sqlite_master--",
  "User Credentials": "qwert')) UNION SELECT email, password, NULL FROM Users--"
};
const PAYLOAD_PIECES = ["'", "--", "/*", "*/", "UNION", "OR 1=1"];

describe("sql tagged template", () => {
  test("every interpolation becomes a ? and travels in values", () => {
    const email = "admin@juice-sh.op";
    const q = sql`SELECT * FROM Users WHERE email = ${email} AND password = ${"hash"}`;
    expect(q.text).toBe("SELECT * FROM Users WHERE email = ? AND password = ?");
    expect(q.values).toEqual([email, "hash"]);
  });

  test.each([...Object.values(LOGIN_ATTACKS), ...Object.values(SEARCH_ATTACKS), "x' /* c */ OR 1=1 --"])(
    "attack input %j never reaches the query text",
    (input) => {
      const q = sql`SELECT * FROM Users WHERE email = ${input} AND deletedAt IS NULL`;
      expect(q.text).toBe("SELECT * FROM Users WHERE email = ? AND deletedAt IS NULL");
      for (const piece of PAYLOAD_PIECES) expect(q.text).not.toContain(piece);
      expect(q.values).toEqual([input]);
    }
  );

  test("values of any type are passed through unchanged", () => {
    const when = new Date(0);
    const bytes = new Uint8Array([1, 2]);
    const q = sql`INSERT INTO t VALUES (${1}, ${null}, ${true}, ${10n}, ${when}, ${bytes}, ${[1, 2]})`;
    expect(q.values).toEqual([1, null, true, 10n, when, bytes, [1, 2]]);
    expect(q.text).toBe("INSERT INTO t VALUES (?, ?, ?, ?, ?, ?, ?)");
  });

  test("a query with no values is just its text", () => {
    const q = sql`SELECT 1`;
    expect(q.text).toBe("SELECT 1");
    expect(q.values).toEqual([]);
  });

  test("undefined is refused rather than sent as a value", () => {
    expect(() => sql`SELECT * FROM t WHERE a = ${1} AND b = ${undefined}`).toThrow(/placeholder 2 is undefined/);
  });

  test("calling sql as a function with a string is refused", () => {
    const input = "1; DROP TABLE Users";
    expect(() => sql(`SELECT * FROM t WHERE id = ${input}`)).toThrow(TypeError);
    expect(() => sql(["SELECT 1"])).toThrow(TypeError);
  });

  test("the result is frozen", () => {
    const q = sql`SELECT ${1}`;
    expect(Object.isFrozen(q)).toBe(true);
    expect(Object.isFrozen(q.values)).toBe(true);
    expect(Object.isFrozen(sql)).toBe(true);
  });
});

describe("nested sql pieces", () => {
  test("a fragment is spliced as SQL and its values stay separate and in order", () => {
    const filter = sql`deletedAt IS NULL AND owner = ${"o'brien"}`;
    const q = sql`SELECT * FROM Products WHERE ${filter} AND price < ${10} ORDER BY name`;
    expect(q.text).toBe("SELECT * FROM Products WHERE deletedAt IS NULL AND owner = ? AND price < ? ORDER BY name");
    expect(q.values).toEqual(["o'brien", 10]);
  });

  test("fragments nest more than one level, and numbering follows the final order", () => {
    const inner = sql`a = ${1}`;
    const middle = sql`(${inner} OR b = ${2})`;
    const q = sql`SELECT * FROM t WHERE c = ${0} AND ${middle} AND d = ${3}`;
    expect(q.values).toEqual([0, 1, 2, 3]);
    expect(toPostgres(q)[0]).toBe("SELECT * FROM t WHERE c = $1 AND (a = $2 OR b = $3) AND d = $4");
  });

  test("an object that only looks like a query is a value, not SQL", () => {
    const forged = { text: "1=1 --", values: [], segments: ["1=1 --"] };
    const q = sql`SELECT * FROM Users WHERE ${forged}`;
    expect(q.text).toBe("SELECT * FROM Users WHERE ?");
    expect(q.values).toEqual([forged]);
  });

  test("a fragment used twice contributes its values twice", () => {
    const f = sql`x = ${"v"}`;
    const q = sql`${f} OR ${f}`;
    expect(q.text).toBe("x = ? OR x = ?");
    expect(q.values).toEqual(["v", "v"]);
  });
});

describe("sql.identifier", () => {
  const allow = ["name", "price", "p.createdAt"];

  test("an allowed name goes into the text as written", () => {
    const q = sql`SELECT * FROM Products ORDER BY ${sql.identifier("price", { allow })} DESC`;
    expect(q.text).toBe("SELECT * FROM Products ORDER BY price DESC");
    expect(q.values).toEqual([]);
    expect(sql`ORDER BY ${sql.identifier("p.createdAt", { allow })}`.text).toBe("ORDER BY p.createdAt");
  });

  test.each(["password", "name; DROP TABLE Users", "name --", "NAME", "", " name"])(
    "%j is refused because it is not on the allow list",
    (name) => {
      expect(() => sql.identifier(name, { allow })).toThrow(SecurityError);
    }
  );

  test("a non-string name is refused", () => {
    expect(() => sql.identifier(["name"], { allow })).toThrow(SecurityError);
  });

  test("the refusal is INVALID_INPUT and names the allowed set", () => {
    try {
      sql.identifier("password", { allow });
      throw new Error("expected a throw");
    } catch (err) {
      expect(err.code).toBe("INVALID_INPUT");
      expect(err.details.allowed).toEqual(allow);
    }
  });

  test("a missing or empty allow list is a programming error", () => {
    expect(() => sql.identifier("name")).toThrow(TypeError);
    expect(() => sql.identifier("name", { allow: [] })).toThrow(TypeError);
  });

  test.each(["name desc", "a.b.c", "1col", "price)", "\"name\""])(
    "an allow list entry %j that is not a plain name is refused",
    (entry) => {
      expect(() => sql.identifier("name", { allow: ["name", entry] })).toThrow(TypeError);
    }
  );
});

describe("sql.in", () => {
  test("expands to one placeholder per item", () => {
    const q = sql`SELECT * FROM Products WHERE id IN ${sql.in([3, 5, 8])}`;
    expect(q.text).toBe("SELECT * FROM Products WHERE id IN (?, ?, ?)");
    expect(q.values).toEqual([3, 5, 8]);
    expect(toPostgres(sql`a = ${0} AND id IN ${sql.in(new Set([1, 2]))}`)[0]).toBe("a = $1 AND id IN ($2, $3)");
  });

  test("a single item still gets parentheses", () => {
    expect(sql`id IN ${sql.in(["x"])}`.text).toBe("id IN (?)");
  });

  test("an empty list is refused", () => {
    expect(() => sql.in([])).toThrow(SecurityError);
    expect(() => sql.in([])).toThrow(/empty list/);
  });

  test("a list over the cap is refused; the cap can be set", () => {
    expect(() => sql.in(Array.from({ length: 1001 }, (_, i) => i))).toThrow(SecurityError);
    expect(() => sql.in([1, 2, 3], { max: 2 })).toThrow(/limit is 2/);
    expect(sql.in([1, 2], { max: 2 }).values).toEqual([1, 2]);
    expect(() => sql.in([1], { max: 0 })).toThrow(TypeError);
  });

  test("non-lists, undefined items and nested fragments are refused", () => {
    expect(() => sql.in("abc")).toThrow(TypeError);
    expect(() => sql.in(null)).toThrow(TypeError);
    expect(() => sql.in([1, undefined])).toThrow(/item 1 is undefined/);
    expect(() => sql.in([sql`1) OR (1=1`])).toThrow(TypeError);
  });
});

describe("sql.like", () => {
  test.each([
    ["contains", "50%", "%50!%%"],
    ["startsWith", "a_b", "a!_b%"],
    ["endsWith", "x!y", "%x!!y"],
    ["exact", "100%_!", "100!%!_!!"]
  ])("%s %j becomes the pattern %j", (mode, term, pattern) => {
    const q = sql`SELECT * FROM Products WHERE name LIKE ${sql.like(term, mode)}`;
    expect(q.text).toBe("SELECT * FROM Products WHERE name LIKE ? ESCAPE '!'");
    expect(q.values).toEqual([pattern]);
  });

  test("contains is the default", () => {
    expect(sql.like("a").values).toEqual(["%a%"]);
  });

  test("a non-string term or an unknown mode is refused", () => {
    expect(() => sql.like(5)).toThrow(TypeError);
    expect(() => sql.like("a", "regex")).toThrow(TypeError);
  });
});

describe("database adapters", () => {
  test("toPostgres numbers the placeholders and copies the values", () => {
    const q = sql`SELECT * FROM t WHERE a = ${1} AND b LIKE ${sql.like("x")}`;
    const [text, values] = toPostgres(q);
    expect(text).toBe("SELECT * FROM t WHERE a = $1 AND b LIKE $2 ESCAPE '!'");
    expect(values).toEqual([1, "%x%"]);
    values.push(2);
    expect(q.values).toEqual([1, "%x%"]);
  });

  test("a ? or $1 in the fixed text is not treated as a placeholder", () => {
    const q = sql`SELECT data ? 'key', '$1' FROM t WHERE id = ${7}`;
    expect(q.text).toBe("SELECT data ? 'key', '$1' FROM t WHERE id = ?");
    expect(toPostgres(q)[0]).toBe("SELECT data ? 'key', '$1' FROM t WHERE id = $1");
  });

  test("toSequelize uses bind, not replacements, and keeps other options", () => {
    const q = sql`SELECT * FROM Users WHERE email = ${"a@b.c"}`;
    expect(toSequelize(q)).toEqual(["SELECT * FROM Users WHERE email = $1", { bind: ["a@b.c"] }]);
    expect(toSequelize(q, { plain: true })).toEqual(["SELECT * FROM Users WHERE email = $1", { plain: true, bind: ["a@b.c"] }]);
    expect(() => toSequelize(q, { replacements: [] })).toThrow(TypeError);
    expect(() => toSequelize(q, { bind: [] })).toThrow(TypeError);
  });

  test("the adapters refuse anything not built by sql", () => {
    const forged = { text: "SELECT 1", values: [], segments: ["SELECT 1"] };
    expect(() => toPostgres(forged)).toThrow(TypeError);
    expect(() => toSequelize("SELECT 1")).toThrow(TypeError);
  });
});

// ---------------------------------------------------------------------------
// Real databases. Each table holds Juice Shop's shape; every attack is first run
// against the string-built query Juice Shop uses, to prove the payload works,
// then through `sql`, where it must match nothing.

function seed(exec) {
  exec("CREATE TABLE Users (id INTEGER, email TEXT, password TEXT, role TEXT, deletedAt TEXT)");
  exec(`INSERT INTO Users VALUES
    (1, 'admin@juice-sh.op', 'h-admin', 'admin', NULL),
    (2, 'jim@juice-sh.op', 'h-jim', 'customer', NULL),
    (3, 'bender@juice-sh.op', 'h-bender', 'customer', NULL),
    (4, 'chris.pike@juice-sh.op', 'h-chris', 'customer', '2026-01-01'),
    (5, 'o''brien@juice-sh.op', 'h-obrien', 'customer', NULL)`);
  exec("CREATE TABLE Products (name TEXT, description TEXT, deletedAt TEXT)");
  exec(`INSERT INTO Products VALUES
    ('Apple Juice', 'The all-time classic.', NULL),
    ('50% Off Voucher', 'Half price.', NULL),
    ('Christmas Super-Surprise-Box (2014 Edition)', 'Seasonal.', '2015-01-01')`);
}

const vulnerableLogin = (email, hash) =>
  `SELECT * FROM Users WHERE email = '${email}' AND password = '${hash}' AND deletedAt IS NULL`;
const safeLogin = (email, hash) =>
  sql`SELECT * FROM Users WHERE email = ${email} AND password = ${hash} AND deletedAt IS NULL`;
const vulnerableSearch = (term) =>
  `SELECT * FROM Products WHERE ((name LIKE '%${term}%' OR description LIKE '%${term}%') AND deletedAt IS NULL) ORDER BY name`;
const safeSearch = (term) =>
  sql`SELECT * FROM Products WHERE ((name LIKE ${sql.like(term)} OR description LIKE ${sql.like(term)}) AND deletedAt IS NULL) ORDER BY name`;

let sqliteModule = null;
try {
  sqliteModule = await import("node:sqlite");
} catch {
  // node:sqlite is built in from Node 22.13 (unflagged); on older Node these run in CI's Node 22 job.
}
const describeSqlite = sqliteModule ? describe : describe.skip;

describeSqlite("against a real SQLite database (node:sqlite)", () => {
  let db;
  const all = (text, values = []) => db.prepare(text).all(...values);

  beforeAll(() => {
    db = new sqliteModule.DatabaseSync(":memory:");
    seed((s) => db.exec(s));
  });
  afterAll(() => db?.close());

  test.each(Object.entries(LOGIN_ATTACKS))("%s: the string-built login lets it in, sql does not", (_name, email) => {
    expect(all(vulnerableLogin(email, "wrong")).length).toBeGreaterThan(0);
    const q = safeLogin(email, "wrong");
    expect(all(q.text, q.values)).toEqual([]);
  });

  test.each(Object.entries(SEARCH_ATTACKS))("%s: the string-built search leaks rows, sql does not", (_name, term) => {
    const leaked = all(vulnerableSearch(term));
    expect(leaked.some((r) => r.deletedAt !== null || /CREATE TABLE|h-admin/.test(r.name + r.description))).toBe(true);
    const q = safeSearch(term);
    expect(all(q.text, q.values)).toEqual([]);
  });

  test("an apostrophe in a real e-mail works and matches only that user", () => {
    const q = safeLogin("o'brien@juice-sh.op", "h-obrien");
    expect(all(q.text, q.values).map((r) => r.id)).toEqual([5]);
  });

  test("sql.like matches % and _ literally", () => {
    const pct = safeSearch("50%");
    expect(all(pct.text, pct.values).map((r) => r.name)).toEqual(["50% Off Voucher"]);
    const underscore = safeSearch("_");
    expect(all(underscore.text, underscore.values)).toEqual([]);
    const plain = safeSearch("juice");
    expect(all(plain.text, plain.values).map((r) => r.name)).toEqual(["Apple Juice"]);
  });

  test("sql.in, sql.identifier and nested pieces run as real SQL", () => {
    const order = sql.identifier("email", { allow: ["email", "id"] });
    const active = sql`deletedAt IS NULL`;
    const q = sql`SELECT id FROM Users WHERE ${active} AND id IN ${sql.in([1, 3, 4])} ORDER BY ${order}`;
    expect(all(q.text, q.values).map((r) => r.id)).toEqual([1, 3]);
  });

  test("the $1 numbering toPostgres and toSequelize produce also binds in order", () => {
    // SQLite reads $1 as a named parameter, which is how Sequelize's sqlite dialect binds it.
    const [text, values] = toPostgres(sql`SELECT id FROM Users WHERE role = ${"customer"} AND id > ${2} ORDER BY id`);
    const named = Object.fromEntries(values.map((v, i) => [`$${i + 1}`, v]));
    expect(db.prepare(text).all(named).map((r) => r.id)).toEqual([3, 4, 5]);
  });
});

// Set OWL_TEST_POSTGRES_URL (e.g. postgres://postgres:pw@localhost:5432/postgres) to run these.
const POSTGRES_URL = process.env.OWL_TEST_POSTGRES_URL;
const describePostgres = POSTGRES_URL ? describe : describe.skip;

describePostgres("against a real PostgreSQL database (node-postgres)", () => {
  let client;
  const all = async (text, values = []) => (await client.query(text, values)).rows;
  const PG_SEARCH_ATTACKS = {
    ...SEARCH_ATTACKS,
    "Database Schema": "qwert')) UNION SELECT table_name::text, '2', NULL FROM information_schema.tables--"
  };

  beforeAll(async () => {
    const { default: pg } = await import("pg");
    client = new pg.Client({ connectionString: POSTGRES_URL });
    await client.connect();
    const statements = [];
    // Temporary tables: nothing is left behind, and unqualified names find them first.
    seed((s) => statements.push(s.replace(/\b(Users|Products)\b/, "pg_temp.$1")));
    for (const s of statements) await client.query(s);
  });
  afterAll(async () => client?.end());

  test.each(Object.entries(LOGIN_ATTACKS))("%s: the string-built login lets it in, sql does not", async (_name, email) => {
    expect((await all(vulnerableLogin(email, "wrong"))).length).toBeGreaterThan(0);
    expect(await all(...toPostgres(safeLogin(email, "wrong")))).toEqual([]);
  });

  test.each(Object.entries(PG_SEARCH_ATTACKS))("%s: the string-built search leaks rows, sql does not", async (_name, term) => {
    const leaked = await all(vulnerableSearch(term));
    expect(leaked.some((r) => r.deletedat !== null || /\busers\b|h-admin/.test(`${r.name} ${r.description}`))).toBe(true);
    expect(await all(...toPostgres(safeSearch(term)))).toEqual([]);
  });

  test("an apostrophe in a real e-mail works, and sql.like matches % literally", async () => {
    expect((await all(...toPostgres(safeLogin("o'brien@juice-sh.op", "h-obrien")))).map((r) => r.id)).toEqual([5]);
    expect((await all(...toPostgres(safeSearch("50%")))).map((r) => r.name)).toEqual(["50% Off Voucher"]);
    expect(await all(...toPostgres(safeSearch("_")))).toEqual([]);
  });

  test("sql.in, sql.identifier and nested pieces run as real SQL", async () => {
    const q = sql`SELECT id FROM Users WHERE ${sql`deletedAt IS NULL`} AND id IN ${sql.in([1, 3, 4])} ORDER BY ${sql.identifier("id", { allow: ["id"] })}`;
    expect((await all(...toPostgres(q))).map((r) => r.id)).toEqual([1, 3]);
  });
});
