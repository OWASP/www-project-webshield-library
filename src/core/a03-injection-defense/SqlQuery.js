import { SecurityError, SecurityErrorCode } from "../error/index.js";

// Parameterized SQL (R11). Every `${...}` in a `sql` template becomes a
// placeholder and its value travels separately, so user input is never part of
// the query text whatever characters it holds. Validation can't do this job:
// "o'brien@example.com" is a valid e-mail and still ends a quoted string.
//
// A query keeps its fixed text as segments and renders placeholders only when
// asked: `?` for `text`, `$1, $2, ...` for PostgreSQL and Sequelize. Placeholders
// are never found by searching the text, so a `?` or `$1` that is part of the
// fixed SQL (a JSON operator, a dollar-quoted body) is left alone.

// Queries and fragments this module built. Only these are spliced into another
// query as SQL; any other object, such as `{ text: "1=1 --" }` parsed from a
// request body, is a value like any other.
const BUILT = new WeakSet();

const DEFAULT_MAX_IN_LIST = 1000;

// Names `sql.identifier` will put into query text: a plain name, optionally
// qualified once (`schema.table`, `table.column`).
const IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?$/;

// `!` is the LIKE escape character because it means the same thing in every
// dialect's string literal; a backslash would need doubling in MySQL's default
// mode and not in standard SQL.
const LIKE_ESCAPE = "!";
const LIKE_SPECIAL = /[!%_]/g;
const LIKE_MODES = new Set(["contains", "startsWith", "endsWith", "exact"]);

function invalidInput(message, details) {
  return new SecurityError(SecurityErrorCode.INVALID_INPUT, message, details);
}

function isTemplateStrings(strings) {
  return Array.isArray(strings) && Array.isArray(strings.raw) && strings.length === strings.raw.length;
}

// parts: [string, value, string, value, ..., string], always starting and
// ending with a string. Nested queries are flattened into it here.
function build(parts) {
  const segments = [parts[0]];
  const values = [];
  for (let i = 1; i < parts.length; i += 2) {
    const value = parts[i];
    const next = parts[i + 1];
    if (value !== null && typeof value === "object" && BUILT.has(value)) {
      segments[segments.length - 1] += value.segments[0];
      for (let j = 0; j < value.values.length; j += 1) {
        values.push(value.values[j]);
        segments.push(value.segments[j + 1]);
      }
      segments[segments.length - 1] += next;
    } else {
      if (value === undefined) {
        throw new TypeError(`sql: the value for placeholder ${values.length + 1} is undefined. Pass null for SQL NULL.`);
      }
      values.push(value);
      segments.push(next);
    }
  }
  return freeze(segments, values);
}

function render(segments, placeholder) {
  let text = segments[0];
  for (let i = 1; i < segments.length; i += 1) text += placeholder(i) + segments[i];
  return text;
}

function freeze(segments, values) {
  const query = Object.freeze({
    text: render(segments, () => "?"),
    values: Object.freeze(values),
    segments: Object.freeze(segments)
  });
  BUILT.add(query);
  return query;
}

function fragment(text, values = []) {
  const segments = [text];
  for (let i = 0; i < values.length; i += 1) segments.push("");
  return freeze(segments, [...values]);
}

/**
 * @typedef {Object} SqlQuery
 * @property {string} text the query with a `?` for every value; never holds a value
 * @property {ReadonlyArray<unknown>} values the values, in placeholder order
 * @property {ReadonlyArray<string>} segments the fixed text around each placeholder
 */

/**
 * Tagged template that builds a parameterized query.
 *
 * ```js
 * const q = sql`SELECT * FROM Users WHERE email = ${email} AND password = ${hash}`;
 * // q.text   === "SELECT * FROM Users WHERE email = ? AND password = ?"
 * // q.values  -> [email, hash]
 * ```
 *
 * A `sql` query or helper result used as a value is spliced in as SQL, with its
 * own values kept separate. Anything else is a value. `undefined` throws.
 *
 * @param {TemplateStringsArray} strings
 * @param {...unknown} values
 * @returns {SqlQuery}
 */
function sqlTag(strings, ...values) {
  if (!isTemplateStrings(strings)) {
    throw new TypeError("sql must be used as a tagged template: sql`... ${value} ...`. Calling it with a string would put that string into the query text.");
  }
  const parts = [strings[0]];
  for (let i = 0; i < values.length; i += 1) parts.push(values[i], strings[i + 1]);
  return build(parts);
}

/**
 * A table or column name, which can't be a placeholder. Only a name on the
 * allowlist is accepted, and it goes into the query text as written: it is
 * never escaped or quoted.
 *
 * @param {string} name
 * @param {{allow: ReadonlyArray<string>}} options
 * @returns {SqlQuery}
 */
function identifier(name, options) {
  const allow = options?.allow;
  if (!Array.isArray(allow) || allow.length === 0) {
    throw new TypeError("sql.identifier needs a non-empty allow list: sql.identifier(name, { allow: [\"name\", \"price\"] }).");
  }
  for (const entry of allow) {
    if (typeof entry !== "string" || !IDENTIFIER.test(entry)) {
      throw new TypeError(`sql.identifier: allow list entry ${JSON.stringify(entry)} is not a plain SQL name (letters, digits, _ and one optional ".").`);
    }
  }
  if (typeof name !== "string" || !allow.includes(name)) {
    throw invalidInput("Identifier is not on the allow list.", { allowed: [...allow] });
  }
  return fragment(name);
}

/**
 * A parenthesized list for `IN`: `(?, ?, ?)` with one value per item.
 *
 * @param {Iterable<unknown>} items
 * @param {{max?: number}} [options] longest accepted list (default 1000)
 * @returns {SqlQuery}
 */
function inList(items, options = {}) {
  const max = options.max ?? DEFAULT_MAX_IN_LIST;
  if (!Number.isInteger(max) || max < 1) {
    throw new TypeError("sql.in: max must be a positive integer.");
  }
  if (items === null || typeof items !== "object" || typeof items[Symbol.iterator] !== "function") {
    throw new TypeError("sql.in needs an array (or other iterable) of values.");
  }
  const list = [...items];
  if (list.length === 0) {
    throw invalidInput("sql.in got an empty list: IN () is not valid SQL. Handle the empty case before building the query.");
  }
  if (list.length > max) {
    throw invalidInput(`sql.in got ${list.length} values; the limit is ${max}.`, { length: list.length, max });
  }
  list.forEach((item, index) => {
    if (item === undefined) throw new TypeError(`sql.in: item ${index} is undefined. Pass null for SQL NULL.`);
    if (item !== null && typeof item === "object" && BUILT.has(item)) {
      throw new TypeError("sql.in takes values, not sql fragments.");
    }
  });
  const segments = ["("];
  for (let i = 1; i < list.length; i += 1) segments.push(", ");
  segments.push(")");
  return freeze(segments, list);
}

/**
 * A `LIKE` pattern built from a plain search term. `%`, `_` and `!` in the term
 * are matched as themselves; the wildcards come only from `mode`. Renders as
 * `? ESCAPE '!'`, so write it straight after `LIKE`:
 * sql`... WHERE name LIKE ${sql.like(term, "contains")}`.
 *
 * @param {string} term
 * @param {"contains"|"startsWith"|"endsWith"|"exact"} [mode]
 * @returns {SqlQuery}
 */
function like(term, mode = "contains") {
  if (typeof term !== "string") {
    throw new TypeError("sql.like needs a string search term.");
  }
  if (!LIKE_MODES.has(mode)) {
    throw new TypeError(`sql.like: mode must be one of ${[...LIKE_MODES].join(", ")}.`);
  }
  const escaped = term.replace(LIKE_SPECIAL, (c) => LIKE_ESCAPE + c);
  const pattern =
    mode === "contains" ? `%${escaped}%`
      : mode === "startsWith" ? `${escaped}%`
        : mode === "endsWith" ? `%${escaped}`
          : escaped;
  return freeze(["", ` ESCAPE '${LIKE_ESCAPE}'`], [pattern]);
}

/**
 * Builds parameterized SQL. See {@link sqlTag}; the helpers are `sql.identifier`,
 * `sql.in` and `sql.like`.
 */
export const sql = Object.freeze(Object.assign(sqlTag, { identifier, in: inList, like }));

function requireQuery(query, caller) {
  if (query === null || typeof query !== "object" || !BUILT.has(query)) {
    throw new TypeError(`${caller} needs a query built with sql\`...\`.`);
  }
}

/**
 * Arguments for node-postgres: `pg.query(...toPostgres(q))`. Placeholders are
 * `$1, $2, ...`.
 *
 * @param {SqlQuery} query
 * @returns {[string, unknown[]]}
 */
export function toPostgres(query) {
  requireQuery(query, "toPostgres");
  return [render(query.segments, (i) => `$${i}`), [...query.values]];
}

/**
 * Arguments for Sequelize: `sequelize.query(...toSequelize(q))`. The values go
 * in `bind`, so the database receives them as bound parameters rather than
 * Sequelize escaping them into the text. Extra options are passed through.
 *
 * @param {SqlQuery} query
 * @param {Record<string, unknown>} [options] other `sequelize.query` options, e.g. `{ type: QueryTypes.SELECT }`
 * @returns {[string, Record<string, unknown> & {bind: unknown[]}]}
 */
export function toSequelize(query, options = {}) {
  requireQuery(query, "toSequelize");
  if (options !== null && typeof options === "object" && ("bind" in options || "replacements" in options)) {
    throw new TypeError("toSequelize sets bind itself; don't pass bind or replacements.");
  }
  return [render(query.segments, (i) => `$${i}`), { ...options, bind: [...query.values] }];
}
