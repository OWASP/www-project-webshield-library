/**
 * Arguments for node-postgres: `pg.query(...toPostgres(q))`. Placeholders are
 * `$1, $2, ...`.
 *
 * @param {SqlQuery} query
 * @returns {[string, unknown[]]}
 */
export function toPostgres(query: SqlQuery): [string, unknown[]];
/**
 * Arguments for Sequelize: `sequelize.query(...toSequelize(q))`. The values go
 * in `bind`, so the database receives them as bound parameters rather than
 * Sequelize escaping them into the text. Extra options are passed through.
 *
 * @param {SqlQuery} query
 * @param {Record<string, unknown>} [options] other `sequelize.query` options, e.g. `{ type: QueryTypes.SELECT }`
 * @returns {[string, Record<string, unknown> & {bind: unknown[]}]}
 */
export function toSequelize(query: SqlQuery, options?: Record<string, unknown>): [string, Record<string, unknown> & {
    bind: unknown[];
}];
/**
 * Builds parameterized SQL. See {@link sqlTag}; the helpers are `sql.identifier`,
 * `sql.in` and `sql.like`.
 */
export const sql: typeof sqlTag & {
    identifier: typeof identifier;
    in: typeof inList;
    like: typeof like;
};
export type SqlQuery = {
    /**
     * the query with a `?` for every value; never holds a value
     */
    text: string;
    /**
     * the values, in placeholder order
     */
    values: ReadonlyArray<unknown>;
    /**
     * the fixed text around each placeholder
     */
    segments: ReadonlyArray<string>;
};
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
declare function sqlTag(strings: TemplateStringsArray, ...values: unknown[]): SqlQuery;
/**
 * A table or column name, which can't be a placeholder. Only a name on the
 * allowlist is accepted, and it goes into the query text as written: it is
 * never escaped or quoted.
 *
 * @param {string} name
 * @param {{allow: ReadonlyArray<string>}} options
 * @returns {SqlQuery}
 */
declare function identifier(name: string, options: {
    allow: ReadonlyArray<string>;
}): SqlQuery;
/**
 * A parenthesized list for `IN`: `(?, ?, ?)` with one value per item.
 *
 * @param {Iterable<unknown>} items
 * @param {{max?: number}} [options] longest accepted list (default 1000)
 * @returns {SqlQuery}
 */
declare function inList(items: Iterable<unknown>, options?: {
    max?: number;
}): SqlQuery;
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
declare function like(term: string, mode?: "contains" | "startsWith" | "endsWith" | "exact"): SqlQuery;
export {};
