/**
 * Accepts a `PermissionChecker`, or anything holding an `rbacManager` (and
 * optionally an `aclManager`), such as the object `createOwlClient()` returns.
 */
export function toPermissionChecker(source: any): any;
/**
 * Checks every role of the session, the same rule `usePermission()` applies in
 * the React adapter: allowed if any role grants the permission, and an ACL deny
 * applies to every role.
 * @param {{session: {roles?: string[]} | null | undefined, action: string, resource: string}} request
 * @param {object} checkerSource see `toPermissionChecker()`
 * @returns {{allowed: boolean, reason: string}}
 */
export function checkPermission({ session, action, resource }: {
    session: {
        roles?: string[];
    } | null | undefined;
    action: string;
    resource: string;
}, checkerSource: object): {
    allowed: boolean;
    reason: string;
};
/**
 * Like `checkPermission()`, but throws `AUTH_REQUIRED` without a session and
 * `ACCESS_DENIED` when no role grants the permission.
 */
export function assertPermission({ session, action, resource }: {
    session: any;
    action: any;
    resource: any;
}, checkerSource: any): {
    allowed: boolean;
    reason: string;
};
/**
 * Decides where to redirect a user who asked to go to `target` (see core's
 * `resolveSafeRedirect()`): internal paths, origins in `allowOrigins` and exact
 * URLs in `allowUrls` are kept, anything else becomes `fallback`. A rejected
 * target is logged through `logger` at `warn` as `security.redirect_blocked`,
 * with the reason and the first 256 characters of the target.
 *
 * @param {unknown} target e.g. a query parameter
 * @param {import("@owasp-webshield/core").SafeRedirectOptions & {logger?: {warn: Function}, req?: any}} [options]
 *   `req` adds the request's method, path, IP and request id to the log entry
 * @returns {import("@owasp-webshield/core").SafeRedirectDecision}
 */
export function checkRedirect(target: unknown, { logger, req, ...options }?: import("@owasp-webshield/core").SafeRedirectOptions & {
    logger?: {
        warn: Function;
    };
    req?: any;
}): import("@owasp-webshield/core").SafeRedirectDecision;
/**
 * Turns a user-supplied relative path into an absolute path inside `baseDir`,
 * or throws `SecurityError` `ACCESS_DENIED` with `details.reason` if it could
 * leave the folder. The path is percent-decoded once first; then a leftover
 * `%`, a NUL or other control character, a backslash, a colon (drive letters,
 * NTFS streams), a leading `/` and any `..` segment are rejected, and the
 * resolved path must still be inside `baseDir`. The same rules apply on every
 * platform.
 *
 * @param {string} baseDir the folder files must stay in
 * @param {unknown} userPath e.g. `req.params.file` or an archive entry name
 * @param {{allowExtensions?: string[]}} [options] e.g. `[".md", ".pdf"]`;
 *   compared case-insensitively with the end of the resolved file name
 * @returns {string} the absolute path
 */
export function resolveWithin(baseDir: string, userPath: unknown, { allowExtensions }?: {
    allowExtensions?: string[];
}): string;
/**
 * Checks every entry name of an archive (for example a zip upload) with the
 * rules of `resolveWithin()` before anything is extracted, and returns the
 * absolute target paths in the same order. Throws on the first bad entry, with
 * its position in `details.entry`, so nothing is written when one entry is bad.
 *
 * @param {string} baseDir the folder the archive is extracted into
 * @param {unknown[]} entryNames the entry names as stored in the archive
 * @param {{allowExtensions?: string[]}} [options]
 * @returns {string[]}
 */
export function resolveArchiveEntries(baseDir: string, entryNames: unknown[], options?: {
    allowExtensions?: string[];
}): string[];
