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
