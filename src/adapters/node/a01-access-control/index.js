import path from "node:path";
import { ACLManager, PermissionChecker, resolveSafeRedirect, SecurityError, SecurityErrorCode } from "@owasp-webshield/core";
import { requestLogContext } from "../a09-logging-monitoring/index.js";

/**
 * Accepts a `PermissionChecker`, or anything holding an `rbacManager` (and
 * optionally an `aclManager`), such as the object `createOwlClient()` returns.
 */
export function toPermissionChecker(source) {
  if (source && typeof source.check === "function") return source;
  if (source?.rbacManager) {
    return new PermissionChecker({ rbacManager: source.rbacManager, aclManager: source.aclManager || new ACLManager() });
  }
  throw new SecurityError(
    SecurityErrorCode.MISCONFIGURATION,
    "Access control needs a PermissionChecker or an object with an rbacManager"
  );
}

/**
 * Checks every role of the session, the same rule `usePermission()` applies in
 * the React adapter: allowed if any role grants the permission, and an ACL deny
 * applies to every role.
 * @param {{session: {roles?: string[]} | null | undefined, action: string, resource: string}} request
 * @param {object} checkerSource see `toPermissionChecker()`
 * @returns {{allowed: boolean, reason: string}}
 */
export function checkPermission({ session, action, resource }, checkerSource) {
  const checker = toPermissionChecker(checkerSource);
  const roles = Array.isArray(session?.roles) ? session.roles : [];
  if (roles.length === 0) return { allowed: false, reason: "no_role" };

  let result;
  for (const role of roles) {
    result = checker.check({ role, action, resource });
    if (result.allowed || result.reason === "acl_deny_override") break;
  }
  return { allowed: result.allowed, reason: result.reason };
}

/**
 * Like `checkPermission()`, but throws `AUTH_REQUIRED` without a session and
 * `ACCESS_DENIED` when no role grants the permission.
 */
export function assertPermission({ session, action, resource }, checkerSource) {
  if (!session) {
    throw new SecurityError(SecurityErrorCode.AUTH_REQUIRED, "Authentication required");
  }
  const decision = checkPermission({ session, action, resource }, checkerSource);
  if (!decision.allowed) {
    throw new SecurityError(SecurityErrorCode.ACCESS_DENIED, `Not allowed to ${action} ${resource}`, {
      action,
      resource,
      reason: decision.reason
    });
  }
  return decision;
}

// Long enough to see what was attempted, short enough to keep log entries bounded.
const MAX_LOGGED_TARGET_LENGTH = 256;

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
export function checkRedirect(target, { logger, req, ...options } = {}) {
  const decision = resolveSafeRedirect(target, options);
  if (!decision.allowed && logger) {
    logger.warn("security.redirect_blocked", {
      ...(req ? requestLogContext(req) : {}),
      reason: decision.reason,
      target: typeof target === "string" ? target.slice(0, MAX_LOGGED_TARGET_LENGTH) : typeof target,
      fallback: decision.url
    });
  }
  return decision;
}

// --- Safe file paths -----------------------------------------------------------

/**
 * True when `value` contains a C0 control character (NUL included) or DEL.
 * None belongs in a file name, and some filesystem APIs stop reading at a NUL,
 * so "secret.bak\0.md" would open "secret.bak".
 * @param {string} value
 */
function hasControlCharacter(value) {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

function pathRejected(reason, message, details = {}) {
  return new SecurityError(SecurityErrorCode.ACCESS_DENIED, message, { reason, ...details });
}

function toBaseDir(baseDir) {
  if (typeof baseDir !== "string" || baseDir === "" || hasControlCharacter(baseDir)) {
    throw new SecurityError(SecurityErrorCode.MISCONFIGURATION, "baseDir must be a non-empty folder path", {
      option: "baseDir"
    });
  }
  return path.resolve(baseDir);
}

function toExtensionList(allowExtensions) {
  if (allowExtensions === undefined) return null;
  const valid =
    Array.isArray(allowExtensions) &&
    allowExtensions.length > 0 &&
    allowExtensions.every((ext) => typeof ext === "string" && /^\.[^/\\:%]+$/.test(ext) && !hasControlCharacter(ext));
  if (!valid) {
    throw new SecurityError(
      SecurityErrorCode.MISCONFIGURATION,
      'allowExtensions must be a non-empty list of extensions such as ".md"',
      { option: "allowExtensions" }
    );
  }
  return allowExtensions.map((ext) => ext.toLowerCase());
}

/**
 * Checks a user-supplied relative path and returns it decoded. Every rule is a
 * plain string check, so the result is the same on Windows and Linux: on
 * Linux, `C:\x` and `\\server\share` would otherwise be ordinary file names,
 * while on Windows `\` is a separator.
 */
function checkRelativePath(userPath) {
  if (typeof userPath !== "string") throw pathRejected("not_a_string", "File path must be a string");

  // Decode exactly once, before any rule, so %2e%2e%2f is seen as ../.
  let decoded;
  try {
    decoded = decodeURIComponent(userPath);
  } catch {
    throw pathRejected("bad_encoding", "File path has invalid percent-encoding");
  }

  if (decoded === "") throw pathRejected("empty", "File path is empty");
  if (decoded.includes("\0")) throw pathRejected("null_byte", "File path contains a null byte");
  if (hasControlCharacter(decoded)) throw pathRejected("control_character", "File path contains a control character");
  // A "%" left after one decode means the value was encoded twice (%2500 -> %00).
  if (decoded.includes("%")) throw pathRejected("double_encoding", "File path is encoded more than once");
  // The Windows separator, and the start of \\server\share and \\?\ paths.
  if (decoded.includes("\\")) throw pathRejected("backslash", "File path contains a backslash");
  // Drive letters (C:\, C:file) and NTFS stream names (file.txt::$DATA).
  if (decoded.includes(":")) throw pathRejected("colon", "File path contains a colon");
  if (decoded.startsWith("/")) throw pathRejected("absolute_path", "File path must be relative");
  if (decoded.split("/").includes("..")) throw pathRejected("dot_dot", "File path must not contain '..'");
  return decoded;
}

/**
 * True if `target` is inside `base` (not `base` itself). Uses `path.relative`,
 * so `/srv/ftp-old` is not inside `/srv/ftp`, and on Windows the comparison
 * ignores case like the filesystem does.
 */
function isInside(base, target) {
  const relative = path.relative(base, target);
  return relative !== "" && relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
}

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
export function resolveWithin(baseDir, userPath, { allowExtensions } = {}) {
  const base = toBaseDir(baseDir);
  const extensions = toExtensionList(allowExtensions);
  const resolved = path.resolve(base, checkRelativePath(userPath));
  if (!isInside(base, resolved)) throw pathRejected("outside_base", "File path is outside the allowed folder");
  if (extensions && !extensions.some((ext) => resolved.toLowerCase().endsWith(ext))) {
    throw pathRejected("extension_not_allowed", "File type is not allowed");
  }
  return resolved;
}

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
export function resolveArchiveEntries(baseDir, entryNames, options) {
  if (!Array.isArray(entryNames)) {
    throw new SecurityError(SecurityErrorCode.MISCONFIGURATION, "entryNames must be an array", { option: "entryNames" });
  }
  return entryNames.map((name, entry) => {
    try {
      return resolveWithin(baseDir, name, options);
    } catch (error) {
      if (error.code === SecurityErrorCode.ACCESS_DENIED) {
        throw pathRejected(error.details.reason, `Archive entry ${entry}: ${error.message}`, { entry });
      }
      throw error;
    }
  });
}
