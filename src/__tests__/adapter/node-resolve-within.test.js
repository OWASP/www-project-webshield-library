/**
 * @jest-environment node
 */
import { afterAll, beforeAll, describe, expect, test } from "@jest/globals";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { SecurityError, SecurityErrorCode } from "@owasp-webshield/core";
import { resolveArchiveEntries, resolveWithin } from "@owasp-webshield/node";

// Expected paths are built with path.join, so the same assertions hold on
// Windows (C:\...\ftp\legal.md) and Linux (/tmp/.../ftp/legal.md). The rules
// themselves are string checks that don't depend on path.sep.
let root;
let base;

beforeAll(() => {
  root = mkdtempSync(path.join(tmpdir(), "owl-resolve-within-"));
  base = path.join(root, "ftp");
  mkdirSync(path.join(base, "sub"), { recursive: true });
  writeFileSync(path.join(base, "legal.md"), "# Legal");
  writeFileSync(path.join(base, "package.json.bak"), "{}");
  // A sibling whose name starts with the base folder's name. The inputs that
  // aim at it are stopped by the ".." check; the final containment check
  // (path.relative, not startsWith) is a backstop behind it.
  mkdirSync(path.join(root, "ftp-secret"));
  writeFileSync(path.join(root, "ftp-secret", "keys.txt"), "secret");
});

afterAll(() => rmSync(root, { recursive: true, force: true }));

function rejection(fn) {
  try {
    fn();
  } catch (error) {
    return error;
  }
  throw new Error("expected a rejection");
}

const reasonFor = (userPath, options) => {
  const error = rejection(() => resolveWithin(base, userPath, options));
  expect(error).toBeInstanceOf(SecurityError);
  expect(error.code).toBe(SecurityErrorCode.ACCESS_DENIED);
  return error.details.reason;
};

describe("resolveWithin: paths inside the folder", () => {
  test.each([
    ["legal.md", ["legal.md"]],
    ["sub/report.pdf", ["sub", "report.pdf"]],
    ["./legal.md", ["legal.md"]],
    ["sub/./report.pdf", ["sub", "report.pdf"]],
    ["sub/", ["sub"]],
    // Decoded once before the checks.
    ["sub%2Freport.pdf", ["sub", "report.pdf"]],
    ["caf%C3%A9.md", ["café.md"]],
    ["my%20file.md", ["my file.md"]],
    // Names that merely start with dots are ordinary names.
    ["..notes.md", ["..notes.md"]]
  ])("%j resolves inside the folder", (userPath, parts) => {
    const resolved = resolveWithin(base, userPath);
    expect(resolved).toBe(path.join(base, ...parts));
    expect(path.isAbsolute(resolved)).toBe(true);
  });

  test("the result can be read, and a relative baseDir is resolved from the working directory", () => {
    expect(readFileSync(resolveWithin(base, "legal.md"), "utf8")).toBe("# Legal");
    expect(resolveWithin("uploads", "a.txt")).toBe(path.resolve("uploads", "a.txt"));
  });
});

describe("resolveWithin: rejected paths", () => {
  test.each([
    // Not a string (e.g. a repeated query parameter).
    [42, "not_a_string"],
    [null, "not_a_string"],
    [undefined, "not_a_string"],
    [["legal.md"], "not_a_string"],
    // Malformed or overlong percent-encoding.
    ["%", "bad_encoding"],
    ["%E0%A4%A", "bad_encoding"],
    ["%c0%ae%c0%ae/etc/passwd", "bad_encoding"],
    ["", "empty"],
    // NUL ends the name in some APIs: "package.json.bak\0.md" passes an .md check.
    ["package.json.bak\0.md", "null_byte"],
    ["package.json.bak%00.md", "null_byte"],
    ["legal.md%0A", "control_character"],
    ["a\tb.md", "control_character"],
    ["a%7F.md", "control_character"],
    // Encoded twice: one decode leaves a "%".
    ["package.json.bak%2500.md", "double_encoding"],
    ["%252e%252e%252fetc%252fpasswd", "double_encoding"],
    ["100%25.md", "double_encoding"],
    // Windows separators and UNC / device paths, on every platform.
    ["..\\..\\Windows\\win.ini", "backslash"],
    ["sub\\report.pdf", "backslash"],
    ["\\\\server\\share\\secret.txt", "backslash"],
    ["\\\\?\\C:\\Windows\\win.ini", "backslash"],
    ["sub%5Creport.pdf", "backslash"],
    ["C:\\Windows\\win.ini", "backslash"],
    // Drive letters and NTFS streams.
    ["C:/Windows/win.ini", "colon"],
    ["C:win.ini", "colon"],
    ["c%3A/Windows/win.ini", "colon"],
    ["legal.md::$DATA", "colon"],
    // Absolute paths.
    ["/etc/passwd", "absolute_path"],
    ["%2Fetc%2Fpasswd", "absolute_path"],
    ["//server/share/secret.txt", "absolute_path"],
    // Any ".." segment, even one that would stay inside.
    ["..", "dot_dot"],
    ["../ftp-secret/keys.txt", "dot_dot"],
    ["sub/../../ftp-secret/keys.txt", "dot_dot"],
    ["sub/../legal.md", "dot_dot"],
    ["sub/..", "dot_dot"],
    ["%2e%2e/ftp-secret/keys.txt", "dot_dot"],
    ["..%2Fftp-secret%2Fkeys.txt", "dot_dot"],
    ["%2e%2e%2f%2e%2e%2fetc%2fpasswd", "dot_dot"],
    // The folder itself is not a file inside it.
    [".", "outside_base"],
    ["./", "outside_base"],
    ["sub/./..%2F.", "dot_dot"]
  ])("%j is rejected with reason %j", (userPath, reason) => {
    expect(reasonFor(userPath)).toBe(reason);
  });

  test("the error message does not reveal the folder on disk", () => {
    const error = rejection(() => resolveWithin(base, "../ftp-secret/keys.txt"));
    expect(error.message).not.toContain(root);
    expect(error.details).toEqual({ reason: "dot_dot" });
  });
});

describe("resolveWithin: allowExtensions", () => {
  const allowExtensions = [".md", ".pdf"];

  test.each(["legal.md", "LEGAL.MD", "sub/report.PDF", "sub%2Freport.pdf"])("%j is allowed", (userPath) => {
    expect(resolveWithin(base, userPath, { allowExtensions })).toBe(path.join(base, ...decodeURIComponent(userPath).split("/")));
  });

  test.each(["package.json.bak", "legal.md.bak", "legal", "legal.mdx", "sub/"])("%j has a type that isn't allowed", (userPath) => {
    expect(reasonFor(userPath, { allowExtensions })).toBe("extension_not_allowed");
  });

  test("the extensions in the list are case-insensitive too", () => {
    expect(resolveWithin(base, "legal.md", { allowExtensions: [".MD"] })).toBe(path.join(base, "legal.md"));
  });

  test("an extension with more than one part compares the end of the name", () => {
    expect(resolveWithin(base, "backup.tar.gz", { allowExtensions: [".tar.gz"] })).toBe(path.join(base, "backup.tar.gz"));
    expect(reasonFor("backup.gz", { allowExtensions: [".tar.gz"] })).toBe("extension_not_allowed");
  });

  // Juice Shop's /ftp only serves .md and .pdf, and checks the name before
  // cutting it at the NUL. Poison Null Byte, Forgotten Developer Backup,
  // Forgotten Sales Backup and Easter Egg all request one of these.
  test.each([
    ["package.json.bak%2500.md", "double_encoding"],
    ["coupons_2013.md.bak%2500.md", "double_encoding"],
    ["eastere.gg%2500.md", "double_encoding"],
    ["suspicious_errors.yml%2500.md", "double_encoding"],
    // The same names after Express has decoded a route parameter once.
    ["package.json.bak%00.md", "null_byte"],
    ["coupons_2013.md.bak%00.md", "null_byte"],
    ["eastere.gg%00.md", "null_byte"],
    // And the plain backup names.
    ["package.json.bak", "extension_not_allowed"],
    ["coupons_2013.md.bak", "extension_not_allowed"]
  ])("Juice Shop /ftp/%s is rejected (%s)", (file, reason) => {
    expect(reasonFor(file, { allowExtensions })).toBe(reason);
  });

  test.each([
    [["md"]],
    [[]],
    [".md"],
    [[".md", 5]],
    [[".m/d"]],
    [[".md\0"]],
    [["."]]
  ])("allowExtensions %j is a MISCONFIGURATION", (value) => {
    const error = rejection(() => resolveWithin(base, "legal.md", { allowExtensions: value }));
    expect(error.code).toBe(SecurityErrorCode.MISCONFIGURATION);
    expect(error.details).toEqual({ option: "allowExtensions" });
  });
});

describe("resolveWithin: baseDir", () => {
  test.each([[undefined], [""], [42], ["ftp\0"]])("baseDir %j is a MISCONFIGURATION", (value) => {
    const error = rejection(() => resolveWithin(value, "legal.md"));
    expect(error).toBeInstanceOf(SecurityError);
    expect(error.code).toBe(SecurityErrorCode.MISCONFIGURATION);
    expect(error.details).toEqual({ option: "baseDir" });
  });

  test("a baseDir with a trailing separator or dot segments works the same", () => {
    expect(resolveWithin(base + path.sep, "legal.md")).toBe(path.join(base, "legal.md"));
    expect(resolveWithin(path.join(base, "sub", ".."), "legal.md")).toBe(path.join(base, "legal.md"));
  });
});

describe("resolveArchiveEntries (zip slip)", () => {
  test("returns every target path, in order, when all entries are inside", () => {
    expect(resolveArchiveEntries(base, ["docs/", "docs/readme.md", "legal.md"])).toEqual([
      path.join(base, "docs"),
      path.join(base, "docs", "readme.md"),
      path.join(base, "legal.md")
    ]);
  });

  // Juice Shop's Arbitrary File Write and Video XSS upload a zip whose entry
  // climbs out of uploads/complaints with "../".
  test.each([
    ["../../ftp/legal.md", "dot_dot"],
    ["../../frontend/dist/frontend/assets/public/videos/owasp_promo.vtt", "dot_dot"],
    ["..\\..\\ftp\\legal.md", "backslash"],
    ["/etc/cron.d/owl", "absolute_path"],
    ["C:/Windows/win.ini", "colon"]
  ])("entry %j is rejected (%s), with its position", (entry, reason) => {
    const error = rejection(() => resolveArchiveEntries(base, ["complaint.pdf", entry]));
    expect(error).toBeInstanceOf(SecurityError);
    expect(error.code).toBe(SecurityErrorCode.ACCESS_DENIED);
    expect(error.details).toEqual({ reason, entry: 1 });
    expect(error.message).toMatch(/^Archive entry 1: /);
  });

  test("nothing is extracted when one entry is bad, because the names are checked first", () => {
    const uploads = mkdtempSync(path.join(root, "uploads-"));
    const entries = [
      { name: "complaint.pdf", data: "ok" },
      { name: "../../ftp/legal.md", data: "overwritten" }
    ];
    const extract = () => {
      const targets = resolveArchiveEntries(uploads, entries.map((entry) => entry.name));
      targets.forEach((target, i) => writeFileSync(target, entries[i].data));
    };
    expect(extract).toThrow(SecurityError);
    expect(readdirSync(uploads)).toEqual([]);
    expect(readFileSync(path.join(base, "legal.md"), "utf8")).toBe("# Legal");
  });

  test("allowExtensions applies to every entry", () => {
    const error = rejection(() => resolveArchiveEntries(base, ["a.pdf", "run.sh"], { allowExtensions: [".pdf"] }));
    expect(error.details).toEqual({ reason: "extension_not_allowed", entry: 1 });
  });

  test("a misconfiguration is passed on unchanged", () => {
    expect(rejection(() => resolveArchiveEntries("", ["a.pdf"])).details).toEqual({ option: "baseDir" });
    const error = rejection(() => resolveArchiveEntries(base, "a.pdf"));
    expect(error.code).toBe(SecurityErrorCode.MISCONFIGURATION);
    expect(error.details).toEqual({ option: "entryNames" });
  });
});
