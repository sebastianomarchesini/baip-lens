import { expect } from 'vitest';

/**
 * An e-mail address in the forms `cleanExternalText` takes one out of
 * external text (src/collectors/sanitize.ts), but for the two shapes named
 * at the end: the name and the domain in any script (letters, their
 * combining marks and digits), the name also in double quotes, the sign also
 * in its wide (U+FF20) or its small (U+FE6B) form. As in the pattern for
 * plain addresses, the domain ends in a label of letters only, so a package
 * with its version is not one.
 *
 * A quoted name counts when it holds a letter or a digit. The outputs these
 * patterns are run over are JSON and CSV, where the quotes of `": "` or
 * `","` stand before a value that begins with an at sign
 * (`"annotation": "@PersonalData.IsPotentiallyPersonal"`), and that is no
 * name of anybody. Its closing quote may be written twice, as a CSV cell
 * writes a quote.
 *
 * After the last label no letter, mark or digit may follow. An underscore
 * may: an address in Markdown emphasis (`_name@host.example_`) is one.
 *
 * Known: two shapes that `cleanExternalText` replaces are not seen here,
 * because an output is full of what looks like them. A digit directly after
 * the last label (`name@host.com2`): a package with a prerelease version
 * reads the same (`pkg@1.0.0-beta.rc1`). And a quoted name without a letter
 * or a digit (`"!!!"@host.example`), for the quotes of JSON and CSV named
 * above.
 */
const EMAIL_IN_ANY_FORM =
  /(?:"(?=[^"]{0,63}[\p{L}\p{N}])[^"]{1,64}"{1,2}|[\p{L}\p{M}\p{N}_.+-]+)[@\uff20\ufe6b](?:[\p{L}\p{M}\p{N}-]+\.)+[\p{L}\p{M}]{2,}(?![\p{L}\p{M}\p{N}])/u;

/**
 * Patterns that look like secrets or personal data, whatever the value. None
 * of them is global or sticky: each is used with `test`, which must not
 * remember where it stopped.
 */
export const SUSPICIOUS = [
  // Domain must end in an alphabetic TLD, so "nodejs@1.8.40" is not an email.
  { name: 'email address', pattern: /[\w.+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,}\b/i },
  { name: 'JWT', pattern: /eyJ[\w-]{10,}\.[\w-]{10,}/ },
  { name: 'bearer token', pattern: /bearer\s+[\w.-]{8,}/i },
  { name: 'URL with credentials', pattern: /[a-z]+:\/\/[^\s/"@]+:[^\s/"@]+@/i },
  { name: 'email address (any script, quoted name or wide at sign)', pattern: EMAIL_IN_ANY_FORM },
];

/** An absolute POSIX path under a user or system directory, or a Windows drive path. */
export const ABSOLUTE_PATH = /(^|["'\s(=])(\/(home|Users|tmp|var|opt|etc|private)\/|[A-Za-z]:\\)/;

/**
 * Asserts that none of the texts (keyed by a label, e.g. a file name) contains
 * a poison value, a suspicious pattern or any of the extra patterns.
 */
export function expectNoLeaks(
  texts: Record<string, string>,
  poison: string[],
  extra: RegExp[] = [],
): void {
  for (const [label, content] of Object.entries(texts)) {
    for (const value of poison) {
      expect(content, `${label} contains "${value}"`).not.toContain(value);
    }
    for (const { name, pattern } of SUSPICIOUS) {
      expect(pattern.test(content), `${label} contains a ${name}`).toBe(false);
    }
    for (const pattern of extra) {
      expect(pattern.test(content), `${label} matches ${pattern}`).toBe(false);
    }
  }
}
