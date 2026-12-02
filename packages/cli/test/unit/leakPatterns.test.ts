import { describe, expect, it } from 'vitest';
import { cleanExternalText } from '../../src/collectors/sanitize.js';
import { ABSOLUTE_PATH, SUSPICIOUS, expectNoLeaks } from '../support/leak.js';

/*
 * The helper the leak tests rest on, tested itself: a pattern that does not
 * see an address lets every test pass that should have caught it. External
 * text is cleaned by `cleanExternalText`; the shapes of an e-mail address
 * that function takes out, these patterns must see in an output. Two shapes
 * they do not see are known and pinned at the end of the first describe.
 */

/** The names of the patterns that see something in `text`. */
const seenIn = (text: string): string[] =>
  SUSPICIOUS.filter(({ pattern }) => pattern.test(text)).map(({ name }) => name);

const ANY_FORM = 'email address (any script, quoted name or wide at sign)';

/** An address in each form `cleanExternalText` replaces, as `[form, address]`. */
const ADDRESSES: [string, string][] = [
  ['a plain address', 'jane.poison@example.com'],
  ['a name with letters outside ASCII', 'j\u00fcrgen.poison@example.com'],
  ['a name whose umlauts are combining marks', 'ju\u0308rgen.po\u0308ison@example.com'],
  ['a domain with letters outside ASCII', 'poison@b\u00fccher-poison.example'],
  [
    'an address in another script',
    '\u0438\u0432\u0430\u043d@\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444',
  ],
  [
    'an address in a script without blanks',
    '\u8bf7\u8054\u7cfbsupport@example.com\u83b7\u53d6\u5e2e\u52a9',
  ],
  ['a quoted name with a blank in it', '"Erika Poison"@example.com'],
  ['the wide form of the at sign', 'poison\uff20example.com'],
  ['the small form of the at sign', 'poison\ufe6bexample.com'],
  ['a domain in its ASCII spelling', 'poison@xn--bcher-poison-9db.example'],
  ['a name with a plus and a sub-domain', 'joe+sec@mail.example.org'],
  ['an address in Markdown emphasis', '_support@example.com_'],
  ['an address in strong Markdown emphasis', '__jane.poison@example.org__'],
  [
    'an address in another script with an underscore after it',
    '\u0438\u0432\u0430\u043d@\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444_',
  ],
];

describe('the patterns of the leak tests', () => {
  it.each(ADDRESSES)('see %s, alone and in a sentence', (_form, address) => {
    expect(seenIn(address)).toContain(ANY_FORM);
    expect(seenIn(`Moved. Ask ${address} now`)).toContain(ANY_FORM);
  });

  it.each(ADDRESSES)('see %s inside the JSON and the CSV of a report', (_form, address) => {
    const json = JSON.stringify({ evidence: { message: `Moved. Ask ${address} now` } }, null, 2);
    expect(seenIn(json), json).toContain(ANY_FORM);
    expect(seenIn(JSON.stringify([address]))).toContain(ANY_FORM);
    const cell = `"DEP_DEPRECATED","low","Moved. Ask ${address.replaceAll('"', '""')} now"`;
    expect(seenIn(cell), cell).toContain(ANY_FORM);
  });

  it.each(ADDRESSES)(
    'see %s exactly where the cleaning of external text takes it out',
    (_form, address) => {
      const text = `Moved. Ask ${address} now`;
      const cleaned = cleanExternalText(text);
      // Taken out by the scan, and seen by the tests when it was not: the two agree.
      expect(cleaned).toContain('[e-mail]');
      expect(seenIn(cleaned)).toEqual([]);
      expect(() => expectNoLeaks({ report: text }, [])).toThrow(/report contains a/);
      expect(() => expectNoLeaks({ report: cleaned }, [])).not.toThrow();
    },
  );

  it('still see what they saw before: an ASCII address by the first pattern, and the other shapes', () => {
    expect(seenIn('jane.poison@example.com')).toEqual(['email address', ANY_FORM]);
    // The letters of the last label end before a digit of another script: no word boundary
    // of the wider pattern, and one of the first.
    expect(seenIn('jane.poison@example.com\u0663')).toEqual(['email address']);
    expect(seenIn('eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJQT0lTT04ifQ')).toEqual(['JWT']);
    expect(seenIn('authorization: Bearer POISON-abcdef123456')).toEqual(['bearer token']);
    expect(seenIn('https://ci:POISON_pw@host.example/x')).toContain('URL with credentials');
  });

  it.each([
    ['a package with its version', 'baip-fixture-merge@5.2.0'],
    ['a scoped package with its version', '@baip-fixture/odata@4.0.2'],
    ['a package with a tag', 'baip-fixture-mkdir@latest'],
    ['a version of four numbers', 'nodejs@1.8.40'],
    ['a prerelease that ends in a number', 'baip-fixture-queue@5.0.2-rc.1'],
    ['a package in a sentence', 'Use baip-fixture-merge@5.2.0 or @baip-fixture/odata@4.0.2.'],
    ['words in quotes next to a host', 'Renamed to "baip fixture" and "moved" to mail.example.org'],
    ['dotted words with letters outside ASCII', 'Verwende na\u00efve.caf\u00e9 stattdessen'],
    // The quotes of JSON and CSV are no quoted name: nothing but punctuation stands in them.
    ['an annotation as a JSON value', '{ "annotation": "@PersonalData.IsPotentiallyPersonal" }'],
    ['an annotation as a compact JSON value', '{"annotation":"@PersonalData.EntitySemantics"}'],
    ['annotations in a JSON list', '["@Common.Label","@UI.Hidden", "@cds.persistence.skip"]'],
    [
      'an annotation in a CSV cell',
      '"CAP_PERSONAL_DATA_UNANNOTATED","@PersonalData.FieldSemantics"',
    ],
    ['an annotation after an empty CSV cell', '"x","","@PersonalData.FieldSemantics"'],
    ['an annotation in the JSON of a CSV cell', '"{""annotation"":""@UI.Hidden""}"'],
    ['the place of a cleaned address', 'Moved. Ask [e-mail] now'],
    ['an at sign alone', 'meet @ noon. see you'],
  ])('take %s for no address', (_name, text) => {
    expect(seenIn(text)).toEqual([]);
    expect(() => expectNoLeaks({ report: text }, [])).not.toThrow();
  });

  it.each([
    [
      'a version that is not valid for npm, with an underscore',
      'baip-fixture-queue@5.0.2-beta.rc_1',
    ],
  ])('take %s for an address: an underscore may follow the last label', (_name, text) => {
    expect(seenIn(text)).toEqual([ANY_FORM]);
  });

  // Known limits of the helper, not of the product: the cleaning replaces these two shapes,
  // and the patterns do not see them, because reports are full of what reads the same.
  it.each([
    ['a digit directly after the last label', 'Ask jane.poison@example.com2 now'],
    ['a quoted name without a letter or a digit', 'Ask "!!!"@example.com now'],
  ])('do not see %s, which the cleaning takes out (known)', (_name, text) => {
    expect(cleanExternalText(text)).toContain('Ask [e-mail]');
    expect(seenIn(text)).toEqual([]);
  });

  it('give the same answer every time: none of them remembers where it stopped', () => {
    for (const { name, pattern } of SUSPICIOUS) {
      expect(pattern.global, name).toBe(false);
      expect(pattern.sticky, name).toBe(false);
    }
    expect(ABSOLUTE_PATH.global).toBe(false);
    const text = 'x '.repeat(50) + 'poison\uff20example.com';
    expect([seenIn(text), seenIn(text), seenIn(text)]).toEqual([
      [ANY_FORM],
      [ANY_FORM],
      [ANY_FORM],
    ]);
  });
});

describe('expectNoLeaks', () => {
  it('names the text and what it found: a planted value, a pattern, an extra pattern', () => {
    expect(() => expectNoLeaks({ 'report.json': 'x POISON_value y' }, ['POISON_value'])).toThrow(
      'report.json contains "POISON_value"',
    );
    expect(() => expectNoLeaks({ terminal: 'mail "Erika Poison"@example.com' }, [])).toThrow(
      `terminal contains a ${ANY_FORM}`,
    );
    expect(() => expectNoLeaks({ terminal: 'in /home/poison/x' }, [], [ABSOLUTE_PATH])).toThrow(
      /terminal matches/,
    );
    expect(() =>
      expectNoLeaks({ a: 'baip-fixture-merge@5.2.0', b: '' }, ['POISON_value'], [ABSOLUTE_PATH]),
    ).not.toThrow();
  });
});
