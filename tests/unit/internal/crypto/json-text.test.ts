/// <reference types="vitest/globals" />
/**
 * Tests for the JSON text checks
 * @module tests/unit/internal/crypto/json-text.test
 *
 * Tests duplicateMemberPath (a member name that appears twice in one object, an unpaired
 * surrogate in a name or a string value), firstMemberFault (which kind of fault comes first) and
 * decodeUtf8Strict.
 */

import {
  JsonNumberRangeError,
  decodeUtf8Strict,
  duplicateMemberPath,
  firstMemberFault,
} from '../../../../src/internal/crypto/json-text.js';

describe('duplicateMemberPath', () => {
  describe('Text Without a Fault', () => {
    it.each([
      ['an object', '{"a":1,"b":2}'],
      ['an empty object', '{}'],
      ['an empty array', '[]'],
      ['a number', '42'],
      ['a string', '"text"'],
      ['a literal', 'null'],
      ['nested objects and arrays', '{"a":{"b":[1,2,{"c":null}],"d":"x"},"e":[[],{}]}'],
      ['indented text', '{\n  "a": 1,\r\n\t"b": [ true , false ]\n}\n'],
    ])('should return null for %s', (_label, text) => {
      expect(duplicateMemberPath(text)).toBeNull();
    });

    it('should not take the same name in different objects for a duplicate', () => {
      expect(duplicateMemberPath('{"a":{"k":1},"b":{"k":2},"k":3}')).toBeNull();
      expect(duplicateMemberPath('[{"k":1},{"k":2}]')).toBeNull();
    });

    it('should not take a member name that equals a string value for a duplicate', () => {
      expect(duplicateMemberPath('{"a":"a","b":["a","a"]}')).toBeNull();
    });

    it('should compare names exactly: case and surrounding spaces matter', () => {
      expect(duplicateMemberPath('{"a":1,"A":2," a":3}')).toBeNull();
    });
  });

  describe('Duplicate Member Names', () => {
    it('should return [] for a duplicate at the root', () => {
      expect(duplicateMemberPath('{"a":1,"a":2}')).toEqual([]);
    });

    it('should find a duplicate whose two occurrences are not adjacent', () => {
      expect(duplicateMemberPath('{"a":1,"b":2,"c":3,"a":4}')).toEqual([]);
    });

    it('should find a duplicate whatever the two values are', () => {
      expect(duplicateMemberPath('{"a":1,"a":1}')).toEqual([]);
      expect(duplicateMemberPath('{"a":{"x":1},"a":[1,2]}')).toEqual([]);
    });

    it('should return the path of the nested object that holds the duplicate', () => {
      expect(duplicateMemberPath('{"x":{"y":{"k":1,"k":2}}}')).toEqual(['x', 'y']);
      expect(duplicateMemberPath('{"creatorSigningKeys":{"suite":"a","suite":"b"}}')).toEqual(['creatorSigningKeys']);
    });

    it('should give array indexes as numbers in the path', () => {
      expect(duplicateMemberPath('{"list":[{"a":1},{"b":1,"b":2}]}')).toEqual(['list', 1]);
      expect(duplicateMemberPath('[{"a":1,"a":2}]')).toEqual([0]);
      expect(duplicateMemberPath('[[0],[{"k":[{"n":1,"n":2}]}]]')).toEqual([1, 0, 'k', 0]);
    });

    it('should compare names after unescaping: "a" and "\\u0061" are a duplicate', () => {
      expect(duplicateMemberPath(String.raw`{"a":1,"a":2}`)).toEqual([]);
      expect(duplicateMemberPath(String.raw`{"x":{"a":1,"a":2}}`)).toEqual(['x']);
      expect(duplicateMemberPath(String.raw`{"a/b":1,"a\/b":2}`)).toEqual([]);
      expect(duplicateMemberPath(String.raw`{"line\nbreak":1,"line\u000abreak":2}`)).toEqual([]);
    });

    it('should not be misled by an escaped quote or backslash in a name', () => {
      expect(duplicateMemberPath(String.raw`{"a\"b":1,"a":2,"b":3}`)).toBeNull();
      expect(duplicateMemberPath(String.raw`{"a\\":1,"a":2}`)).toBeNull();
      expect(duplicateMemberPath(String.raw`{"a\"b":1,"a\"b":2}`)).toEqual([]);
    });

    it('should find a duplicate of a name JSON.parse treats specially', () => {
      expect(duplicateMemberPath('{"__proto__":1,"__proto__":2}')).toEqual([]);
      expect(duplicateMemberPath('{"":1,"":2}')).toEqual([]);
    });

    it('should find a duplicate in indented text', () => {
      expect(duplicateMemberPath('{\n  "a": 1,\n  "b": {\n    "c": 1,\n    "c": 2\n  }\n}\n')).toEqual(['b']);
    });
  });

  describe('Unpaired Surrogates', () => {
    it('should report a lone surrogate in a member name with the path of the object holding it', () => {
      expect(duplicateMemberPath(String.raw`{"\ud800":1}`)).toEqual([]);
      expect(duplicateMemberPath(String.raw`{"outer":{"\ud800":1}}`)).toEqual(['outer']);
      expect(duplicateMemberPath(String.raw`{"outer":{"name\udc00":1}}`)).toEqual(['outer']);
    });

    it('should report a lone surrogate in a string value with the path of the object holding it', () => {
      expect(duplicateMemberPath(String.raw`{"k":"\ud800"}`)).toEqual([]);
      expect(duplicateMemberPath(String.raw`{"outer":{"k":"\ud800"}}`)).toEqual(['outer']);
      expect(duplicateMemberPath(String.raw`{"outer":{"k":"text \udfff text"}}`)).toEqual(['outer']);
    });

    it('should report a lone surrogate in an array of strings with the path of the object holding the array', () => {
      expect(duplicateMemberPath(String.raw`{"outer":{"list":["ok","\udc00"]}}`)).toEqual(['outer']);
      expect(duplicateMemberPath(String.raw`{"list":[{"inner":["\ud800"]}]}`)).toEqual(['list', 0]);
    });

    it('should report a lone surrogate in a string that is the whole text', () => {
      expect(duplicateMemberPath(String.raw`"\ud800"`)).toEqual([]);
    });

    it('should report a pair written in the wrong order', () => {
      expect(duplicateMemberPath(String.raw`{"k":"\ude00\ud83d"}`)).toEqual([]);
    });

    it('should report a high surrogate that is followed by something other than a low one', () => {
      expect(duplicateMemberPath(String.raw`{"k":"\ud83dx"}`)).toEqual([]);
      expect(duplicateMemberPath(String.raw`{"k":"\ud83d😀"}`)).toEqual([]);
    });

    it('should not report a valid surrogate pair, escaped or literal', () => {
      expect(duplicateMemberPath(String.raw`{"k":"😀"}`)).toBeNull();
      expect(duplicateMemberPath(String.raw`{"😀":"😀"}`)).toBeNull();
      expect(duplicateMemberPath('{"k":"\u{1F600}"}')).toBeNull();
    });

    it('should report a lone surrogate that is in the text unescaped', () => {
      expect(duplicateMemberPath('{"outer":{"k":"\ud800"}}')).toEqual(['outer']);
    });
  });

  describe('Text That Is Not JSON', () => {
    it.each([
      ['an empty string', ''],
      ['whitespace only', '  \n'],
      ['an unterminated object', '{"a":1,'],
      ['an unterminated object with a duplicate before the end', '{"a":1,"a":2'],
      ['an unterminated string', '{"a":"text'],
      ['a missing colon', '{"a" 1}'],
      ['a missing comma', '{"a":1 "b":2}'],
      ['an unquoted name', '{a:1,a:2}'],
      ['an unterminated array', '[{"a":1},'],
      ['a name with an invalid escape', '{"\\x":1}'],
    ])('should return null for %s', (_label, text) => {
      expect(duplicateMemberPath(text)).toBeNull();
    });
  });

  describe('First Fault in Text Order', () => {
    it('should report the earlier of two duplicates', () => {
      expect(duplicateMemberPath('{"a":{"x":1,"x":2},"b":1,"b":2}')).toEqual(['a']);
      expect(duplicateMemberPath('{"b":1,"b":2,"a":{"x":1,"x":2}}')).toEqual([]);
    });

    it('should place a duplicate where its second occurrence starts', () => {
      // The second "a" starts before the duplicate inside its value
      expect(duplicateMemberPath('{"a":1,"a":{"x":1,"x":2}}')).toEqual([]);
      // The duplicate inside the first value ends before the second "a" starts
      expect(duplicateMemberPath('{"a":{"x":1,"x":2},"a":1}')).toEqual(['a']);
    });

    it('should report a surrogate that comes before a duplicate, and the reverse', () => {
      expect(duplicateMemberPath(String.raw`{"p":{"k":"\ud800"},"q":1,"q":2}`)).toEqual(['p']);
      expect(duplicateMemberPath(String.raw`{"q":1,"q":2,"p":{"k":"\ud800"}}`)).toEqual([]);
    });

    it('should report the first of two faults in different array elements', () => {
      expect(duplicateMemberPath('[{"a":1},{"b":1,"b":2},{"c":1,"c":2}]')).toEqual([1]);
    });
  });
});

describe('firstMemberFault', () => {
  it('should return null for clean text', () => {
    expect(firstMemberFault('{"a":1,"b":{"c":"x"},"d":["y"]}')).toBeNull();
    expect(firstMemberFault('[]')).toBeNull();
    expect(firstMemberFault('"text"')).toBeNull();
  });

  it('should name a duplicate member and the path of the object that holds it', () => {
    expect(firstMemberFault('{"a":1,"a":2}')).toEqual({ kind: 'duplicate', path: [] });
    expect(firstMemberFault('{"x":{"y":{"k":1,"k":2}}}')).toEqual({ kind: 'duplicate', path: ['x', 'y'] });
    expect(firstMemberFault('[{"a":1},{"b":1,"b":2}]')).toEqual({ kind: 'duplicate', path: [1] });
  });

  it('should name an escaped unpaired surrogate in a member name', () => {
    expect(firstMemberFault(String.raw`{"\ud800":1}`)).toEqual({ kind: 'surrogate', path: [] });
    expect(firstMemberFault(String.raw`{"outer":{"name\udc00":1}}`)).toEqual({ kind: 'surrogate', path: ['outer'] });
  });

  it('should name an escaped unpaired surrogate in a string value', () => {
    expect(firstMemberFault(String.raw`{"k":"\ud800"}`)).toEqual({ kind: 'surrogate', path: [] });
    expect(firstMemberFault(String.raw`{"outer":{"list":["ok","\udc00"]}}`)).toEqual({ kind: 'surrogate', path: ['outer'] });
  });

  it('should return the first fault in text order when a duplicate comes first', () => {
    expect(firstMemberFault(String.raw`{"q":1,"q":2,"p":{"k":"\ud800"}}`)).toEqual({ kind: 'duplicate', path: [] });
  });

  it('should return the first fault in text order when a surrogate comes first', () => {
    expect(firstMemberFault(String.raw`{"p":{"k":"\ud800"},"q":1,"q":2}`)).toEqual({ kind: 'surrogate', path: ['p'] });
  });

  it('should not take a well-formed escaped pair for a surrogate fault', () => {
    expect(firstMemberFault(String.raw`{"k":"😀"}`)).toBeNull();
  });

  it('should give the same path as duplicateMemberPath', () => {
    const text = '{"a":{"x":1,"x":2},"b":1}';

    expect(firstMemberFault(text)?.path).toEqual(duplicateMemberPath(text));
  });
});

describe('decodeUtf8Strict', () => {
  describe('Valid UTF-8', () => {
    it('should decode ASCII text', () => {
      expect(decodeUtf8Strict(Buffer.from('{"a":1}', 'utf8'))).toBe('{"a":1}');
    });

    it('should decode multi-byte characters', () => {
      const text = 'Unicode: é 中文 \u{1F600}';
      expect(decodeUtf8Strict(Buffer.from(text, 'utf8'))).toBe(text);
    });

    it('should decode an empty byte string to an empty string', () => {
      expect(decodeUtf8Strict(new Uint8Array(0))).toBe('');
    });

    it('should accept a plain Uint8Array as well as a Buffer', () => {
      expect(decodeUtf8Strict(new Uint8Array([0x7b, 0x7d]))).toBe('{}');
    });

    it('should keep a leading byte order mark in the decoded text', () => {
      expect(decodeUtf8Strict(Buffer.from([0xef, 0xbb, 0xbf, 0x7b, 0x7d]))).toBe('﻿{}');
    });
  });

  describe('Invalid UTF-8', () => {
    it.each([
      ['a byte that never appears in UTF-8', [0xff]],
      ['a lone continuation byte', [0x80]],
      ['a lead byte followed by a non-continuation byte', [0xc3, 0x28]],
      ['a truncated three-byte sequence', [0xe2, 0x82]],
      ['an overlong encoding', [0xc0, 0xaf]],
      ['an encoded surrogate', [0xed, 0xa0, 0x80]],
      ['a code point above U+10FFFF', [0xf4, 0x90, 0x80, 0x80]],
      ['valid text followed by an invalid byte', [0x7b, 0x7d, 0xfe]],
    ])('should return null for %s', (_label, bytes) => {
      expect(decodeUtf8Strict(Uint8Array.from(bytes))).toBeNull();
    });

    it('should return null for text in another encoding', () => {
      expect(decodeUtf8Strict(Buffer.from('café', 'latin1'))).toBeNull();
    });
  });
});

describe('number tokens outside the binary64 range', () => {
  it.each([
    ['1e400'],
    ['-1e400'],
    ['1E+999'],
    ['[0, 1e309]'],
    ['{"a":{"b":[1,-1e400]}}'],
    [`${'9'.repeat(400)}`],
    ['0.1e400'],
    ['{"size":1e400}'],
  ])('should treat %s as text that is not JSON', (text) => {
    expect(() => firstMemberFault(text)).toThrow(JsonNumberRangeError);
    expect(() => firstMemberFault(text)).toThrow(SyntaxError);
  });

  it('should not report a duplicate member name that comes before the number', () => {
    expect(firstMemberFault('{"a":1,"a":2,"n":2}')).toMatchObject({ kind: 'duplicate' });
    expect(() =>firstMemberFault('{"a":1,"a":2,"n":1e400}')).toThrow(JsonNumberRangeError);
  });

  it.each([['1e-400'], ['-1e-400'], ['1.7976931348623157e308'], ['5e-324'], ['0'], ['-0'], ['123456789012345678901234567890']])(
    'should accept %s: it is in range, or underflows to zero',
    (text) => {
      expect(firstMemberFault(`{"n":${text}}`)).toBeNull();
    }
  );

  it('should not take true, false or null for a number', () => {
    expect(firstMemberFault('[true,false,null]')).toBeNull();
  });
});
