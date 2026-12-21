import assert from 'node:assert/strict';
import test from 'node:test';
import {
  bytesToDigest,
  canonicalCbor,
  digestCanonicalCbor,
  digestDomain,
  decodeCanonicalCbor,
  digestBytes,
} from '../dist/cbor.js';

test('digestBytes rejects malformed hex that parseInt previously accepted, and bytesToDigest enforces 32-byte Uint8Array', () => {
  const valid = `sha256-${'ab'.repeat(32)}`;
  const raw = digestBytes(valid);
  assert.equal(raw.length, 32);
  assert.equal(bytesToDigest(raw), valid);

  // parseInt('az', 16) === 10, parseInt(' 1', 16) === 1, parseInt('0x', 16) === 0
  for (const bad of [
    `sha256-${'az'.repeat(32)}`,
    `sha256-${' 1'.repeat(32)}`,
    `sha256-${'0x'.repeat(32)}`,
    `sha256-${'AB'.repeat(32)}`,
    null,
  ]) {
    assert.throws(() => digestBytes(bad), /Invalid digest/);
  }

  assert.throws(() => bytesToDigest(new Uint8Array(16)), /32-byte Uint8Array/);
  assert.throws(() => bytesToDigest('not-bytes'), /32-byte Uint8Array/);
});

test('decodeCanonicalCbor round-trips leading U+FEFF strings and rejects invalid UTF-8 fatally', () => {
  const withBom = '\uFEFFhello';
  const encoded = canonicalCbor(withBom);
  assert.equal(decodeCanonicalCbor(encoded), withBom);

  // CBOR major type 3, length 1, byte 0xff (invalid UTF-8)
  const badUtf8Cbor = Uint8Array.from([0x61, 0xff]);
  assert.throws(() => decodeCanonicalCbor(badUtf8Cbor), /Invalid UTF-8/);
});

test('canonicalCbor rejects sparse arrays and unsupported values cleanly', () => {
  const sparse = [];
  sparse.length = 1;
  assert.throws(() => canonicalCbor(sparse), /Sparse arrays/);
  assert.throws(() => canonicalCbor(undefined), /Unsupported V5 CBOR/);
});

test('canonical CBOR copies byte views immediately and returns only the encoded bytes', () => {
  for (const n of [0, 23, 24, 255, 256, 65535, 65536, 1024 * 1024]) {
    const storage = new Uint8Array(n + 8).fill(0x71);
    const view = storage.subarray(4, n + 4);
    view.fill(0x42);
    let reads = 0;
    const value = [view, 0];
    Object.defineProperty(value, 1, {
      get() {
        reads++;
        view.fill(0x11);
        return 7;
      },
    });
    const encoded = canonicalCbor(value);
    assert.equal(reads, 1);
    assert.equal(encoded.buffer.byteLength, encoded.byteLength);
    const [decoded, tail] = decodeCanonicalCbor(encoded);
    assert.deepEqual(decoded, new Uint8Array(n).fill(0x42));
    assert.equal(tail, 7n);
    assert.equal(storage[0], 0x71);
  }
});

test('canonical CBOR still rejects a non-minimal final integer after a large byte string', () => {
  const bytes = canonicalCbor([new Uint8Array(65536), 1]);
  const invalid = new Uint8Array(bytes.length + 1);
  invalid.set(bytes);
  invalid.set([0x18, 1], bytes.length - 1);
  assert.throws(() => decodeCanonicalCbor(invalid), /Non-canonical/);
});

test('short ASCII text keeps canonical UTF-8 boundaries and rejects lone surrogates', () => {
  for (const n of [0, 1, 23, 24, 127, 128, 129]) {
    const text = 'a'.repeat(n);
    const encoded = canonicalCbor(text);
    assert.deepEqual(
      [...encoded],
      [...(n < 24 ? [96 + n] : [120, n]), ...new TextEncoder().encode(text)]
    );
    for (const suffix of ['\0', '\x7f', 'é', '图', '🫧'])
      assert.equal(
        decodeCanonicalCbor(canonicalCbor(text + suffix)),
        text + suffix
      );
    assert.throws(() => canonicalCbor(text + '\ud800'), /surrogate/);
  }
});

test('mixed key ordering follows UTF-8 even at a shared ASCII prefix', () => {
  const keys = [
    'foo🫧',
    'foo\ue000',
    'f',
    'foo',
    'fooé',
    'fooZ',
    'foo\0',
    'fo',
  ];
  const expected = [...keys].sort((a, b) =>
    Buffer.compare(Buffer.from(a), Buffer.from(b))
  );
  const value = Object.fromEntries(keys.map((k) => [k, true]));
  assert.deepEqual(
    Object.keys(decodeCanonicalCbor(canonicalCbor(value))),
    expected
  );
});

test('short ASCII decoding respects view bounds and fatal UTF-8 fallback', () => {
  for (const n of [0, 1, 22, 23, 24, 25]) {
    const text = '\x7f'.repeat(n);
    for (const suffix of ['', '\0', 'é', '冬', '🫧']) {
      const value = [text + suffix, { [text + suffix]: true }, 1n];
      const bytes = canonicalCbor(value);
      const storage = new Uint8Array(bytes.length + 9).fill(0xff);
      storage.set(bytes, 5);
      assert.deepEqual(
        decodeCanonicalCbor(storage.subarray(5, 5 + bytes.length)),
        value
      );
    }
  }
  for (const bad of [
    [0x63, 65, 66],
    [0x63, 65, 66, 0x80],
    [0x63, 65, 0xc0, 0xaf],
    [0x63, 0xed, 0xa0, 0x80],
    [0x78, 1, 65],
    [0x61, 65, 0],
    [0xa2, 0x61, 98, 1, 0x61, 97, 2],
  ])
    assert.throws(() => decodeCanonicalCbor(Uint8Array.from(bad)));
});

test('non-minimal encodings fail for each length width and major type', () => {
  for (const major of [0, 1, 2, 3, 4, 5]) {
    for (const [ai, bytes] of [
      [24, 1],
      [25, 2],
      [26, 4],
      [27, 8],
    ]) {
      const raw = new Uint8Array(1 + bytes);
      raw[0] = (major << 5) | ai;
      assert.throws(() => decodeCanonicalCbor(raw), /Non-canonical/);
    }
  }
  for (const [ai, n, width] of [
    [24, 23, 1],
    [25, 255, 2],
    [26, 65535, 4],
    [27, 0xffffffff, 8],
  ]) {
    const raw = new Uint8Array(1 + width);
    raw[0] = ai;
    for (let i = 0; i < width; i++)
      raw[width - i] = Math.floor(n / 256 ** i) & 255;
    assert.throws(() => decodeCanonicalCbor(raw), /Non-canonical/);
    assert.equal(decodeCanonicalCbor(canonicalCbor(n + 1)), BigInt(n + 1));
  }
});

test('nested map order, shared views and returned bytes remain checked', () => {
  const first = canonicalCbor('x🫧'),
    second = canonicalCbor('x\ue000');
  const bad = Uint8Array.of(0x81, 0xa2, ...first, 1, ...second, 2);
  const storage = new Uint8Array(new SharedArrayBuffer(bad.length + 9));
  storage.set(bad, 3);
  for (const b of [bad, storage.subarray(3, 3 + bad.length)])
    assert.throws(() => decodeCanonicalCbor(b), /Non-canonical/);
  storage.set([0x42, 1, 2], 3);
  const result = decodeCanonicalCbor(storage.subarray(3, 6));
  storage.fill(0);
  assert.deepEqual(result, Uint8Array.of(1, 2));
});

test('CBOR preserves integer widths and rejects oversized lengths before conversion', () => {
  for (const [value, ai] of [
    [0xffffffffn, 26],
    [0x100000000n, 27],
    [0x20000000000001n, 27],
    [0xffffffffffffffffn, 27],
  ]) {
    for (const n of [value, -1n - value]) {
      const encoded = canonicalCbor(n);
      assert.equal(encoded[0] & 31, ai);
      assert.equal(decodeCanonicalCbor(encoded), n);
    }
    for (const major of [2, 3, 4, 5]) {
      const encoded = canonicalCbor(value);
      encoded[0] |= major << 5;
      assert.throws(
        () => decodeCanonicalCbor(encoded),
        /Truncated|Invalid UTF-8/
      );
    }
  }
  assert.throws(() => canonicalCbor(1n << 64n), /64-bit/);
  assert.throws(() => canonicalCbor(-(1n << 64n) - 1n), /64-bit/);
});

test('array length must not be truncated when a Proxy supplies it', () => {
  const array = new Proxy([7, 8], {
    get: (target, key) => (key === 'length' ? 0.5 : target[key]),
  });
  assert.throws(() => canonicalCbor(array), RangeError);
});

test('CBOR map keys remain own data properties across inherited names and unicode', () => {
  const keys = [
    '__proto__',
    'constructor',
    'toString',
    'scope',
    'scope2',
    'a\0b',
    'a🚀',
    'a\uFEFF',
    'z'.repeat(16),
    'z'.repeat(17),
  ];
  const input = Object.fromEntries(keys.map((k, i) => [k, BigInt(i)]));
  const wire = canonicalCbor([input, input]);
  const pair = decodeCanonicalCbor(wire);
  assert.deepEqual(pair, [input, input]);
  for (const out of pair) {
    assert.equal(Object.getPrototypeOf(out), Object.prototype);
    for (const k of keys)
      assert.deepEqual(Object.getOwnPropertyDescriptor(out, k), {
        value: input[k],
        writable: true,
        enumerable: true,
        configurable: true,
      });
  }
  assert.throws(
    () => decodeCanonicalCbor(Uint8Array.of(0xa2, 0x61, 97, 0, 0x61, 97, 1)),
    /Duplicate/
  );
  assert.throws(
    () => decodeCanonicalCbor(Uint8Array.of(0x62, 97, 255)),
    /Invalid UTF-8/
  );
});

test('CBOR record digests ignore stale capacity across growth and shrinkage', () => {
  const scratch = new Uint8Array(1024).fill(0xbd);
  for (const size of [1023, 0, 7, 23, 24, 255, 256, 768, 16384, 1]) {
    const record = {
      kind: 'chunk',
      bytes: new Uint8Array(size).fill(size & 255),
      meta: { path: '文件', nested: [null, true, -1] },
    };
    const canonical = canonicalCbor(record);
    const expected = digestDomain('object', canonical);
    const actual = digestCanonicalCbor(
      'object',
      record,
      (domain, bytes) => {
        assert.deepEqual(bytes, canonical);
        return digestDomain(domain, bytes);
      },
      scratch
    );
    assert.equal(actual, expected);
  }
});
