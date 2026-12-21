import { sha256Hex } from './utils/sha256.js';
import { getTextEncoder } from './utils/utf8.js';

const SHA256_PREFIX = 'sha256-';
const DIGEST_PATTERN = /^sha256-[0-9a-f]{64}$/;
const CBOR_UTF8_DECODER = new TextDecoder('utf-8', {
  fatal: true,
  ignoreBOM: true,
});
export const V5_MAX_CBOR_DEPTH = 32;

export type Digest = string;

type CborPrimitive = null | boolean | number | bigint | string | Uint8Array;
export type CborValue =
  CborPrimitive | CborValue[] | { [key: string]: CborValue };

const TYPED_ARRAY_PROTO = Object.getPrototypeOf(Uint8Array.prototype);
const TYPED_ARRAY_TAG = Object.getOwnPropertyDescriptor(
  TYPED_ARRAY_PROTO,
  Symbol.toStringTag
)?.get;
const TYPED_ARRAY_BUFFER = Object.getOwnPropertyDescriptor(
  TYPED_ARRAY_PROTO,
  'buffer'
)?.get;
const TYPED_ARRAY_BYTE_OFFSET = Object.getOwnPropertyDescriptor(
  TYPED_ARRAY_PROTO,
  'byteOffset'
)?.get;
const TYPED_ARRAY_BYTE_LENGTH = Object.getOwnPropertyDescriptor(
  TYPED_ARRAY_PROTO,
  'byteLength'
)?.get;

function isUint8ArrayValue(value: unknown): boolean {
  if (!ArrayBuffer.isView(value)) return false;
  if (!TYPED_ARRAY_TAG) return value instanceof Uint8Array;
  try {
    return TYPED_ARRAY_TAG.call(value) === 'Uint8Array';
  } catch {
    return false;
  }
}

function toUint8ArrayView(value: unknown, label: string): Uint8Array {
  if (!isUint8ArrayValue(value)) {
    throw new TypeError(`${label} must be a Uint8Array.`);
  }
  try {
    const buffer = TYPED_ARRAY_BUFFER
      ? (TYPED_ARRAY_BUFFER.call(value) as ArrayBufferLike)
      : (value as Uint8Array).buffer;
    const byteOffset = TYPED_ARRAY_BYTE_OFFSET
      ? (TYPED_ARRAY_BYTE_OFFSET.call(value) as number)
      : (value as Uint8Array).byteOffset;
    const byteLength = TYPED_ARRAY_BYTE_LENGTH
      ? (TYPED_ARRAY_BYTE_LENGTH.call(value) as number)
      : (value as Uint8Array).byteLength;
    return new Uint8Array(buffer, byteOffset, byteLength);
  } catch {
    throw new TypeError(`${label} must be a non-detached Uint8Array.`);
  }
}

function hasLoneSurrogate(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= value.length) return true;
      const next = value.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return true;
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

function isPlainCborObject(value: unknown): value is Record<string, CborValue> {
  if (
    value === null ||
    typeof value !== 'object' ||
    Array.isArray(value) ||
    isUint8ArrayValue(value)
  ) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export const CBOR_STREAM_THRESHOLD = 16 * 1024;

// Write in one pass: reading later values can mutate earlier byte views.
// Copy payloads in bulk. Use byte for short headers to avoid rest arrays.
class CborWriter {
  private used = 0;
  constructor(
    private readonly write?: (part: Uint8Array) => void,
    private bytes: Uint8Array = new Uint8Array(128)
  ) {}

  private reserve(count: number): void {
    const needed = this.used + count;
    if (needed <= this.bytes.length) return;
    // Leave room for fields after a large byte string.
    const next = new Uint8Array(Math.max(needed + 256, this.bytes.length * 2));
    next.set(this.bytes.subarray(0, this.used));
    this.bytes = next;
  }

  byte(value: number): void {
    if (this.used === this.bytes.length) this.reserve(1);
    this.bytes[this.used++] = value;
  }

  push(...header: number[]): void {
    this.reserve(header.length);
    for (const byte of header) this.bytes[this.used++] = byte;
  }

  // Most V5 map keys and digest strings are short ASCII. Avoid allocating
  // a separate UTF-8 buffer for each. Never emit a partial prefix.
  ascii(text: string): boolean {
    if (text.length > 128) return false;
    for (let i = 0; i < text.length; i++)
      if (text.charCodeAt(i) > 0x7f) return false;
    encodeLength(3, text.length, this);
    this.reserve(text.length);
    for (let i = 0; i < text.length; i++)
      this.bytes[this.used++] = text.charCodeAt(i);
    return true;
  }

  append(view: Uint8Array): void {
    // A synchronous hash can consume large byte strings in place, in wire
    // order. Never hand the caller a view of the writer's unused capacity.
    if (this.write && view.length >= CBOR_STREAM_THRESHOLD) {
      this.write(this.view());
      this.used = 0;
      this.write(view);
      return;
    }
    this.reserve(view.length);
    this.bytes.set(view, this.used);
    this.used += view.length;
  }

  view(): Uint8Array {
    return this.bytes.subarray(0, this.used);
  }

  finish(): Uint8Array {
    return this.bytes.slice(0, this.used);
  }
}

export function canonicalCbor(value: CborValue): Uint8Array {
  const out = new CborWriter();
  encodeCbor(value, out);
  return out.finish();
}

// Internal to Core. Synchronous hashing consumes only the initialized
// prefix. Scratch storage is local to one decoded segment and must
// never alias input. Keep the exact-size copy for canonicalCbor callers.
export function digestCanonicalCbor(
  domain: string,
  value: CborValue,
  digest: typeof digestDomain,
  scratch?: Uint8Array
): Digest {
  const out = new CborWriter(undefined, scratch);
  // Only the verifier supplies scratch for data-only identity records.
  // Snapshot arbitrary input as usual, including all nested maps.
  if (scratch && isPlainCborObject(value)) {
    const keys = Object.keys(value).sort(compareUtf8);
    encodeLength(5, keys.length, out);
    for (const key of keys) {
      encodeCbor(key, out, 2);
      encodeCbor(value[key], out, 2);
    }
  } else encodeCbor(value, out);
  return digest(domain, out.view());
}

export function digestDomain(domain: string, payload: Uint8Array): Digest {
  return digestWithSha256(domain, payload, (prefix, view) =>
    sha256Hex(concat(getTextEncoder().encode(prefix), view))
  );
}

// Internal to Core. Keep input checks and the exact domain framing shared.
export function digestWithSha256(
  domain: string,
  payload: Uint8Array,
  hash: (prefix: string, bytes: Uint8Array) => string
): Digest {
  const prefix = digestPrefix(domain);
  const view = toUint8ArrayView(payload, 'V5 digest payload');
  return SHA256_PREFIX + hash(prefix, view);
}

function digestPrefix(domain: string): string {
  if (
    typeof domain !== 'string' ||
    domain.trim().length === 0 ||
    domain.includes('\0') ||
    hasLoneSurrogate(domain)
  ) {
    throw new TypeError(
      'V5 digest domain must be a non-empty string without NUL or lone surrogates.'
    );
  }
  return `knolo:${domain}:v1\0`;
}

// Internal to Core. The sink must consume each part before returning.
export function digestObjectCbor(
  value: CborValue,
  create: (prefix: string) => {
    update(part: Uint8Array): void;
    digest(encoding: 'hex'): string;
  }
): Digest {
  const hash = create(digestPrefix('object'));
  const out = new CborWriter((part) => hash.update(part));
  encodeCbor(value, out);
  hash.update(out.view());
  return SHA256_PREFIX + hash.digest('hex');
}

// Internal format check for fields whose binary representation is not needed.
export function assertDigest(digest: Digest): void {
  if (typeof digest !== 'string' || !DIGEST_PATTERN.test(digest)) {
    throw new Error(`Invalid digest: ${String(digest)}`);
  }
}

export function digestBytes(digest: Digest): Uint8Array {
  assertDigest(digest);
  const hex = digest.slice(SHA256_PREFIX.length);
  const out = new Uint8Array(32);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function isCborContainer(value: CborValue): boolean {
  return Array.isArray(value) || isPlainCborObject(value);
}

function encodeCbor(value: CborValue, out: CborWriter, depth = 1): void {
  if (
    typeof value === 'object' &&
    isCborContainer(value) &&
    depth > V5_MAX_CBOR_DEPTH
  ) {
    throw new Error('V5 CBOR nesting exceeds the limit.');
  }
  if (value === null) {
    out.push(0xf6);
    return;
  }
  if (typeof value === 'boolean') {
    out.push(value ? 0xf5 : 0xf4);
    return;
  }
  if (typeof value === 'string') {
    if (out.ascii(value)) return;
    if (hasLoneSurrogate(value)) {
      throw new Error('V5 CBOR strings must not contain lone surrogates.');
    }
    const bytes = getTextEncoder().encode(value);
    encodeLength(3, bytes.length, out);
    out.append(bytes);
    return;
  }
  if (isUint8ArrayValue(value)) {
    const view = toUint8ArrayView(value, 'V5 CBOR byte string');
    encodeLength(2, view.length, out);
    out.append(view);
    return;
  }
  if (typeof value === 'number' || typeof value === 'bigint') {
    if (typeof value === 'number' && !Number.isSafeInteger(value))
      throw new Error('V5 CBOR numbers must be safe integers.');
    const n = typeof value === 'number' ? BigInt(value) : value;
    if (n >= 0n) encodeLength(0, n, out);
    else encodeLength(1, -1n - n, out);
    return;
  }
  if (Array.isArray(value)) {
    // A Proxy around an array may supply a non-integral length.
    encodeLength(4, BigInt(value.length), out);
    for (let i = 0; i < value.length; i++) {
      if (!Object.prototype.hasOwnProperty.call(value, i)) {
        throw new Error('Sparse arrays are not supported in V5 CBOR.');
      }
      encodeCbor(value[i], out, depth + 1);
    }
    return;
  }
  if (!isPlainCborObject(value)) {
    throw new Error('Unsupported V5 CBOR value.');
  }
  const entries = Object.entries(value).sort(([a], [b]) => compareUtf8(a, b));
  encodeLength(5, entries.length, out);
  for (const [key, item] of entries) {
    encodeCbor(key, out, depth + 1);
    encodeCbor(item, out, depth + 1);
  }
}

function encodeLength(
  major: number,
  length: number | bigint,
  out: CborWriter
): void {
  if (length < 0 || length > 0xffffffffffffffffn) {
    throw new Error('V5 CBOR integer exceeds 64-bit range.');
  }
  const tag = major << 5;
  if (length <= 0xffffffff) {
    const n = Number(length);
    if (n < 24) out.byte(tag | n);
    else if (n <= 0xff) {
      out.byte(tag | 24);
      out.byte(n);
    } else if (n <= 0xffff) out.push(tag | 25, n >>> 8, n & 0xff);
    else
      out.push(
        tag | 26,
        n >>> 24,
        (n >>> 16) & 0xff,
        (n >>> 8) & 0xff,
        n & 0xff
      );
  } else {
    const n = BigInt(length);
    out.push(tag | 27);
    for (let shift = 56n; shift >= 0n; shift -= 8n)
      out.push(Number((n >> shift) & 0xffn));
  }
}
export function compareUtf8(a: string, b: string): number {
  // An ASCII prefix sorts by its byte values. Fall back at the first
  // non-ASCII unit to preserve UTF-8 order for supplementary characters.
  const common = Math.min(a.length, b.length);
  let i = 0;
  for (; i < common; i++) {
    const x = a.charCodeAt(i),
      y = b.charCodeAt(i);
    if (x > 127 || y > 127) break;
    if (x !== y) return x - y;
  }
  // For ASCII prefixes (actor / actorCounter), avoid encoding both
  // strings. Preserve the exact byte-length difference, even for Unicode.
  if (i === common) {
    const longer = a.length > b.length ? a : b;
    while (i < longer.length && longer.charCodeAt(i) <= 127) i++;
    if (i === longer.length) return a.length - b.length;
  }
  const aa = getTextEncoder().encode(a),
    bb = getTextEncoder().encode(b);
  for (let i = 0; i < Math.min(aa.length, bb.length); i++)
    if (aa[i] !== bb[i]) return aa[i] - bb[i];
  return aa.length - bb.length;
}

export function decodeCanonicalCbor(bytes: Uint8Array): CborValue {
  const view = toUint8ArrayView(bytes, 'V5 CBOR payload');
  const reader = new CborReader(view);
  const value = reader.read();
  if (!reader.done) throw new Error('Trailing bytes in V5 CBOR payload.');
  // Keep the full round trip for shared or foreign buffers too. This
  // check does not make concurrent changes to shared input atomic.
  if (
    !reader.canonical ||
    (!(view.buffer instanceof ArrayBuffer) &&
      !bytesEqual(canonicalCbor(value), view))
  )
    throw new Error('Non-canonical V5 CBOR payload.');
  return value;
}
export function decodeCbor(bytes: Uint8Array): CborValue {
  return decodeCanonicalCbor(bytes);
}
const MIN_EXTENDED_LENGTH = [24, 256, 65536, 0x100000000n];

// Check the wire form while reading it. For the supported subset, the
// only alternate encodings are overlong lengths/integers, text that does
// not round trip as UTF-8, and maps whose keys are not in UTF-8 order.
// Byte strings are opaque copies and simple values have one allowed tag.
class CborReader {
  canonical = true;
  private offset = 0;
  constructor(private readonly bytes: Uint8Array) {}
  get done(): boolean {
    return this.offset === this.bytes.length;
  }
  read(depth = 1): CborValue {
    const initial = this.readByte();
    const major = initial >> 5;
    const ai = initial & 31;
    if ((major === 4 || major === 5) && depth > V5_MAX_CBOR_DEPTH) {
      throw new Error('V5 CBOR nesting exceeds the limit.');
    }
    if (major === 0) return BigInt(this.readLength(ai));
    if (major === 1) return -1n - BigInt(this.readLength(ai));
    if (major === 2) return this.readBytes(this.readLength(ai));
    if (major === 3) {
      try {
        const length = this.readLength(ai);
        const start = this.offset;
        const text = CBOR_UTF8_DECODER.decode(this.readBytes(length, true));
        if (text.length === this.offset - start) {
          for (let i = 0; i < text.length; i++) {
            const byte = this.bytes[start + i];
            if (byte > 127 || byte !== text.charCodeAt(i))
              this.canonical = false;
          }
        } else if (
          hasLoneSurrogate(text) ||
          !bytesEqual(
            getTextEncoder().encode(text),
            this.bytes.subarray(start, this.offset)
          )
        ) {
          this.canonical = false;
        }
        return text;
      } catch {
        throw new Error('Invalid UTF-8 in V5 CBOR text string.');
      }
    }
    if (major === 4) {
      const length = this.readCollectionLength(ai, 1);
      const out: CborValue[] = [];
      for (let i = 0; i < length; i++) out.push(this.read(depth + 1));
      return out;
    }
    if (major === 5) {
      const length = this.readCollectionLength(ai, 2);
      const out: Record<string, CborValue> = {};
      let previous: string | undefined;
      for (let i = 0; i < length; i++) {
        const key = this.read(depth + 1);
        if (typeof key !== 'string')
          throw new Error('V5 CBOR map key must be text.');
        if (Object.prototype.hasOwnProperty.call(out, key))
          throw new Error('Duplicate V5 CBOR map key.');
        if (previous !== undefined && compareUtf8(previous, key) >= 0)
          this.canonical = false;
        previous = key;
        const item = this.read(depth + 1);
        // Bypass inherited properties (including __proto__ and setters).
        if (!(key in out)) out[key] = item;
        else
          Object.defineProperty(out, key, {
            value: item,
            enumerable: true,
            writable: true,
            configurable: true,
          });
      }
      return out;
    }
    if (major === 7 && ai === 20) return false;
    if (major === 7 && ai === 21) return true;
    if (major === 7 && ai === 22) return null;
    throw new Error('Unsupported V5 CBOR value.');
  }
  private readCollectionLength(
    ai: number,
    minimumBytesPerEntry: number
  ): number {
    const length = this.readLength(ai);
    if (
      length >
      Math.floor((this.bytes.length - this.offset) / minimumBytesPerEntry)
    )
      throw new Error('Truncated V5 CBOR collection.');
    return Number(length);
  }
  private readByte(): number {
    if (this.offset >= this.bytes.length)
      throw new Error('Truncated V5 CBOR value.');
    return this.bytes[this.offset++];
  }
  // Lengths through uint32 are exact numbers. Only integer results and
  // uint64 arguments need BigInt; check against remaining bytes before narrowing.
  private readLength(ai: number): number | bigint {
    if (ai < 24) return ai;
    const n = this.readExtendedLength(ai);
    if (n < MIN_EXTENDED_LENGTH[ai - 24]) this.canonical = false;
    return n;
  }
  private readExtendedLength(ai: number): number | bigint {
    if (ai === 24) return this.readByte();
    if (ai === 25) return this.readByte() * 256 + this.readByte();
    if (ai === 26)
      return (
        this.readByte() * 0x1000000 +
        this.readByte() * 0x10000 +
        this.readByte() * 0x100 +
        this.readByte()
      );
    if (ai === 27) {
      let value = 0n;
      for (let i = 0; i < 8; i++)
        value = (value << 8n) | BigInt(this.readByte());
      return value;
    }
    throw new Error('Indefinite-length V5 CBOR is not allowed.');
  }
  private readBytes(length: number | bigint, text = false): Uint8Array {
    if (length > this.bytes.length - this.offset)
      throw new Error('Truncated V5 CBOR byte string.');
    const start = this.offset;
    this.offset += Number(length);
    // Ordinary text is decoded synchronously. Keep copies for shared/foreign
    // buffers and every byte string that may escape the decoder.
    return text && this.bytes.buffer instanceof ArrayBuffer
      ? this.bytes.subarray(start, this.offset)
      : this.bytes.slice(start, this.offset);
  }
}

export function bytesToDigest(bytes: Uint8Array): Digest {
  let view: Uint8Array;
  try {
    view = toUint8ArrayView(bytes, 'Digest bytes');
  } catch {
    throw new Error('Digest bytes must be a 32-byte Uint8Array.');
  }
  if (view.length !== 32) {
    throw new Error('Digest bytes must be a 32-byte Uint8Array.');
  }
  return `${SHA256_PREFIX}${Array.from(view, (byte) => byte.toString(16).padStart(2, '0')).join('')}`;
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}
function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
