import { readFile as readImage } from 'node:fs';
import * as nodeCore from '@knolo/core/node';
import { on } from 'node:events';
import { availableParallelism } from 'node:os';
import { MessageChannel, Worker } from 'node:worker_threads';
import crypto, { createHash } from 'node:crypto';
import { lstat, mkdir, readFile, readdir } from 'node:fs/promises';
import path from 'node:path';
import type { mountKnowledgeImageV5, KnowledgePolicyV1 } from '@knolo/core';
import type { BoxPin, BoxPins, StagedArtifact } from './build.js';

const scopes = ['files', 'skills'] as const;

function problem(reason: string): never {
  throw new Error('Box receipt history: ' + reason);
}

async function privatePath(file: string, directory = false) {
  const info = await lstat(file);
  if (
    (directory ? !info.isDirectory() : !info.isFile() || info.nlink !== 1) ||
    (process.platform !== 'win32' &&
      (info.uid !== process.getuid?.() || (info.mode & 0o077) !== 0))
  )
    problem(
      'Use private, owner-only directories and single-link regular files.'
    );
  return info.size;
}

async function checkedBytes(file: string, digest: string, size: number) {
  const bytes = await readFile(file);
  return validateBytes(bytes, digest, size);
}
function validateBytes<T extends Buffer>(
  bytes: T,
  digest: string,
  size: number
) {
  if (bytes.byteLength !== size) problem('Image size changed after preflight.');
  // Early Node 20 releases do not expose the one-shot API.
  const actual =
    typeof crypto.hash === 'function'
      ? crypto.hash('sha256', bytes, 'hex')
      : createHash('sha256').update(bytes).digest('hex');
  if (actual !== digest) problem('Image digest mismatch.');
  return bytes;
}

// Older compatible Core releases only expose the portable verifier.
const mount =
  (nodeCore as { mountKnowledgeImageV5Node?: typeof mountKnowledgeImageV5 })
    .mountKnowledgeImageV5Node ??
  (await import('@knolo/core')).mountKnowledgeImageV5;

export function checkHistoryImage(
  bytes: Buffer,
  policyRoot: string,
  pin?: BoxPin,
  scope?: string
) {
  const { objects, commit, stateRoot } = mount(bytes);
  const expected = scope ?? objects[0]?.meta?.scope;
  if (
    (expected !== 'files' && expected !== 'skills') ||
    !objects.length ||
    objects.some((o) => o.kind !== 'chunk' || o.meta?.scope !== expected) ||
    (pin && pin.stateRoot !== stateRoot) ||
    commit.policyRoot !== policyRoot
  )
    problem('Image scope, state root or policy mismatch.');
}

// Only reuse semantic checks for identical bytes under the same policy. Never
// accept a cache entry from disk or store image text or paths in this cache.
let last: { key: string; digests: Set<string> } | undefined;
const maxRemembered = 4096;
export function forgetHistoryChecks() {
  last = undefined;
}

type Entry = [file: string, digest: string, size: number];

// Cache hits still require a complete private read and a digest check.
// The result has no further consumers. Drop its storage via a closed
// transfer port, keeping both pooled slices and retiring images intact.
let discard: MessageChannel['port1'] | undefined;
function releaseCached(bytes: Buffer) {
  if (
    !(bytes.buffer instanceof ArrayBuffer) ||
    bytes.byteOffset !== 0 ||
    bytes.length !== bytes.buffer.byteLength
  )
    return;
  if (!discard) {
    const { port1, port2 } = new MessageChannel();
    port1.close();
    port2.close();
    discard = port1;
  }
  discard.postMessage(null, [bytes.buffer]);
}

// One completion per pair, including on error. Keep the first failure in
// dispatch order and drain the sibling before returning the output lock.
function checkCached(first: Entry, second?: Entry) {
  return new Promise<void>((resolve, reject) => {
    let remaining = second ? 2 : 1;
    let failure: { reason: unknown } | undefined;
    function check(entry: Entry) {
      function finish(error?: { reason: unknown }) {
        if (error && (!failure || entry === first)) failure = error;
        if (--remaining !== 0) return;
        if (failure) reject(failure.reason);
        else resolve();
      }
      try {
        readImage(entry[0], (err, bytes) => {
          if (err) return finish({ reason: err });
          try {
            validateBytes(bytes, entry[1], entry[2]);
            releaseCached(bytes);
          } catch (reason) {
            return finish({ reason });
          }
          finish();
        });
      } catch (reason) {
        finish({ reason });
      }
    }
    check(first);
    if (second) check(second);
  });
}

async function validateLane(entries: Entry[], policyRoot: string) {
  const releaseImages =
    entries.reduce((sum, entry) => sum + entry[2], 0) > 8 * 1024 * 1024;
  // Use the callback API on long lanes to reduce intermediate promises.
  // Keep the same one-image read-ahead and validate before transfer.
  type ImageBytes = Awaited<ReturnType<typeof checkedBytes>>;
  function read(entry: Entry) {
    if (!releaseImages) return checkedBytes(...entry);
    return new Promise<ImageBytes>((resolve, reject) => {
      readImage(entry[0], (err, bytes) => {
        if (err) return reject(err);
        try {
          resolve(validateBytes(bytes, entry[1], entry[2]));
        } catch (reason) {
          reject(reason);
        }
      });
    });
  }

  const worker = new Worker(new URL('./receipt-worker.js', import.meta.url), {
    // Short lanes will return their buffers at exit. For larger batches,
    // release each image as soon as it has passed verification.
    workerData: releaseImages ? { policyRoot, releaseImages } : policyRoot,
    execArgv: [],
    // Each worker holds one image at a time. Collect short-lived parse
    // objects sooner without limiting the old generation or image size.
    resourceLimits: { maxYoungGenerationSizeMb: 2 },
  });
  const stopped = new AbortController();
  worker.once('exit', () => stopped.abort());
  try {
    // Initial ready, then one acknowledgement per image. No queue of large
    // payloads. Even an early clean exit must not count as validation.
    // Read at most one more small image while a lane verifies the last.
    // Await the read here, before consuming the next ack. No background
    // promise can outlive the lock on a worker or filesystem error.
    let next: ImageBytes | undefined;
    let readFailure: { reason: unknown } | undefined;
    let i = 0;
    for await (const [ack] of on(worker, 'message', {
      signal: stopped.signal,
    })) {
      if (ack !== i) problem('Unexpected validation worker response.');
      if (readFailure) throw readFailure.reason;
      if (i === entries.length) return;
      const bytes = next ?? (await read(entries[i]));
      // readFile normally owns its whole backing store. Never send
      // adjacent bytes from a pooled or sliced buffer to a worker.
      const owned =
        bytes.buffer instanceof ArrayBuffer &&
        bytes.byteOffset === 0 &&
        bytes.byteLength === bytes.buffer.byteLength
          ? bytes
          : Uint8Array.from(bytes);
      worker.postMessage(owned, [owned.buffer]);
      i++;
      if (i < entries.length) {
        try {
          next = await read(entries[i]);
        } catch (reason) {
          // Keep the iterator's error listener until the in-flight image
          // has been acknowledged or the worker itself has failed.
          readFailure = { reason };
        }
      }
    }
    problem('Validation worker stopped early.');
  } finally {
    await worker.terminate();
  }
}

// Bound filesystem work and drain both lanes before releasing the output
// lock. Never start a fresh batch after an error.
async function inPairs<T>(items: T[], visit: (entry: T) => Promise<unknown>) {
  for (let i = 0; i < items.length; i += 2) {
    if (i + 1 === items.length) return visit(items[i]);
    const results = await Promise.allSettled([
      visit(items[i]),
      visit(items[i + 1]),
    ]);
    for (const result of results)
      if (result.status === 'rejected') throw result.reason;
  }
}

async function checkArchives(
  paths: Map<string, string>,
  entries: Entry[],
  key: string,
  policyRoot: string
) {
  const known = last?.key === key ? last.digests : undefined;
  const pending: Entry[] = [];
  const cached: Entry[] = [];
  let total = 0;
  let unchanged = known?.size === paths.size;
  for (const entry of entries) {
    const [file, digest, size] = entry;
    if (known?.has(digest)) {
      if (size > 1024 * 1024) await checkCached(entry);
      else cached.push(entry);
      continue;
    }
    unchanged = false;
    if (size > 1024 * 1024)
      checkHistoryImage(await checkedBytes(file, digest, size), policyRoot);
    else {
      pending.push(entry);
      total += size;
    }
  }
  // A cache hit still requires a full read and SHA-256 comparison.
  for (let i = 0; i < cached.length; i += 2)
    await checkCached(cached[i], cached[i + 1]);
  // Only reuse the digest set after rereading and hashing every match.
  // A subset or a different digest must replace the last set below.
  if (unchanged) return;
  const count = Math.min(2, availableParallelism(), pending.length);
  if (count < 2 || total < 4 * 1024 * 1024) {
    for (const entry of pending)
      checkHistoryImage(await checkedBytes(...entry), policyRoot);
  } else {
    const lanes = Array.from({ length: count }, (): Entry[] => []);
    pending.forEach((entry, i) => lanes[i % count].push(entry));
    // Drain every lane before returning the output lock, including on failure.
    const results = await Promise.allSettled(
      lanes.map((lane) => validateLane(lane, policyRoot))
    );
    for (const result of results)
      if (result.status === 'rejected') throw result.reason;
  }
  const digests = new Set<string>();
  for (const digest of paths.keys()) {
    if (digests.size === maxRemembered) break;
    digests.add(digest);
  }
  last = { key, digests };
}

// Read only fixed Box paths. Never trust paths from a previous export index.
export async function receiptHistory(
  output: string,
  budget: number,
  previous: BoxPins,
  next: BoxPins,
  policy: KnowledgePolicyV1
) {
  const dir = path.join(output, 'receipt-history');
  const index = dir + '.json';
  await privatePath(output, true);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  await privatePath(dir, true);
  const writes: StagedArtifact[] = [];
  const paths = new Map<string, string>();
  // Workers only verify images. Load the portable entry here in the producer.
  const { knowledgePolicyRootV5 } = await import('@knolo/core');
  const policyRoot = knowledgePolicyRootV5(policy);
  async function measure(file: string, charge = true) {
    const size = await privatePath(file);
    if (!size || size > 512 * 1024 * 1024)
      problem('Expected a V5 image within the CLI size limit.');
    if (charge) budget -= size;
    if (budget < 0)
      problem(
        'Increase receiptHistoryBytes or move verified archives out before rebuilding.'
      );
    return size;
  }
  const entries: Entry[] = [];
  // Count actual bytes, including retained copies that are live again.
  await inPairs((await readdir(dir)).sort(), async (name) => {
    if (!/^[a-f0-9]{64}\.v5$/u.test(name))
      problem('Inspect unexpected files in receipt-history before rebuilding.');
    const digest = name.slice(0, -3);
    // dir is normalized by path.join and name is a single validated digest.
    const file = dir + path.sep + name;
    // Insert before awaiting so the sorted assignment to workers is stable.
    paths.set(digest, file);
    const entry: Entry = [file, digest, 0];
    entries.push(entry);
    entry[2] = await measure(file);
  });
  // Check both retiring sizes before reading any payload in a full archive.
  const retiring: Array<{
    scope: (typeof scopes)[number];
    live: string;
    prior: BoxPin;
    size: number;
  }> = [];
  for (const scope of scopes) {
    const prior = previous.scopes[scope],
      current = next.scopes[scope];
    const live = path.join(output, scope + '.v5');
    if (!prior) {
      try {
        await lstat(live);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ENOENT') continue;
        throw error;
      }
      problem(
        'Restore the original pins.json before replacing ' + scope + '.v5.'
      );
    }
    if (current && prior.sha256 === current.sha256) {
      await privatePath(live);
      continue;
    }
    if (!previous.receiptHistoryEnabled)
      problem(
        'History was not enabled for the previous build. Review prior images and build a baseline with history off or use a new empty output.'
      );
    const size = await measure(live, !paths.has(prior.sha256));
    retiring.push({ scope, live, prior, size });
  }
  const key = createHash('sha256')
    .update(path.resolve(output))
    .update('\0')
    .update(policyRoot)
    .digest('hex');
  await checkArchives(paths, entries, key, policyRoot);
  for (const { scope, live, prior, size } of retiring) {
    const data = await checkedBytes(live, prior.sha256, size);
    checkHistoryImage(data, policyRoot, prior, scope);
    if (!paths.has(prior.sha256)) {
      const dest = path.join(dir, prior.sha256 + '.v5');
      paths.set(prior.sha256, dest);
      writes.push({ live: dest, data });
    }
    if (!next.scopes[scope]) writes.push({ live });
  }
  for (const scope of scopes) {
    const pin = next.scopes[scope];
    if (pin) paths.set(pin.sha256, path.join(output, scope + '.v5'));
  }
  const policyPath = path.join(output, 'policy.json');
  const mounts = [...paths]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([sha256, path]) => ({ sha256, path, policyPath }));
  const data =
    JSON.stringify({ auditDir: path.join(output, 'audit'), mounts }, null, 2) +
    '\n';
  if (Buffer.byteLength(data) > 32 * 1024 * 1024)
    problem('Export index exceeds the CLI size limit.');
  writes.push({ live: index, data });
  return writes;
}
