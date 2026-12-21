import { MessageChannel, parentPort, workerData } from 'node:worker_threads';
import { checkHistoryImage } from './receipt-history.js';

const port = parentPort;
const policy =
  typeof workerData === 'string' ? workerData : workerData?.policyRoot;
if (!port || typeof policy !== 'string')
  throw new Error('Missing history worker context.');
// Parent transfers one private, exact-size image. Once mounted and checked,
// discard that backing store locally instead of transferring it back to
// the producer or waiting for a later collection in this isolate.
// A closed channel has no receiver and never queues a second copy.
function closedPort() {
  const { port1, port2 } = new MessageChannel();
  port1.close();
  port2.close();
  return port1;
}
const discard = workerData?.releaseImages === true ? closedPort() : undefined;
let checked = 0;
port.on('message', (bytes: Uint8Array) => {
  checkHistoryImage(
    Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength),
    policy
  );
  if (
    discard &&
    bytes.buffer instanceof ArrayBuffer &&
    bytes.byteOffset === 0 &&
    bytes.byteLength === bytes.buffer.byteLength
  )
    discard.postMessage(null, [bytes.buffer]);
  port.postMessage(++checked);
});
port.postMessage(checked);
