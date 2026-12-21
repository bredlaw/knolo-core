import { createHash } from 'node:crypto';
import { digestWithSha256, digestObjectCbor } from './cbor.js';
import {
  mountImageWithDigest,
  type KnowledgeImageV5,
} from './knowledge_image_v5.js';

export { mountPack, hasSemantic } from './pack.node.js';
export type { MountOptions, PackMeta, Pack } from './pack.node.js';
export {
  DurableKnowledgeImageStoreV5,
  DurableKnowledgeTransactionV5,
} from './knowledge_store_v5.node.js';
export type { DurableKnowledgeImageStoreOptionsV5 } from './knowledge_store_v5.node.js';
export {
  DurableKnowledgeWriterLeaseV5,
  recoverStaleWriterLeaseV5,
} from './knowledge_lease_v5.node.js';
export type {
  DurableKnowledgeWriterLeaseOptionsV1,
  DurableKnowledgeWriterLeaseRecordV1,
} from './knowledge_lease_v5.node.js';
export { DurableKnowledgeRunStoreV5 } from './knowledge_run_v5.node.js';
export { DurableAuthorityKeyringStoreV5 } from './knowledge_keyring_v5.node.js';
export {
  DurableKnowledgeQueryHistoryStoreV5,
  DurableKnowledgeQueryIndexStoreV5,
} from './knowledge_query_v5.node.js';
export { DurableKnowledgeSyncReplayStoreV5 } from './knowledge_sync_v5.node.js';
export { createKnowledgeStudioServiceV5 } from './knowledge_studio_v5.node.js';
export type {
  KnowledgeStudioServiceOptionsV1,
  KnowledgeStudioServiceRequestV1,
  KnowledgeStudioServiceV1,
} from './knowledge_studio_v5.node.js';
export { InMemoryKnowledgeSyncHostAdapterV5 } from './knowledge_sync_host_v5.node.js';
export type { InMemoryKnowledgeSyncPeerHandlerV5 } from './knowledge_sync_host_v5.node.js';
export { executeKnowledgeSyncHostFastForwardV5 } from './knowledge_sync_host_v5.node.js';
export type {
  KnowledgeSyncHostApplyResultV1,
  KnowledgeSyncHostFastForwardOptionsV1,
} from './knowledge_sync_host_v5.node.js';

function nativeSha256(prefix: string, bytes: Uint8Array): string {
  // Feed the exact domain frame and bounded payload in order. Keep a
  // snapshot for shared and foreign storage before passing bytes to Node.
  const payload = bytes.buffer instanceof ArrayBuffer ? bytes : bytes.slice();
  return createHash('sha256')
    .update(prefix, 'utf8')
    .update(payload)
    .digest('hex');
}

// Use the same V5 parser and canonical encoding as the portable entry.
export function mountKnowledgeImageV5Node(
  input: ArrayBufferLike | Uint8Array
): KnowledgeImageV5 {
  return mountImageWithDigest(
    input,
    (domain, payload) => digestWithSha256(domain, payload, nativeSha256),
    (value) =>
      digestObjectCbor(value, (prefix) =>
        createHash('sha256').update(prefix, 'utf8')
      )
  );
}
