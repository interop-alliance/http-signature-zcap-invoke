/*!
 * Copyright (c) 2019-2025 Digital Bazaar, Inc. All rights reserved.
 */
import {base64urlnopad} from '@scure/base';

export const isBrowser = true;

// returns base64url(gzip(JSON)) for use in a `capability-invocation` header
export async function encodeCapability(capability) {
  // a `Blob` encodes its string parts as UTF-8
  const stream = new Blob([JSON.stringify(capability)]).stream()
    .pipeThrough(new CompressionStream('gzip'));
  return base64urlnopad.encode(new Uint8Array(
    await new Response(stream).arrayBuffer()));
}
