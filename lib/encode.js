/*!
 * Copyright (c) 2019-2025 Digital Bazaar, Inc. All rights reserved.
 */
import {gzipSync} from 'node:zlib';

export const isBrowser = false;

// returns base64url(gzip(JSON)) for use in a `capability-invocation` header
export async function encodeCapability(capability) {
  return gzipSync(JSON.stringify(capability)).toString('base64url');
}
