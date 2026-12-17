/*!
 * Copyright (c) 2019-2025 Digital Bazaar, Inc. All rights reserved.
 */
import { base64urlnopad } from '@scure/base'
import { gzipSync } from 'fflate'

export { isBrowser } from './encode-browser.js'

// returns base64url(gzip(JSON)) for use in a `capability-invocation` header;
// React Native has no `CompressionStream`, so gzip runs in JS
/**
 * Encodes a delegated zcap for use in a `capability-invocation` header.
 *
 * @param capability - The delegated zcap to encode.
 *
 * @returns Resolves to base64url(gzip(JSON)).
 */
export async function encodeCapability(capability: object): Promise<string> {
  return base64urlnopad.encode(
    gzipSync(new TextEncoder().encode(JSON.stringify(capability)))
  )
}
