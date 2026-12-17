/*!
 * Copyright (c) 2019-2025 Digital Bazaar, Inc. All rights reserved.
 */
import { gzipSync } from 'node:zlib'

export const isBrowser = false

// returns base64url(gzip(JSON)) for use in a `capability-invocation` header
/**
 * Encodes a delegated zcap for use in a `capability-invocation` header.
 *
 * @param capability - The delegated zcap to encode.
 *
 * @returns Resolves to base64url(gzip(JSON)).
 */
export async function encodeCapability(capability: object): Promise<string> {
  return gzipSync(JSON.stringify(capability)).toString('base64url')
}
