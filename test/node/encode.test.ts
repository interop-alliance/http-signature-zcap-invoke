/*!
 * Copyright (c) 2026 Interop Alliance. All rights reserved.
 */
import { base64urlnopad } from '@scure/base'
import { describe, it, expect } from 'vitest'
import { encodeCapability as encodeBrowser } from '../../src/encode-browser.js'
import { encodeCapability } from '../../src/encode-reactnative.js'

const capability = {
  id: 'urn:zcap:delegated:test',
  parentCapability: 'urn:zcap:root:https%3A%2F%2Fwww.test.org',
  note: 'non-ASCII: h\u00e9llo'
}

async function shouldDecode(encoded: string) {
  expect(encoded).toMatch(/^H4sI[A-Za-z0-9_-]+$/)

  const bytes = base64urlnopad.decode(encoded)
  const stream = new Blob([bytes])
    .stream()
    .pipeThrough(new DecompressionStream('gzip'))
  const decoded = await new Response(stream).json()
  expect(decoded).toEqual(capability)
}

describe('React Native encodeCapability', () => {
  it('produces base64url gzip that decodes to the zcap', async () => {
    await shouldDecode(await encodeCapability(capability))
  })
})

describe('browser encodeCapability', () => {
  it('produces base64url gzip that decodes to the zcap', async () => {
    await shouldDecode(await encodeBrowser(capability))
  })
})
