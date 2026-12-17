import { test, expect } from '@playwright/test'

test('signCapabilityInvocation works in browser', async ({ page }) => {
  await page.goto('/test/index.html')
  const result = await page.evaluate(async () => {
    // This callback runs in the browser; '/src/index.ts' is a URL served by the
    // vite dev server, not a module path tsc can resolve from disk.
    // @ts-expect-error -- dev-server URL, resolved at runtime by vite
    const { signCapabilityInvocation } = await import('/src/index.ts')
    const url = 'https://www.test.org/read/foo'
    const invocationSigner = {
      id: 'did:key:foo#key-1',
      async sign() {
        return new Uint8Array(64)
      }
    }
    const root = await signCapabilityInvocation({
      url,
      method: 'GET',
      headers: { date: new Date().toUTCString() },
      json: { foo: true },
      invocationSigner,
      capabilityAction: 'read'
    })
    const delegated = await signCapabilityInvocation({
      url,
      method: 'GET',
      headers: {},
      capability: {
        id: 'urn:zcap:delegated:test',
        parentCapability: `urn:zcap:root:${encodeURIComponent(url)}`
      },
      invocationSigner,
      capabilityAction: 'read'
    })
    return { root, delegated }
  })

  const { root, delegated } = result
  expect(root['capability-invocation']).toBe(
    'zcap id="urn:zcap:root:https%3A%2F%2Fwww.test.org%2Fread%2Ffoo",' +
      'action="read"'
  )
  expect(root.authorization).toContain('keyId="did:key:foo#key-1"')
  expect(typeof root.digest).toBe('string')
  expect(root['content-type']).toBe('application/json')
  // browsers set `host` themselves, so it is removed from the result
  expect(root.host).toBeUndefined()

  // `H4sI` is the base64url form of the gzip magic bytes, which proves the
  // `CompressionStream` implementation was used
  expect(delegated['capability-invocation']).toMatch(
    /^zcap capability="H4sI[A-Za-z0-9_-]+",action="read"$/
  )
  expect(delegated.host).toBeUndefined()
})
