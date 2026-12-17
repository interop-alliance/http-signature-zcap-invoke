/*!
 * Copyright (c) 2020-2025 Digital Bazaar, Inc. All rights reserved.
 */
import {
  CapabilityDelegation,
  createRootCapability,
  constants as zcapConstants,
  documentLoader as zcapDocLoader
} from '@interop/zcap'
import { documentLoader as ed25519ContextLoader } from 'ed25519-signature-2020-context'
import { Ed25519Signature2020 } from '@interop/ed25519-signature'
import { Ed25519VerificationKey } from '@interop/ed25519-verification-key'
import jsigs from '@interop/jsonld-signatures'
import { constants as securityContextConstants } from 'security-context'
import { describe, it, expect, beforeEach } from 'vitest'
import { shouldBeAnAuthorizedRequest } from './assertions.js'
import { signCapabilityInvocation } from '../../src/index.js'
import type { GetVerifier } from '@interop/http-signature-zcap-verify'
import type { ISigner, IZcap, SignedHeaders } from '../../src/index.js'
import { verifyCapabilityInvocation } from '@interop/http-signature-zcap-verify'

const { SECURITY_CONTEXT_V2_URL } = securityContextConstants
const { ZCAP_CONTEXT_URL } = zcapConstants

/**
 * For further info see zcap-ld.
 *
 * @see https://w3c-ccg.github.io/zcap-ld/
 */

// errors thrown by the library wrap the underlying TypeError in `cause`
type SignError = Error & { cause: Error }

const invocationSignerError = new TypeError(
  '"invocationSigner" must be an object.'
)
const invocationSignerIdError = new TypeError(
  '"invocationSigner.id" must be a string.'
)
const invocationSignerSignError = new TypeError(
  '"invocationSigner.sign" must be a function.'
)
const capabilityError = new TypeError(
  '"capability" must be a string to invoke a root capability ' +
    'or an object to invoke a delegated capability.'
)

// Future Tests can expand this array
// to test additional LDKeyPairs
const keyPairs = [
  {
    name: 'Ed25519VerificationKey2020',
    KeyPair: Ed25519VerificationKey,
    Suite: Ed25519Signature2020
  }
]

const TEST_URL = 'https://www.test.org/read/foo'
const method = 'GET'
const controller = 'did:test:controller'
const rootCapability = createRootCapability({
  controller,
  invocationTarget: TEST_URL
})

const verify = async ({
  signed,
  Suite,
  keyPair
}: {
  signed: Record<string, any>
  Suite: typeof Ed25519Signature2020
  keyPair: Ed25519VerificationKey
}) => {
  const { host } = new URL(TEST_URL)
  signed.host = signed.host || host

  const keyId = keyPair.id

  const suite = new Suite()
  const documentLoader = async (uri: string) => {
    if (uri === controller) {
      const doc = {
        '@context': SECURITY_CONTEXT_V2_URL,
        id: controller,
        capabilityInvocation: [keyId]
      }
      return {
        contextUrl: null,
        documentUrl: uri,
        document: doc
      }
    }
    // when we dereference the keyId for verification
    // all we need is the publicNode
    if (uri === keyId) {
      const doc = await keyPair.export()
      return {
        contextUrl: null,
        documentUrl: uri,
        document: doc
      }
    }
    if (uri === rootCapability.id) {
      return {
        contextUrl: null,
        documentUrl: uri,
        document: rootCapability
      }
    }
    return zcapDocLoader(uri)
  }
  const { verified, error } = await verifyCapabilityInvocation({
    url: TEST_URL,
    method,
    suite,
    headers: signed as Record<string, string>,
    expectedAction: 'read',
    expectedHost: host,
    expectedRootCapability: rootCapability.id,
    expectedTarget: TEST_URL,
    documentLoader,
    getVerifier
  })
  expect(verified).toBeDefined()
  expect(error ?? null).toBeNull()
  expect(verified).toBeTypeOf('boolean')
  expect(verified).toBe(true)
}

describe('signCapabilityInvocation', function () {
  const keyId = 'did:key:foo'
  describe('should sign with a(n)', function () {
    keyPairs.forEach(function (keyType) {
      describe(keyType.name, function () {
        let invocationSigner: ISigner
        let keyPair: Ed25519VerificationKey
        const { KeyPair, Suite } = keyType
        beforeEach(async function () {
          const _id = `${keyId}:${crypto.randomUUID()}`
          keyPair = await KeyPair.generate({ controller, id: _id })
          invocationSigner = keyPair.signer()
        })

        it('a valid root zCap', async function () {
          const signed = await signCapabilityInvocation({
            url: TEST_URL,
            method,
            headers: {
              date: new Date().toUTCString()
            },
            json: { foo: true },
            invocationSigner,
            capabilityAction: 'read'
          })
          shouldBeAnAuthorizedRequest(signed)
          expect(signed.digest).toBeDefined()
          expect(signed.digest).toBeTypeOf('string')
          await verify({ signed, Suite, keyPair })
        })

        it('a valid zCap with a capability string', async function () {
          const signed = await signCapabilityInvocation({
            url: TEST_URL,
            method,
            headers: {
              date: new Date().toUTCString()
            },
            json: { foo: true },
            invocationSigner,
            capability: rootCapability.id,
            capabilityAction: 'read'
          })
          shouldBeAnAuthorizedRequest(signed)
          expect(signed.digest).toBeDefined()
          expect(signed.digest).toBeTypeOf('string')
          await verify({ signed, Suite, keyPair })
        })

        it('a valid zCap with a capability object', async function () {
          const signed = await signCapabilityInvocation({
            url: TEST_URL,
            method,
            headers: {
              date: new Date().toUTCString()
            },
            json: { foo: true },
            invocationSigner,
            capability: rootCapability,
            capabilityAction: 'read'
          })
          shouldBeAnAuthorizedRequest(signed)
          expect(signed.digest).toBeDefined()
          expect(signed.digest).toBeTypeOf('string')
          await verify({ signed, Suite, keyPair })
        })

        it('a valid root zCap with host in the headers', async function () {
          const signed = await signCapabilityInvocation({
            url: TEST_URL,
            method,
            headers: {
              host: 'www.test.org',
              date: new Date().toUTCString()
            },
            json: { foo: true },
            invocationSigner,
            capabilityAction: 'read'
          })
          shouldBeAnAuthorizedRequest(signed)
          expect(signed.digest).toBeDefined()
          expect(signed.digest).toBeTypeOf('string')
          await verify({ signed, Suite, keyPair })
        })

        it('a valid root zCap with body typeless Blob', async function () {
          const nonce1 = crypto.randomUUID()
          const body1 = new Blob([nonce1])
          // default options for signCapabilityInvocation
          const invocationBase = {
            url: TEST_URL,
            method,
            headers: {
              date: new Date().toUTCString()
            },
            invocationSigner,
            capabilityAction: 'read'
          }
          const signed = await signCapabilityInvocation({
            ...invocationBase,
            body: body1
          })

          shouldBeAnAuthorizedRequest(signed)

          expect(
            typeof signed.digest,
            `signed headers should include Digest string`
          ).toBe('string')

          // no content-type because body1 has no .type
          expect(signed['content-type']).toBeUndefined()
          // the authorization header should not sign over content-type,
          // because body1 has no .type
          expect(signed.authorization.includes('content-type')).not.toBe(true)

          await verify({ signed, Suite, keyPair })

          // above could all pass if there is a bug in the common
          // digest function used by `signCapabilityInvocation` and `verify`
          // e.g. if digest function always just digests everything the same.
          // ensure digests for different bodies are different.
          const nonce2 = crypto.randomUUID()
          const body2 = new Blob([nonce2])
          const signedBody2 = await signCapabilityInvocation({
            ...invocationBase,
            body: body2
          })
          expect(
            signed.digest,
            `digests differ when body buffers differ`
          ).not.toBe(signedBody2.digest)
        })

        it('a valid root zCap with non-JSON body Blob', async function () {
          const nonce1 = crypto.randomUUID()
          const body1 = new Blob([nonce1], { type: `text/plain+${nonce1}` })
          async function signBody(body: Blob | Uint8Array) {
            return signCapabilityInvocation({
              url: TEST_URL,
              method,
              headers: {
                date: new Date().toUTCString()
              },
              body,
              invocationSigner,
              capabilityAction: 'read'
            })
          }
          const signed = await signBody(body1)
          shouldBeAnAuthorizedRequest(signed)
          expect(
            typeof signed.digest,
            `signed headers should include Digest string`
          ).toBe('string')
          expect(signed['content-type']).toBeDefined()
          expect(signed['content-type']).toBeTypeOf('string')
          expect(signed['content-type']).toBe(body1.type)
          await verify({ signed, Suite, keyPair })

          // above could all pass if there is a bug in the common
          // digest function used by `signCapabilityInvocation` and `verify`.
          // e.g. if digest function always just digests everything the same.
          // ensure digests for different bodies are different.
          const nonce2 = crypto.randomUUID()
          const body2 = new Blob([nonce2], { type: body1.type })
          const signedBody2 = await signBody(body2)
          expect(
            signed.digest,
            `digests differ when body buffers differ`
          ).not.toBe(signedBody2.digest)
        })

        it('a valid root zCap with non-JSON body Uint8Array', async function () {
          const body1 = new Uint8Array([1, 2, 3])
          async function signBody(body: Blob | Uint8Array) {
            return signCapabilityInvocation({
              url: TEST_URL,
              method,
              headers: {
                date: new Date().toUTCString()
              },
              body,
              invocationSigner,
              capabilityAction: 'read'
            })
          }
          const signed = await signBody(body1)
          shouldBeAnAuthorizedRequest(signed)
          expect(
            typeof signed.digest,
            `signed headers should include Digest string`
          ).toBe('string')
          expect(signed['content-type']).toBeDefined()
          expect(signed['content-type']).toBeTypeOf('string')
          expect(signed['content-type']).toBe('application/octet-stream')
          await verify({ signed, Suite, keyPair })

          // above could all pass if there is a bug in the common
          // digest function used by `signCapabilityInvocation` and `verify`.
          // e.g. if digest function always just digests everything the same.
          // ensure digests for different bodies are different.
          const body2 = new Uint8Array([4, 5, 6])
          const signedBody2 = await signBody(body2)
          expect(
            signed.digest,
            `digests differ when body buffers differ`
          ).not.toBe(signedBody2.digest)
        })

        it('a valid root zCap with Uint8Array w/plain text', async function () {
          const body1 = new TextEncoder().encode('abc')
          async function signBody(body: Blob | Uint8Array) {
            return signCapabilityInvocation({
              url: TEST_URL,
              method,
              headers: {
                date: new Date().toUTCString(),
                'content-type': 'text/plain'
              },
              body,
              invocationSigner,
              capabilityAction: 'read'
            })
          }
          const signed = await signBody(body1)
          shouldBeAnAuthorizedRequest(signed)
          expect(
            typeof signed.digest,
            `signed headers should include Digest string`
          ).toBe('string')
          expect(signed['content-type']).toBeDefined()
          expect(signed['content-type']).toBeTypeOf('string')
          expect(signed['content-type']).toBe('text/plain')
          await verify({ signed, Suite, keyPair })

          // above could all pass if there is a bug in the common
          // digest function used by `signCapabilityInvocation` and `verify`.
          // e.g. if digest function always just digests everything the same.
          // ensure digests for different bodies are different.
          const body2 = new TextEncoder().encode('def')
          const signedBody2 = await signBody(body2)
          expect(
            signed.digest,
            `digests differ when body buffers differ`
          ).not.toBe(signedBody2.digest)
        })

        it('a valid root zCap with json', async function () {
          const signed = await signCapabilityInvocation({
            url: TEST_URL,
            method,
            headers: {
              date: new Date().toUTCString()
            },
            json: { foo: true },
            invocationSigner,
            capabilityAction: 'read'
          })
          shouldBeAnAuthorizedRequest(signed)
          expect(signed.digest).toBeDefined()
          expect(signed.digest).toBeTypeOf('string')
          expect(signed['content-type']).toBeDefined()
          expect(signed['content-type']).toBeTypeOf('string')
          expect(signed['content-type']).toContain('application/json')
          await verify({ signed, Suite, keyPair })
        })

        it('a valid root zCap without json', async function () {
          const signed = await signCapabilityInvocation({
            url: TEST_URL,
            method,
            headers: {
              date: new Date().toUTCString()
            },
            invocationSigner,
            capabilityAction: 'read'
          })
          shouldBeAnAuthorizedRequest(signed)
          expect(signed.digest).toBeUndefined()
          await verify({ signed, Suite, keyPair })
        })

        it('a valid root zCap with digest', async function () {
          const digest = 'f93a541ae8cd64d13d4054abacccb1cb'
          const signed = await signCapabilityInvocation({
            url: TEST_URL,
            method,
            headers: {
              digest,
              date: new Date().toUTCString()
            },
            invocationSigner,
            capabilityAction: 'read'
          })
          shouldBeAnAuthorizedRequest(signed)
          expect(signed.digest).toBeDefined()
          expect(signed.digest).toBeTypeOf('string')
          expect(signed.digest).toBe(digest)
          await verify({ signed, Suite, keyPair })
        })

        it(
          'a valid root zCap with a large body, using the ' +
            'caller-supplied Digest header without reading the body',
          async function () {
            // a `Blob` subclass whose body-reading methods throw; this
            // proves `signCapabilityInvocation` never reads the body when a
            // `digest` header has already been supplied by the caller
            // (e.g. computed incrementally for a large upload).
            class ThrowingBlob extends Blob {
              arrayBuffer(): never {
                throw new Error('must not read body: arrayBuffer() called')
              }

              bytes(): never {
                throw new Error('must not read body: bytes() called')
              }

              stream(): never {
                throw new Error('must not read body: stream() called')
              }

              text(): never {
                throw new Error('must not read body: text() called')
              }
            }
            const digest = 'mh=uEiBfjwT2o6iSqqu922zyc4lEk3c5YNSjJbEF_uRu70ME8Q'
            const body = new ThrowingBlob(['irrelevant large payload'], {
              type: 'application/octet-stream'
            })
            const signed = await signCapabilityInvocation({
              url: TEST_URL,
              method,
              headers: {
                // capitalized on purpose to pin the case-insensitive handling
                Digest: digest,
                'content-type': 'application/octet-stream',
                date: new Date().toUTCString()
              },
              body,
              invocationSigner,
              capabilityAction: 'read'
            })
            shouldBeAnAuthorizedRequest(signed)
            expect(signed.digest).toBe(digest)
            const headersMatch = signed.authorization.match(/headers="([^"]+)"/)
            expect(headersMatch).not.toBeNull()
            expect(headersMatch?.[1]?.split(' ')).toContain('digest')
            await verify({ signed, Suite, keyPair })
          }
        )

        it('a valid root zCap with UPPERCASE headers', async function () {
          const signed = await signCapabilityInvocation({
            url: TEST_URL,
            method,
            headers: {
              DATE: new Date().toUTCString()
            },
            json: { foo: true },
            invocationSigner,
            capabilityAction: 'read'
          })
          shouldBeAnAuthorizedRequest(signed)
          expect(signed.digest).toBeDefined()
          expect(signed.digest).toBeTypeOf('string')
          await verify({ signed, Suite, keyPair })
        })

        it('a signature returned as a view into a larger buffer', async function () {
          // signers may return a `Uint8Array` with a non-zero `byteOffset`
          const offsetSigner = {
            id: invocationSigner.id,
            async sign({ data }: { data: Uint8Array }) {
              const signature = await invocationSigner.sign({ data })
              const padded = new Uint8Array(signature.length + 16)
              padded.set(signature, 16)
              return padded.subarray(16)
            }
          }
          const signed = await signCapabilityInvocation({
            url: TEST_URL,
            method,
            headers: { date: new Date().toUTCString() },
            invocationSigner: offsetSigner,
            capabilityAction: 'read'
          })
          shouldBeAnAuthorizedRequest(signed)
          await verify({ signed, Suite, keyPair })
        })

        it('a signature returned as a plain array of bytes', async function () {
          const arraySigner = {
            id: invocationSigner.id,
            async sign({ data }: { data: Uint8Array }) {
              return Array.from(
                await invocationSigner.sign({ data })
              ) as unknown as Uint8Array
            }
          }
          const signed = await signCapabilityInvocation({
            url: TEST_URL,
            method,
            headers: { date: new Date().toUTCString() },
            invocationSigner: arraySigner,
            capabilityAction: 'read'
          })
          shouldBeAnAuthorizedRequest(signed)
          await verify({ signed, Suite, keyPair })
        })

        it('a valid delegated zCap', async function () {
          const delegatorController = 'did:test:delegator'
          const delegatorKey = await KeyPair.generate({
            controller: delegatorController,
            id: `${delegatorController}#key-1`
          })
          const delegatorRootCap = createRootCapability({
            controller: delegatorController,
            invocationTarget: TEST_URL
          })
          const delegatedZcap = {
            '@context': [ZCAP_CONTEXT_URL],
            id: `urn:zcap:delegated:${crypto.randomUUID()}`,
            parentCapability: delegatorRootCap.id,
            invocationTarget: TEST_URL,
            controller,
            expires: new Date(Date.now() + 600000)
              .toISOString()
              .replace(/\.\d+Z$/, 'Z')
          }
          const docLoader = async (uri: string) => {
            if (uri === delegatorController) {
              return {
                contextUrl: null,
                documentUrl: uri,
                document: {
                  '@context': SECURITY_CONTEXT_V2_URL,
                  id: delegatorController,
                  capabilityDelegation: [delegatorKey.id]
                }
              }
            }
            if (uri === delegatorKey.id) {
              return {
                contextUrl: null,
                documentUrl: uri,
                document: await delegatorKey.export()
              }
            }
            if (uri === controller) {
              return {
                contextUrl: null,
                documentUrl: uri,
                document: {
                  '@context': SECURITY_CONTEXT_V2_URL,
                  id: controller,
                  capabilityInvocation: [invocationSigner.id]
                }
              }
            }
            if (uri === invocationSigner.id) {
              return {
                contextUrl: null,
                documentUrl: uri,
                document: await keyPair.export()
              }
            }
            if (uri === delegatorRootCap.id) {
              return {
                contextUrl: null,
                documentUrl: uri,
                document: delegatorRootCap
              }
            }
            try {
              return await ed25519ContextLoader(uri)
            } catch {
              // fall through to the zcap document loader
            }
            return zcapDocLoader(uri)
          }
          const signedZcap = await jsigs.sign(delegatedZcap, {
            suite: new Suite({ signer: delegatorKey.signer() }),
            purpose: new CapabilityDelegation({
              parentCapability: delegatorRootCap
            }),
            documentLoader: docLoader
          })
          const signed = await signCapabilityInvocation({
            url: TEST_URL,
            method,
            headers: { date: new Date().toUTCString() },
            json: { foo: true },
            capability: signedZcap as IZcap,
            capabilityAction: 'read',
            invocationSigner
          })
          shouldBeAnAuthorizedRequest(signed)
          // `H4sI` is the base64url form of the gzip magic bytes and the
          // DEFLATE method byte
          expect(signed['capability-invocation']).toMatch(
            /^zcap capability="H4sI[A-Za-z0-9_-]+",action="read"$/
          )
          expect(signed.digest).toBeDefined()
          signed.host = signed.host || new URL(TEST_URL).host
          const { verified, error } = await verifyCapabilityInvocation({
            url: TEST_URL,
            method,
            suite: new Suite(),
            headers: signed as Record<string, string>,
            expectedAction: 'read',
            expectedHost: new URL(TEST_URL).host,
            expectedRootCapability: delegatorRootCap.id,
            expectedTarget: TEST_URL,
            documentLoader: docLoader,
            getVerifier
          })
          expect(error ?? null).toBeNull()
          expect(verified).toBe(true)
        })

        it('a valid root zCap with created as a Date', async function () {
          const signed = await signCapabilityInvocation({
            url: TEST_URL,
            method,
            headers: { date: new Date().toUTCString() },
            json: { foo: true },
            invocationSigner,
            capabilityAction: 'read',
            created: new Date()
          })
          shouldBeAnAuthorizedRequest(signed)
          expect(signed.digest).toBeDefined()
          await verify({ signed, Suite, keyPair })
        })

        it('a valid root zCap with explicit expires', async function () {
          const created = Math.floor(Date.now() / 1000)
          const expires = created + 300
          const signed = await signCapabilityInvocation({
            url: TEST_URL,
            method,
            headers: { date: new Date().toUTCString() },
            json: { foo: true },
            invocationSigner,
            capabilityAction: 'read',
            created,
            expires
          })
          shouldBeAnAuthorizedRequest(signed)
          expect(signed.authorization).toContain(`expires="${expires}"`)
          await verify({ signed, Suite, keyPair })
        })
      })
    })
  })

  describe('should NOT sign with a(n) ', function () {
    keyPairs.forEach(function (keyType) {
      describe(keyType.name, function () {
        let invocationSigner: ISigner
        const { KeyPair } = keyType
        beforeEach(async function () {
          const invocationKeyPair = await KeyPair.generate({
            id: `${keyId}:${crypto.randomUUID()}`
          })
          invocationSigner = invocationKeyPair.signer()
        })

        it('a zCap without a capability', async function () {
          let error: SignError | undefined
          let result: SignedHeaders | null = null
          try {
            result = await signCapabilityInvocation({
              url: TEST_URL,
              method,
              headers: {
                date: new Date().toUTCString()
              },
              json: { foo: true },
              invocationSigner,
              capability: null as any,
              capabilityAction: 'read'
            })
          } catch (e) {
            error = e as SignError
          }
          expect(result).toBeNull()
          expect(error).toBeDefined()
          expect(error).toBeInstanceOf(Error)
          expect(error?.cause.message).toBe(capabilityError.message)
        })

        it('a root zCap without a capabilityAction', async function () {
          let error: SignError | undefined
          let result: SignedHeaders | null = null
          try {
            result = await signCapabilityInvocation({
              url: TEST_URL,
              method,
              headers: {
                date: new Date().toUTCString()
              },
              json: { foo: true },
              invocationSigner,
              capability: null as any,
              capabilityAction: null as any
            })
          } catch (e) {
            error = e as SignError
          }
          expect(result).toBeNull()
          expect(error).toBeDefined()
          expect(error).toBeInstanceOf(Error)
          expect(error?.cause.message).toContain(
            '"capabilityAction" must be a string.'
          )
        })

        it('a root zCap without a HTTP method', async function () {
          let error: SignError | undefined
          let result: SignedHeaders | null = null
          try {
            result = await signCapabilityInvocation({
              url: TEST_URL,
              headers: {
                date: new Date().toUTCString()
              },
              json: { foo: true },
              invocationSigner,
              capabilityAction: 'read'
            } as any)
          } catch (e) {
            error = e as SignError
          }
          expect(result).toBeNull()
          expect(error).toBeDefined()
          expect(error?.cause).toBeInstanceOf(TypeError)
          expect(error?.cause.message).toContain('"method" must be a string.')
        })

        it('a root zCap without headers', async function () {
          let error: SignError | undefined
          let result: SignedHeaders | null = null
          try {
            result = await signCapabilityInvocation({
              url: TEST_URL,
              method: 'post',
              headers: undefined as any,
              json: { foo: true },
              invocationSigner,
              capabilityAction: 'read'
            })
          } catch (e) {
            error = e as SignError
          }
          expect(result).toBeNull()
          expect(error).toBeDefined()
          expect(error?.cause).toBeInstanceOf(TypeError)
          expect(error?.cause.name).toContain('TypeError')
          expect(error?.cause.message).toContain(
            'Cannot convert undefined or null to object'
          )
        })

        it('a root zCap without an invocationSigner', async function () {
          let error: SignError | undefined
          let result: SignedHeaders | null = null
          try {
            result = await signCapabilityInvocation({
              url: TEST_URL,
              method: 'post',
              headers: {
                date: new Date().toUTCString()
              },
              json: { foo: true },
              capabilityAction: 'read'
            } as any)
          } catch (e) {
            error = e as SignError
          }
          expect(result).toBeNull()
          expect(error).toBeDefined()
          expect(error?.cause).toBeInstanceOf(TypeError)
          expect(error?.cause.message).toBe(invocationSignerError.message)
          expect(error?.cause.name).toBe(invocationSignerError.name)
        })

        it('a root zCap without an invocationSigner.sign method', async function () {
          // remove the sign method
          delete (invocationSigner as Partial<ISigner>).sign
          let error: SignError | undefined
          let result: SignedHeaders | null = null
          try {
            result = await signCapabilityInvocation({
              url: TEST_URL,
              method: 'post',
              headers: {
                date: new Date().toUTCString()
              },
              json: { foo: true },
              capabilityAction: 'read',
              invocationSigner
            })
          } catch (e) {
            error = e as SignError
          }
          expect(result).toBeNull()
          expect(error).toBeDefined()
          expect(error?.cause).toBeInstanceOf(TypeError)
          expect(error?.cause.message).toBe(invocationSignerSignError.message)
          expect(error?.cause.name).toBe(invocationSignerSignError.name)
        })

        it('a root zCap with an invocationSigner.id that is not a string', async function () {
          // omit `id`
          delete (invocationSigner as Partial<ISigner>).id
          let error: SignError | undefined
          let result: SignedHeaders | null = null
          try {
            result = await signCapabilityInvocation({
              url: TEST_URL,
              method: 'post',
              headers: {
                date: new Date().toUTCString()
              },
              json: { foo: true },
              capabilityAction: 'read',
              invocationSigner
            })
          } catch (e) {
            error = e as SignError
          }
          expect(result).toBeNull()
          expect(error).toBeDefined()
          expect(error?.cause).toBeInstanceOf(TypeError)
          expect(error?.cause.message).toBe(invocationSignerIdError.message)
          expect(error?.cause.name).toBe(invocationSignerIdError.name)
        })

        it('a root zCap with an invocationSigner.sign that is not a function', async function () {
          // erroneously set `sign` to a string instead of a function
          invocationSigner.sign = 'foo' as any
          let error: SignError | undefined
          let result: SignedHeaders | null = null
          try {
            result = await signCapabilityInvocation({
              url: TEST_URL,
              method: 'post',
              headers: {
                date: new Date().toUTCString()
              },
              json: { foo: true },
              capabilityAction: 'read',
              invocationSigner
            })
          } catch (e) {
            error = e as SignError
          }
          expect(result).toBeNull()
          expect(error).toBeDefined()
          expect(error?.cause).toBeInstanceOf(TypeError)
          expect(error?.cause.message).toBe(invocationSignerSignError.message)
          expect(error?.cause.name).toBe(invocationSignerSignError.name)
        })

        it('a root zCap without a url and host', async function () {
          let error: SignError | undefined
          let result: SignedHeaders | null = null
          try {
            result = await signCapabilityInvocation({
              method: 'post',
              headers: {
                date: new Date().toUTCString()
              },
              json: { foo: true },
              invocationSigner,
              capabilityAction: 'read'
            } as any)
          } catch (e) {
            error = e as SignError
          }
          expect(result).toBeNull()
          expect(error).toBeDefined()
          expect(error).toBeInstanceOf(Error)
          expect(error?.cause.name).toContain('TypeError')
          expect(error?.cause.message).toContain('Invalid URL')
        })

        it('with body and json provided together', async function () {
          let error: SignError | undefined
          let result: SignedHeaders | null = null
          try {
            result = await signCapabilityInvocation({
              url: TEST_URL,
              method,
              headers: { date: new Date().toUTCString() },
              body: new Uint8Array([1, 2, 3]),
              json: { foo: true },
              invocationSigner,
              capabilityAction: 'read'
            })
          } catch (e) {
            error = e as SignError
          }
          expect(result).toBeNull()
          expect(error).toBeDefined()
          expect(error?.cause.message).toBe(
            '"body" and "json" must not be provided together.'
          )
        })

        it('root zCap with an empty string capabilityAction', async function () {
          let error: SignError | undefined
          let result: SignedHeaders | null = null
          try {
            result = await signCapabilityInvocation({
              url: TEST_URL,
              method,
              headers: { date: new Date().toUTCString() },
              json: { foo: true },
              invocationSigner,
              capabilityAction: ''
            })
          } catch (e) {
            error = e as SignError
          }
          expect(result).toBeNull()
          expect(error).toBeDefined()
          expect(error?.cause).toBeInstanceOf(TypeError)
          expect(error?.cause.message).toContain(
            '"capabilityAction" must be a string.'
          )
        })

        it('a root zCap object without an id', async function () {
          let error: SignError | undefined
          let result: SignedHeaders | null = null
          try {
            result = await signCapabilityInvocation({
              url: TEST_URL,
              method,
              headers: { date: new Date().toUTCString() },
              invocationSigner,
              capability: { '@context': 'https://w3id.org/zcap/v1' } as any,
              capabilityAction: 'read'
            })
          } catch (e) {
            error = e as SignError
          }
          expect(result).toBeNull()
          expect(error).toBeDefined()
          expect(error?.cause).toBeInstanceOf(TypeError)
          expect(error?.cause.message).toContain(
            'A root "capability" must have a string "id".'
          )
        })

        it('a capability id containing a double quote', async function () {
          let error: SignError | undefined
          let result: SignedHeaders | null = null
          try {
            result = await signCapabilityInvocation({
              url: TEST_URL,
              method,
              headers: { date: new Date().toUTCString() },
              invocationSigner,
              capability: 'urn:zcap:root:x",action="write',
              capabilityAction: 'read'
            })
          } catch (e) {
            error = e as SignError
          }
          expect(result).toBeNull()
          expect(error).toBeDefined()
          expect(error?.cause).toBeInstanceOf(TypeError)
          expect(error?.cause.message).toContain(
            'The "capability" id must not contain'
          )
        })

        it('a capabilityAction containing a double quote', async function () {
          let error: SignError | undefined
          let result: SignedHeaders | null = null
          try {
            result = await signCapabilityInvocation({
              url: TEST_URL,
              method,
              headers: { date: new Date().toUTCString() },
              invocationSigner,
              capabilityAction: 'read",foo="bar'
            })
          } catch (e) {
            error = e as SignError
          }
          expect(result).toBeNull()
          expect(error).toBeDefined()
          expect(error?.cause).toBeInstanceOf(TypeError)
          expect(error?.cause.message).toContain(
            '"capabilityAction" must not contain'
          )
        })

        it('an invocationSigner.id containing a double quote', async function () {
          let error: SignError | undefined
          let result: SignedHeaders | null = null
          try {
            result = await signCapabilityInvocation({
              url: TEST_URL,
              method,
              headers: { date: new Date().toUTCString() },
              invocationSigner: {
                id: 'did:key:foo",algorithm="hs2019',
                sign: invocationSigner.sign
              },
              capabilityAction: 'read'
            })
          } catch (e) {
            error = e as SignError
          }
          expect(result).toBeNull()
          expect(error).toBeDefined()
          expect(error?.cause).toBeInstanceOf(TypeError)
          expect(error?.cause.message).toContain(
            '"invocationSigner.id" must not contain'
          )
        })
      })
    })
  })
})

const getVerifier: GetVerifier = async ({ keyId, documentLoader }) => {
  const { document } = await documentLoader(keyId)
  const key = await Ed25519VerificationKey.from(
    document as Parameters<typeof Ed25519VerificationKey.from>[0]
  )
  if (key.revoked) {
    throw new Error('Verification method has been revoked.')
  }
  const verificationMethod = await key.export()
  const verifier = key.verifier()
  return {
    verifier,
    verificationMethod: verificationMethod as unknown as Awaited<
      ReturnType<GetVerifier>
    >['verificationMethod']
  }
}
