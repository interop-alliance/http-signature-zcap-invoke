/*!
 * Copyright (c) 2019-2025 Digital Bazaar, Inc. All rights reserved.
 */
import {
  createAuthzHeader,
  createSignatureString
} from '@interop/http-signature-header'
import { encodeCapability, isBrowser } from './encode.js'
import { base64 } from '@scure/base'
import type { ISigner, IZcap } from '@interop/data-integrity-core'
import { createHeaderValue } from '@interop/http-digest-header'

const ZCAP_ROOT_PREFIX = 'urn:zcap:root:'
// a double quote or control character would break out of a quoted header
// parameter
// eslint-disable-next-line no-control-regex
const UNSAFE_PARAM_CHARS = /["\u0000-\u001f\u007f]/

export type { ISigner, IZcap }

export interface SignedHeaders {
  /** HTTP Signature `Authorization` header. */
  authorization: string
  /**
   * Zcap invocation header: `zcap id="…"` for root zcaps,
   * `zcap capability="…"` for delegated zcaps.
   */
  'capability-invocation': string
  /** Body digest header; present when `body` or `json` was provided. */
  digest?: string
  /**
   * Content-Type header; present when `body` or `json` was provided and
   * not already set by the caller.
   */
  'content-type'?: string
  [key: string]: string | undefined
}

export interface SignCapabilityInvocationOptions {
  /** The invocation target URL; also used to derive the `host` header. */
  url: string
  /** HTTP method (e.g. `'GET'`, `'POST'`). */
  method: string
  /** Existing request headers; keys are lowercased before processing. */
  headers: Record<string, string>
  /**
   * Request body. Mutually exclusive with `json`.
   * A `Blob` with a `.type` sets `content-type` automatically;
   * a `Uint8Array` sets `content-type: application/octet-stream`.
   */
  body?: Blob | Uint8Array
  /**
   * JSON body object. Mutually exclusive with `body`.
   * Sets `content-type: application/json` automatically.
   */
  json?: object
  /**
   * Root zcap string ID, or a delegated zcap object.
   * Defaults to `urn:zcap:root:<encodeURIComponent(url)>`.
   * Root zcap objects (no `parentCapability`) are treated as root invocations.
   */
  capability?: string | IZcap
  /** The action to perform with the capability (e.g. `'read'`, `'write'`). */
  capabilityAction: string
  /**
   * Signer object whose interface matches `@interop/ed25519-verification-key`'s
   * `.signer()` return value.
   */
  invocationSigner: ISigner
  /**
   * Signature creation time. Accepts a UNIX timestamp (seconds), a `Date`,
   * or a numeric string. Defaults to the current time.
   */
  created?: string | Date | number
  /**
   * Signature expiration time. Accepts the same forms as `created`.
   * Defaults to `created + 600` (10 minutes).
   */
  expires?: string | Date | number
}

/**
 * Signs an HTTP message to invoke a capability. The `url` will be used as the
 * invocation target.
 *
 * @param options - Options to use.
 * @param options.url - The invocation target.
 * @param options.method - An HTTP method.
 * @param options.headers - The headers in the HTTP message.
 * @param [options.body] - Request body; not allowed when
 *   when `options.json` is provided.
 * @param [options.json] - An optional json object representing an
 *   HTTP JSON body, if any; not allowed when `options.body` is provided.
 * @param options.capability - Either a string to invoke a root
 *   zcap or a capability object to invoke a delegated zcap; this defaults to
 *   the root zcap expected to be associated with the url.
 * @param options.capabilityAction - The action to perform with the
 *   capability.
 * @param options.invocationSigner - An invocation signer
 *   object that includes an `id` representing the key ID for verification of
 *   the HTTP signature and a `sign` function that takes the `{data}` to sign
 *   and returns a signature.
 * @param [options.created=now] - The signature creation
 *   date to use in the created pseudo-header in the http signature.
 * @param [options.expires] - The expiration date to
 *   use in the expires pseudo-header; it ensures the header signature expires.
 *
 * @returns Resolves to the signed headers object
 *   (the input `headers` with lowercased keys, augmented with
 *   `capability-invocation`, `authorization`, and optionally `digest` and
 *   `content-type`).
 */
export async function signCapabilityInvocation({
  url,
  method,
  headers,
  body,
  json,
  capability = `${ZCAP_ROOT_PREFIX}${encodeURIComponent(url)}`,
  capabilityAction,
  invocationSigner,
  created = Math.floor(Date.now() / 1000),
  expires
}: SignCapabilityInvocationOptions): Promise<SignedHeaders> {
  try {
    if (!(method && typeof method === 'string')) {
      throw new TypeError('"method" must be a string.')
    }
    if (!(capabilityAction && typeof capabilityAction === 'string')) {
      throw new TypeError('"capabilityAction" must be a string.')
    }
    if (!(invocationSigner && typeof invocationSigner === 'object')) {
      throw new TypeError('"invocationSigner" must be an object.')
    }
    if (!(invocationSigner.id && typeof invocationSigner.id === 'string')) {
      throw new TypeError('"invocationSigner.id" must be a string.')
    }
    if (UNSAFE_PARAM_CHARS.test(invocationSigner.id)) {
      throw new TypeError(
        '"invocationSigner.id" must not contain double quotes or control ' +
          'characters.'
      )
    }
    if (!(
      invocationSigner.sign && typeof invocationSigner.sign === 'function'
    )) {
      throw new TypeError('"invocationSigner.sign" must be a function.')
    }
    if (!(
      capability &&
      (typeof capability === 'string' || typeof capability === 'object')
    )) {
      throw new TypeError(
        '"capability" must be a string to invoke a root capability or an ' +
          'object to invoke a delegated capability.'
      )
    }
    // `body` and `json` are not allowed at the same time
    if (body !== undefined && json !== undefined) {
      throw new Error('"body" and "json" must not be provided together.')
    }

    // if capability is a root zcap, use just its ID
    if (
      typeof capability === 'object' &&
      !('parentCapability' in capability && capability.parentCapability)
    ) {
      if (!(capability.id && typeof capability.id === 'string')) {
        throw new TypeError('A root "capability" must have a string "id".')
      }
      capability = capability.id
    }
    if (typeof capability === 'string' && UNSAFE_PARAM_CHARS.test(capability)) {
      throw new TypeError(
        'The "capability" id must not contain double quotes or control ' +
          'characters.'
      )
    }
    if (UNSAFE_PARAM_CHARS.test(capabilityAction)) {
      throw new TypeError(
        '"capabilityAction" must not contain double quotes or control ' +
          'characters.'
      )
    }

    // lower case keys to ensure any updates apply properly
    const signed = _lowerCaseObjectKeys(headers)

    if (signed.host === undefined) {
      signed.host = new URL(url).host
    }

    let invocationHeader: string
    if (typeof capability === 'string') {
      // build `capability-invocation` header; use ID of capability only; only
      // valid for root zcap invocation
      invocationHeader = `zcap id="${capability}"`
    } else {
      // only valid for delegated zcaps
      invocationHeader = `zcap capability="${await encodeCapability(capability)}"`
    }
    if (capabilityAction) {
      invocationHeader += `,action="${capabilityAction}"`
    }
    signed['capability-invocation'] = invocationHeader

    // if a body is given, compute its digest if not already given
    const hasBody = !(body === undefined && json === undefined)
    if (hasBody && signed.digest === undefined) {
      signed.digest = await createHeaderValue({
        data: body ?? json,
        useMultihash: true
      })
      // add content-type for body if not already provided
      if (signed['content-type'] === undefined) {
        if (body instanceof Blob && body.type) {
          signed['content-type'] = body.type
        } else if (body instanceof Uint8Array) {
          signed['content-type'] = 'application/octet-stream'
        } else if (json !== undefined) {
          signed['content-type'] = 'application/json'
        }
      }
    }
    // convert dates to unix time stamp
    if (created instanceof Date) {
      created = Math.floor(created.getTime() / 1000)
    }
    // set expiration 10 minutes into the future
    expires = expires || Number.parseInt(String(created)) + 600

    // sign header
    const { id: keyId } = invocationSigner
    const includeHeaders: string[] = [
      '(key-id)',
      '(created)',
      '(expires)',
      '(request-target)',
      'host',
      'capability-invocation'
    ]
    // sign over content-type if present
    if (signed['content-type'] !== undefined) {
      includeHeaders.push('content-type')
    }
    // sign over digest if present
    if (signed.digest !== undefined) {
      includeHeaders.push('digest')
    }
    const plaintext = createSignatureString({
      includeHeaders,
      requestOptions: {
        url,
        method,
        headers: signed,
        created,
        expires,
        keyId
      }
    })
    const data = new TextEncoder().encode(plaintext)
    // signers may return a `Buffer` from another realm or a plain array of
    // byte values; copy those into a `Uint8Array` before encoding
    const signatureBytes = await invocationSigner.sign({ data })
    const signature = base64.encode(
      signatureBytes instanceof Uint8Array
        ? signatureBytes
        : Uint8Array.from(signatureBytes)
    )

    signed.authorization = createAuthzHeader({
      includeHeaders,
      keyId,
      signature,
      created,
      expires
    })

    // detect browser environment
    if (isBrowser) {
      // remove `host` header as it will be automatically set by the browser
      delete signed.host
    }

    return signed as SignedHeaders
  } catch (cause) {
    const error = new Error(
      'Error signing capability invocation.\n' +
        `method: "${method}",\n` +
        `url: "${url}",\n` +
        `action: "${capabilityAction}"\n`
    )
    error.cause = cause
    throw error
  }
}

/**
 * Copies an object, lowercasing its keys.
 *
 * @param obj - The headers object to copy.
 *
 * @returns A new object with lowercased keys.
 */
function _lowerCaseObjectKeys(
  obj: Record<string, string>
): Record<string, string> {
  const newObject: Record<string, string> = {}
  for (const [k, v] of Object.entries(obj)) {
    newObject[k.toLowerCase()] = v
  }
  return newObject
}
