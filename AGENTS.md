# Agent Guidelines — http-signature-zcap-invoke

## Project Overview

`@interop/http-signature-zcap-invoke` is an ESM-only TypeScript library
(Node.js >= 24, modern browsers, React Native) that signs HTTP requests to
invoke
[Authorization Capabilities (zCaps)](https://w3c-ccg.github.io/zcap-spec/). It
produces the `capability-invocation` and `authorization` headers required by the
companion verifier (`@interop/http-signature-zcap-verify`).

This is a **signing-only** library. Verification lives in the separate
`http-signature-zcap-verify` package.

## Architecture

### Source Files

```
src/
  index.ts               Public API — exports signCapabilityInvocation and its types
  encode.ts              Node.js helpers: encodeCapability (node:zlib gzipSync), isBrowser=false
  encode-browser.ts      Browser shim (same API, gzip via CompressionStream)
  encode-reactnative.ts  React Native shim (same API, gzip via fflate)
```

`tsc` compiles `src/` to `dist/`, which is what gets published. The `browser`
field in `package.json` swaps `dist/encode.js` for `dist/encode-browser.js` at
bundle time. The `react-native` field swaps it for `dist/encode-reactnative.js`.
The vite dev server used by the browser tests serves `src/` directly, so
`vite.config.ts` carries a `resolve.alias` entry that applies the same swap
there.

### Public API

```js
import { signCapabilityInvocation } from '@interop/http-signature-zcap-invoke'

const signedHeaders = await signCapabilityInvocation({
  url, // string — invocation target (also sets `host` header)
  method, // string — HTTP method
  headers, // object — existing request headers (keys are lowercased)
  body, // Blob | Uint8Array — request body (mutually exclusive with json)
  json, // object — JSON body (mutually exclusive with body)
  capability, // string | object — root zcap ID string or delegated zcap object
  //   defaults to root zcap: urn:zcap:root:<encodeURIComponent(url)>
  capabilityAction, // string — action to perform (e.g. 'read', 'write')
  invocationSigner, // { id: string, sign: ({data}) => Promise<Uint8Array> }
  created, // string|Date|number — unix timestamp; defaults to now
  expires // string|Date|number — unix timestamp; defaults to created+600
})
// returns the mutated (lowercased) headers object with added:
//   capability-invocation, authorization, digest (if body/json given), content-type
```

### Capability encoding

- **Root zcap** (`capability` is a string, or an object without
  `parentCapability`): header is `zcap id="<id>"`.
- **Delegated zcap** (`capability` is an object with `parentCapability`): header
  is `zcap capability="<base64url(gzip(JSON.stringify(cap)))>"`.

`capabilityAction` is always appended as `,action="<action>"`.

### Signed headers

The HTTP signature always covers: `(key-id)`, `(created)`, `(expires)`,
`(request-target)`, `host`, `capability-invocation`, and optionally
`content-type` and `digest` when a body is present.

In browser environments, `host` is removed from the returned headers (browsers
set it automatically).

### Body handling

| `body` type         | `content-type` inferred as |
| ------------------- | -------------------------- |
| `Blob` with `.type` | `blob.type`                |
| `Blob` without type | not set                    |
| `Uint8Array`        | `application/octet-stream` |
| `json` object       | `application/json`         |

If `digest` is already in the incoming headers it is preserved as-is and not
recomputed.

### Dependencies

| Package                          | Role                                                         |
| -------------------------------- | ------------------------------------------------------------ |
| `@interop/http-signature-header` | Builds the `Authorization` header string and signature input |
| `@interop/http-digest-header`    | Computes the `Digest` header (multihash)                     |
| `fflate`                         | gzip for delegated zcaps in React Native                     |
| `@scure/base`                    | base64 / base64url encoding                                  |

## Testing

```sh
pnpm run build          # tsc, src/ to dist/
pnpm run lint           # ESLint
pnpm run typecheck      # tsc over src, test and config files
pnpm run test:node      # Node.js (vitest)
pnpm run test:browser   # Browser (playwright + vite)
pnpm run test:coverage  # vitest v8 coverage report
pnpm test               # fix, lint, typecheck, then both test suites
```

Node tests live in `test/node/`. `sign.test.ts` covers both positive and
negative cases for `signCapabilityInvocation` and round-trips each signed
request through `@interop/http-signature-zcap-verify` to confirm verifiability.
`encode.test.ts` covers the browser and React Native encoders.
`test/browser/sign.spec.ts` is a smoke test of the browser build.

## Conventions

Code style, refactoring, JSDoc, comment, and error-handling conventions live in
@CONTRIBUTING.md -- follow them.

- ESM only (`"type": "module"`); no CommonJS shims.
- TypeScript source in `src/`, compiled by `tsc` to `dist/`; no bundling.
- All header keys are lowercased before processing.
- Root zcap `id` convention: `urn:zcap:root:${encodeURIComponent(url)}`.
- Root zcap objects (no `parentCapability`) are treated as root invocations —
  only the `.id` is used in the header.
- Default signature window: created → created + 600 seconds (10 minutes).
- The `invocationSigner` interface matches `@interop/ed25519-verification-key`'s
  `.signer()` return value: `{ id, sign({data}) }`.
