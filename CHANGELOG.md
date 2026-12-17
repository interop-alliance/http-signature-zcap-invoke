# @interop/http-signature-zcap-invoke ChangeLog

## 6.4.0 - 2026-12-16

### Changed

- Compress delegated zcaps with `node:zlib` `gzipSync` in Node.js and
  `CompressionStream` in browsers. Remove the `pako` dependency.
- Browsers now need `CompressionStream` to invoke delegated zcaps (Chrome 80+,
  Firefox 113+, Safari 16.4+).
- Add a `react-native` entry that compresses delegated zcaps with `fflate`.
- Encode base64 and base64url with `@scure/base`.
- Convert source to TypeScript. Types are now generated from the source.
- Published files move from `lib/` to `dist/`.
- Require Node.js 24+.
- Switch tooling to pnpm, vitest and playwright.
- Test against the `@interop/*` forks of the zcap, verifier, key and signature
  packages.

### Fixed

- Encode signatures correctly when the signer returns a `Uint8Array` view with a
  non-zero `byteOffset`.
- Accept a signature returned as a `Buffer` from another realm or as a plain
  array of bytes.
- Reject a root zcap object that has no string `id`.
- Reject a capability id, `capabilityAction` or `invocationSigner.id` containing
  a double quote or control character.

## 6.3.0 - 2026-09-27

### Changed

- Update to latest `@interop/http-digest-header@3.2.0` (incremental blob
  digest).

## 6.2.6 - 2026-08-27

### Changed

- Update to latest `@interop/http-digest-header`.

## 6.2.5 - 2026-08-18

### Changed

- Update to latest `@interop/data-integrity-core@8.7.1`.

## 6.2.4 - 2026-07-17

### Changed

- Update to latest `@interop/data-integrity-core@8.3.0`.

## 6.2.3 - 2026-06-13

### Changed

- Update to latest `@interop/data-integrity-core@8.0.0` and `/zcap@4.0.0`.

## 6.2.2 - 2026-06-09

### Changed

- Update to latest `@interop/data-integrity-core@7.0.0`.

## 6.2.1 - 2026-06-08

## 6.2.0 - 2026-06-01

### Changed

- Use the shared `ISigner` and `IZcap` types from `@interop/data-integrity-core`
  for the exported TypeScript types and JSDocs, replacing the locally-defined
  `InvocationSigner` and `ZCap` interfaces.

## 6.1.2 - 2026-05-24

### Changed

- **BREAKING**: Forked from `@digitalbazaar/http-signature-zcap-invoke` to
  `@interop/http-signature-zcap-invoke`, added TypeScript export, additional
  tests.

## 6.1.0 - 2025-10-08

### Added

- Accept a `Blob` or `Uint8Array` instance as an HTTP `body` instead of only
  `json`. Either `body` or `json` must be provided as an option, not both.

## 6.0.0 - 2022-06-07

### Changed

- **BREAKING**: Convert to module (ESM).
- **BREAKING**: Require Node.js >=14.
- Update dependencies.
- Remove unused dependencies.
- Lint module.
- Use static browser detection.

## 5.0.3 - 2022-02-02

### Fixed

- Fix typo in error message.

## 5.0.2 - 2022-01-30

### Fixed

- Fix typo in error message.

## 5.0.1 - 2022-01-11

### Changed

- Update dependencies.

## 5.0.0 - 2022-01-11

### Changed

- **BREAKING**: Rename package to `@digitalbazaar/http-signature-zcap-invoke`.

## 4.0.2 - 2022-01-11

### Fixed

- Fix usage of http-signature-header dep.

## 4.0.1 - 2022-01-11

### Changed

- Updated http-signature-header dep.

## 4.0.0 - 2022-01-11

### Changed

- **BREAKING**: Change default capability to use zcap root URN prefix instead of
  the url itself. Root zcaps must now be independent entities, an object cannot
  be its own root zcap.
- **BREAKING**: Require `capabilityAction` to be passed when signing an
  invocation.

### Removed

- **BREAKING**: Remove built-in URL and Web crypto polyfills. If support is not
  available on a platform supported by your application, add appropriate
  polyfills to your application.

## 3.1.0 - 2021-11-26

### Added

- Add details to the error message (url, method, action).

## 3.0.0 - 2021-03-02

### Changed

- **BREAKING**: Use `http-signature-header` ^2.0.0.
- **BREAKING**: `created` and `expires` headers are now seconds since the epoch
  instead of ms since the epoch.

### Added

- New optional parameters `created` & `expires` added to
  `signCapabilityInvocation`.
- **BREAKING**: `created` defaults to a unix time stamp representing time of
  call.
- **BREAKING**: `expires` defaults to a unix time stamp 10 minutes after
  created.

## 2.0.0 - 2020-12-07

### Changed

- **BREAKING**: Drop support for node 10.
- Use `@digitalbazaar/http-digest-header`.

## 1.1.1 - 2020-02-10

### Fixed

- Use gzip to compress the `capability` in the Capability-Invocation header.

## 1.1.0 - 2020-02-07

### Added

- Implement embedded capabilities.

### Changed

- Improve test coverage.
- Use isomorphic-webcrypto@2.3.4.

## 1.0.0 - 2019-08-02

## 0.1.0 - 2019-08-02

### Added

- Add core files.

- See git history for changes previous to this release.
