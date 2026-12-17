# http-signature-zcap-invoke _(@interop/http-signature-zcap-invoke)_

[![CI](https://github.com/interop-alliance/http-signature-zcap-invoke/actions/workflows/ci.yml/badge.svg)](https://github.com/interop-alliance/http-signature-zcap-invoke/actions/workflows/ci.yml)
[![NPM Version](https://img.shields.io/npm/v/@interop/http-signature-zcap-invoke.svg)](https://npm.im/@interop/http-signature-zcap-invoke)

A library for invoking Authorization Capabilities via HTTP signatures

## Background

- Forked from `@digitalbazaar/http-signature-zcap-invoke@6.1.0` to add
  TypeScript types and React Native support.

## Install

- Browsers and Node.js 24+ are supported.
- Browsers need
  [CompressionStream](https://developer.mozilla.org/en-US/docs/Web/API/CompressionStream)
  to invoke delegated zcaps. That means Chrome 80+, Firefox 113+ or Safari
  16.4+.
- [Web Crypto API](https://www.w3.org/TR/WebCryptoAPI/) required. Older browsers
  and Node.js 14 must use a polyfill.

To install from NPM:

```
npm install @interop/http-signature-zcap-invoke
```

## Development

This repo uses [pnpm](https://pnpm.io/).

```
pnpm install
pnpm run build         # compile src/ to dist/
pnpm run lint
pnpm run typecheck
pnpm run test:node     # vitest
pnpm run test:browser  # playwright (run `pnpm exec playwright install chromium` first)
pnpm test              # fix, lint, typecheck, then both test suites
```
