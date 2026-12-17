# http-signature-zcap-invoke _(@interop/http-signature-zcap-invoke)_

A library for invoking Authorization Capabilities via HTTP signatures

## Background

* Forked from `@digitalbazaar/http-signature-zcap-invoke@6.1.0` to add TypeScript
  types and React Native support.

## Install

- Browsers and Node.js 22+ are supported.
- Browsers need [CompressionStream](https://developer.mozilla.org/en-US/docs/Web/API/CompressionStream) to invoke delegated zcaps. That means
  Chrome 80+, Firefox 113+ or Safari 16.4+.
- [Web Crypto API](https://www.w3.org/TR/WebCryptoAPI/) required. Older browsers and Node.js 14 must use a
  polyfill.

To install from NPM:

```
npm install @interop/http-signature-zcap-invoke
```


