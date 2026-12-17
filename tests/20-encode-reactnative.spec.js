/*!
 * Copyright (c) 2026 Interop Alliance. All rights reserved.
 */
import {base64urlnopad} from '@scure/base';
import {
  encodeCapability as encodeBrowser
} from '../lib/encode-browser.js';
import {encodeCapability} from '../lib/encode-reactnative.js';

const capability = {
  id: 'urn:zcap:delegated:test',
  parentCapability: 'urn:zcap:root:https%3A%2F%2Fwww.test.org',
  note: 'non-ASCII: h\u00e9llo'
};

async function shouldDecode(encoded) {
  encoded.should.match(/^H4sI[A-Za-z0-9_-]+$/);

  const bytes = base64urlnopad.decode(encoded);
  const stream = new Blob([bytes]).stream()
    .pipeThrough(new DecompressionStream('gzip'));
  const decoded = await new Response(stream).json();
  decoded.should.deep.equal(capability);
}

describe('React Native encodeCapability', function() {
  it('produces base64url gzip that decodes to the zcap', async function() {
    await shouldDecode(await encodeCapability(capability));
  });
});

describe('browser encodeCapability', function() {
  it('produces base64url gzip that decodes to the zcap', async function() {
    await shouldDecode(await encodeBrowser(capability));
  });
});
