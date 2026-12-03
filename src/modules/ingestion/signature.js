'use strict';
const crypto = require('crypto');

function verifyHmac(rawBody, suppliedSignature, secret) {
  const expected = 'sha256=' + crypto.createHmac('sha256', secret).update(rawBody || '').digest('hex');
  const actual = Buffer.from(suppliedSignature || '');
  const wanted = Buffer.from(expected);
  return actual.length === wanted.length && crypto.timingSafeEqual(actual, wanted);
}

function signDownloadPath(method, pathname, secret) {
  return crypto.createHmac('sha256', secret).update(`${method.toUpperCase()}\n${pathname}`).digest('hex');
}

function verifySignatureText(expected, supplied) {
  const a = Buffer.from(supplied || ''); const b = Buffer.from(expected || '');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

module.exports = { verifyHmac, signDownloadPath, verifySignatureText };
