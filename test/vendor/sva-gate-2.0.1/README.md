# Vendored for the interoperability test only

`receipt.js` is `src/receipt.js` from `@eyeoverthink/sva-gate@2.0.1` (Apache-2.0, same author), copied
byte for byte so `npm test` can check that this package's WebCrypto receipts are accepted by sva-gate's
`verifyAnyReceipt` without installing anything. SHA-256 of the file:
`27779c85fe2751f576a6f7a76bcdf29ea80c05391604c9fda253771cf5fcad3d` (the test checks it). It is not imported
by `src/`.
