# @eyeoverthink/sva-toolbox

Zero-upload, 100% browser-local file & privacy toolbox paired with a swipe-to-approve `OPEG/1` agent gate and local `SVA-ER/1` receipt minting.

- **Live App:** https://eyeoverthink.github.io/sva-toolbox/
- **Zero Cloud Uploads / Zero AI Tokens:** Everything runs locally in your browser or Node.js 22+.
- **Capabilities:**
  - **Privacy Membrane (`SealSession`):** Detects and seals API keys, JWTs, emails, SSNs, Luhn-validated cards, and IPv4s into typed placeholders with `audit()` and lossless `unseal()`.
  - **Hidden Unicode & Prompt-Injection Scanner:** Detects and strips zero-width / bidi evasion characters and instruction-hijack patterns.
  - **Local PKZIP Builder & Parser:** Builds and verifies stored-mode PKZIP archives with IEEE 802.3 CRC-32 completely client-side.
  - **Swipe-to-Approve `OPEG/1` Agent Gate:** Review pending agent tool calls (`← Block`, `→ Approve`, `Space: Follow Recommendation`) with live leak/injection policy checks and WebCrypto Ed25519 `SVA-ER/1` receipts.

## Test

```bash
npm test
```
