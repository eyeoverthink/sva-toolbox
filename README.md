# @eyeoverthink/sva-toolbox

Zero-upload, 100% browser-local file & privacy toolbox paired with a swipe-to-approve `OPEG/1` agent gate and local `SVA-ER/1` receipt minting.

- **Live App:** https://eyeoverthink.github.io/sva-toolbox/
- **Zero Cloud Uploads / Zero AI Tokens:** Everything runs locally in your browser or Node.js 22+.
- **Capabilities:**
  - **Privacy Membrane (`SealSession`):** Detects and seals API keys, JWTs, emails, SSNs, Luhn-validated cards, and IPv4s into typed placeholders with `audit()` and lossless `unseal()`.
  - **Hidden Unicode & Prompt-Injection Scanner:** Detects and strips zero-width / bidi evasion characters and instruction-hijack patterns.
  - **Local PKZIP Builder & Parser:** Builds and verifies stored-mode PKZIP archives with IEEE 802.3 CRC-32 completely client-side.
  - **Swipe-to-Approve Agent Gate:** Review pending agent tool calls (`← Block`, `→ Approve`, `Space: Follow Recommendation`). `analyzeAgentAction` recommends **block** when a payload has an injection marker, a secret pattern, or a destructive / remote-code command pattern (`detectDestructive`: recursive deletes such as `rm -r -f /` or `rmSync('/', {recursive: true})`, disk wipes, `DROP TABLE`, `curl … | sh`, …). It is a pattern check: "approve" means no rule matched, not that the call is safe.
  - **Signed `SVA-ER/1` receipts (WebCrypto Ed25519):** `AgentApprovalQueue#receipt()` signs one entry per decision; `mintSvaEr1Async` / `verifySvaEr1Async` work on any JSON result. Byte-compatible with `@eyeoverthink/sva-gate` 2.x: same canonical JSON, entry hashes, signatures and RFC 6962 Merkle tree over raw digest bytes, so sva-gate's `verifyAnyReceipt` accepts these receipts and this verifier accepts sva-gate's (the tests check both directions, and that the same seed gives byte-identical receipts).

## Verifying a receipt

```js
import { generateEd25519KeypairAsync, AgentApprovalQueue, verifySvaEr1Async } from '@eyeoverthink/sva-toolbox';

const key = await generateEd25519KeypairAsync();      // keep key.seedHex secret; publish key.publicKeyHex
const queue = new AgentApprovalQueue();
queue.decide(queue.current().id, 'approve');
const { receipt, deliverable } = await queue.receipt({ keypair: key });

const check = await verifySvaEr1Async(receipt, { deliverable, expectedPublicKeys: [key.publicKeyHex] });
// check.ok === true, check.outcome === 'verified'
```

A receipt only says who signed it if the verifier **pins** the expected public key. Without `expectedPublicKeys` the best result is `integrity_only`: anyone can mint an intact receipt with their own key. Small-order Ed25519 public keys (which "verify" any message in WebCrypto) are always refused. The verifier reads RFC 6962 byte-encoded receipts (sva-gate 2.x and this package); sva-gate 1.x "hex-text" receipts are not accepted here. Clock status is `unattested`: the timestamps are the signer's own.

## Limits

- Placeholders are per exact value (secrets that differ only in case get different placeholders). `unseal()` also replaces bare `EMAIL_1`-style text written by a model, by design, so the real value goes wherever the model's reply puts it.
- Invisible characters are ignored when detecting secrets, so a zero-width space inside a key no longer hides it; the sealed span covers the original characters.
- The card detector accepts any Luhn-valid 13–19 digit run, so about 1 in 10 random 13-digit numbers (for example millisecond timestamps) is sealed as `CARD`; four dotted numbers are sealed as `IP`.
- `parsePkzip` reads stored, unencrypted entries without a data descriptor (what `buildPkzip` writes) and throws on anything else. It walks local headers only and returns entry names unchanged: sanitise names such as `../../x` before writing to disk.

## Test

```bash
npm test
```
