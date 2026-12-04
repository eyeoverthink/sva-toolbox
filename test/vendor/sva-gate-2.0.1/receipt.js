// Zero-dependency SVA-ER/1, IETF AER-1 v0.4, and OPEG/1 minting & verification engine (Node 22+ node:crypto).
// Follows specs/SVA-ER-1.md, specs/OPEG-1.md, and draft-zambo-aer1-26 (kit 1.6.1) strictly fail-closed.

import crypto from 'node:crypto';

const HEX64 = /^[0-9a-f]{64}$/i;
const HEX128 = /^[0-9a-f]{128}$/i;
const STRICT_B64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const RFC3339 = /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?([Zz]|[+-](\d{2}):(\d{2}))$/;
const AER1_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const AER1_NIL_UUID = '00000000-0000-0000-0000-000000000000';
const AER1_HASH = /^sha256:[0-9a-f]{64}$/;
const AER1_PROV = /^(EXECUTED BY [A-Z0-9][A-Z0-9 ._-]*|OBSERVED VIA GATEWAY|LOGGED BY AGENT)$/;
const UTF8_FATAL = new TextDecoder('utf-8', { fatal: true });

export function canonical(value) {
  if (value === undefined) return 'null';
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'number' && !Number.isFinite(value)) return 'null';
    return JSON.stringify(value);
  }
  if (typeof value.toJSON === 'function') return canonical(value.toJSON());
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
}

export function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

// RFC 6962 hashes the raw bytes of each digest. Versions 1.x hashed the hex *text* of each digest, so their roots never
// matched standard RFC 6962 tooling; 2.0 mints with bytes and still verifies 1.x receipts, reporting
// merkleEncoding: 'legacy-hex-text' so the caller can see which one matched.
const enc = (h, encoding) => (encoding === 'bytes' ? Buffer.from(String(h), 'hex') : Buffer.from(String(h), 'utf8'));
const merkleLeaf = (h, encoding = 'bytes') => crypto.createHash('sha256').update(Buffer.from([0x00])).update(enc(h, encoding)).digest('hex');
const merkleNode = (l, r, encoding = 'bytes') => crypto.createHash('sha256').update(Buffer.from([0x01])).update(enc(l, encoding)).update(enc(r, encoding)).digest('hex');

// The 8 small-order Ed25519 points (and the two non-canonical encodings of 0 and 1), as in libsodium's blocklist,
// compared with the sign bit cleared. With such a public key, R = identity and S = 0 verify for ANY message, and
// node:crypto / WebCrypto do not refuse it, so a "signature" can be made with no private key at all.
const SMALL_ORDER = [
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000000',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
].map((h) => Buffer.from(h, 'hex'));

export function isSmallOrderKey(pubHex) {
  if (!HEX64.test(String(pubHex || ''))) return true;
  const b = Buffer.from(pubHex, 'hex');
  b[31] &= 0x7f;
  return SMALL_ORDER.some((k) => k.equals(b));
}

// expectedPublicKeys: one hex key or an array of them. Returns a Set of lowercase keys, or null when none given.
function trustedKeys(expectedPublicKeys) {
  if (expectedPublicKeys == null) return null;
  const list = Array.isArray(expectedPublicKeys) ? expectedPublicKeys : [expectedPublicKeys];
  const keys = list.map((k) => String(k).toLowerCase()).filter((k) => HEX64.test(k) && !isSmallOrderKey(k));
  return new Set(keys);
}

export function isValidRfc3339(s) {
  if (typeof s !== 'string') return false;
  const m = RFC3339.exec(s);
  if (!m) return false;
  const y = Number(m[1]), mo = Number(m[2]), d = Number(m[3]);
  const hh = Number(m[4]), mm = Number(m[5]), ss = Number(m[6]);
  if (mo < 1 || mo > 12 || hh > 23 || mm > 59 || ss > 60) return false;
  const leap = (y % 4 === 0 && y % 100 !== 0) || (y % 400 === 0);
  const maxDay = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1];
  if (d < 1 || d > maxDay) return false;
  if (m[8] !== undefined && (Number(m[8]) > 23 || Number(m[9]) > 59)) return false;
  return true;
}

export function generateEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubJwk = publicKey.export({ format: 'jwk' });
  const privJwk = privateKey.export({ format: 'jwk' });
  const publicKeyHex = Buffer.from(pubJwk.x, 'base64url').toString('hex');
  const seedHex = Buffer.from(privJwk.d, 'base64url').toString('hex');
  const h = sha256Hex(Buffer.from(publicKeyHex, 'hex')).slice(0, 16);
  const fxId = `fx-${h.slice(0, 4)}-${h.slice(4, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}`;
  return { publicKeyHex, seedHex, fxId, privateKey, publicKey };
}

export function keypairFromSeedHex(seedHex) {
  if (!HEX64.test(String(seedHex || ''))) throw new Error('Ed25519 seedHex must be 64 hex chars (32 bytes)');
  const pkcs8Prefix = Buffer.from('302e020100300506032b657004220420', 'hex');
  const der = Buffer.concat([pkcs8Prefix, Buffer.from(seedHex, 'hex')]);
  const privateKey = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  const publicKey = crypto.createPublicKey(privateKey);
  const pubJwk = publicKey.export({ format: 'jwk' });
  const publicKeyHex = Buffer.from(pubJwk.x, 'base64url').toString('hex');
  const h = sha256Hex(Buffer.from(publicKeyHex, 'hex')).slice(0, 16);
  const fxId = `fx-${h.slice(0, 4)}-${h.slice(4, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}`;
  return { publicKeyHex, seedHex: seedHex.toLowerCase(), fxId, privateKey, publicKey };
}

function ed25519Sign(privateKey, msg) {
  return crypto.sign(null, Buffer.from(msg, 'utf8'), privateKey).toString('hex');
}

function ed25519Verify(pubHex, msg, sigHex) {
  try {
    if (!HEX64.test(String(pubHex || '')) || !HEX128.test(String(sigHex || ''))) return false;
    if (isSmallOrderKey(pubHex)) return false;
    const key = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(pubHex, 'hex').toString('base64url') },
      format: 'jwk',
    });
    return crypto.verify(null, Buffer.from(msg, 'utf8'), key, Buffer.from(sigHex, 'hex'));
  } catch { return false; }
}

function buildMerkle(hashes, encoding = 'bytes') {
  const levels = [hashes.map((h) => merkleLeaf(h, encoding))];
  while (levels[levels.length - 1].length > 1) {
    const prev = levels[levels.length - 1];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) {
      next.push(i + 1 < prev.length ? merkleNode(prev[i], prev[i + 1], encoding) : prev[i]);
    }
    levels.push(next);
  }
  const root = levels[levels.length - 1][0];
  const proofOf = (seq) => {
    let idx = seq - 1;
    const steps = [];
    for (let lvl = 0; lvl < levels.length - 1; lvl++) {
      const row = levels[lvl];
      if (idx % 2 === 0 && idx + 1 === row.length) {
        idx = Math.floor(idx / 2);
        continue;
      }
      steps.push({ hash: idx % 2 === 0 ? row[idx + 1] : row[idx - 1], left: idx % 2 === 1 });
      idx = Math.floor(idx / 2);
    }
    return steps;
  };
  return { root, proofOf };
}

function expectedSteps(seq, size) {
  if (!Number.isInteger(seq) || !Number.isInteger(size) || seq < 1 || size < 1 || seq > size) return null;
  const steps = [];
  let idx = seq - 1, len = size;
  while (len > 1) {
    if (idx % 2 === 0 && idx + 1 === len) { idx = Math.floor(idx / 2); len = Math.ceil(len / 2); continue; }
    steps.push(idx % 2 === 1);
    idx = Math.floor(idx / 2);
    len = Math.ceil(len / 2);
  }
  return steps;
}

function verifyMerkle({ leaf, seq, size, root, path: steps }, encoding = 'bytes') {
  if (!HEX64.test(String(leaf || '')) || !HEX64.test(String(root || '')) || !Array.isArray(steps)) return false;
  const exp = expectedSteps(seq, size);
  if (!exp || exp.length !== steps.length) return false;
  let h = merkleLeaf(leaf, encoding);
  for (let i = 0; i < steps.length; i++) {
    const s = steps[i];
    if (!s || !HEX64.test(String(s.hash || '')) || Boolean(s.left) !== exp[i]) return false;
    h = s.left ? merkleNode(s.hash, h, encoding) : merkleNode(h, s.hash, encoding);
  }
  return h === root;
}

/**
 * Mint a conformant SVA-ER/1 receipt + OPEG/1 S4_COMMIT envelope for any sanitized result object.
 */
export function mintSvaEr1({
  agencyName = 'sva-gate',
  missionId = `ms_${crypto.randomBytes(6).toString('hex')}`,
  rSan,
  events = [],
  clockStatus = 'unattested',
  issuedAt = new Date().toISOString(),
  keypair = null,
  seedHex = null,
  // 'bytes' = RFC 6962 (2.0 default). 'hex-text' mints a 1.x-compatible receipt for verifiers not yet on 2.0.
  merkleEncoding = 'bytes',
} = {}) {
  if (!['bytes', 'hex-text'].includes(merkleEncoding)) throw new Error("merkleEncoding must be 'bytes' or 'hex-text'");
  if (!rSan || typeof rSan !== 'object' || Array.isArray(rSan)) {
    throw new Error('mintSvaEr1 requires rSan to be a plain JSON object');
  }
  if (!['attested', 'drift', 'unattested'].includes(clockStatus)) {
    throw new Error('clockStatus must be attested, drift, or unattested');
  }
  if (!isValidRfc3339(issuedAt)) throw new Error('issuedAt must be a valid RFC 3339 timestamp');

  const kp = keypair || (seedHex ? keypairFromSeedHex(seedHex) : generateEd25519Keypair());
  const deliverable = canonical(rSan);
  const delivSha = sha256Hex(deliverable);

  const rows = [];
  let prev = '0'.repeat(64);
  for (const ev of events) {
    const seq = rows.length + 1;
    const core = {
      seq,
      ts: isValidRfc3339(ev.ts) ? ev.ts : issuedAt,
      kind: String(ev.kind || 'tool.call'),
      actor: String(ev.actor || kp.fxId),
      data: { missionId, ...(ev.data && typeof ev.data === 'object' ? ev.data : {}) },
      prev,
    };
    const ehash = sha256Hex(canonical(core));
    rows.push({ ...core, hash: ehash, sig: ed25519Sign(kp.privateKey, ehash), signer: kp.publicKeyHex });
    prev = ehash;
  }

  const compCore = {
    seq: rows.length + 1,
    ts: issuedAt,
    kind: 'mission.complete',
    actor: kp.fxId,
    data: { id: missionId, resultHash: delivSha },
    prev,
  };
  const compHash = sha256Hex(canonical(compCore));
  rows.push({ ...compCore, hash: compHash, sig: ed25519Sign(kp.privateKey, compHash), signer: kp.publicKeyHex });

  const { root, proofOf } = buildMerkle(rows.map((r) => r.hash), merkleEncoding);
  const statement = {
    type: 'sva-er.statement',
    missionId,
    deliverableSha256: delivSha,
    merkleRoot: root,
    merkle: 'rfc6962-sha256',
    size: rows.length,
    entries: rows.length,
    clock: { status: clockStatus, issuedAt, maxSkewSec: 300 },
  };
  const statementSig = ed25519Sign(kp.privateKey, canonical(statement));
  const receipt = {
    spec: 'sva-er/1',
    agency: { name: agencyName, publicKey: kp.publicKeyHex },
    statement,
    statementSig,
    entries: rows.map((r) => ({ ...r, proof: proofOf(r.seq) })),
  };
  const opegEnvelope = {
    spec: 'opeg/1',
    state: 'S4_COMMIT',
    mode: 'EXECUTE_AND_RECEIVE',
    receiptFormat: 'sva-er/1',
    sourcePriority: ['runtime_receipt', 'sanitized_output', 'model_narrative'],
    sanitizer: { status: 'SUCCESS', rSan, rSanSha256: delivSha },
    receipt,
  };
  return { receipt, deliverable, opegEnvelope, publicKeyHex: kp.publicKeyHex, fxId: kp.fxId };
}

/**
 * Verify an SVA-ER/1 receipt. ok is true only when every check passes AND the signer is a key the caller trusts:
 *   expectedPublicKeys — the key(s) allowed to have signed (hex). Without them the result is
 *     { ok: false, outcome: 'integrity_only' }: the receipt is intact, but anyone can mint an intact receipt
 *     with their own key, so it proves nothing about who produced it.
 *   allowUnpinned — accept any signer (the 1.x behaviour). For demos and migration only; the result says trust: 'unpinned'.
 */
export function evaluateSvaEr1({ receipt, deliverable = null, expectedPublicKeys = null, allowUnpinned = false }) {
  const malformed = { ok: false, outcome: 'rejected_malformed', deliverable: 'not_checked', clock: 'verification_failed' };
  const failed = (delivState = 'not_checked', clockState = 'verification_failed', reason = undefined) => ({
    ok: false, outcome: 'verification_failed', deliverable: delivState, clock: clockState, ...(reason ? { reason } : {}),
  });
  if (!receipt || receipt.spec !== 'sva-er/1') return malformed;
  const pub = String(receipt.agency?.publicKey || '').toLowerCase();
  const st = receipt.statement;
  if (!HEX64.test(pub) || !st || typeof st !== 'object' || Array.isArray(st) || !Array.isArray(receipt.entries)) return malformed;
  if (st.type !== 'sva-er.statement' || typeof st.missionId !== 'string' || st.missionId.length === 0) return malformed;
  if (!HEX64.test(String(st.deliverableSha256 || '')) || !HEX64.test(String(st.merkleRoot || ''))) return malformed;
  if (st.merkle !== 'rfc6962-sha256' || !Number.isSafeInteger(st.size) || st.size < 1 || !Number.isSafeInteger(st.entries) || st.entries < 1) return malformed;
  if (!st.clock || typeof st.clock !== 'object' || !['attested', 'drift', 'unattested'].includes(st.clock.status) || !isValidRfc3339(st.clock.issuedAt)) return malformed;
  const clockState = st.clock.status;
  if (isSmallOrderKey(pub)) return failed('not_checked', clockState, 'weak_key: small-order public key verifies any message');
  if (!ed25519Verify(pub, canonical(st), receipt.statementSig)) return failed('not_checked', clockState);
  if (receipt.entries.length !== st.entries) return failed('not_checked', clockState);

  // One encoding for the whole receipt: RFC 6962 bytes, else the 1.x hex-text encoding.
  let encoding = null;
  const seen = new Set();
  let hasComplete = false;
  for (const e of receipt.entries) {
    if (!e || !Number.isSafeInteger(e.seq) || e.seq < 1 || e.seq > st.size || seen.has(e.seq)) return failed('not_checked', clockState);
    seen.add(e.seq);
    const recomputed = sha256Hex(canonical({ seq: e.seq, ts: e.ts, kind: e.kind, actor: e.actor, data: e.data, prev: e.prev }));
    if (recomputed !== e.hash) return failed('not_checked', clockState);
    if (String(e.signer || '').toLowerCase() !== pub || !ed25519Verify(pub, e.hash, e.sig)) return failed('not_checked', clockState);
    const proof = { leaf: e.hash, seq: e.seq, size: st.size, root: st.merkleRoot, path: e.proof };
    if (encoding === null) encoding = verifyMerkle(proof, 'bytes') ? 'bytes' : verifyMerkle(proof, 'hex-text') ? 'hex-text' : null;
    if (encoding === null || !verifyMerkle(proof, encoding)) return failed('not_checked', clockState);
    if (e.data?.id !== st.missionId && e.data?.missionId !== st.missionId) return failed('not_checked', clockState);
    if (e.kind === 'mission.complete') {
      if (e.data?.resultHash !== st.deliverableSha256) return failed('not_checked', clockState);
      hasComplete = true;
    }
  }
  if (!hasComplete) return failed('not_checked', clockState);
  let delivState = 'not_checked';
  if (deliverable != null) {
    const delivStr = typeof deliverable === 'string' ? deliverable : canonical(deliverable);
    if (sha256Hex(delivStr) !== st.deliverableSha256) return failed('verification_failed', clockState);
    delivState = 'verified';
  }
  const merkleEncoding = encoding === 'bytes' ? 'rfc6962' : 'legacy-hex-text';
  const base = { deliverable: delivState, clock: clockState, signer: pub, merkleEncoding };
  const trusted = trustedKeys(expectedPublicKeys);
  if (trusted) {
    if (!trusted.has(pub)) return { ok: false, outcome: 'untrusted_signer', ...base, trust: 'rejected', reason: 'signer is not one of expectedPublicKeys' };
    return { ok: true, outcome: 'verified', ...base, trust: 'pinned' };
  }
  if (allowUnpinned) return { ok: true, outcome: 'verified', ...base, trust: 'unpinned' };
  return { ok: false, outcome: 'integrity_only', ...base, trust: 'unpinned', reason: 'intact, but no expectedPublicKeys given: anyone can mint an intact receipt with their own key' };
}

export function evaluateAer1V04(r, { allowUnpinned = false } = {}) {
  const fail = (reason) => ({ ok: false, outcome: 'verification_failed', clockAttestation: 'absent', issuerKeyBinding: 'absent', reason });
  if (!r || typeof r !== 'object' || Array.isArray(r)) return fail('not an object');
  if (typeof r.id !== 'string' || !AER1_UUID.test(r.id) || r.id === AER1_NIL_UUID) return fail('invalid id');
  if (r.receipt_schema_version !== '0.4') return fail('expected schema version 0.4');
  if (!isValidRfc3339(r.created_at)) return fail('invalid created_at');
  if (!r.tool || typeof r.tool !== 'object' || !['name', 'version', 'scope'].every((k) => typeof r.tool[k] === 'string' && r.tool[k].length > 0)) return fail('invalid tool');
  if (typeof r.provenance_class !== 'string' || !AER1_PROV.test(r.provenance_class)) return fail('invalid provenance_class');
  if (r.verification_status !== 'verified') return fail('verification_status must be verified');
  if (typeof r.canonical_bytes !== 'string' || !STRICT_B64.test(r.canonical_bytes)) return fail('invalid canonical_bytes');
  if (typeof r.output_hash !== 'string' || !AER1_HASH.test(r.output_hash)) return fail('invalid output_hash');
  if (typeof r.metadata_hash !== 'string' || !AER1_HASH.test(r.metadata_hash)) return fail('invalid metadata_hash');
  let rawBytes;
  try { rawBytes = Buffer.from(r.canonical_bytes, 'base64'); } catch { return fail('bad base64'); }
  if ('sha256:' + sha256Hex(rawBytes) !== r.output_hash) return fail('output_hash mismatch');
  let payload;
  try { payload = JSON.parse(UTF8_FATAL.decode(rawBytes)); } catch { return fail('canonical_bytes not strict UTF-8 JSON'); }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return fail('payload not object');
  if (payload.receipt_schema_version !== r.receipt_schema_version) return fail('version agreement mismatch');
  if (payload.issuer_claims?.provenance_class !== r.provenance_class) return fail('provenance binding mismatch');
  const metaBlock = {
    created_at: r.created_at,
    id: r.id,
    output_hash: r.output_hash,
    provenance_class: r.provenance_class,
    receipt_schema_version: r.receipt_schema_version,
    tool: { name: r.tool.name, scope: r.tool.scope, version: r.tool.version },
  };
  if ('sha256:' + sha256Hex(Buffer.from(canonical(metaBlock), 'utf8')) !== r.metadata_hash) return fail('metadata_hash mismatch');
  // Every field is consistent, but nothing binds the receipt to an issuer: anyone can build one for any outputs.
  if (allowUnpinned) return { ok: true, outcome: 'verified', clockAttestation: 'absent', issuerKeyBinding: 'absent', trust: 'unpinned', payload };
  return { ok: false, outcome: 'integrity_only', clockAttestation: 'absent', issuerKeyBinding: 'absent', trust: 'unsigned',
    reason: 'AER-1 v0.4 receipt is internally consistent but carries no issuer signature', payload };
}

export function verifyAnyReceipt(receipt, { deliverable = null, expectedPublicKeys = null, allowUnpinned = false } = {}) {
  if (receipt && receipt.spec === 'sva-er/1') {
    return { format: 'sva-er/1', ...evaluateSvaEr1({ receipt, deliverable, expectedPublicKeys, allowUnpinned }) };
  }
  if (receipt && receipt.receipt_schema_version === '0.4') {
    const res = evaluateAer1V04(receipt, { allowUnpinned });
    const { payload, ...summary } = res;
    const out = { format: 'aer-1', ...summary, ...(payload ? { outputs: payload.outputs } : {}) };
    // The deliverable must be the receipt's outputs (canonical JSON), or hash to outputs.rSanSha256.
    if (deliverable != null && payload) {
      const delivStr = typeof deliverable === 'string' ? deliverable : canonical(deliverable);
      const outputs = payload.outputs;
      const bound = (outputs !== undefined && canonical(outputs) === delivStr)
        || [sha256Hex(delivStr), 'sha256:' + sha256Hex(delivStr)].includes(outputs?.rSanSha256);
      out.deliverable = bound ? 'verified' : 'verification_failed';
      if (!bound) { out.ok = false; out.outcome = 'verification_failed'; out.reason = 'deliverable does not match the receipt outputs'; }
    } else out.deliverable = 'not_checked';
    return out;
  }
  return { format: 'unknown', ok: false, outcome: 'rejected_malformed', reason: 'Unrecognized receipt format (expected sva-er/1 or aer-1 v0.4)' };
}

export function evaluateOpeg1(doc, { expectedPublicKeys = null, allowUnpinned = false } = {}) {
  const blocked = (reason, receiptFormat = doc?.receiptFormat ?? 'sva-er/1', receiptOutcome = null) => ({
    ok: false, gate: 'blocked', receiptFormat, reason, receiptOutcome,
  });
  if (!doc || doc.spec !== 'opeg/1' || doc.state !== 'S4_COMMIT') return blocked('invalid spec/state');
  if (doc.mode !== 'EXECUTE_AND_RECEIVE') return blocked('forbidden mode (DIRECT_INFERENCE blocked)');
  if (!Array.isArray(doc.sourcePriority) || doc.sourcePriority[0] !== 'runtime_receipt') return blocked('sourcePriority must start with runtime_receipt');
  const san = doc.sanitizer;
  if (!san || san.status !== 'SUCCESS' || !san.rSan || typeof san.rSan !== 'object' || Array.isArray(san.rSan)) return blocked('invalid sanitizer');
  const rSanCanon = canonical(san.rSan);
  if (sha256Hex(rSanCanon) !== san.rSanSha256) return blocked('rSanSha256 mismatch');
  const fmt = doc.receiptFormat ?? 'sva-er/1';
  if (fmt === 'sva-er/1') {
    const er = evaluateSvaEr1({ receipt: doc.receipt, deliverable: rSanCanon, expectedPublicKeys, allowUnpinned });
    if (er.outcome === 'integrity_only' && er.deliverable === 'verified') return { ok: false, gate: 'integrity_only', receiptFormat: fmt, reason: er.reason, receiptOutcome: er };
    if (er.ok !== true || er.outcome !== 'verified' || er.deliverable !== 'verified') return blocked('sva-er/1 receipt failed', fmt, er);
    return { ok: true, gate: 'pass', receiptFormat: fmt, receiptOutcome: er };
  }
  if (fmt === 'aer-1') {
    const aer = evaluateAer1V04(doc.receipt, { allowUnpinned });
    const receiptOutcome = { outcome: aer.outcome, clockAttestation: aer.clockAttestation, issuerKeyBinding: aer.issuerKeyBinding, trust: aer.trust };
    if (!aer.ok && aer.outcome !== 'integrity_only') return blocked(aer.reason, fmt, receiptOutcome);
    const outputs = aer.payload?.outputs;
    const directOk = outputs !== undefined && sha256Hex(canonical(outputs)) === san.rSanSha256;
    const explicit = outputs?.rSanSha256;
    const explicitOk = explicit === san.rSanSha256 || explicit === 'sha256:' + san.rSanSha256;
    if (!directOk && !explicitOk) return blocked('aer-1 outputs binding mismatch', fmt, receiptOutcome);
    if (!aer.ok) return { ok: false, gate: 'integrity_only', receiptFormat: fmt, reason: aer.reason, receiptOutcome };
    return { ok: true, gate: 'pass', receiptFormat: fmt, receiptOutcome };
  }
  return blocked(`unsupported receiptFormat: ${fmt}`, fmt);
}
