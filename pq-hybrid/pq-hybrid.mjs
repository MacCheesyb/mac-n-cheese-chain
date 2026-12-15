// R0NI post-quantum hybrid prototype: Ed25519 + ML-DSA-44 (AND-combiner).
// PROTOTYPE ONLY — not audited, no live network, no real value.
// Byte-identical formats with pq_hybrid.py; see README.md.
//
// Libraries (no hand-rolled ML-DSA):
//   @noble/post-quantum  ml_dsa44 (FIPS 204, NIST Category 2)
//   @noble/curves        ed25519
//   @noble/hashes        EvoHash-11 chain + SHA-512 seed derivation
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { sha3_256, sha3_384, sha3_512, shake256 } from '@noble/hashes/sha3.js';
import { blake2b, blake2s } from '@noble/hashes/blake2.js';
import { readFileSync } from 'node:fs';

export const SIG_ALG = 'ed25519+mldsa44';
export const TX_VERSION = 3;
export const ADDRESS_PREFIX = 'R0NI2-';
export const ADDRESS_TAG = 'R0NI-HYBRID-ED25519-MLDSA44-v1';
export const MILLI_PER_R0NI = 1000;
export const MAX_SUPPLY_MILLI = 10_000_000_000 * MILLI_PER_R0NI;
export const ED_PK_LEN = 32, ED_SIG_LEN = 64;
export const MLDSA_PK_LEN = 1312, MLDSA_SIG_LEN = 2420;

const ADDRESS_RE = /^R0NI2-[0-9a-f]{64}$/;
const LEGACY_ADDRESS_RE = /^R0NI-[0-9a-f]{40}$/;
const enc = new TextEncoder();

export const bytesToHex = (b) =>
  [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || /[^0-9a-fA-F]/.test(hex))
    throw new Error('invalid hex');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return out;
}
const concat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; };

// --- EvoHash-11: same 1-pass chain as roni_wallet.py -------------------
export function evoHash11(data) {
  let s = data instanceof Uint8Array ? data : new Uint8Array(data);
  s = blake2b(s, { dkLen: 64 });
  s = sha3_512(s);
  s = sha512(s);
  s = sha256(s);
  s = blake2s(s);                                   // 32 bytes
  s = sha3_256(s);
  s = shake256(s, { dkLen: 64 });
  s = concat(sha512(s).slice(0, 32), sha256(s));
  s = blake2b(s, { dkLen: 32 });
  s = concat(sha3_384(s), sha256(s).slice(0, 16));
  s = sha512(s);
  return s;
}

// --- amounts: integer milli-R0NI ---------------------------------------
export function parseAmount(text) {
  if (typeof text !== 'string' || !/^[0-9]+(\.[0-9]{1,3})?$/.test(text.trim()))
    throw new Error(`amount ${JSON.stringify(text)} is not a decimal R0NI amount with at most 3 places (smallest unit 0.001 R0NI = 1 milli)`);
  const [whole, frac = ''] = text.trim().split('.');
  const milli = Number(whole) * MILLI_PER_R0NI + Number((frac + '000').slice(0, 3) || 0);
  if (milli <= 0) throw new Error('amount must be positive');
  if (milli > MAX_SUPPLY_MILLI)
    throw new Error('amount exceeds the chosen max supply ceiling of 10,000,000,000 R0NI');
  return milli;
}
export function formatAmount(amountMilli) {
  const whole = Math.trunc(amountMilli / MILLI_PER_R0NI);
  return `${whole}.${String(amountMilli % MILLI_PER_R0NI).padStart(3, '0')}`;
}

// --- keys: one seed, both keypairs --------------------------------------
export class HybridWallet {
  constructor(seed) {
    if (!(seed instanceof Uint8Array) || seed.length !== 32)
      throw new Error('seed must be exactly 32 bytes');
    const edSeed = sha512(concat(enc.encode('R0NI-HYBRID-v1|ed25519-seed|'), seed)).slice(0, 32);
    const mlSeed = sha512(concat(enc.encode('R0NI-HYBRID-v1|mldsa44-seed|'), seed)).slice(0, 32);
    this._edSeed = edSeed;
    this.edPublicKey = ed25519.getPublicKey(edSeed);
    const ml = ml_dsa44.keygen(mlSeed);
    this._mlSecretKey = ml.secretKey;
    this.mldsaPublicKey = ml.publicKey;
    this.address = addressV2(this.edPublicKey, this.mldsaPublicKey);
  }
  signMessage(message) {
    return {
      edSig: ed25519.sign(message, this._edSeed),
      mlSig: ml_dsa44.sign(message, this._mlSecretKey),
    };
  }
}

export function addressV2(edPublicKey, mldsaPublicKey) {
  if (edPublicKey.length !== ED_PK_LEN) throw new Error('Ed25519 public key must be 32 bytes');
  if (mldsaPublicKey.length !== MLDSA_PK_LEN) throw new Error('ML-DSA-44 public key must be 1312 bytes');
  const payload = enc.encode(
    `${ADDRESS_TAG}|${bytesToHex(edPublicKey)}|${bytesToHex(mldsaPublicKey)}`);
  return ADDRESS_PREFIX + bytesToHex(evoHash11(payload)).slice(0, 64);
}

// --- tx v3 ---------------------------------------------------------------
export function canonicalMessage(sender, recipient, amountMilli, nonce) {
  return enc.encode(
    `R0NI-TX-V3|${SIG_ALG}|${sender}|${recipient}|${amountMilli}|milli-R0NI|${nonce}`);
}
export function txId(sender, recipient, amountMilli, nonce) {
  return bytesToHex(evoHash11(canonicalMessage(sender, recipient, amountMilli, nonce)));
}
export function makeTx(wallet, recipient, amountText, nonce) {
  return makeTxMilli(wallet, recipient, parseAmount(amountText), nonce);
}
export function makeTxMilli(wallet, recipient, amountMilli, nonce) {
  if (!ADDRESS_RE.test(recipient || ''))
    throw new Error('recipient must be an R0NI2- (256-bit) address');
  if (!Number.isInteger(amountMilli) || amountMilli <= 0 || amountMilli > MAX_SUPPLY_MILLI)
    throw new Error('amount_milli must be a positive integer milli amount within the 10B ceiling');
  if (!Number.isInteger(nonce) || nonce < 0)
    throw new Error('nonce must be a non-negative integer');
  const msg = canonicalMessage(wallet.address, recipient, amountMilli, nonce);
  const { edSig, mlSig } = wallet.signMessage(msg);
  return {
    version: TX_VERSION,
    sig_alg: SIG_ALG,
    sender: wallet.address,
    recipient,
    amount: amountMilli,
    amount_unit: 'milli-R0NI',
    nonce,
    ed25519_public_key: bytesToHex(wallet.edPublicKey),
    mldsa_public_key: bytesToHex(wallet.mldsaPublicKey),
    ed25519_signature: bytesToHex(edSig),
    mldsa_signature: bytesToHex(mlSig),
    txid: bytesToHex(evoHash11(msg)),
  };
}

function hexField(tx, name, expectedLen) {
  const v = tx[name];
  if (typeof v !== 'string' || !v) return [null, `missing ${name}`];
  let b;
  try { b = hexToBytes(v); } catch { return [null, `${name} is not valid hex`]; }
  if (b.length !== expectedLen)
    return [null, `${name} must be ${expectedLen} bytes, got ${b.length}`];
  return [b, null];
}

// Returns {ok, reason}. AND-combiner: BOTH signatures required.
export function verifyTx(tx) {
  const fail = (reason) => ({ ok: false, reason });
  if (!tx || typeof tx !== 'object') return fail('tx is not an object');
  if (tx.version !== TX_VERSION)
    return fail(`unsupported tx version ${JSON.stringify(tx.version)} (want 3)`);
  if (tx.sig_alg !== SIG_ALG)
    return fail(`wrong sig_alg ${JSON.stringify(tx.sig_alg)} (want '${SIG_ALG}'; Ed-only is not accepted)`);
  if (typeof tx.sender === 'string' && LEGACY_ADDRESS_RE.test(tx.sender))
    return fail('legacy R0NI- (160-bit) sender address not accepted on a v3 hybrid tx');
  if (typeof tx.sender !== 'string' || !ADDRESS_RE.test(tx.sender))
    return fail('sender must be an R0NI2- (256-bit) address');
  if (typeof tx.recipient !== 'string' || !ADDRESS_RE.test(tx.recipient))
    return fail('recipient must be an R0NI2- (256-bit) address');
  if (!Number.isInteger(tx.amount) || tx.amount <= 0 || tx.amount > MAX_SUPPLY_MILLI)
    return fail('amount must be a positive integer milli amount within the 10B ceiling');
  if (tx.amount_unit !== 'milli-R0NI')
    return fail("amount_unit must be 'milli-R0NI' (pre-milli txs are rejected, never converted)");
  if (!Number.isInteger(tx.nonce) || tx.nonce < 0)
    return fail('nonce must be a non-negative integer');

  const [edPk, e1] = hexField(tx, 'ed25519_public_key', ED_PK_LEN); if (e1) return fail(e1);
  const [mlPk, e2] = hexField(tx, 'mldsa_public_key', MLDSA_PK_LEN); if (e2) return fail(e2);
  const [edSig, e3] = hexField(tx, 'ed25519_signature', ED_SIG_LEN);
  if (e3) return fail(e3 + ' (Ed25519 signature required — hybrid AND-combiner)');
  const [mlSig, e4] = hexField(tx, 'mldsa_signature', MLDSA_SIG_LEN);
  if (e4) return fail(e4 + ' (ML-DSA signature required — hybrid AND-combiner)');

  if (addressV2(edPk, mlPk) !== tx.sender)
    return fail('sender address does not match the public keys in the tx');
  const msg = canonicalMessage(tx.sender, tx.recipient, tx.amount, tx.nonce);
  if (tx.txid !== bytesToHex(evoHash11(msg))) return fail('txid mismatch');

  let edOk = false;
  try { edOk = ed25519.verify(edSig, msg, edPk); } catch { edOk = false; }
  if (!edOk) return fail('Ed25519 signature verification failed');
  let mlOk = false;
  try { mlOk = ml_dsa44.verify(mlSig, msg, mlPk); } catch { mlOk = false; }
  if (!mlOk) return fail('ML-DSA signature verification failed');
  return { ok: true, reason: 'ok' };
}

// --- tiny CLI (used by the Python cross-tests; test seeds only) ---------
if (import.meta.url === `file://${process.argv[1]}`) {
  const [cmd, ...args] = process.argv.slice(2);
  if (cmd === 'address') {
    const w = new HybridWallet(hexToBytes(args[0]));
    console.log(JSON.stringify({
      address: w.address,
      ed25519_public_key: bytesToHex(w.edPublicKey),
      mldsa_public_key: bytesToHex(w.mldsaPublicKey),
    }));
  } else if (cmd === 'sign') {
    const w = new HybridWallet(hexToBytes(args[0]));
    console.log(JSON.stringify(makeTxMilli(w, args[1], Number(args[2]), Number(args[3]))));
  } else if (cmd === 'verify') {
    const tx = JSON.parse(readFileSync(args[0], 'utf8'));
    const r = verifyTx(tx);
    console.log(JSON.stringify(r));
    process.exit(r.ok ? 0 : 1);
  } else {
    console.error('usage: pq-hybrid.mjs address <seed-hex> | sign <seed-hex> <recipient> <amount-milli> <nonce> | verify <tx.json>');
    process.exit(2);
  }
}
