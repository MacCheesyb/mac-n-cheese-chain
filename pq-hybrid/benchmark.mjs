// Benchmarks: legacy Ed25519-only vs hybrid Ed25519+ML-DSA-44 (JS/Node).
// Measured on whatever machine runs it — numbers in README are from the
// build VM, not a phone. Test seeds only.
import {
  HybridWallet, evoHash11, makeTxMilli, verifyTx, bytesToHex, hexToBytes,
} from './pq-hybrid.mjs';
import { ed25519 } from '@noble/curves/ed25519.js';
import { sha512 } from '@noble/hashes/sha2.js';

const SEED = Uint8Array.from({ length: 32 }, (_, i) => i); // TEST ONLY
const RECIPIENT_SEED = new Uint8Array(32).fill(0x11);      // TEST ONLY
const enc = new TextEncoder();
const concat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; };

function bench(fn, n) {
  const times = [];
  for (let i = 0; i < n; i++) {
    const t0 = performance.now();
    fn();
    times.push(performance.now() - t0);
  }
  times.sort((a, b) => a - b);
  return times[Math.floor(times.length / 2)];
}

const wallet = new HybridWallet(SEED);
const recipient = new HybridWallet(RECIPIENT_SEED);
const edSeed = sha512(concat(enc.encode('R0NI-HYBRID-v1|ed25519-seed|'), SEED)).slice(0, 32);
const edPk = ed25519.getPublicKey(edSeed);
const legacyRecipient = 'R0NI-' + bytesToHex(evoHash11(recipient.edPublicKey)).slice(0, 40);

function legacyTx(nonce) {
  const sender = 'R0NI-' + bytesToHex(evoHash11(edPk)).slice(0, 40);
  const msg = enc.encode(`${sender}|${legacyRecipient}|1500|${nonce}`);
  return {
    sender, recipient: legacyRecipient, amount: 1500,
    amount_unit: 'milli-R0NI', nonce,
    signature: bytesToHex(ed25519.sign(msg, edSeed)),
    sender_pubkey_hex: bytesToHex(edPk),
    txid: bytesToHex(evoHash11(msg)),
  };
}
function legacyVerify(tx) {
  const pk = hexToBytes(tx.sender_pubkey_hex);
  if ('R0NI-' + bytesToHex(evoHash11(pk)).slice(0, 40) !== tx.sender) return false;
  const msg = enc.encode(`${tx.sender}|${tx.recipient}|${tx.amount}|${tx.nonce}`);
  if (bytesToHex(evoHash11(msg)) !== tx.txid) return false;
  try { return ed25519.verify(hexToBytes(tx.signature), msg, pk); }
  catch { return false; }
}

const ltx = legacyTx(0);
const htx = makeTxMilli(wallet, recipient.address, 1500, 0);
if (!legacyVerify(ltx) || !verifyTx(htx).ok) throw new Error('bench txs must verify');

const results = {
  legacy: {
    keygen_ms: bench(() => ed25519.getPublicKey(edSeed), 200),
    sign_ms: bench(() => legacyTx(0), 100),
    verify_ms: bench(() => legacyVerify(ltx), 100),
    pubkey_bytes: edPk.length,
    signature_bytes: 64,
    tx_json_bytes: enc.encode(JSON.stringify(ltx)).length,
  },
  hybrid: {
    keygen_ms: bench(() => new HybridWallet(SEED), 20),
    sign_ms: bench(() => makeTxMilli(wallet, recipient.address, 1500, 0), 20),
    verify_ms: bench(() => verifyTx(htx), 20),
    pubkey_bytes: wallet.edPublicKey.length + wallet.mldsaPublicKey.length,
    signature_bytes: 64 + 2420,
    tx_json_bytes: enc.encode(JSON.stringify(htx)).length,
  },
};
console.log(JSON.stringify(results, null, 2));
console.log('\n| JS/Node (median) | Legacy Ed-only | Hybrid Ed+ML-DSA-44 |');
console.log('|---|---|---|');
for (const [k, label, unit] of [
  ['keygen_ms', 'Keygen from seed', 'ms'],
  ['sign_ms', 'Sign tx', 'ms'],
  ['verify_ms', 'Verify tx', 'ms'],
  ['pubkey_bytes', 'Public keys in tx', 'B'],
  ['signature_bytes', 'Signatures in tx', 'B'],
  ['tx_json_bytes', 'Whole tx JSON (compact)', 'B'],
]) {
  const fmt = (v) => unit === 'ms' ? `${v.toFixed(3)} ms` : `${v.toLocaleString('en-US')} B`;
  console.log(`| ${label} | ${fmt(results.legacy[k])} | ${fmt(results.hybrid[k])} |`);
}
