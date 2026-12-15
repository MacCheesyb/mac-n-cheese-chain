// Comparative security test (JS side): legacy Ed25519-only vs hybrid
// Ed25519+ML-DSA-44. Same scenarios as test_security_comparison.py.
// HONEST FRAMING: handing the attacker a private key simulates the END
// STATE of a Shor / lattice break, not an actual quantum computer.
// Test seeds only.
import {
  HybridWallet, canonicalMessage, evoHash11, makeTxMilli, verifyTx,
  bytesToHex, hexToBytes,
} from './pq-hybrid.mjs';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { sha512 } from '@noble/hashes/sha2.js';

const VICTIM_SEED = Uint8Array.from({ length: 32 }, (_, i) => i); // TEST ONLY
const ATTACKER_SEED = new Uint8Array(32).fill(0x22);              // TEST ONLY
const RECIPIENT_SEED = new Uint8Array(32).fill(0x11);             // TEST ONLY
const enc = new TextEncoder();
const concat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; };

let passed = 0, failed = 0;
function check(name, cond, detail = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; console.log(`FAIL  ${name}  ${detail}`); }
}

function deriveEdSeed(seed) {
  return sha512(concat(enc.encode('R0NI-HYBRID-v1|ed25519-seed|'), seed)).slice(0, 32);
}
function deriveMlKeys(seed) {
  const mlSeed = sha512(concat(enc.encode('R0NI-HYBRID-v1|mldsa44-seed|'), seed)).slice(0, 32);
  return ml_dsa44.keygen(mlSeed);
}
const legacyAddress = (edPk) => 'R0NI-' + bytesToHex(evoHash11(edPk)).slice(0, 40);

function legacyMakeTx(edSeed, edPk, recipient, amountMilli, nonce) {
  const sender = legacyAddress(edPk);
  const msg = enc.encode(`${sender}|${recipient}|${amountMilli}|${nonce}`);
  return {
    sender, recipient, amount: amountMilli, amount_unit: 'milli-R0NI', nonce,
    signature: bytesToHex(ed25519.sign(msg, edSeed)),
    sender_pubkey_hex: bytesToHex(edPk),
    txid: bytesToHex(evoHash11(msg)),
  };
}
function legacyVerify(tx) {
  if (tx.amount_unit !== 'milli-R0NI') return false;
  const pk = hexToBytes(tx.sender_pubkey_hex);
  if (legacyAddress(pk) !== tx.sender) return false;
  const msg = enc.encode(`${tx.sender}|${tx.recipient}|${tx.amount}|${tx.nonce}`);
  if (bytesToHex(evoHash11(msg)) !== tx.txid) return false;
  try { return ed25519.verify(hexToBytes(tx.signature), msg, pk); }
  catch { return false; }
}

const victim = new HybridWallet(VICTIM_SEED);
const attacker = new HybridWallet(ATTACKER_SEED);
const recipient = new HybridWallet(RECIPIENT_SEED);
const victimEdSeed = deriveEdSeed(VICTIM_SEED);       // "stolen" in scenario 1
const victimMl = deriveMlKeys(VICTIM_SEED);           // "stolen" in scenario 2
const attackerEdSeed = deriveEdSeed(ATTACKER_SEED);
const attackerMl = deriveMlKeys(ATTACKER_SEED);

console.log('== 1. COMPROMISED Ed25519 (Shor end-state simulation) ==');
const forgedLegacy = legacyMakeTx(victimEdSeed, victim.edPublicKey,
  legacyAddress(attacker.edPublicKey), 100_000_000, 0);
check('LEGACY: forged spend with stolen Ed key VERIFIES (funds gone)',
  legacyVerify(forgedLegacy));

const msg = canonicalMessage(victim.address, attacker.address, 100_000_000, 0);
const forgedHybrid = {
  version: 3, sig_alg: 'ed25519+mldsa44',
  sender: victim.address, recipient: attacker.address,
  amount: 100_000_000, amount_unit: 'milli-R0NI', nonce: 0,
  ed25519_public_key: bytesToHex(victim.edPublicKey),
  mldsa_public_key: bytesToHex(victim.mldsaPublicKey),
  ed25519_signature: bytesToHex(ed25519.sign(msg, victimEdSeed)), // stolen: valid
  mldsa_signature: bytesToHex(ml_dsa44.sign(msg, attackerMl.secretKey)),
  txid: bytesToHex(evoHash11(msg)),
};
let r = verifyTx(forgedHybrid);
check('HYBRID: same forgery REJECTED (no victim ML-DSA signature)',
  !r.ok && r.reason.includes('ML-DSA'), r.reason);
const forged2 = { ...forgedHybrid, mldsa_public_key: bytesToHex(attacker.mldsaPublicKey) };
r = verifyTx(forged2);
check('HYBRID: attacker ML-DSA pubkey substituted REJECTED (address commits to both keys)',
  !r.ok, r.reason);

console.log('== 2. COMPROMISED ML-DSA (lattice-break end-state simulation) ==');
const forged3 = {
  ...forgedHybrid,
  mldsa_signature: bytesToHex(ml_dsa44.sign(msg, victimMl.secretKey)), // stolen: valid
  ed25519_signature: bytesToHex(ed25519.sign(msg, attackerEdSeed)),
};
r = verifyTx(forged3);
check('HYBRID: forgery with stolen ML-DSA key REJECTED (no Ed25519 signature)',
  !r.ok && r.reason.includes('Ed25519'), r.reason);
console.log('   => AND-combiner: either algorithm alone falling is not enough.');

console.log('== 3. Downgrade attacks on the v3 verifier ==');
const good = makeTxMilli(victim, recipient.address, 1500, 0);
const downgrades = [];
let t = { ...good }; delete t.mldsa_signature; downgrades.push(['Ed-only signature to v3 verifier', t]);
t = { ...good }; delete t.ed25519_signature; downgrades.push(['ML-DSA-only signature to v3 verifier', t]);
downgrades.push(['Legacy-format tx to a R0NI2- address',
  legacyMakeTx(victimEdSeed, victim.edPublicKey, recipient.address, 1500, 0)]);
downgrades.push(['Wrong sig_alg tag (\'ed25519\')', { ...good, sig_alg: 'ed25519' }]);
for (const [name, tx] of downgrades) {
  r = verifyTx(tx);
  check(`${name}: rejected`, !r.ok, r.reason);
}

console.log('== 4. Standard attacks, legacy vs hybrid ==');
const goodLegacy = legacyMakeTx(victimEdSeed, victim.edPublicKey,
  legacyAddress(recipient.edPublicKey), 1500, 0);
check('Tampered amount: legacy rejected', !legacyVerify({ ...goodLegacy, amount: 1501 }));
check('Tampered amount: hybrid rejected', !verifyTx({ ...good, amount: 1501 }).ok);
check('Tampered recipient: legacy rejected',
  !legacyVerify({ ...goodLegacy, recipient: legacyAddress(attacker.edPublicKey) }));
check('Tampered recipient: hybrid rejected',
  !verifyTx({ ...good, recipient: attacker.address }).ok);

console.log(`\n${passed}/${passed + failed} checks passed`);
process.exit(failed === 0 ? 0 : 1);
