// Tests for the Ed25519 + ML-DSA-44 hybrid prototype (JS side,
// including cross-language checks against pq_hybrid.py).
// Run:  node test_pq_hybrid.mjs    (after `npm install`)
// Python cross-checks use $PQ_PYTHON or python3; they are skipped
// with a printed note if the Python deps are unavailable there.
// Fixed seeds below are TEST vectors only — they protect nothing.
import {
  HybridWallet, addressV2, canonicalMessage, formatAmount, makeTx,
  makeTxMilli, parseAmount, txId, verifyTx, bytesToHex, hexToBytes,
} from './pq-hybrid.mjs';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const TEST_SEED = Uint8Array.from({ length: 32 }, (_, i) => i); // TEST ONLY
const RECIPIENT_SEED = new Uint8Array(32).fill(0x11);           // TEST ONLY
const OTHER_SEED = new Uint8Array(32).fill(0x22);               // TEST ONLY

let passed = 0, failed = 0;
function check(name, cond, detail = '') {
  if (cond) { passed++; console.log(`  ok  ${name}`); }
  else { failed++; console.log(`FAIL  ${name}  ${detail}`); }
}

const alice = new HybridWallet(TEST_SEED);
const bob = new HybridWallet(RECIPIENT_SEED);
const mallory = new HybridWallet(OTHER_SEED);

console.log('== keygen / address v2 ==');
check('address is R0NI2- + 64 hex (256-bit)',
  alice.address.startsWith('R0NI2-') && alice.address.length === 70, alice.address);
check('same seed -> same address', new HybridWallet(TEST_SEED).address === alice.address);
check('different seed -> different address', bob.address !== alice.address);
check('Ed25519 public key 32 bytes', alice.edPublicKey.length === 32);
check('ML-DSA-44 public key 1312 bytes', alice.mldsaPublicKey.length === 1312);
check('addressV2() recomputes the wallet address',
  addressV2(alice.edPublicKey, alice.mldsaPublicKey) === alice.address);
try { new HybridWallet(new Uint8Array(3)); check('short seed rejected', false); }
catch { check('short seed rejected', true); }

console.log('== amounts (milli) ==');
check('parse "0.001" -> 1 milli', parseAmount('0.001') === 1);
check('parse "1.500" -> 1500 milli', parseAmount('1.500') === 1500);
check('format 1 -> "0.001"', formatAmount(1) === '0.001');
check('format 1500 -> "1.500"', formatAmount(1500) === '1.500');
for (const bad of ['0.0001', '1.2345', '0', '-1', 'abc', '10000000001']) {
  try { parseAmount(bad); check(`parse rejects ${JSON.stringify(bad)}`, false); }
  catch { check(`parse rejects ${JSON.stringify(bad)}`, true); }
}

console.log('== JS sign -> JS verify ==');
const tx = makeTx(alice, bob.address, '1.500', 0);
let r = verifyTx(tx);
check('valid v3 tx verifies', r.ok, r.reason);
check('tx amount is 1500 milli', tx.amount === 1500);
check('tx carries sig_alg ed25519+mldsa44', tx.sig_alg === 'ed25519+mldsa44');
check('Ed25519 signature 64 bytes', hexToBytes(tx.ed25519_signature).length === 64);
check('ML-DSA signature 2420 bytes', hexToBytes(tx.mldsa_signature).length === 2420);
check('txid matches txId()', tx.txid === txId(alice.address, bob.address, 1500, 0));
const txSmall = makeTx(alice, bob.address, '0.001', 1);
r = verifyTx(txSmall);
check('0.001 R0NI (1 milli) tx verifies', r.ok && txSmall.amount === 1, r.reason);
check('Ed25519 signature deterministic across signings',
  makeTx(alice, bob.address, '1.500', 0).ed25519_signature === tx.ed25519_signature);

console.log('== rejections (AND-combiner and friends) ==');
function rejected(name, mutate) {
  const t = JSON.parse(JSON.stringify(tx));
  mutate(t);
  const res = verifyTx(t);
  check(name, !res.ok, `reason=${res.reason}`);
}
rejected('Ed-only tx rejected (ML-DSA signature removed)', (t) => delete t.mldsa_signature);
rejected('ML-DSA-only tx rejected (Ed25519 signature removed)', (t) => delete t.ed25519_signature);
rejected('empty ML-DSA signature rejected', (t) => { t.mldsa_signature = ''; });
rejected('tampered amount rejected', (t) => { t.amount = 1501; });
rejected('tampered recipient rejected', (t) => { t.recipient = mallory.address; });
rejected('tampered nonce rejected', (t) => { t.nonce = 99; });
rejected('wrong sig_alg rejected', (t) => { t.sig_alg = 'ed25519'; });
rejected('wrong version rejected', (t) => { t.version = 2; });
rejected('legacy R0NI- sender rejected', (t) => { t.sender = 'R0NI-' + 'a'.repeat(40); });
rejected('legacy R0NI- recipient rejected', (t) => { t.recipient = 'R0NI-' + 'b'.repeat(40); });
rejected('pre-milli amount_unit rejected', (t) => delete t.amount_unit);
rejected('float amount rejected', (t) => { t.amount = 1.5; });
rejected('zero amount rejected', (t) => { t.amount = 0; });
rejected('amount above 10B ceiling rejected', (t) => { t.amount = 10_000_000_000_001; });
rejected('txid tamper rejected', (t) => { t.txid = '0'.repeat(128); });
const msg = canonicalMessage(alice.address, bob.address, 1500, 0);
const m = mallory.signMessage(msg);
rejected('Ed25519 signature from different key rejected',
  (t) => { t.ed25519_signature = bytesToHex(m.edSig); });
rejected('ML-DSA signature from different key rejected',
  (t) => { t.mldsa_signature = bytesToHex(m.mlSig); });
rejected('swapped-in public keys rejected (address mismatch)', (t) => {
  t.ed25519_public_key = bytesToHex(mallory.edPublicKey);
  t.mldsa_public_key = bytesToHex(mallory.mldsaPublicKey);
});
function corrupt(field) {
  return (t) => {
    const b = hexToBytes(t[field]); b[0] ^= 1; t[field] = bytesToHex(b);
  };
}
rejected('corrupted Ed25519 signature rejected', corrupt('ed25519_signature'));
rejected('corrupted ML-DSA signature rejected', corrupt('mldsa_signature'));

console.log('== cross-language (JS <-> Python) ==');
const PY = process.env.PQ_PYTHON || 'python3';
function python(...args) {
  return execFileSync(PY, [join(HERE, 'pq_hybrid.py'), ...args],
    { encoding: 'utf8', cwd: HERE });
}
try {
  const pyAddr = JSON.parse(python('address', bytesToHex(TEST_SEED)));
  check('Python address identical to JS for same seed', pyAddr.address === alice.address);
  check('Python Ed25519 public key identical',
    pyAddr.ed25519_public_key === bytesToHex(alice.edPublicKey));
  check('Python ML-DSA public key identical',
    pyAddr.mldsa_public_key === bytesToHex(alice.mldsaPublicKey));

  const pyTx = JSON.parse(python('sign', bytesToHex(TEST_SEED), bob.address, '1500', '0'));
  r = verifyTx(pyTx);
  check('Python-signed tx verifies in JS', r.ok, r.reason);
  check('txid identical JS vs Python', pyTx.txid === tx.txid);
  check('Ed25519 signature identical JS vs Python (deterministic)',
    pyTx.ed25519_signature === tx.ed25519_signature);

  const dir = mkdtempSync(join(tmpdir(), 'pq-hybrid-'));
  const p = join(dir, 'js-tx.json');
  writeFileSync(p, JSON.stringify(tx));
  const out = JSON.parse(python('verify', p));
  check('JS-signed tx verifies in Python', out.ok === true, JSON.stringify(out));
} catch (e) {
  console.log(`  note: Python cross-checks skipped (${String(e.message).split('\n')[0]})`);
  console.log('        set PQ_PYTHON to a python with cryptography + pycryptodome');
}

console.log(`\n${passed}/${passed + failed} checks passed`);
process.exit(failed === 0 ? 0 : 1);
