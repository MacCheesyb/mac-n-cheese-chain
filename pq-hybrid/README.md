# R0NI post-quantum hybrid prototype — Ed25519 + ML-DSA-44

**Prototype only. Not audited. No live network, no real value.**
Genesis Block 0 is untouched; the testnets (v1/v2), wallet, extension,
website and white paper are unchanged. This folder is a self-contained
experiment approved by Mac on 2026-12-15.

## Why

Everything in R0NI today — transfers, governance votes, certificate
transfers — is authorized by an Ed25519 signature. A cryptographically
relevant quantum computer running Shor's algorithm would derive an
Ed25519 private key from its public key and forge all of those. The
hash layer (EvoHash-11) and symmetric layer (EvoCrypt) only face
Grover's square-root speedup and are in far better shape.

The fix prototyped here is a **hybrid AND-combiner**: keep Ed25519,
add **ML-DSA-44** (FIPS 204, formerly Dilithium, NIST Category 2)
beside it, and require **both** signatures to verify. If the lattice
assumptions behind ML-DSA weaken, Ed25519 still holds classically; if
quantum machines arrive, ML-DSA holds. Either algorithm alone falling
is not enough to forge. No claim is made that ML-DSA is proven secure.

## Design (exact formats — Python and JS are byte-identical)

### One seed, both keys

Both keypairs derive from a single 32-byte seed, domain-separated:

```
ed25519_seed = SHA-512(b"R0NI-HYBRID-v1|ed25519-seed|" + seed)[:32]
mldsa_seed   = SHA-512(b"R0NI-HYBRID-v1|mldsa44-seed|" + seed)[:32]
```

ML-DSA keygen takes a 32-byte seed, so the seed remains the only
secret to back up — paper-wallet / recovery-phrase backup keeps
working in principle.

### Address v2 (256-bit, up from 160-bit)

```
address = "R0NI2-" + EvoHash-11(
    b"R0NI-HYBRID-ED25519-MLDSA44-v1|"
    + ed25519_pubkey_hex + b"|" + mldsa_pubkey_hex).hex()[:64]
```

The address commits to the algorithm tag and **both** public keys, so
an attacker cannot substitute their own ML-DSA key under a victim's
address. Legacy addresses are `R0NI-` + 40 hex (160-bit); v2 is
`R0NI2-` + 64 hex (256-bit).

### Tx v3

JSON fields: `version: 3`, `sig_alg: "ed25519+mldsa44"`, `sender`
(R0NI2-), `recipient` (R0NI2-), `amount` (integer milli-R0NI),
`amount_unit: "milli-R0NI"`, `nonce`, `ed25519_public_key` (hex),
`mldsa_public_key` (hex), `ed25519_signature` (hex),
`mldsa_signature` (hex), `txid` (hex).

Both signatures sign the same canonical message (UTF-8):

```
R0NI-TX-V3|ed25519+mldsa44|<sender>|<recipient>|<amount_milli>|milli-R0NI|<nonce>
txid = EvoHash-11(message).hex()        # full 128 hex
```

Verification rejects: wrong version or `sig_alg`, legacy `R0NI-`
sender/recipient, missing/empty/wrong-length either signature
(Ed-only and ML-DSA-only are both rejected), public keys that don't
derive the sender address, txid mismatch, non-integer / zero /
above-10B-ceiling amounts, missing milli marker (pre-milli txs are
rejected, never converted), and either signature failing.

Ed25519 is deterministic, so Python and JS produce identical Ed25519
signatures for the same key+message (tested). ML-DSA signing is
hedged/randomized by default in both libraries, so ML-DSA signatures
differ run to run — what matches cross-language is verification:
Python-signed txs verify in JS and vice versa, and addresses, public
keys and txids are byte-identical (tested).

### Libraries (no hand-rolled ML-DSA)

- Python: `cryptography` (Ed25519, as in `roni_wallet.py`) +
  PyCryptodome ML-DSA (`Crypto.PublicKey.MLDSA`,
  `Crypto.Signature.mldsa`).
- JS: `@noble/post-quantum` (`ml_dsa44`), `@noble/curves` (ed25519),
  `@noble/hashes` (EvoHash-11 chain).

## Comparative security test — before vs after

`test_security_comparison.py` (22/22) and
`test_security_comparison.mjs` (12/12), requested by Mac 2026-12-15.

**Honest framing:** this does not simulate an actual quantum
computer. Handing the attacker the victim's Ed25519 private key
simulates the **end state** of a Shor break; handing over the ML-DSA
private key simulates the end state of a lattice break.

| Attack | Legacy (Ed-only) | Hybrid (Ed+ML-DSA-44) |
|---|---|---|
| Forge spend, Ed25519 key compromised (Shor end state) | **ACCEPTED** | rejected |
| Forge spend, ML-DSA key compromised (lattice end state) | n/a (no ML-DSA in legacy) | rejected |
| Ed-only signature to v3 verifier | — | rejected |
| ML-DSA-only signature to v3 verifier | — | rejected |
| Legacy-format tx to a R0NI2- address | — | rejected |
| Wrong sig_alg tag (`ed25519`) | — | rejected |
| Wrong sig_alg tag (`mldsa44`) | — | rejected |
| Tampered amount (1500 → 1501 milli) | rejected | rejected |
| Tampered recipient (redirect to attacker) | rejected | rejected |
| Signature from wrong key | rejected | rejected |
| Replay same tx twice (node nonce state) | 2nd rejected | 2nd rejected |

Replay note: replay protection is node-side nonce state in **both**
versions; neither signature format alone prevents replay.

### Address strength

| Address | Truncation | Classical preimage | Grover-adjusted |
|---|---|---|---|
| `R0NI-` (legacy) | 160-bit | ~160-bit | ~80-bit |
| `R0NI2-` (hybrid) | 256-bit | ~256-bit | ~128-bit |

Toy scaled demonstration in the test (EvoHash-11 prefix search,
**not a real break**): matching a 12-bit prefix took 6,555 tries
(0.09 s); a 20-bit prefix took 1,474,217 tries (20.20 s) — +8 bits
cost ~225× the tries in that run. Going 160 → 256 bits is +96 bits,
i.e. 2^96× the classical work.

## Cost comparison (measured on the build VM, not a phone)

Median timings; tx JSON is compact with hex-encoded keys/signatures
(a binary encoding would roughly halve the key/signature bytes).

| Python (median) | Legacy Ed-only | Hybrid Ed+ML-DSA-44 |
|---|---|---|
| Keygen from seed | 0.042 ms | 0.174 ms |
| Sign tx | 0.070 ms | 0.387 ms |
| Verify tx | 0.164 ms | 0.304 ms |
| Public keys in tx | 32 B | 1,344 B |
| Signatures in tx | 64 B | 2,484 B |
| Whole tx JSON (compact) | 537 B | 8,143 B |

| JS/Node (median) | Legacy Ed-only | Hybrid Ed+ML-DSA-44 |
|---|---|---|
| Keygen from seed | 0.448 ms | 1.418 ms |
| Sign tx | 1.079 ms | 2.457 ms |
| Verify tx | 2.150 ms | 2.894 ms |
| Public keys in tx | 32 B | 1,344 B |
| Signatures in tx | 64 B | 2,484 B |
| Whole tx JSON (compact) | 537 B | 8,143 B |

The honest cost: ~15× the tx size in hex JSON, ~2–5× sign/verify
time. That fights the "lightweight on phones" goal and is the main
engineering tension if this ever graduates from prototype — e.g.
binary encoding, only carrying public keys on first spend, or
ML-DSA-44 vs -65 parameter choice.

## Run it

```sh
# Python (venv recommended)
python3 -m venv /tmp/pq-venv && /tmp/pq-venv/bin/pip install cryptography pycryptodome
/tmp/pq-venv/bin/python test_pq_hybrid.py               # 56/56
/tmp/pq-venv/bin/python test_security_comparison.py     # 22/22
/tmp/pq-venv/bin/python benchmark.py

# JS
npm install
PQ_PYTHON=/tmp/pq-venv/bin/python node test_pq_hybrid.mjs   # 52/52
node test_security_comparison.mjs                           # 12/12
node benchmark.mjs
```

Test seeds in the test files are fixed, clearly-labelled test
vectors. They protect nothing; never use them for a real wallet.

## What this does not decide

Adopting hybrid signatures on the real chain — address migration,
dual-accept window, sunset date for Ed-only addresses — is a future
governance decision for Mac and the network, not something this
prototype does. Nothing here changes genesis, the testnets, or any
existing wallet.
