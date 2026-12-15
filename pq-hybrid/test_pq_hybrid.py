#!/usr/bin/env python3
"""Tests for the Ed25519 + ML-DSA-44 hybrid prototype (Python side,
including cross-language checks against pq-hybrid.mjs via Node).

Run:  python3 test_pq_hybrid.py     (needs cryptography, pycryptodome,
                                     and `npm install` done for Node)
Fixed seeds below are TEST vectors only — they protect nothing.
"""
import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from pq_hybrid import (  # noqa: E402
    HybridWallet, address_v2, canonical_message, format_amount, make_tx,
    make_tx_milli, parse_amount, tx_id, verify_tx,
)

HERE = Path(__file__).parent
TEST_SEED = bytes(range(32))          # TEST ONLY
RECIPIENT_SEED = bytes([0x11] * 32)   # TEST ONLY
OTHER_SEED = bytes([0x22] * 32)       # TEST ONLY

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok  {name}")
    else:
        failed += 1
        print(f"FAIL  {name}  {detail}")


def node(*args):
    r = subprocess.run(["node", str(HERE / "pq-hybrid.mjs"), *args],
                       capture_output=True, text=True, cwd=HERE)
    return r


def main():
    alice = HybridWallet(TEST_SEED)
    bob = HybridWallet(RECIPIENT_SEED)
    mallory = HybridWallet(OTHER_SEED)

    print("== keygen / address v2 ==")
    check("address is R0NI2- + 64 hex (256-bit)",
          alice.address.startswith("R0NI2-") and len(alice.address) == 70,
          alice.address)
    check("same seed -> same address (deterministic derivation)",
          HybridWallet(TEST_SEED).address == alice.address)
    check("different seed -> different address", bob.address != alice.address)
    check("Ed25519 public key 32 bytes", len(alice.ed_public_key) == 32)
    check("ML-DSA-44 public key 1312 bytes", len(alice.mldsa_public_key) == 1312)
    check("address_v2() recomputes the wallet address",
          address_v2(alice.ed_public_key, alice.mldsa_public_key) == alice.address)
    try:
        HybridWallet(b"short"); check("short seed rejected", False)
    except ValueError:
        check("short seed rejected", True)

    print("== amounts (milli) ==")
    check('parse "0.001" -> 1 milli', parse_amount("0.001") == 1)
    check('parse "1.500" -> 1500 milli', parse_amount("1.500") == 1500)
    check('parse "1.5" -> 1500 milli', parse_amount("1.5") == 1500)
    check('format 1 -> "0.001"', format_amount(1) == "0.001")
    check('format 1500 -> "1.500"', format_amount(1500) == "1.500")
    for bad in ["0.0001", "1.2345", "0", "-1", "abc", "10000000001"]:
        try:
            parse_amount(bad); check(f"parse rejects {bad!r}", False)
        except ValueError:
            check(f"parse rejects {bad!r}", True)

    print("== Python sign -> Python verify ==")
    tx = make_tx(alice, bob.address, "1.500", 0)
    ok, reason = verify_tx(tx)
    check("valid v3 tx verifies", ok, reason)
    check("tx amount is 1500 milli", tx["amount"] == 1500)
    check("tx carries sig_alg ed25519+mldsa44", tx["sig_alg"] == "ed25519+mldsa44")
    check("Ed25519 signature 64 bytes", len(bytes.fromhex(tx["ed25519_signature"])) == 64)
    check("ML-DSA signature 2420 bytes", len(bytes.fromhex(tx["mldsa_signature"])) == 2420)
    check("txid matches tx_id()",
          tx["txid"] == tx_id(alice.address, bob.address, 1500, 0))
    tx_small = make_tx(alice, bob.address, "0.001", 1)
    ok, reason = verify_tx(tx_small)
    check("0.001 R0NI (1 milli) tx verifies", ok and tx_small["amount"] == 1, reason)
    # Ed25519 deterministic: same key+message -> identical Ed signature.
    tx_again = make_tx(alice, bob.address, "1.500", 0)
    check("Ed25519 signature deterministic across signings",
          tx_again["ed25519_signature"] == tx["ed25519_signature"])

    print("== rejections (AND-combiner and friends) ==")
    def rejected(name, mutate):
        t = copy.deepcopy(tx)
        mutate(t)
        ok, reason = verify_tx(t)
        check(name, not ok, f"reason={reason}")

    rejected("Ed-only tx rejected (ML-DSA signature removed)",
             lambda t: t.pop("mldsa_signature"))
    rejected("ML-DSA-only tx rejected (Ed25519 signature removed)",
             lambda t: t.pop("ed25519_signature"))
    rejected("empty ML-DSA signature rejected",
             lambda t: t.update(mldsa_signature=""))
    rejected("tampered amount rejected", lambda t: t.update(amount=1501))
    rejected("tampered recipient rejected",
             lambda t: t.update(recipient=mallory.address))
    rejected("tampered nonce rejected", lambda t: t.update(nonce=99))
    rejected("wrong sig_alg rejected", lambda t: t.update(sig_alg="ed25519"))
    rejected("wrong version rejected", lambda t: t.update(version=2))
    rejected("legacy R0NI- sender rejected",
             lambda t: t.update(sender="R0NI-" + "a" * 40))
    rejected("legacy R0NI- recipient rejected",
             lambda t: t.update(recipient="R0NI-" + "b" * 40))
    rejected("pre-milli amount_unit rejected",
             lambda t: t.pop("amount_unit"))
    rejected("float amount rejected", lambda t: t.update(amount=1.5))
    rejected("zero amount rejected", lambda t: t.update(amount=0))
    rejected("amount above 10B ceiling rejected",
             lambda t: t.update(amount=10_000_000_000_001))
    rejected("txid tamper rejected", lambda t: t.update(txid="0" * 128))
    # Signature from a different key (Mallory signs Alice's message).
    msg = canonical_message(alice.address, bob.address, 1500, 0)
    m_ed, m_ml = mallory.sign_message(msg)
    rejected("Ed25519 signature from different key rejected",
             lambda t: t.update(ed25519_signature=m_ed.hex()))
    rejected("ML-DSA signature from different key rejected",
             lambda t: t.update(mldsa_signature=m_ml.hex()))
    rejected("swapped-in public keys rejected (address mismatch)",
             lambda t: t.update(ed25519_public_key=mallory.ed_public_key.hex(),
                                mldsa_public_key=mallory.mldsa_public_key.hex()))
    # Corrupt one byte of each signature.
    def corrupt(field):
        def f(t):
            b = bytearray(bytes.fromhex(t[field])); b[0] ^= 1
            t[field] = b.hex()
        return f
    rejected("corrupted Ed25519 signature rejected", corrupt("ed25519_signature"))
    rejected("corrupted ML-DSA signature rejected", corrupt("mldsa_signature"))

    print("== cross-language (Python <-> JS) ==")
    r = node("address", TEST_SEED.hex())
    check("node address command runs", r.returncode == 0, r.stderr[:200])
    if r.returncode == 0:
        js = json.loads(r.stdout)
        check("JS address identical to Python for same seed",
              js["address"] == alice.address, js["address"])
        check("JS Ed25519 public key identical",
              js["ed25519_public_key"] == alice.ed_public_key.hex())
        check("JS ML-DSA public key identical",
              js["mldsa_public_key"] == alice.mldsa_public_key.hex())

    with tempfile.TemporaryDirectory() as td:
        # Python-signed -> JS verify
        p = Path(td) / "py-tx.json"
        p.write_text(json.dumps(tx))
        r = node("verify", str(p))
        check("Python-signed tx verifies in JS",
              r.returncode == 0 and json.loads(r.stdout)["ok"], r.stdout + r.stderr[:200])
        # JS-signed -> Python verify
        r = node("sign", TEST_SEED.hex(), bob.address, "1500", "0")
        check("node sign command runs", r.returncode == 0, r.stderr[:200])
        if r.returncode == 0:
            js_tx = json.loads(r.stdout)
            ok, reason = verify_tx(js_tx)
            check("JS-signed tx verifies in Python", ok, reason)
            check("txid identical Python vs JS", js_tx["txid"] == tx["txid"])
            check("Ed25519 signature identical Python vs JS (deterministic)",
                  js_tx["ed25519_signature"] == tx["ed25519_signature"])
            check("sender/recipient/amount identical",
                  js_tx["sender"] == tx["sender"]
                  and js_tx["recipient"] == tx["recipient"]
                  and js_tx["amount"] == tx["amount"])

    print(f"\n{passed}/{passed + failed} checks passed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
