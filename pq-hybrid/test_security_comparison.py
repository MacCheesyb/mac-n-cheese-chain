#!/usr/bin/env python3
"""Comparative security test: BEFORE (legacy Ed25519-only, R0NI-
160-bit address) vs AFTER (hybrid Ed25519+ML-DSA-44, R0NI2- 256-bit
address, tx v3). Requested by Mac 2026-12-15.

HONEST FRAMING: this does not simulate an actual quantum computer.
Handing the attacker the victim's Ed25519 private key simulates the
END STATE of a Shor break (private key derived from public key).
Likewise handing over the ML-DSA private key simulates the end state
of a lattice break. No claim is made that ML-DSA is proven secure —
the hybrid AND-combiner means BOTH must fall before a forgery works.

The legacy model here mirrors the current chain's rules
(sender|recipient|amount_milli|nonce signed message, R0NI- address =
first 40 hex of EvoHash-11(pubkey), milli marker) without modifying
roni_wallet.py or the testnets. Test seeds only.
"""
import copy
import hashlib
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from pq_hybrid import (  # noqa: E402
    HybridWallet, canonical_message, evo_hash_11, make_tx_milli, verify_tx,
)
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey, Ed25519PublicKey,
)
from Crypto.PublicKey import MLDSA  # noqa: E402
from Crypto.Signature import mldsa  # noqa: E402

VICTIM_SEED = bytes(range(32))        # TEST ONLY
ATTACKER_SEED = bytes([0x22] * 32)    # TEST ONLY
RECIPIENT_SEED = bytes([0x11] * 32)   # TEST ONLY

passed = failed = 0
rows = []


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok  {name}")
    else:
        failed += 1
        print(f"FAIL  {name}  {detail}")


def derive_ed(seed):
    ed_seed = hashlib.sha512(b"R0NI-HYBRID-v1|ed25519-seed|" + seed).digest()[:32]
    priv = Ed25519PrivateKey.from_private_bytes(ed_seed)
    pk = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return priv, pk


def derive_ml(seed):
    ml_seed = hashlib.sha512(b"R0NI-HYBRID-v1|mldsa44-seed|" + seed).digest()[:32]
    return MLDSA.construct(param_set=MLDSA.ML_DSA_44, seed=ml_seed)


def legacy_address(ed_pk):
    return "R0NI-" + evo_hash_11(ed_pk).hex()[:40]


def legacy_make_tx(ed_priv, ed_pk, recipient, amount_milli, nonce):
    sender = legacy_address(ed_pk)
    msg = f"{sender}|{recipient}|{amount_milli}|{nonce}".encode()
    return {
        "sender": sender, "recipient": recipient, "amount": amount_milli,
        "amount_unit": "milli-R0NI", "nonce": nonce,
        "signature": ed_priv.sign(msg).hex(),
        "sender_pubkey_hex": ed_pk.hex(),
        "txid": evo_hash_11(msg).hex(),
    }


def legacy_verify(tx):
    """Current-chain rules. Returns (ok, reason)."""
    if tx.get("amount_unit") != "milli-R0NI":
        return False, "pre-milli"
    try:
        pk = bytes.fromhex(tx["sender_pubkey_hex"])
    except Exception:
        return False, "bad pubkey"
    if legacy_address(pk) != tx.get("sender"):
        return False, "address/pubkey mismatch"
    msg = f"{tx['sender']}|{tx['recipient']}|{tx['amount']}|{tx['nonce']}".encode()
    if evo_hash_11(msg).hex() != tx.get("txid"):
        return False, "txid mismatch"
    try:
        Ed25519PublicKey.from_public_bytes(pk).verify(
            bytes.fromhex(tx["signature"]), msg)
    except Exception:
        return False, "signature verification failed"
    return True, "ok"


class NonceNode:
    """Minimal node-side nonce state: each sender's next expected nonce.
    Replay protection lives here, not in the signature format — in
    BOTH versions. A replayed tx (same nonce twice) is rejected."""

    def __init__(self):
        self.next_nonce = {}

    def accept(self, tx, verify_fn):
        ok, reason = verify_fn(tx)
        if not ok:
            return False, reason
        expected = self.next_nonce.get(tx["sender"], 0)
        if tx["nonce"] != expected:
            return False, f"bad nonce (expected {expected}, got {tx['nonce']})"
        self.next_nonce[tx["sender"]] = expected + 1
        return True, "ok"


def outcome(ok):
    return "ACCEPTED" if ok else "rejected"


def main():
    victim = HybridWallet(VICTIM_SEED)
    attacker = HybridWallet(ATTACKER_SEED)
    recipient = HybridWallet(RECIPIENT_SEED)
    victim_ed_priv, victim_ed_pk = derive_ed(VICTIM_SEED)
    victim_ml_key = derive_ml(VICTIM_SEED)
    victim_legacy_addr = legacy_address(victim_ed_pk)
    attacker_legacy_addr = legacy_address(attacker.ed_public_key)
    recipient_legacy_addr = legacy_address(recipient.ed_public_key)

    print("== 1. COMPROMISED Ed25519 (Shor end-state simulation) ==")
    print("   Attacker is GIVEN the victim's Ed25519 private key.")
    # Legacy: attacker forges a spend of the victim's coins to himself.
    forged_legacy = legacy_make_tx(victim_ed_priv, victim_ed_pk,
                                   attacker_legacy_addr, 100_000_000, 0)
    ok, _ = legacy_verify(forged_legacy)
    check("LEGACY: forged spend with stolen Ed key VERIFIES (funds gone)", ok)
    rows.append(("Forge spend, Ed25519 key compromised (Shor end state)",
                 outcome(ok), ""))
    # Hybrid: same attacker, same Ed key. Best forgery they can build:
    # valid Ed signature + their own ML-DSA key/signature, victim's
    # ML-DSA public key in the tx (address must match victim).
    msg = canonical_message(victim.address, attacker.address, 100_000_000, 0)
    forged_hybrid = {
        "version": 3, "sig_alg": "ed25519+mldsa44",
        "sender": victim.address, "recipient": attacker.address,
        "amount": 100_000_000, "amount_unit": "milli-R0NI", "nonce": 0,
        "ed25519_public_key": victim.ed_public_key.hex(),
        "mldsa_public_key": victim.mldsa_public_key.hex(),
        "ed25519_signature": victim_ed_priv.sign(msg).hex(),  # stolen key: valid
        "mldsa_signature": mldsa.new(derive_ml(ATTACKER_SEED)).sign(msg).hex(),
        "txid": evo_hash_11(msg).hex(),
    }
    ok_h, reason_h = verify_tx(forged_hybrid)
    check("HYBRID: same forgery REJECTED (no victim ML-DSA signature)",
          not ok_h and "ML-DSA" in reason_h, reason_h)
    rows[-1] = (rows[-1][0], rows[-1][1], outcome(ok_h))
    # Variant: attacker substitutes their own ML-DSA public key too.
    forged2 = copy.deepcopy(forged_hybrid)
    forged2["mldsa_public_key"] = attacker.mldsa_public_key.hex()
    ok2, reason2 = verify_tx(forged2)
    check("HYBRID: forgery with attacker's ML-DSA pubkey substituted REJECTED "
          "(address commits to both keys)", not ok2, reason2)

    print("== 2. COMPROMISED ML-DSA (lattice-break end-state simulation) ==")
    print("   Attacker is GIVEN the victim's ML-DSA private key only.")
    forged3 = copy.deepcopy(forged_hybrid)
    forged3["mldsa_signature"] = mldsa.new(victim_ml_key).sign(msg).hex()  # valid
    forged3["ed25519_signature"] = derive_ed(ATTACKER_SEED)[0].sign(msg).hex()
    ok3, reason3 = verify_tx(forged3)
    check("HYBRID: forgery with stolen ML-DSA key REJECTED (no Ed25519 signature)",
          not ok3 and "Ed25519" in reason3, reason3)
    rows.append(("Forge spend, ML-DSA key compromised (lattice end state)",
                 "n/a (no ML-DSA in legacy)", outcome(ok3)))
    print("   => AND-combiner: either algorithm alone falling is not enough.")

    print("== 3. Downgrade attacks on the v3 verifier ==")
    good = make_tx_milli(victim, recipient.address, 1500, 0)
    downgrades = []
    t = copy.deepcopy(good); del t["mldsa_signature"]; downgrades.append(("Ed-only signature to v3 verifier", t))
    t = copy.deepcopy(good); del t["ed25519_signature"]; downgrades.append(("ML-DSA-only signature to v3 verifier", t))
    # Legacy-format tx, but addressed to a R0NI2- recipient.
    t = legacy_make_tx(victim_ed_priv, victim_ed_pk, recipient.address, 1500, 0)
    downgrades.append(("Legacy-format tx to a R0NI2- address", t))
    t = copy.deepcopy(good); t["sig_alg"] = "ed25519"
    downgrades.append(("Wrong sig_alg tag ('ed25519')", t))
    t = copy.deepcopy(good); t["sig_alg"] = "mldsa44"
    downgrades.append(("Wrong sig_alg tag ('mldsa44')", t))
    for name, t in downgrades:
        ok, reason = verify_tx(t)
        check(f"{name}: rejected", not ok, reason)
        rows.append((name, "—", outcome(ok)))

    print("== 4. Standard attacks, legacy vs hybrid side by side ==")
    good_legacy = legacy_make_tx(victim_ed_priv, victim_ed_pk,
                                 recipient_legacy_addr, 1500, 0)
    attacker_ed_priv, _ = derive_ed(ATTACKER_SEED)

    def both(name, legacy_mutate, hybrid_mutate):
        lt, ht = copy.deepcopy(good_legacy), copy.deepcopy(good)
        legacy_mutate(lt); hybrid_mutate(ht)
        lok, _ = legacy_verify(lt)
        hok, _ = verify_tx(ht)
        check(f"{name}: legacy rejected", not lok)
        check(f"{name}: hybrid rejected", not hok)
        rows.append((name, outcome(lok), outcome(hok)))

    both("Tampered amount (1500 -> 1501 milli)",
         lambda t: t.update(amount=1501), lambda t: t.update(amount=1501))
    both("Tampered recipient (redirect to attacker)",
         lambda t: t.update(recipient=attacker_legacy_addr),
         lambda t: t.update(recipient=attacker.address))
    # Wrong-key signature over the correct message.
    lmsg = (f"{victim_legacy_addr}|{recipient_legacy_addr}|1500|0").encode()
    hmsg = canonical_message(victim.address, recipient.address, 1500, 0)
    both("Signature from wrong key",
         lambda t: t.update(signature=attacker_ed_priv.sign(lmsg).hex()),
         lambda t: t.update(ed25519_signature=attacker_ed_priv.sign(hmsg).hex()))
    # Replay: same valid tx submitted twice to a nonce-tracking node.
    for label, tx, fn in [("legacy", good_legacy, legacy_verify),
                          ("hybrid", good, verify_tx)]:
        node = NonceNode()
        first, _ = node.accept(copy.deepcopy(tx), fn)
        second, reason = node.accept(copy.deepcopy(tx), fn)
        check(f"Replay ({label}): first submission accepted", first)
        check(f"Replay ({label}): second submission rejected by node nonce state",
              not second and "nonce" in reason, reason)
    rows.append(("Replay same tx twice (node nonce state)",
                 "2nd rejected", "2nd rejected"))
    print("   Note: replay protection is node nonce state in BOTH versions;")
    print("   neither signature format alone prevents replay.")

    print("== 5. Address strength: 160-bit vs 256-bit truncation ==")
    print("   Legacy R0NI-  : 160-bit truncation -> ~160-bit classical,")
    print("                   ~80-bit Grover-adjusted preimage security")
    print("   Hybrid R0NI2- : 256-bit truncation -> ~256-bit classical,")
    print("                   ~128-bit Grover-adjusted preimage security")
    check("legacy address is 40 hex (160-bit)", len(victim_legacy_addr) == 45)
    check("hybrid address is 64 hex (256-bit)", len(victim.address) == 70)
    # Scaled brute-force demonstration (toy sizes, NOT a real break):
    # find a counter input whose EvoHash-11 starts with a target prefix
    # of N bits. Expected work ~2^N. Compare N=10 vs N=18.
    def toy_search(bits):
        target = evo_hash_11(b"toy-target").hex()
        hexchars = bits // 4
        prefix = target[:hexchars]
        t0 = time.perf_counter()
        n = 0
        while True:
            n += 1
            if evo_hash_11(b"toy-candidate-" + str(n).encode()).hex()[:hexchars] == prefix:
                return n, time.perf_counter() - t0
    n10, t10 = toy_search(12)
    n18, t18 = toy_search(20)
    print(f"   Toy scaled demo (EvoHash-11 prefix search, NOT a real break):")
    print(f"     12-bit prefix: {n10:,} tries in {t10:.2f}s (expected ~4,096)")
    print(f"     20-bit prefix: {n18:,} tries in {t18:.2f}s (expected ~1,048,576)")
    print(f"     +8 bits cost ~{n18 / max(n10,1):.0f}x the tries here; "
          f"160->256 bits is +96 bits = 2^96x classical work.")
    check("toy demo: longer prefix took more tries", n18 > n10)

    print("\n== Results table ==")
    print("| Attack | Legacy (Ed-only) | Hybrid (Ed+ML-DSA-44) |")
    print("|---|---|---|")
    for name, legacy, hybrid in rows:
        print(f"| {name} | {legacy} | {hybrid} |")
    print("\n| Address | Truncation | Classical preimage | Grover-adjusted |")
    print("|---|---|---|---|")
    print("| R0NI- (legacy) | 160-bit | ~160-bit | ~80-bit |")
    print("| R0NI2- (hybrid) | 256-bit | ~256-bit | ~128-bit |")

    print(f"\n{passed}/{passed + failed} checks passed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
