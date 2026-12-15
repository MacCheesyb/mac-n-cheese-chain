#!/usr/bin/env python3
"""Benchmarks: legacy Ed25519-only vs hybrid Ed25519+ML-DSA-44 (Python).
Measured on whatever machine runs it — numbers in README are from the
build VM, not a phone. Test seeds only."""
import hashlib
import json
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from pq_hybrid import HybridWallet, evo_hash_11, make_tx_milli, verify_tx  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey, Ed25519PublicKey,
)

SEED = bytes(range(32))            # TEST ONLY
RECIPIENT_SEED = bytes([0x11] * 32)  # TEST ONLY


def bench(fn, n):
    times = []
    for _ in range(n):
        t0 = time.perf_counter()
        fn()
        times.append((time.perf_counter() - t0) * 1000)
    return statistics.median(times)


def legacy_tx(ed_priv, ed_pk, recipient_legacy, amount_milli, nonce):
    sender = "R0NI-" + evo_hash_11(ed_pk).hex()[:40]
    msg = f"{sender}|{recipient_legacy}|{amount_milli}|{nonce}".encode()
    return {
        "sender": sender, "recipient": recipient_legacy,
        "amount": amount_milli, "amount_unit": "milli-R0NI", "nonce": nonce,
        "signature": ed_priv.sign(msg).hex(),
        "sender_pubkey_hex": ed_pk.hex(),
        "txid": evo_hash_11(msg).hex(),
    }


def legacy_verify(tx):
    pk = bytes.fromhex(tx["sender_pubkey_hex"])
    if "R0NI-" + evo_hash_11(pk).hex()[:40] != tx["sender"]:
        return False
    msg = f"{tx['sender']}|{tx['recipient']}|{tx['amount']}|{tx['nonce']}".encode()
    if evo_hash_11(msg).hex() != tx["txid"]:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(pk).verify(
            bytes.fromhex(tx["signature"]), msg)
        return True
    except Exception:
        return False


def main():
    wallet = HybridWallet(SEED)
    recipient = HybridWallet(RECIPIENT_SEED)
    ed_seed = hashlib.sha512(b"R0NI-HYBRID-v1|ed25519-seed|" + SEED).digest()[:32]
    ed_priv = Ed25519PrivateKey.from_private_bytes(ed_seed)
    ed_pk = ed_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    legacy_recipient = "R0NI-" + evo_hash_11(recipient.ed_public_key).hex()[:40]

    ltx = legacy_tx(ed_priv, ed_pk, legacy_recipient, 1500, 0)
    htx = make_tx_milli(wallet, recipient.address, 1500, 0)
    assert legacy_verify(ltx) and verify_tx(htx)[0]

    results = {
        "legacy": {
            "keygen_ms": bench(lambda: Ed25519PrivateKey.from_private_bytes(ed_seed), 200),
            "sign_ms": bench(lambda: legacy_tx(ed_priv, ed_pk, legacy_recipient, 1500, 0), 200),
            "verify_ms": bench(lambda: legacy_verify(ltx), 200),
            "pubkey_bytes": len(ed_pk),
            "signature_bytes": 64,
            "tx_json_bytes": len(json.dumps(ltx, separators=(",", ":")).encode()),
        },
        "hybrid": {
            "keygen_ms": bench(lambda: HybridWallet(SEED), 50),
            "sign_ms": bench(lambda: make_tx_milli(wallet, recipient.address, 1500, 0), 50),
            "verify_ms": bench(lambda: verify_tx(htx), 50),
            "pubkey_bytes": len(wallet.ed_public_key) + len(wallet.mldsa_public_key),
            "signature_bytes": 64 + 2420,
            "tx_json_bytes": len(json.dumps(htx, separators=(",", ":")).encode()),
        },
    }
    print(json.dumps(results, indent=2))
    print("\n| Python (median) | Legacy Ed-only | Hybrid Ed+ML-DSA-44 |")
    print("|---|---|---|")
    for k, label, unit in [("keygen_ms", "Keygen from seed", "ms"),
                           ("sign_ms", "Sign tx", "ms"),
                           ("verify_ms", "Verify tx", "ms"),
                           ("pubkey_bytes", "Public keys in tx", "B"),
                           ("signature_bytes", "Signatures in tx", "B"),
                           ("tx_json_bytes", "Whole tx JSON (compact)", "B")]:
        a, b = results["legacy"][k], results["hybrid"][k]
        fmt = (lambda v: f"{v:.3f} {unit}") if unit == "ms" else (lambda v: f"{v:,} {unit}")
        print(f"| {label} | {fmt(a)} | {fmt(b)} |")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
