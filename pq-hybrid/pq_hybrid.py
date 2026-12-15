#!/usr/bin/env python3
"""R0NI post-quantum hybrid prototype: Ed25519 + ML-DSA-44 (AND-combiner).

PROTOTYPE ONLY — not audited, no live network, no real value.
See README.md in this folder for the full design and exact formats.

Summary of the format (must stay byte-identical with pq-hybrid.mjs):
  * One 32-byte seed derives both keypairs, domain-separated:
        ed25519_seed = SHA-512(b"R0NI-HYBRID-v1|ed25519-seed|" + seed)[:32]
        mldsa_seed   = SHA-512(b"R0NI-HYBRID-v1|mldsa44-seed|" + seed)[:32]
  * Address v2 (256-bit):
        "R0NI2-" + EvoHash-11(
            b"R0NI-HYBRID-ED25519-MLDSA44-v1|"
            + ed25519_pubkey_hex + b"|" + mldsa_pubkey_hex).hex()[:64]
  * Tx v3 canonical signing message (UTF-8):
        R0NI-TX-V3|ed25519+mldsa44|<sender>|<recipient>|<amount_milli>|milli-R0NI|<nonce>
    txid = EvoHash-11(message).hex()  (full 128 hex)
  * BOTH signatures sign that message; verification requires both.
    Ed-only, ML-DSA-only, missing or invalid either => rejected.

Libraries (no hand-rolled ML-DSA):
  * Ed25519: `cryptography` (same as roni_wallet.py)
  * ML-DSA-44: PyCryptodome (`Crypto.PublicKey.MLDSA`,
    `Crypto.Signature.mldsa`), FIPS 204, NIST Category 2.
"""
import hashlib
import json
import re
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from cryptography.exceptions import InvalidSignature
from Crypto.PublicKey import MLDSA
from Crypto.Signature import mldsa

SIG_ALG = "ed25519+mldsa44"
TX_VERSION = 3
ADDRESS_PREFIX = "R0NI2-"
ADDRESS_TAG = "R0NI-HYBRID-ED25519-MLDSA44-v1"
MILLI_PER_R0NI = 1000
MAX_SUPPLY_MILLI = 10_000_000_000 * MILLI_PER_R0NI  # 10B ceiling, chosen 2026-11-23
ED_PK_LEN, ED_SIG_LEN = 32, 64
MLDSA_PK_LEN, MLDSA_SIG_LEN = 1312, 2420

_ADDRESS_RE = re.compile(r"^R0NI2-[0-9a-f]{64}$")
_LEGACY_ADDRESS_RE = re.compile(r"^R0NI-[0-9a-f]{40}$")


# --- EvoHash-11: copied 1-pass chain, identical to roni_wallet.py -----
def _b2b(d):    return hashlib.blake2b(d, digest_size=64).digest()
def _sha3_512(d): return hashlib.sha3_512(d).digest()
def _sha512(d): return hashlib.sha512(d).digest()
def _sha256(d): return hashlib.sha256(d).digest()
def _b2s(d):    return hashlib.blake2s(d, digest_size=32).digest()
def _sha3_256(d): return hashlib.sha3_256(d).digest()
def _shake256(d): return hashlib.shake_256(d).digest(64)
def _sha512_256(d): return hashlib.sha512(d).digest()[:32] + hashlib.sha256(d).digest()
def _b2b_32(d): return hashlib.blake2b(d, digest_size=32).digest()
def _sha3_384(d): return hashlib.sha3_384(d).digest() + hashlib.sha256(d).digest()[:16]
def _sha512_b(d): return hashlib.sha512(d).digest()

_CHAIN = [_b2b, _sha3_512, _sha512, _sha256, _b2s, _sha3_256,
          _shake256, _sha512_256, _b2b_32, _sha3_384, _sha512_b]


def evo_hash_11(data: bytes) -> bytes:
    state = data
    for fn in _CHAIN:
        state = fn(state)
    return state


# --- amounts: integer milli-R0NI ---------------------------------------
def parse_amount(text) -> int:
    """Decimal R0NI string -> integer milli. "0.001"->1, "1.500"->1500.

    Rejects >3 decimal places, zero/negative, non-numeric, above the
    10B ceiling. String-only at this boundary (no floats)."""
    if not isinstance(text, str):
        raise ValueError("amount must be a decimal string of R0NI")
    t = text.strip()
    if not re.fullmatch(r"[0-9]+(\.[0-9]{1,3})?", t):
        raise ValueError(
            f"amount {text!r} is not a decimal R0NI amount with at most "
            "3 places (smallest unit 0.001 R0NI = 1 milli)")
    whole, _, frac = t.partition(".")
    milli = int(whole) * MILLI_PER_R0NI + int((frac + "000")[:3] or 0)
    if milli <= 0:
        raise ValueError("amount must be positive")
    if milli > MAX_SUPPLY_MILLI:
        raise ValueError("amount exceeds the chosen max supply ceiling of "
                         "10,000,000,000 R0NI")
    return milli


def format_amount(amount_milli: int) -> str:
    whole, frac = divmod(amount_milli, MILLI_PER_R0NI)
    return f"{whole}.{frac:03d}"


# --- keys: one seed, both keypairs --------------------------------------
class HybridWallet:
    """Both keypairs derived from one 32-byte seed. Test/prototype use.

    The seed is the only secret to back up (paper wallet / recovery
    phrase in principle); both keys are re-derived from it."""

    def __init__(self, seed: bytes):
        if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
            raise ValueError("seed must be exactly 32 bytes")
        seed = bytes(seed)
        ed_seed = hashlib.sha512(b"R0NI-HYBRID-v1|ed25519-seed|" + seed).digest()[:32]
        ml_seed = hashlib.sha512(b"R0NI-HYBRID-v1|mldsa44-seed|" + seed).digest()[:32]
        self._ed_priv = Ed25519PrivateKey.from_private_bytes(ed_seed)
        self.ed_public_key = self._ed_priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self._ml_key = MLDSA.construct(param_set=MLDSA.ML_DSA_44, seed=ml_seed)
        self.mldsa_public_key = self._ml_key.pk
        self.address = address_v2(self.ed_public_key, self.mldsa_public_key)

    def sign_message(self, message: bytes):
        ed_sig = self._ed_priv.sign(message)
        ml_sig = mldsa.new(self._ml_key).sign(message)  # hedged (FIPS 204 default)
        return ed_sig, ml_sig


def address_v2(ed_public_key: bytes, mldsa_public_key: bytes) -> str:
    if len(ed_public_key) != ED_PK_LEN:
        raise ValueError("Ed25519 public key must be 32 bytes")
    if len(mldsa_public_key) != MLDSA_PK_LEN:
        raise ValueError("ML-DSA-44 public key must be 1312 bytes")
    payload = (ADDRESS_TAG + "|" + ed_public_key.hex()
               + "|" + mldsa_public_key.hex()).encode("utf-8")
    return ADDRESS_PREFIX + evo_hash_11(payload).hex()[:64]


# --- tx v3 ---------------------------------------------------------------
def canonical_message(sender: str, recipient: str, amount_milli: int,
                      nonce: int) -> bytes:
    return (f"R0NI-TX-V3|{SIG_ALG}|{sender}|{recipient}|{amount_milli}"
            f"|milli-R0NI|{nonce}").encode("utf-8")


def tx_id(sender: str, recipient: str, amount_milli: int, nonce: int) -> str:
    return evo_hash_11(canonical_message(sender, recipient, amount_milli, nonce)).hex()


def make_tx(wallet: HybridWallet, recipient: str, amount, nonce: int) -> dict:
    """amount: decimal R0NI string ("0.001") or int milli via amount_milli=.

    Here `amount` is a decimal string; use make_tx_milli for raw milli."""
    return make_tx_milli(wallet, recipient, parse_amount(amount), nonce)


def make_tx_milli(wallet: HybridWallet, recipient: str, amount_milli: int,
                  nonce: int) -> dict:
    if not _ADDRESS_RE.match(recipient or ""):
        raise ValueError("recipient must be an R0NI2- (256-bit) address")
    if not isinstance(amount_milli, int) or isinstance(amount_milli, bool) \
            or amount_milli <= 0 or amount_milli > MAX_SUPPLY_MILLI:
        raise ValueError("amount_milli must be a positive integer milli amount "
                         "within the 10B ceiling")
    if not isinstance(nonce, int) or isinstance(nonce, bool) or nonce < 0:
        raise ValueError("nonce must be a non-negative integer")
    msg = canonical_message(wallet.address, recipient, amount_milli, nonce)
    ed_sig, ml_sig = wallet.sign_message(msg)
    return {
        "version": TX_VERSION,
        "sig_alg": SIG_ALG,
        "sender": wallet.address,
        "recipient": recipient,
        "amount": amount_milli,
        "amount_unit": "milli-R0NI",
        "nonce": nonce,
        "ed25519_public_key": wallet.ed_public_key.hex(),
        "mldsa_public_key": wallet.mldsa_public_key.hex(),
        "ed25519_signature": ed_sig.hex(),
        "mldsa_signature": ml_sig.hex(),
        "txid": evo_hash_11(msg).hex(),
    }


def _hex_field(tx, name, expected_len):
    v = tx.get(name)
    if not isinstance(v, str) or not v:
        return None, f"missing {name}"
    try:
        b = bytes.fromhex(v)
    except ValueError:
        return None, f"{name} is not valid hex"
    if len(b) != expected_len:
        return None, f"{name} must be {expected_len} bytes, got {len(b)}"
    return b, None


def verify_tx(tx) -> tuple:
    """Return (True, "ok") or (False, reason). AND-combiner: BOTH
    signatures must be present and valid."""
    if not isinstance(tx, dict):
        return False, "tx is not an object"
    if tx.get("version") != TX_VERSION:
        return False, f"unsupported tx version {tx.get('version')!r} (want 3)"
    if tx.get("sig_alg") != SIG_ALG:
        return False, (f"wrong sig_alg {tx.get('sig_alg')!r} "
                       f"(want {SIG_ALG!r}; Ed-only is not accepted)")
    sender, recipient = tx.get("sender"), tx.get("recipient")
    if isinstance(sender, str) and _LEGACY_ADDRESS_RE.match(sender):
        return False, ("legacy R0NI- (160-bit) sender address not accepted "
                       "on a v3 hybrid tx")
    if not isinstance(sender, str) or not _ADDRESS_RE.match(sender):
        return False, "sender must be an R0NI2- (256-bit) address"
    if not isinstance(recipient, str) or not _ADDRESS_RE.match(recipient):
        return False, "recipient must be an R0NI2- (256-bit) address"
    amount, nonce = tx.get("amount"), tx.get("nonce")
    if not isinstance(amount, int) or isinstance(amount, bool) \
            or amount <= 0 or amount > MAX_SUPPLY_MILLI:
        return False, "amount must be a positive integer milli amount within the 10B ceiling"
    if tx.get("amount_unit") != "milli-R0NI":
        return False, "amount_unit must be 'milli-R0NI' (pre-milli txs are rejected, never converted)"
    if not isinstance(nonce, int) or isinstance(nonce, bool) or nonce < 0:
        return False, "nonce must be a non-negative integer"

    ed_pk, err = _hex_field(tx, "ed25519_public_key", ED_PK_LEN)
    if err: return False, err
    ml_pk, err = _hex_field(tx, "mldsa_public_key", MLDSA_PK_LEN)
    if err: return False, err
    ed_sig, err = _hex_field(tx, "ed25519_signature", ED_SIG_LEN)
    if err: return False, err + " (Ed25519 signature required — hybrid AND-combiner)"
    ml_sig, err = _hex_field(tx, "mldsa_signature", MLDSA_SIG_LEN)
    if err: return False, err + " (ML-DSA signature required — hybrid AND-combiner)"

    if address_v2(ed_pk, ml_pk) != sender:
        return False, "sender address does not match the public keys in the tx"
    msg = canonical_message(sender, recipient, amount, nonce)
    if tx.get("txid") != evo_hash_11(msg).hex():
        return False, "txid mismatch"

    try:
        Ed25519PublicKey.from_public_bytes(ed_pk).verify(ed_sig, msg)
    except InvalidSignature:
        return False, "Ed25519 signature verification failed"
    except Exception as e:  # malformed key point etc.
        return False, f"Ed25519 verification error: {e}"
    try:
        ml_pub = MLDSA.construct(param_set=MLDSA.ML_DSA_44, pk=ml_pk)
        mldsa.new(ml_pub).verify(msg, ml_sig)
    except Exception:
        return False, "ML-DSA signature verification failed"
    return True, "ok"


# --- tiny CLI (used by the JS cross-tests; test seeds only) -------------
def _main(argv):
    if len(argv) >= 3 and argv[1] == "address":
        w = HybridWallet(bytes.fromhex(argv[2]))
        print(json.dumps({"address": w.address,
                          "ed25519_public_key": w.ed_public_key.hex(),
                          "mldsa_public_key": w.mldsa_public_key.hex()}))
        return 0
    if len(argv) >= 6 and argv[1] == "sign":
        w = HybridWallet(bytes.fromhex(argv[2]))
        tx = make_tx_milli(w, argv[3], int(argv[4]), int(argv[5]))
        print(json.dumps(tx))
        return 0
    if len(argv) >= 3 and argv[1] == "verify":
        with open(argv[2]) as f:
            tx = json.load(f)
        ok, reason = verify_tx(tx)
        print(json.dumps({"ok": ok, "reason": reason}))
        return 0 if ok else 1
    print("usage: pq_hybrid.py address <seed-hex> | "
          "sign <seed-hex> <recipient> <amount-milli> <nonce> | "
          "verify <tx.json>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))
