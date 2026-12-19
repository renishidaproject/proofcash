"""
Agent Wallet & Asymmetric NIST P-256 (secp256r1) Signing
Zero external dependencies; uses Python stdlib big-integer arithmetic.
Author: Ren Ishida (2026)
"""

import os
import hashlib
import secrets
from typing import Optional, Tuple

PICO_JOULES_PER_PCASH = 1_000_000_000_000

# NIST P-256 (secp256r1) Domain Parameters
_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_P256_G = (_P256_GX, _P256_GY)


def _point_add(p1: Optional[Tuple[int, int]], p2: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P256_P == 0:
            return None
        lam = ((3 * x1 * x1 + _P256_A) * pow(2 * y1, -1, _P256_P)) % _P256_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % _P256_P, -1, _P256_P)) % _P256_P
    x3 = (lam * lam - x1 - x2) % _P256_P
    y3 = (lam * (x1 - x3) - y1) % _P256_P
    return (x3, y3)


def _scalar_mult(k: int, point: Tuple[int, int]) -> Optional[Tuple[int, int]]:
    res: Optional[Tuple[int, int]] = None
    addend: Optional[Tuple[int, int]] = point
    scalar = k % _P256_N
    while scalar > 0:
        if scalar & 1:
            res = _point_add(res, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return res


def _is_on_p256(point: Tuple[int, int]) -> bool:
    x, y = point
    if not (0 <= x < _P256_P and 0 <= y < _P256_P):
        return False
    return (y * y - (x * x * x + _P256_A * x + _P256_B)) % _P256_P == 0


class AgentWallet:
    def __init__(self, private_key_hex: Optional[str] = None, initial_balance_pj: int = 0):
        if private_key_hex:
            sk_bytes = bytes.fromhex(private_key_hex)
            if len(sk_bytes) != 32:
                raise ValueError("private_key_hex must encode exactly 32 bytes")
            sk_int = int.from_bytes(sk_bytes, "big") % _P256_N
            if sk_int == 0:
                raise ValueError("Invalid zero private key scalar")
            self._private_scalar = sk_int
            self.private_key = sk_bytes
        else:
            self._private_scalar = 1 + secrets.randbelow(_P256_N - 1)
            self.private_key = self._private_scalar.to_bytes(32, "big")

        pub_point = _scalar_mult(self._private_scalar, _P256_G)
        assert pub_point is not None
        self._pub_point = pub_point
        # 65-byte uncompressed SEC1 NIST P-256 public key (0x04 || X || Y)
        self.public_key = b"\x04" + pub_point[0].to_bytes(32, "big") + pub_point[1].to_bytes(32, "big")
        self.address = "tpc1q" + hashlib.sha256(b"ProofCash_Agent_Addr:" + self.public_key).hexdigest()[:36]
        if initial_balance_pj < 0:
            raise ValueError("initial_balance_pj must be non-negative")
        self.balance_pj = int(initial_balance_pj)

    @classmethod
    def generate(cls, initial_balance_pj: int = 0) -> "AgentWallet":
        return cls(initial_balance_pj=initial_balance_pj)

    @classmethod
    def from_env(cls, env_var: str = "PROOFCASH_AGENT_KEY") -> "AgentWallet":
        key = os.environ.get(env_var)
        return cls(key)

    def credit_testnet_faucet(self, amount_pj: int) -> int:
        if amount_pj <= 0:
            raise ValueError("Faucet credit must be strictly positive")
        self.balance_pj += int(amount_pj)
        return self.balance_pj

    @property
    def balance_pcash(self) -> float:
        return self.balance_pj / PICO_JOULES_PER_PCASH

    def sign_message(self, message: bytes) -> bytes:
        """Asymmetric ECDSA-SHA256 signature over NIST P-256 (64-byte raw R || S)."""
        z = int.from_bytes(hashlib.sha256(message).digest(), "big") % _P256_N
        while True:
            k = 1 + secrets.randbelow(_P256_N - 1)
            pt = _scalar_mult(k, _P256_G)
            if pt is None:
                continue
            r = pt[0] % _P256_N
            if r == 0:
                continue
            s = (pow(k, -1, _P256_N) * (z + r * self._private_scalar)) % _P256_N
            if s == 0:
                continue
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    @staticmethod
    def verify_with_pubkey(public_key: bytes, message: bytes, signature: bytes) -> bool:
        """Verifies a 64-byte (R || S) ECDSA P-256 signature using ONLY the public key."""
        if not public_key or len(public_key) != 65 or public_key[0] != 0x04:
            return False
        if not signature or len(signature) != 64:
            return False
        qx = int.from_bytes(public_key[1:33], "big")
        qy = int.from_bytes(public_key[33:65], "big")
        pub = (qx, qy)
        if not _is_on_p256(pub):
            return False

        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:64], "big")
        if not (1 <= r < _P256_N and 1 <= s < _P256_N):
            return False

        z = int.from_bytes(hashlib.sha256(message).digest(), "big") % _P256_N
        w = pow(s, -1, _P256_N)
        u1 = (z * w) % _P256_N
        u2 = (r * w) % _P256_N
        pt = _point_add(_scalar_mult(u1, _P256_G), _scalar_mult(u2, pub))
        if pt is None:
            return False
        return (pt[0] % _P256_N) == r

    def verify_signature(self, message: bytes, signature: bytes, public_key: Optional[bytes] = None) -> bool:
        return self.verify_with_pubkey(public_key or self.public_key, message, signature)

    def derive_ephemeral_session_key(self, timeout_blocks: int = 144) -> Tuple[str, str]:
        """Derives an ephemeral NIST P-256 session keypair for off-chain authorization."""
        _ = timeout_blocks
        sess_scalar = 1 + secrets.randbelow(_P256_N - 1)
        sess_pt = _scalar_mult(sess_scalar, _P256_G)
        assert sess_pt is not None
        session_sk = sess_scalar.to_bytes(32, "big").hex()
        session_pk = "04" + sess_pt[0].to_bytes(32, "big").hex() + sess_pt[1].to_bytes(32, "big").hex()
        return session_sk, session_pk

    def __repr__(self):
        return f"<AgentWallet address={self.address} balance={self.balance_pcash:.4f} PCASH>"
