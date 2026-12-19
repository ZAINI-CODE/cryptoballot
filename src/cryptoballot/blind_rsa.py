"""Week 12: RSA (from scratch) + Chaum blind signatures.
The authority signs a voter's token without seeing it, so it can confirm
eligibility but cannot link the token to the voter."""
import hashlib
import secrets
from dataclasses import dataclass

from .modmath import egcd, gcd, gen_prime, mod_exp, modinv


@dataclass
class RSAKey:
    n: int
    e: int
    d: int = 0  # 0 for public-only keys

    def public(self):
        return RSAKey(self.n, self.e)


def rsa_keygen(bits: int = 1024, e: int = 65537) -> RSAKey:
    while True:
        p, q = gen_prime(bits // 2), gen_prime(bits // 2)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if gcd(e, phi) == 1:
            return RSAKey(p * q, e, modinv(e, phi))


def full_domain_hash(msg: bytes, n: int) -> int:
    """Expand SHA-256 (counter mode) to the size of n, then reduce mod n."""
    nbytes = (n.bit_length() + 7) // 8 + 8
    out, ctr = b"", 0
    while len(out) < nbytes:
        out += hashlib.sha256(ctr.to_bytes(4, "big") + msg).digest()
        ctr += 1
    return int.from_bytes(out, "big") % n


def blind(pub: RSAKey, token: bytes):
    """Voter side. Returns (blinded_message, blinding_factor r)."""
    m = full_domain_hash(token, pub.n)
    while True:
        r = secrets.randbelow(pub.n - 2) + 2
        if gcd(r, pub.n) == 1:
            break
    return (m * mod_exp(r, pub.e, pub.n)) % pub.n, r


def sign_blinded(key: RSAKey, blinded: int) -> int:
    """Authority side: signs without learning the token."""
    return mod_exp(blinded, key.d, key.n)


def unblind(pub: RSAKey, blind_sig: int, r: int) -> int:
    return (blind_sig * modinv(r, pub.n)) % pub.n


def verify(pub: RSAKey, token: bytes, sig: int) -> bool:
    return mod_exp(sig, pub.e, pub.n) == full_domain_hash(token, pub.n)
