"""Week 9 + 11: Diffie-Hellman-style group and exponential ElGamal.

Group: safe prime p = 2q+1, g generates the prime-order-q subgroup.
Enc(m; r) = (g^r, g^m * h^r).  Multiplying ciphertexts ADDS plaintexts
(additive homomorphism), so a tally is decrypted without opening any vote."""
import json
import os
import secrets
from dataclasses import dataclass

from .modmath import gen_safe_prime, mod_exp, modinv

GROUPS_FILE = os.path.join(os.path.dirname(__file__), "groups.json")


@dataclass(frozen=True)
class Group:
    p: int
    q: int
    g: int

    @property
    def bits(self):
        return self.p.bit_length()


def get_group(bits: int = 512) -> Group:
    with open(GROUPS_FILE) as f:
        d = json.load(f)
    if str(bits) not in d:
        raise ValueError(f"no precomputed group for {bits} bits; choose from {sorted(d)}")
    e = d[str(bits)]
    return Group(int(e["p"]), int(e["q"]), int(e["g"]))


def available_sizes():
    with open(GROUPS_FILE) as f:
        return sorted(int(k) for k in json.load(f))


def make_group(bits: int = 256) -> Group:
    p, q = gen_safe_prime(bits)
    return Group(p, q, 4)  # 4 = 2^2 is a square, so it has order q


def in_subgroup(grp: Group, x: int) -> bool:
    return isinstance(x, int) and 0 < x < grp.p and mod_exp(x, grp.q, grp.p) == 1


def rand_exp(grp: Group) -> int:
    return secrets.randbelow(grp.q - 1) + 1


def keygen(grp: Group):
    x = rand_exp(grp)
    return x, mod_exp(grp.g, x, grp.p)


def encrypt(grp: Group, h: int, m: int, r: int = None):
    r = r if r is not None else rand_exp(grp)
    c1 = mod_exp(grp.g, r, grp.p)
    c2 = (mod_exp(grp.g, m % grp.q, grp.p) * mod_exp(h, r, grp.p)) % grp.p
    return c1, c2, r


def add_ciphertexts(grp: Group, a, b):
    return (a[0] * b[0]) % grp.p, (a[1] * b[1]) % grp.p


def decrypt_to_group_element(grp: Group, x: int, ct):
    s = mod_exp(ct[0], x, grp.p)
    return (ct[1] * modinv(s, grp.p)) % grp.p  # = g^m


def dlog_small(grp: Group, gm: int, max_m: int):
    """Find m in [0, max_m] with g^m = gm, else None (vote totals are small)."""
    cur = 1
    for m in range(max_m + 1):
        if cur == gm:
            return m
        cur = (cur * grp.g) % grp.p
    return None


def decrypt_small(grp: Group, x: int, ct, max_m: int) -> int:
    m = dlog_small(grp, decrypt_to_group_element(grp, x, ct), max_m)
    if m is None:
        raise ValueError("tally out of range or ciphertext tampered")
    return m
