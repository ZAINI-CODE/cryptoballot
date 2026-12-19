"""Zero-knowledge proofs (Fiat-Shamir, non-interactive) over the ElGamal group.

* schnorr_*   : proof of knowledge of a private key (trustee key setup)
* cp_*        : Chaum-Pedersen, proves log_g1(u) = log_g2(w)
                (used for 'ballot sums to exactly one' and 'trustee decrypted correctly')
* or_*        : Cramer-Damgard-Schoenmakers OR-proof that an ElGamal ciphertext
                encrypts 0 or 1 without revealing which."""
import hashlib
import secrets

from .modmath import mod_exp, modinv


def _enc(x) -> bytes:
    if isinstance(x, int):
        return b"i" + str(x).encode()
    if isinstance(x, bytes):
        return b"b" + x.hex().encode()
    return b"s" + str(x).encode()


def challenge(q: int, *items) -> int:
    return int.from_bytes(hashlib.sha256(b"|".join(_enc(i) for i in items)).digest(), "big") % q


def _rnd(q: int) -> int:
    return secrets.randbelow(q - 1) + 1


def _neg_pow(p, u, c):  # u^(-c) mod p
    return mod_exp(modinv(u, p), c, p)


# ---------- Schnorr -------------------------------------------------------
def schnorr_prove(grp, x, ctx):
    p, q, g = grp.p, grp.q, grp.g
    h = mod_exp(g, x, p)
    s = _rnd(q)
    a = mod_exp(g, s, p)
    c = challenge(q, ctx, g, h, a)
    return {"a": a, "z": (s + c * x) % q}


def schnorr_verify(grp, h, proof, ctx):
    p, q, g = grp.p, grp.q, grp.g
    try:
        c = challenge(q, ctx, g, h, proof["a"])
        return mod_exp(g, proof["z"], p) == (proof["a"] * mod_exp(h, c, p)) % p
    except Exception:
        return False


# ---------- Chaum-Pedersen ------------------------------------------------
def cp_prove(grp, x, g1, g2, ctx):
    """Prove knowledge of x with u = g1^x and w = g2^x (u, w are recomputed by the verifier)."""
    p, q = grp.p, grp.q
    u, w = mod_exp(g1, x, p), mod_exp(g2, x, p)
    s = _rnd(q)
    a1, a2 = mod_exp(g1, s, p), mod_exp(g2, s, p)
    c = challenge(q, ctx, g1, g2, u, w, a1, a2)
    return {"a1": a1, "a2": a2, "z": (s + c * x) % q}


def cp_verify(grp, g1, u, g2, w, proof, ctx):
    p, q = grp.p, grp.q
    try:
        c = challenge(q, ctx, g1, g2, u, w, proof["a1"], proof["a2"])
        z = proof["z"]
        return (mod_exp(g1, z, p) == (proof["a1"] * mod_exp(u, c, p)) % p and
                mod_exp(g2, z, p) == (proof["a2"] * mod_exp(w, c, p)) % p)
    except Exception:
        return False


# ---------- OR proof: ciphertext encrypts 0 or 1 --------------------------
def _statements(grp, ct):
    p, g = grp.p, grp.g
    c1, c2 = ct
    ginv = modinv(g, p)
    return [(c1, c2 % p), (c1, (c2 * ginv) % p)]  # j=0: w=c2 ; j=1: w=c2/g


def or_prove(grp, h, ct, v, r, ctx):
    """v in {0,1} is the real plaintext, r the encryption randomness.
    Passing any other v yields a proof that will NOT verify (used by the Attack Lab)."""
    p, q, g = grp.p, grp.q, grp.g
    st = _statements(grp, ct)
    b = v if v in (0, 1) else 1
    o = 1 - b
    s = _rnd(q)
    a = [None, None]
    c = [0, 0]
    z = [0, 0]
    c[o], z[o] = _rnd(q), _rnd(q)                      # simulate the false branch
    u_o, w_o = st[o]
    a[o] = ((mod_exp(g, z[o], p) * _neg_pow(p, u_o, c[o])) % p,
            (mod_exp(h, z[o], p) * _neg_pow(p, w_o, c[o])) % p)
    a[b] = (mod_exp(g, s, p), mod_exp(h, s, p))        # real branch commitment
    ch = challenge(q, ctx, h, ct[0], ct[1], a[0][0], a[0][1], a[1][0], a[1][1])
    c[b] = (ch - c[o]) % q
    z[b] = (s + c[b] * r) % q
    return {"a": [list(a[0]), list(a[1])], "c": c, "z": z}


def or_verify(grp, h, ct, proof, ctx):
    p, q, g = grp.p, grp.q, grp.g
    try:
        st = _statements(grp, ct)
        a, c, z = proof["a"], proof["c"], proof["z"]
        ch = challenge(q, ctx, h, ct[0], ct[1], a[0][0], a[0][1], a[1][0], a[1][1])
        if (c[0] + c[1]) % q != ch:
            return False
        for j in (0, 1):
            u, w = st[j]
            if mod_exp(g, z[j], p) != (a[j][0] * mod_exp(u, c[j], p)) % p:
                return False
            if mod_exp(h, z[j], p) != (a[j][1] * mod_exp(w, c[j], p)) % p:
                return False
        return True
    except Exception:
        return False
