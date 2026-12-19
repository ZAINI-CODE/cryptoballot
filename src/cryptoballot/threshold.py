"""Week 10/11: Shamir secret sharing with Feldman commitments (t-of-n threshold ElGamal).
f(z) = a0 + a1 z + ... + a_{t-1} z^{t-1}  over Z_q.  Secret key x = a0.
Trustee j holds s_j = f(j).  Public commitments C_k = g^{a_k} let anyone derive g^{s_j}."""
import secrets

from .modmath import modinv, mod_exp


def share_secret(grp, t, n):
    q = grp.q
    coeffs = [secrets.randbelow(q - 1) + 1 for _ in range(t)]
    shares = {j: sum(c * pow(j, k, q) for k, c in enumerate(coeffs)) % q for j in range(1, n + 1)}
    commitments = [mod_exp(grp.g, c, grp.p) for c in coeffs]
    return shares, commitments  # the secret itself (coeffs[0]) is discarded


def verification_key(grp, commitments, j):
    """g^{s_j} = prod_k C_k^{j^k}"""
    out = 1
    for k, c in enumerate(commitments):
        out = (out * mod_exp(c, pow(j, k, grp.q), grp.p)) % grp.p
    return out


def lagrange_at_zero(q, idxs, j):
    num = den = 1
    for m in idxs:
        if m != j:
            num = (num * (-m)) % q
            den = (den * (j - m)) % q
    return (num * modinv(den, q)) % q


def combine(grp, partials):
    """partials: {j: A1^{s_j}}  ->  A1^x  (interpolation in the exponent)."""
    idxs = sorted(partials)
    out = 1
    for j in idxs:
        out = (out * mod_exp(partials[j], lagrange_at_zero(grp.q, idxs, j), grp.p)) % grp.p
    return out
