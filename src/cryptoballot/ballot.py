"""Ballot construction and verification.

A ballot = n exponential-ElGamal ciphertexts (one per candidate) +
  * per-candidate OR proof : each ciphertext encrypts 0 or 1
  * sum proof              : the ciphertexts together encrypt exactly 1
  * token + EA blind signature : proves eligibility without identifying the voter
  * ECDSA signature by the ephemeral token key : binds the ballot to the token."""
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from . import blind_rsa, zkp
from . import elgamal as eg
from .modmath import modinv
from .util import canon, sha256_hex


@dataclass
class Params:
    election_id: str
    candidates: list
    group: eg.Group
    h: int                    # combined trustee public key
    ea_rsa: blind_rsa.RSAKey  # EA public key for blind token signatures


def params_from_genesis(p: dict) -> Params:
    g = p["group"]
    return Params(p["election_id"], list(p["candidates"]),
                  eg.Group(int(g["p"]), int(g["q"]), int(g["g"])), int(p["h"]),
                  blind_rsa.RSAKey(int(p["ea_rsa"]["n"]), int(p["ea_rsa"]["e"])))


def one_hot(n: int, choice: int):
    return [1 if i == choice else 0 for i in range(n)]


def _ctx(params, token_hex, tag):
    return f"{params.election_id}|{token_hex}|{tag}"


def build_ballot(params: Params, votes, token: bytes, token_sig: int, eph_priv, return_rand=False):
    """Honest ballots pass a one-hot `votes` vector. The Attack Lab passes invalid
    vectors (e.g. [5,0,0]); the proofs then fail verification by design."""
    grp = params.group
    token_hex = token.hex()
    cts, rs = [], []
    for v in votes:
        c1, c2, r = eg.encrypt(grp, params.h, v)
        cts.append([c1, c2])
        rs.append(r)
    bit_proofs = [zkp.or_prove(grp, params.h, cts[i], votes[i], rs[i], _ctx(params, token_hex, i))
                  for i in range(len(votes))]
    R = sum(rs) % grp.q
    sum_proof = zkp.cp_prove(grp, R, grp.g, params.h, _ctx(params, token_hex, "sum"))
    body = {"election_id": params.election_id, "token": token_hex, "token_sig": token_sig,
            "cts": cts, "bit_proofs": bit_proofs, "sum_proof": sum_proof}
    sig = eph_priv.sign(canon(body).encode(), ec.ECDSA(hashes.SHA256()))
    ballot = {**body, "sig": sig.hex()}
    return (ballot, rs) if return_rand else ballot


def ballot_hash(ballot: dict) -> str:
    return sha256_hex(canon(ballot))


def verify_ballot(params: Params, b: dict):
    """Return (ok, reason). Does NOT check double voting (that needs the whole board)."""
    try:
        grp, n = params.group, len(params.candidates)
        need = {"election_id", "token", "token_sig", "cts", "bit_proofs", "sum_proof", "sig"}
        if not isinstance(b, dict) or not need <= set(b):
            return False, "malformed ballot"
        if b["election_id"] != params.election_id:
            return False, "ballot belongs to a different election"
        if len(b["cts"]) != n or len(b["bit_proofs"]) != n:
            return False, "wrong number of candidate ciphertexts"
        token = bytes.fromhex(b["token"])
        if not blind_rsa.verify(params.ea_rsa, token, int(b["token_sig"])):
            return False, "invalid EA token signature (not an eligible credential)"
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), token)
        body = {k: v for k, v in b.items() if k != "sig"}
        pub.verify(bytes.fromhex(b["sig"]), canon(body).encode(), ec.ECDSA(hashes.SHA256()))
        for c1, c2 in b["cts"]:
            if not (eg.in_subgroup(grp, c1) and eg.in_subgroup(grp, c2)):
                return False, "ciphertext outside the group (malformed)"
        for i, ct in enumerate(b["cts"]):
            if not zkp.or_verify(grp, params.h, ct, b["bit_proofs"][i], _ctx(params, b["token"], i)):
                return False, f"zero-knowledge proof failed: candidate {i} vote is not 0 or 1"
        C1 = C2 = 1
        for c1, c2 in b["cts"]:
            C1, C2 = (C1 * c1) % grp.p, (C2 * c2) % grp.p
        w = (C2 * modinv(grp.g, grp.p)) % grp.p
        if not zkp.cp_verify(grp, grp.g, C1, params.h, w, b["sum_proof"], _ctx(params, b["token"], "sum")):
            return False, "zero-knowledge proof failed: ballot does not contain exactly one vote"
        return True, "ok"
    except InvalidSignature:
        return False, "invalid ballot signature"
    except Exception as ex:
        return False, f"malformed ballot ({type(ex).__name__})"


def audit_ballot(params: Params, ballot: dict, votes, rs):
    """Cast-or-audit (Benaloh): the device opens a ballot by revealing votes and randomness.
    Anyone can recompute every ciphertext from them and compare."""
    grp = params.group
    for i, (c1, c2) in enumerate(ballot["cts"]):
        e1, e2, _ = eg.encrypt(grp, params.h, votes[i], rs[i])
        if (e1, e2) != (c1, c2):
            return False
    return True
