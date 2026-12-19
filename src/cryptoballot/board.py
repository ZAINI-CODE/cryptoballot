"""Week 6/7: hash-chained, signed public bulletin board."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .util import canon, sha256_hex, now_iso

GENESIS_PREV = "0" * 64


def entry_hash(i, typ, payload, prev, ts) -> str:
    return sha256_hex(canon({"i": i, "t": typ, "p": payload, "prev": prev, "ts": ts}))


def make_entry(key, i, typ, payload, prev, ts=None):
    ts = ts or now_iso()
    h = entry_hash(i, typ, payload, prev, ts)
    sig = key.sign(h.encode(), ec.ECDSA(hashes.SHA256())).hex()
    return {"i": i, "t": typ, "p": payload, "prev": prev, "ts": ts, "hash": h, "sig": sig}


def rechain(key, entries):
    """Recompute indices, links, hashes and signatures (used only by the Attack Lab
    to model a malicious administrator who owns the signing key)."""
    out, prev = [], GENESIS_PREV
    for i, e in enumerate(entries):
        ne = make_entry(key, i, e["t"], e["p"], prev, e["ts"])
        out.append(ne)
        prev = ne["hash"]
    return out
