"""Week 6/7: Merkle tree over ballot hashes, with inclusion proofs (RFC 6962 style prefixes)."""
import hashlib


def _h(b):
    return hashlib.sha256(b).digest()


def _leaf(x):
    return _h(b"\x00" + bytes.fromhex(x))


def _node(a, b):
    return _h(b"\x01" + a + b)


def _levels(leaves):
    lvl = [_leaf(x) for x in leaves]
    out = [lvl]
    while len(lvl) > 1:
        lvl = [_node(lvl[i], lvl[i + 1]) if i + 1 < len(lvl) else lvl[i] for i in range(0, len(lvl), 2)]
        out.append(lvl)
    return out


def root(leaves):
    return _h(b"").hex() if not leaves else _levels(leaves)[-1][0].hex()


def proof(leaves, idx):
    path, i = [], idx
    for lvl in _levels(leaves)[:-1]:
        sib = i ^ 1
        if sib < len(lvl):
            path.append({"side": "R" if sib > i else "L", "h": lvl[sib].hex()})
        i //= 2
    return path


def verify(leaf, path, root_hex):
    cur = _leaf(leaf)
    for st in path:
        sib = bytes.fromhex(st["h"])
        cur = _node(cur, sib) if st["side"] == "R" else _node(sib, cur)
    return cur.hex() == root_hex
