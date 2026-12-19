"""Universal verifier: anyone holding only the public bulletin board can re-check
the whole election. Nothing here uses a secret key."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from . import elgamal as eg
from . import merkle, pki, zkp
from . import threshold as th
from .ballot import ballot_hash, params_from_genesis, verify_ballot
from .board import GENESIS_PREV, entry_hash
from .modmath import is_probable_prime, modinv


def verify_board(entries, expected_head=None, pinned_ca_fingerprint=None):
    checks = []

    def add(name, ok, detail):
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    res = {"checks": checks, "ok": False, "counts": None, "candidates": None, "n_ballots": 0,
           "n_tokens": 0, "head": None, "ca_fingerprint": None, "first_bad": None, "tallied": False}
    if not entries or entries[0].get("t") != "GENESIS":
        add("Board structure", False, "first entry is not a GENESIS entry")
        return res

    # 1 -- hash chain ------------------------------------------------------
    problems = {}
    prev = GENESIS_PREV
    for i, e in enumerate(entries):
        try:
            why = []
            if e["i"] != i:
                why.append("index out of sequence")
            if e["prev"] != prev:
                why.append("link to previous entry broken (entry deleted, inserted or reordered)")
            if entry_hash(e["i"], e["t"], e["p"], e["prev"], e["ts"]) != e["hash"]:
                why.append("content modified (hash mismatch)")
            if why:
                problems[i] = "; ".join(why)
            prev = e["hash"]
        except Exception:
            problems[i] = "malformed entry"
    res["head"] = entries[-1].get("hash")
    if problems:
        first = min(problems)
        res["first_bad"] = first
        add("Hash chain integrity", False, f"FAILED at entry #{first}: {problems[first]}")
    else:
        add("Hash chain integrity", True, f"all {len(entries)} entries link correctly")
    if expected_head is not None:
        add("Head matches published value", entries[-1].get("hash") == expected_head,
            "head hash equals the pinned value" if entries[-1].get("hash") == expected_head
            else "head differs from the pinned value: entries were truncated or altered")

    # 2 -- PKI + signatures ---------------------------------------------------
    try:
        g = entries[0]["p"]
        ca, ea = pki.cert_from_pem(g["ca_cert_pem"]), pki.cert_from_pem(g["ea_cert_pem"])
        res["ca_fingerprint"] = pki.fingerprint(ca)
        ok, reason = pki.validate_certificate(ea, ca)
        if pinned_ca_fingerprint:
            ok = ok and pki.fingerprint(ca) == pinned_ca_fingerprint
            reason = reason if ok else "CA fingerprint does not match the pinned value"
        add("Election Authority certificate chains to trusted CA", ok, reason if not ok else
            f"issued by '{pki.common_name(ca)}', CA fingerprint {pki.fingerprint(ca)[:16]}…")
        pub = ea.public_key()
        bad_sig = []
        for e in entries:
            try:
                h = entry_hash(e["i"], e["t"], e["p"], e["prev"], e["ts"])
                pub.verify(bytes.fromhex(e["sig"]), h.encode(), ec.ECDSA(hashes.SHA256()))
            except Exception:
                bad_sig.append(e.get("i"))
        add("Every entry carries a valid EA signature", not bad_sig,
            f"{len(entries)} signatures verified" if not bad_sig else f"invalid signature at entry #{bad_sig[0]}")
    except Exception as ex:
        add("Election Authority certificate chains to trusted CA", False, f"unreadable genesis ({type(ex).__name__})")
        return res

    # 3 -- parameters -------------------------------------------------------------
    try:
        params = params_from_genesis(g)
        grp = params.group
        ok_group = (grp.p == 2 * grp.q + 1 and is_probable_prime(grp.q) and is_probable_prime(grp.p)
                    and grp.g not in (0, 1) and eg.in_subgroup(grp, grp.g))
        trs = g["trustees"]
        thr = int(g["threshold"])
        comms = [int(c) for c in g["commitments"]]
        ok_tr = (2 <= thr <= len(trs) and int(g["n_trustees"]) == len(trs) and len(comms) == thr and params.h == comms[0]
                 and all(eg.in_subgroup(grp, c) for c in comms))
        for tr in trs:
            j = int(tr["index"])
            ok_tr &= int(tr["h"]) == th.verification_key(grp, comms, j)
            ok_tr &= zkp.schnorr_verify(grp, int(tr["h"]), tr["pok"], f"{params.election_id}|trustee|{j}")
        add("Group parameters valid (p = 2q+1, g has order q)", ok_group, f"{grp.bits}-bit safe prime group")
        add("Trustee keys proven (Schnorr) and consistent with Feldman commitments", ok_tr,
            f"{len(trs)} trustees, any {thr} can decrypt; each key g^s_j is derived from public commitments")
    except Exception as ex:
        add("Election parameters", False, f"unreadable parameters ({type(ex).__name__})")
        return res
    res["candidates"] = params.candidates
    n_cand = len(params.candidates)

    # 4 -- phase ordering ----------------------------------------------------------
    phase, viol = "pre", None
    for e in entries[1:]:
        t = e.get("t")
        if t == "VOTING_OPEN" and phase == "pre":
            phase = "voting"
        elif t == "VOTING_CLOSED" and phase == "voting":
            phase = "closed"
        elif t in ("TOKEN_ISSUED", "BALLOT") and phase == "voting":
            pass
        elif t == "TALLY" and phase == "closed":
            phase = "tallied"
        else:
            viol = f"unexpected '{t}' entry #{e.get('i')} while election is in phase '{phase}'"
            break
    add("Entries appear in a legal election order", viol is None,
        viol or "open → votes → close → tally")

    # 5 -- tokens -------------------------------------------------------------------
    tokens = [e for e in entries if e.get("t") == "TOKEN_ISSUED"]
    voters = [t["p"].get("voter_id") for t in tokens]
    res["n_tokens"] = len(tokens)
    add("At most one token issued per voter", len(voters) == len(set(voters)),
        f"{len(tokens)} tokens issued to {len(set(voters))} distinct voters")

    # 6 -- ballots ------------------------------------------------------------------
    ballots = [e for e in entries if e.get("t") == "BALLOT"]
    invalid, seen, dup, valid = [], set(), [], []
    for e in ballots:
        ok, why = verify_ballot(params, e["p"])
        if not ok:
            invalid.append((e["i"], why))
            continue
        tok = e["p"]["token"]
        if tok in seen:
            dup.append(e["i"])
            continue
        seen.add(tok)
        valid.append(e["p"])
    res["n_ballots"] = len(ballots)
    add("All ballots valid (EA token, signature, zero-knowledge proofs)", not invalid,
        f"{len(ballots)} ballots verified" if not invalid else f"ballot at entry #{invalid[0][0]} rejected: {invalid[0][1]}")
    add("No token used twice (one voter, one vote)", not dup,
        "every ballot uses a unique token" if not dup else f"duplicate token at entry #{dup[0]}")
    add("Ballots do not exceed tokens issued (no ballot stuffing)", len(ballots) <= len(tokens),
        f"{len(ballots)} ballots ≤ {len(tokens)} tokens" if len(ballots) <= len(tokens)
        else f"{len(ballots)} ballots but only {len(tokens)} tokens were issued")

    cl = [e for e in entries if e.get("t") == "VOTING_CLOSED"]
    if cl:
        try:
            pc = cl[0]["p"]
            ok_m = pc["ballots"] == len(ballots) and pc["merkle_root"] == merkle.root([ballot_hash(e["p"]) for e in ballots])
            add("Closing entry commits to every ballot (Merkle root)", ok_m,
                f"Merkle root over {len(ballots)} ballots matches" if ok_m else "ballots on the board differ from the committed Merkle root")
        except Exception:
            add("Closing entry commits to every ballot (Merkle root)", False, "closing entry unreadable")

    # 7 -- tally --------------------------------------------------------------------
    tl = [e for e in entries if e.get("t") == "TALLY"]
    if not tl:
        add("Tally", True, "election not tallied yet (nothing to verify)")
    else:
        res["tallied"] = True
        try:
            t = tl[0]["p"]
            A = []
            for i in range(n_cand):
                A1 = A2 = 1
                for b in valid:
                    A1, A2 = (A1 * b["cts"][i][0]) % grp.p, (A2 * b["cts"][i][1]) % grp.p
                A.append((A1, A2))
            agg_ok = [list(x) for x in A] == [[int(a), int(b)] for a, b in t["aggregates"]]
            add("Published encrypted totals equal the product of all valid ballots", agg_ok,
                "homomorphic product recomputed independently" if agg_ok else "published totals differ from the recomputed product")
            proofs_ok, counts = True, []
            hk = {int(x["index"]): int(x["h"]) for x in g["trustees"]}
            sets = [sorted(int(x["j"]) for x in row) for row in t["partials"]]
            ok_set = all(sx == sets[0] for sx in sets) and len(set(sets[0])) >= thr and len(sets[0]) == len(set(sets[0]))
            proofs_ok &= ok_set and int(t["n_ballots"]) == len(valid) and sorted(int(x) for x in t["participants"]) == sets[0]
            for i in range(n_cand):
                ds = {}
                for part in t["partials"][i]:
                    j, d = int(part["j"]), int(part["d"])
                    proofs_ok &= j in hk and zkp.cp_verify(grp, grp.g, hk.get(j, 0), A[i][0], d, part["proof"],
                                                           f"{params.election_id}|dec|{i}|{j}")
                    ds[j] = d
                gm = (A[i][1] * modinv(th.combine(grp, ds), grp.p)) % grp.p
                counts.append(eg.dlog_small(grp, gm, len(valid)))
            add("Enough trustees decrypted and every partial decryption is proven correct", proofs_ok,
                f"{len(sets[0])} of {len(hk)} trustees (threshold {thr}); Chaum-Pedersen proofs verified" if proofs_ok
                else "too few trustees, wrong ballot count, or a decryption proof failed")
            res["counts"] = counts
            claimed = t["counts"]
            ok_counts = None not in counts and counts == claimed and sum(claimed) == len(valid)
            add("Published result equals the verified decryption", ok_counts,
                f"counts {counts} match and sum to {len(valid)} ballots" if ok_counts
                else f"published {claimed} but verification gives {counts}")
        except Exception as ex:
            add("Tally verification", False, f"tally unreadable ({type(ex).__name__})")

    res["ok"] = all(c["ok"] for c in checks)
    return res
