"""Attack Lab: every scenario returns an AttackResult. `defended=True` means the system
did the right thing (rejected the action or detected the tampering)."""
import copy
from dataclasses import dataclass, field

from . import ballot as bl
from . import blind_rsa, board, pki
from . import threshold as th
from .election import ElectionError
from .modmath import mod_exp, modinv
from .verifier import verify_board


@dataclass
class AttackResult:
    defended: bool
    summary: str
    evidence: list = field(default_factory=list)


def _failed(res):
    return [f"✗ {c['name']}: {c['detail']}" for c in res["checks"] if not c["ok"]]


def _passed(res):
    return [f"✓ {c['name']}" for c in res["checks"] if c["ok"]]


def _try(e, fn, label, ev):
    """Run an illegal action. Returns True if the system REJECTED it."""
    try:
        fn()
    except ElectionError as ex:
        ev.append(f"{label} → REJECTED: {ex}")
        return True
    ev.append(f"{label} → ACCEPTED (security failure!)")
    return False


def _voted(e):
    return [v for v, w in e.wallets.items() if w["voted"]]


# ------------------------------------------------------------ rejected at the door
def double_vote(e):
    ev, v = [], _voted(e)[0]
    a = _try(e, lambda: e.request_token(v), f"Voter {v} asks for a 2nd token", ev)
    replay = copy.deepcopy(e.ballots()[0]["p"])
    b = _try(e, lambda: e.submit_ballot(replay), "Replaying an already-counted ballot", ev)
    return AttackResult(a and b, "Both a second token and a replayed ballot were refused.", ev)


def revoked_certificate(e):
    ev = []
    vid = f"mallory-revoked-{len(e.roll)}"
    e.add_to_roll(vid)
    e.register_voter(vid)
    e.revoke_voter(vid)
    ev.append(f"CA issued a certificate to {vid}, then revoked it (serial added to the CRL).")
    ok = _try(e, lambda: e.request_token(vid), f"{vid} asks for a voting token", ev)
    return AttackResult(ok, "A revoked certificate cannot obtain a voting token.", ev)


def fake_ca(e):
    ev = []
    rogue = pki.CertificateAuthority("Rogue CA")
    victim = e.roll[0]
    key = pki.new_key()
    cert = rogue.issue(pki.make_csr(key, victim))
    ev.append(f"Attacker built a rogue CA and a perfectly formatted certificate for '{victim}'.")
    eph = pki.new_key()
    token = pki.pub_bytes(eph.public_key())
    blinded, _ = blind_rsa.blind(e.ea_pub, token)
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    from .election import request_message
    sig = key.sign(request_message(e.election_id, blinded), ec.ECDSA(hashes.SHA256()))
    ok = _try(e, lambda: e.issue_blind_signature(cert, sig, blinded), "Impersonation with rogue-CA certificate", ev)
    return AttackResult(ok, "Certificates not signed by the trusted CA are refused.", ev)


def forged_token(e):
    ev = []
    eph = pki.new_key()
    token = pki.pub_bytes(eph.public_key())
    fake = int.from_bytes(__import__("os").urandom(120), "big") % e.rsa.n
    ballot = bl.build_ballot(e.params, bl.one_hot(len(e.candidates), 0), token, fake, eph)
    ev.append("Attacker made a valid-looking ballot but the EA signature on the token is made up.")
    ok = _try(e, lambda: e.submit_ballot(ballot), "Submitting ballot with forged token", ev)
    return AttackResult(ok, "Only tokens blind-signed by the EA are accepted.", ev)


def invalid_vote_values(e):
    ev = []
    vid = f"mallory-zk-{len(e.roll)}"
    e.add_to_roll(vid)
    e.register_voter(vid)
    cred = e.request_token(vid)
    n = len(e.candidates)
    cases = {"vote value 5 for candidate 0 (stuff the tally)": [5] + [0] * (n - 1),
             "vote for two candidates at once": [1, 1] + [0] * (n - 2),
             "negative vote to cancel another (2, -1)": [2, -1] + [0] * (n - 2)}
    allr = True
    for label, votes in cases.items():
        b = bl.build_ballot(e.params, votes, cred["token"], cred["sig"], cred["eph"])
        allr &= _try(e, lambda b=b: e.submit_ballot(b), f"Ballot with {label}", ev)
    ev.append("Note: the attacker holds a LEGITIMATE token; only the zero-knowledge proofs stop the cheating.")
    return AttackResult(allr, "Zero-knowledge proofs reject every ballot that is not exactly one 0/1 vote.", ev)


# ----------------------------------------------------------- detected on the board
def _copy(e):
    return copy.deepcopy(e.board)


def tamper_ballot(e):
    b = _copy(e)
    k = next(x["i"] for x in b if x["t"] == "BALLOT")
    p = b[k]["p"]["cts"][0]
    p[1] = (p[1] * 2) % e.group.p
    r = verify_board(b)
    ev = [f"Attacker silently changed one ciphertext inside ballot entry #{k}."] + _failed(r)
    return AttackResult(not r["ok"] and r["first_bad"] == k, f"Detected: chain breaks at exactly entry #{k}.", ev)


def delete_ballot(e):
    b = _copy(e)
    ballots = [x["i"] for x in b if x["t"] == "BALLOT"]
    k = ballots[min(1, len(ballots) - 1)]
    del b[k]
    r = verify_board(b)
    ev = [f"Attacker deleted ballot entry #{k} from the board."] + _failed(r)
    return AttackResult(not r["ok"], f"Detected: the link after the deleted entry no longer matches (entry #{r['first_bad']}).", ev)


def edit_tally_naive(e):
    b = _copy(e)
    t = next(x for x in b if x["t"] == "TALLY")
    c = t["p"]["counts"]
    c[c.index(max(c))] -= 1
    c[(c.index(min(c)) + 1) % len(c)] += 1
    r = verify_board(b)
    ev = ["Admin edited the published counts (moved one vote to another candidate)."] + _failed(r)
    return AttackResult(not r["ok"], f"Detected: entry #{r['first_bad']} hash/signature mismatch.", ev)


def edit_tally_resign(e):
    b = _copy(e)
    t = next(x for x in b if x["t"] == "TALLY")
    c = t["p"]["counts"]
    c[c.index(max(c))] -= 1
    c[(c.index(min(c)) + 1) % len(c)] += 1
    b = board.rechain(e.ea_key, b)
    r = verify_board(b)
    chain_ok = next(x for x in r["checks"] if x["name"] == "Hash chain integrity")["ok"]
    sig_ok = next(x for x in r["checks"] if x["name"].startswith("Every entry"))["ok"]
    ev = ["Smarter admin: edited the counts, then re-computed every hash AND re-signed with the EA key.",
          f"Hash chain now passes: {chain_ok}; signatures now pass: {sig_ok}  (the attacker owns the key)."] + _failed(r)
    return AttackResult(not r["ok"] and chain_ok and sig_ok,
                        "Detected anyway: the trustees' decryption proofs do not support the fake counts.", ev)


def ballot_stuffing(e):
    b = _copy(e)
    eph = pki.new_key()
    token = pki.pub_bytes(eph.public_key())
    sig = mod_exp(blind_rsa.full_domain_hash(token, e.rsa.n), e.rsa.d, e.rsa.n)  # admin owns the RSA key
    fake = bl.build_ballot(e.params, bl.one_hot(len(e.candidates), 0), token, sig, eph)
    pos = next((x["i"] for x in b if x["t"] == "VOTING_CLOSED"), len(b))
    b.insert(pos, {"i": pos, "t": "BALLOT", "p": fake, "prev": "", "ts": b[pos - 1]["ts"]})
    b = board.rechain(e.ea_key, b)
    r = verify_board(b)
    ev = ["Malicious admin forged a fully valid token (he owns the blind-signing key), built a valid ballot,",
          "inserted it, then re-chained and re-signed the whole board."] + _failed(r)
    return AttackResult(not r["ok"], "Detected: more ballots than publicly logged token issuances.", ev)


def truncation(e):
    b = _copy(e)
    head = b[-1]["hash"]
    b = b[:-1]
    r1 = verify_board(b)
    r2 = verify_board(b, expected_head=head)
    ev = [f"Attacker removed the last entry ({e.board[-1]['t']}).",
          f"Without a pinned head hash, the chain still looks fine: chain check = {r1['checks'][0]['ok']}.",
          f"With the published head hash pinned: ok = {r2['ok']}."] + _failed(r2)
    return AttackResult(r1["checks"][0]["ok"] and not r2["ok"],
                        "Truncation is only visible if observers pin the published head hash, so publish it widely.", ev)


# ------------------------------------------------------------------- privacy
def ballot_secrecy(e):
    grp = e.group
    ballots = e.ballots()
    ct = ballots[0]["p"]["cts"]
    shares = {t["index"]: t["s"] for t in e.trustees}
    ids, thr = sorted(shares), e.threshold

    def val(gm):
        if gm == 1:
            return 0
        return 1 if gm == grp.g else None

    def read(sub):
        total = sum(shares[j] * th.lagrange_at_zero(grp.q, sub, j) for j in sub) % grp.q
        return [val((c2 * modinv(mod_exp(c1, total, grp.p), grp.p)) % grp.p) for c1, c2 in ct]

    ev, secure = [], True
    for n in range(1, thr):
        r = read(ids[:n])
        ev.append(f"{n} of {len(ids)} trustee shares (threshold is {thr}) → ballot #{ballots[0]['i']}: {r}  (None = gibberish)")
        secure &= all(v is None for v in r)
    full = read(ids[:thr])
    who = e.candidates[full.index(1)] if 1 in full else "?"
    ev.append(f"{thr} shares together (the threshold) → {full} = vote for {who}  (a colluding threshold is outside the trust model)")
    return AttackResult(secure, f"Fewer than {thr} trustees (and no admin) learn nothing about an individual ballot.", ev)


def unlinkability(e):
    matches, pairs = 0, 0
    for tok in e.issued.values():
        for b in e.ballots():
            token = bytes.fromhex(b["p"]["token"])
            fdh = blind_rsa.full_domain_hash(token, e.rsa.n)
            pairs += 1
            if tok["blinded"] == fdh or mod_exp(tok["blinded"], e.rsa.d, e.rsa.n) == b["p"]["token_sig"]:
                matches += 1
    ev = [f"EA's issuance log holds {len(e.issued)} (voter, blinded value) records.",
          f"Tried to link each record to each of {len(e.ballots())} ballots ({pairs} pairs) by equality and by re-signing.",
          f"Matches found: {matches}. The blinding factor r is known only to the voter."]
    return AttackResult(matches == 0, "The EA cannot connect who received a token to which ballot used it.", ev)


def _needs_voting(e):
    return None if e.phase == "VOTING" and _voted(e) else "Needs an open election with at least one cast vote."


def _needs_ballots(e):
    return None if len(e.ballots()) >= 2 else "Needs at least 2 cast ballots."


def _needs_tally(e):
    return None if e.phase == "TALLIED" else "Needs a tallied election (close voting, then tally)."


def _needs_voting_open(e):
    return None if e.phase == "VOTING" else "Needs voting to be open."


ATTACKS = [
    {"key": "double", "group": "Stopped at the door", "title": "Double voting and ballot replay",
     "story": "A voter who already voted asks for a second token and re-submits their old ballot.",
     "defence": "One blind token per certificate; each token usable once.", "weeks": "Weeks 12, 15",
     "requires": _needs_voting, "run": double_vote},
    {"key": "revoked", "group": "Stopped at the door", "title": "Revoked certificate",
     "story": "A voter whose certificate was revoked (lost phone, ineligible) tries to get a token.",
     "defence": "EA checks the CRL signed by the CA.", "weeks": "Week 15",
     "requires": _needs_voting_open, "run": revoked_certificate},
    {"key": "fakeca", "group": "Stopped at the door", "title": "Fake certificate from a rogue CA",
     "story": "An attacker builds their own CA and issues themselves a certificate in a voter's name.",
     "defence": "Only certificates chaining to the trusted root CA are accepted.", "weeks": "Weeks 14, 15",
     "requires": _needs_voting_open, "run": fake_ca},
    {"key": "forged", "group": "Stopped at the door", "title": "Forged voting token",
     "story": "Someone with no credential submits a ballot carrying a made-up EA signature.",
     "defence": "RSA blind signature must verify under the EA public key.", "weeks": "Week 12",
     "requires": _needs_voting_open, "run": forged_token},
    {"key": "zk", "group": "Stopped at the door", "title": "Cheating ballot (vote 5, vote twice)",
     "story": "A legitimate voter encrypts an illegal vote to swing the tally. The ciphertext hides it.",
     "defence": "Zero-knowledge proofs: each value is 0/1 and the sum is exactly 1.", "weeks": "Weeks 9, 11",
     "requires": _needs_voting_open, "run": invalid_vote_values},
    {"key": "tamper", "group": "Caught on the board", "title": "Modify a stored ballot",
     "story": "An insider flips bits inside a ballot already on the bulletin board.",
     "defence": "Hash chain + signatures name the exact entry.", "weeks": "Weeks 6, 7, 14",
     "requires": _needs_ballots, "run": tamper_ballot},
    {"key": "delete", "group": "Caught on the board", "title": "Delete a ballot",
     "story": "An insider removes a ballot to change the outcome.",
     "defence": "The next entry's previous-hash link breaks.", "weeks": "Weeks 6, 7",
     "requires": _needs_ballots, "run": delete_ballot},
    {"key": "tally1", "group": "Caught on the board", "title": "Edit the published result",
     "story": "The administrator changes the announced vote counts.",
     "defence": "Hash chain and signature on the TALLY entry.", "weeks": "Weeks 6, 14",
     "requires": _needs_tally, "run": edit_tally_naive},
    {"key": "tally2", "group": "Caught on the board", "title": "Edit the result and re-sign everything",
     "story": "A smarter administrator fixes every hash and re-signs with the EA key.",
     "defence": "Trustee decryption proofs: g^count must equal the verified decryption.", "weeks": "Weeks 9, 11",
     "requires": _needs_tally, "run": edit_tally_resign},
    {"key": "stuff", "group": "Caught on the board", "title": "Administrator ballot stuffing",
     "story": "The administrator forges a valid token and ballot, then rebuilds the board.",
     "defence": "Token issuances are public; ballots must not exceed them.", "weeks": "Weeks 7, 12",
     "requires": _needs_ballots, "run": ballot_stuffing},
    {"key": "trunc", "group": "Caught on the board", "title": "Truncate the end of the board",
     "story": "An attacker deletes the final entries (e.g. the tally) to hide a result.",
     "defence": "Observers pin the published head hash.", "weeks": "Weeks 6, 7",
     "requires": _needs_tally, "run": truncation},
    {"key": "secrecy", "group": "Privacy", "title": "Open an individual ballot",
     "story": "An insider tries to read one voter's choice using fewer than the threshold of trustee shares.",
     "defence": "t-of-n Shamir sharing: the key never exists in one place.", "weeks": "Weeks 9, 11",
     "requires": _needs_ballots, "run": ballot_secrecy},
    {"key": "unlink", "group": "Privacy", "title": "Link a voter to a ballot",
     "story": "The EA compares its token-issuance log with the ballots to find who voted for what.",
     "defence": "RSA blind signature: the EA never sees the token.", "weeks": "Week 12",
     "requires": _needs_ballots, "run": unlinkability},
]
