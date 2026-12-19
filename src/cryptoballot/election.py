"""The election system: Registration CA, Election Authority (EA), Trustees, Voters,
and the public bulletin board, wired together as one simulation."""
import json
import os
import random
import secrets
import tempfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from . import ballot as bl
from . import blind_rsa, board, keystore, merkle, pki, zkp
from . import elgamal as eg
from . import threshold as th
from .modmath import mod_exp, modinv
from .util import now_iso, sha256_hex


class ElectionError(Exception):
    """Raised when the system REJECTS an action (this is the desired defence)."""


def request_message(election_id, blinded):
    return f"TOKEN-REQUEST|{election_id}|{blinded}".encode()


class Election:
    PHASES = ["REGISTRATION", "VOTING", "CLOSED", "TALLIED"]

    # ------------------------------------------------------------------ setup
    def __init__(self, name, candidates, voter_ids, group_bits=512, n_trustees=3, rsa_bits=2048, threshold=None):
        if not 3 <= len(candidates) <= 5:
            raise ValueError("an election needs 3 to 5 candidates")
        if len(set(candidates)) != len(candidates):
            raise ValueError("candidate names must be unique")
        if not 2 <= n_trustees <= 5:
            raise ValueError("use 2 to 5 trustees")
        threshold = threshold or (n_trustees // 2 + 1)
        if not 2 <= threshold <= n_trustees:
            raise ValueError("threshold must be between 2 and the number of trustees")
        self.name, self.candidates = name, list(candidates)
        self.election_id = secrets.token_hex(8)
        self.group_bits, self.n_trustees = group_bits, n_trustees
        self.roll = list(dict.fromkeys(voter_ids))
        self.phase = "REGISTRATION"
        self.rejections = []
        self.ca = pki.CertificateAuthority()
        self.ea_key = pki.new_key()
        self.ea_cert = self.ca.issue(pki.make_csr(self.ea_key, "CryptoBallot Election Authority"), days=365)
        self.rsa = blind_rsa.rsa_keygen(rsa_bits)
        grp = eg.get_group(group_bits)
        shares, self.commitments = th.share_secret(grp, threshold, n_trustees)  # dealer discards the secret
        self.threshold = threshold
        self.trustees = []
        for j in range(1, n_trustees + 1):
            pok = zkp.schnorr_prove(grp, shares[j], f"{self.election_id}|trustee|{j}")
            self.trustees.append({"index": j, "s": shares[j], "h": th.verification_key(grp, self.commitments, j), "pok": pok})
        self.h = self.commitments[0]
        self.wallets = {v: self._new_wallet() for v in self.roll}
        self.issued = {}
        self.used_tokens = set()
        self.board = []
        genesis = {"election_id": self.election_id, "name": name, "candidates": self.candidates,
                   "group": {"p": grp.p, "q": grp.q, "g": grp.g},
                   "trustees": [{"index": t["index"], "h": t["h"], "pok": t["pok"]} for t in self.trustees],
                   "threshold": threshold, "commitments": self.commitments,
                   "h": self.h, "ea_rsa": {"n": self.rsa.n, "e": self.rsa.e},
                   "ca_cert_pem": pki.cert_to_pem(self.ca.cert), "ea_cert_pem": pki.cert_to_pem(self.ea_cert),
                   "n_trustees": n_trustees}
        self._append("GENESIS", genesis)

    @staticmethod
    def _new_wallet():
        return {"key": None, "cert": None, "credential": None, "voted": False, "receipt": None, "pending": None}

    # ---------------------------------------------------------------- helpers
    @property
    def params(self):
        return bl.params_from_genesis(self.board[0]["p"])

    @property
    def group(self):
        return self.params.group

    @property
    def ea_pub(self):
        return self.rsa.public()

    def _append(self, typ, payload):
        prev = self.board[-1]["hash"] if self.board else board.GENESIS_PREV
        e = board.make_entry(self.ea_key, len(self.board), typ, payload, prev)
        self.board.append(e)
        return e

    def _reject(self, reason, ctx=""):
        self.rejections.append({"time": now_iso(), "reason": reason, "context": ctx})
        raise ElectionError(reason)

    def stats(self):
        ballots = [e for e in self.board if e["t"] == "BALLOT"]
        return {"on_roll": len(self.roll),
                "certified": sum(1 for w in self.wallets.values() if w["cert"] is not None),
                "revoked": len(self.ca.revoked), "tokens": len(self.issued),
                "ballots": len(ballots), "entries": len(self.board), "phase": self.phase}

    def cert_status(self, voter_id):
        w = self.wallets[voter_id]
        if w["cert"] is None:
            return "not registered"
        return "REVOKED" if w["cert"].serial_number in self.ca.revoked else "valid"

    # ----------------------------------------------------------- registration
    def add_to_roll(self, voter_id):
        if voter_id not in self.wallets:
            self.roll.append(voter_id)
            self.wallets[voter_id] = self._new_wallet()

    def register_voter(self, voter_id):
        """Voter generates a P-256 key + CSR; CA validates roll membership and issues X.509."""
        if voter_id not in self.wallets:
            self._reject("voter is not on the electoral roll", voter_id)
        w = self.wallets[voter_id]
        if w["cert"] is not None:
            self._reject("voter already holds a certificate", voter_id)
        key = pki.new_key()
        csr = pki.make_csr(key, voter_id)
        w["cert"] = self.ca.issue(csr)
        w["key"] = key
        return w["cert"]

    def revoke_voter(self, voter_id):
        w = self.wallets[voter_id]
        if w["cert"] is None:
            raise ElectionError("voter has no certificate")
        self.ca.revoke(w["cert"])

    def open_voting(self):
        if self.phase != "REGISTRATION":
            raise ElectionError("voting can only be opened from the registration phase")
        self.phase = "VOTING"
        self._append("VOTING_OPEN", {"candidates": self.candidates})

    # ------------------------------------------------------- EA: blind signing
    def issue_blind_signature(self, cert, request_sig, blinded):
        if self.phase != "VOTING":
            self._reject("voting is not open")
        ok, why = pki.validate_certificate(cert, self.ca.cert, self.ca.build_crl())
        if not ok:
            self._reject("token refused: " + why, pki.common_name(cert))
        voter_id = pki.common_name(cert)
        if voter_id not in self.wallets:
            self._reject("token refused: voter is not on the electoral roll", voter_id)
        try:
            cert.public_key().verify(request_sig, request_message(self.election_id, blinded),
                                     ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            self._reject("token refused: request signature invalid (no proof of key possession)", voter_id)
        if voter_id in self.issued:
            self._reject("token refused: a token was already issued to this voter (double voting blocked)", voter_id)
        blind_sig = blind_rsa.sign_blinded(self.rsa, blinded)
        self.issued[voter_id] = {"blinded": blinded, "time": now_iso()}
        self._append("TOKEN_ISSUED", {"voter_id": voter_id, "blinded": blinded})
        return blind_sig

    # ------------------------------------------------------------ voter client
    def request_token(self, voter_id):
        w = self.wallets[voter_id]
        if w["cert"] is None:
            raise ElectionError("register first: the voter has no certificate")
        eph = pki.new_key()
        token = pki.pub_bytes(eph.public_key())
        blinded, r = blind_rsa.blind(self.ea_pub, token)
        req_sig = w["key"].sign(request_message(self.election_id, blinded), ec.ECDSA(hashes.SHA256()))
        blind_sig = self.issue_blind_signature(w["cert"], req_sig, blinded)
        sig = blind_rsa.unblind(self.ea_pub, blind_sig, r)
        if not blind_rsa.verify(self.ea_pub, token, sig):
            raise ElectionError("unblinded signature failed verification")
        w["credential"] = {"eph": eph, "token": token, "sig": sig, "blinded": blinded,
                           "blind_sig": blind_sig, "r": r}
        return w["credential"]

    def prepare_ballot(self, voter_id, choice, corrupt_device=False):
        """Step 1 of cast-or-audit: the device encrypts and commits to a ballot (not yet posted).
        corrupt_device=True simulates malware that silently encrypts a different candidate."""
        w = self.wallets[voter_id]
        cred = w["credential"]
        if cred is None:
            raise ElectionError("no voting token: request one first")
        n = len(self.candidates)
        intended = bl.one_hot(n, choice)
        sent = bl.one_hot(n, (choice + 1) % n) if corrupt_device else intended
        b, rs = bl.build_ballot(self.params, sent, cred["token"], cred["sig"], cred["eph"], return_rand=True)
        w["pending"] = {"ballot": b, "intended": intended, "sent": sent, "rs": rs, "hash": bl.ballot_hash(b)}
        return w["pending"]

    def audit_pending(self, voter_id):
        """Spoil the prepared ballot: the device opens it. The ballot is never posted and the token stays valid."""
        w = self.wallets[voter_id]
        pd = w["pending"]
        if pd is None:
            raise ElectionError("no prepared ballot to audit")
        opens = bl.audit_ballot(self.params, pd["ballot"], pd["sent"], pd["rs"])
        matches = pd["sent"] == pd["intended"]
        w["pending"] = None
        return {"ciphertexts_match_opening": opens, "opening_matches_intent": matches, "ok": opens and matches,
                "intended": self.candidates[pd["intended"].index(1)], "revealed": self.candidates[pd["sent"].index(1)],
                "hash": pd["hash"]}

    def cast_pending(self, voter_id):
        w = self.wallets[voter_id]
        pd = w["pending"]
        if pd is None:
            raise ElectionError("no prepared ballot to cast")
        entry = self.submit_ballot(pd["ballot"])
        w["credential"], w["pending"], w["voted"], w["receipt"] = None, None, True, pd["hash"]
        return entry

    def cast_vote(self, voter_id, choice):
        self.prepare_ballot(voter_id, choice)
        return self.cast_pending(voter_id)

    def vote(self, voter_id, choice):
        self.request_token(voter_id)
        return self.cast_vote(voter_id, choice)

    # ------------------------------------------------------ EA: ballot intake
    def submit_ballot(self, b):
        """Anonymous endpoint: it receives a ballot only, never a voter identity."""
        if self.phase != "VOTING":
            self._reject("voting is not open")
        ok, why = bl.verify_ballot(self.params, b)
        if not ok:
            self._reject("ballot rejected: " + why)
        tid = sha256_hex(b["token"])
        if tid in self.used_tokens:
            self._reject("ballot rejected: token already used (double vote / replay)")
        self.used_tokens.add(tid)
        return self._append("BALLOT", b)

    # --------------------------------------------------------- close and tally
    def close_voting(self):
        if self.phase != "VOTING":
            raise ElectionError("voting is not open")
        self.phase = "CLOSED"
        ballots = self.ballots()
        self._append("VOTING_CLOSED", {"ballots": len(ballots),
                                       "merkle_root": merkle.root([bl.ballot_hash(e["p"]) for e in ballots])})

    def inclusion_proof(self, receipt_hash):
        """Merkle inclusion proof for a ballot receipt (available after voting closes)."""
        leaves = [bl.ballot_hash(e["p"]) for e in self.ballots()]
        closed = next((e for e in self.board if e["t"] == "VOTING_CLOSED"), None)
        if closed is None or receipt_hash not in leaves:
            return None
        i = leaves.index(receipt_hash)
        return {"index": i, "leaves": len(leaves), "path": merkle.proof(leaves, i), "root": closed["p"]["merkle_root"]}

    def tally(self, participants=None):
        """Homomorphic tally. At least `threshold` trustees publish partial decryptions with proofs."""
        if self.phase != "CLOSED":
            raise ElectionError("close voting before tallying")
        part = sorted(participants if participants is not None else [t["index"] for t in self.trustees][: self.threshold])
        if len(set(part)) != len(part) or not set(part) <= {t["index"] for t in self.trustees}:
            self._reject("tally refused: select distinct, known trustees")
        if len(set(part)) < self.threshold:
            self._reject(f"tally refused: only {len(set(part))} trustees online, {self.threshold} needed")
        grp = self.group
        by_idx = {t["index"]: t for t in self.trustees}
        ballots = [e["p"] for e in self.board if e["t"] == "BALLOT"]
        aggregates, partials, counts = [], [], []
        for i in range(len(self.candidates)):
            A1 = A2 = 1
            for b in ballots:
                A1, A2 = (A1 * b["cts"][i][0]) % grp.p, (A2 * b["cts"][i][1]) % grp.p
            aggregates.append([A1, A2])
            row, ds = [], {}
            for j in part:
                d = mod_exp(A1, by_idx[j]["s"], grp.p)
                proof = zkp.cp_prove(grp, by_idx[j]["s"], grp.g, A1, f"{self.election_id}|dec|{i}|{j}")
                row.append({"j": j, "d": d, "proof": proof})
                ds[j] = d
            partials.append(row)
            counts.append(eg.dlog_small(grp, (A2 * modinv(th.combine(grp, ds), grp.p)) % grp.p, len(ballots)))
        if None in counts:
            raise ElectionError("tally could not be decrypted (corrupted ciphertexts)")
        self._append("TALLY", {"counts": counts, "aggregates": aggregates, "partials": partials,
                               "participants": part, "n_ballots": len(ballots)})
        self.phase = "TALLIED"
        return counts

    def result(self):
        for e in self.board:
            if e["t"] == "TALLY":
                return dict(zip(self.candidates, e["p"]["counts"]))
        return None

    # ----------------------------------------------------------------- export
    def export_public(self):
        return {"format": "cryptoballot-board-v1", "election": self.name, "board": json.loads(json.dumps(self.board))}

    def ballots(self):
        return [e for e in self.board if e["t"] == "BALLOT"]

    # ------------------------------------------------------------ persistence
    def to_state(self):
        wallets = {}
        for v, w in self.wallets.items():
            cred = w["credential"]
            wallets[v] = {
                "key": pki.key_to_pem(w["key"]) if w["key"] else None,
                "cert": pki.cert_to_pem(w["cert"]) if w["cert"] else None,
                "voted": w["voted"], "receipt": w["receipt"], "pending": w["pending"],
                "credential": None if cred is None else {
                    "eph": pki.key_to_pem(cred["eph"]), "token": cred["token"].hex(), "sig": cred["sig"],
                    "blinded": cred["blinded"], "blind_sig": cred["blind_sig"], "r": cred["r"]}}
        return {"name": self.name, "candidates": self.candidates, "roll": self.roll,
                "election_id": self.election_id, "group_bits": self.group_bits, "n_trustees": self.n_trustees,
                "phase": self.phase, "rejections": self.rejections, "h": self.h,
                "ca": {"key": pki.key_to_pem(self.ca.key), "cert": pki.cert_to_pem(self.ca.cert),
                       "revoked": {str(k): v for k, v in self.ca.revoked.items()}},
                "ea": {"key": pki.key_to_pem(self.ea_key), "cert": pki.cert_to_pem(self.ea_cert),
                       "rsa": {"n": self.rsa.n, "e": self.rsa.e, "d": self.rsa.d}},
                "trustees": self.trustees, "threshold": self.threshold, "commitments": self.commitments, "wallets": wallets, "issued": self.issued, "board": self.board}

    @classmethod
    def from_state(cls, s):
        e = cls.__new__(cls)
        e.name, e.candidates, e.roll = s["name"], s["candidates"], s["roll"]
        e.election_id, e.group_bits, e.n_trustees = s["election_id"], s["group_bits"], s["n_trustees"]
        e.phase, e.rejections, e.h = s["phase"], s["rejections"], s["h"]
        e.ca = pki.CertificateAuthority(key=pki.key_from_pem(s["ca"]["key"]), cert=pki.cert_from_pem(s["ca"]["cert"]),
                                        revoked={int(k): v for k, v in s["ca"]["revoked"].items()})
        e.ea_key, e.ea_cert = pki.key_from_pem(s["ea"]["key"]), pki.cert_from_pem(s["ea"]["cert"])
        e.rsa = blind_rsa.RSAKey(s["ea"]["rsa"]["n"], s["ea"]["rsa"]["e"], s["ea"]["rsa"]["d"])
        e.trustees, e.issued, e.board = s["trustees"], s["issued"], s["board"]
        e.threshold, e.commitments = s["threshold"], s["commitments"]
        e.wallets = {}
        for v, w in s["wallets"].items():
            c = w["credential"]
            e.wallets[v] = {
                "key": pki.key_from_pem(w["key"]) if w["key"] else None,
                "cert": pki.cert_from_pem(w["cert"]) if w["cert"] else None,
                "voted": w["voted"], "receipt": w["receipt"], "pending": w.get("pending"),
                "credential": None if c is None else {
                    "eph": pki.key_from_pem(c["eph"]), "token": bytes.fromhex(c["token"]), "sig": c["sig"],
                    "blinded": c["blinded"], "blind_sig": c["blind_sig"], "r": c["r"]}}
        e.used_tokens = {sha256_hex(x["p"]["token"]) for x in e.board if x["t"] == "BALLOT"}
        return e

    def save(self, path, password=None):
        state = self.to_state()
        payload = keystore.encrypt_state(password, state) if password else state
        with tempfile.NamedTemporaryFile(dir=os.path.dirname(os.path.abspath(path)), delete=False,
                                         mode="w", encoding="utf8") as f:
            temp = f.name
        try:
            with open(temp, "w", encoding="utf8") as out:
                json.dump(payload, out)
            os.replace(temp, path)
        finally:
            if os.path.exists(temp):
                os.unlink(temp)

    @staticmethod
    def is_encrypted(path):
        with open(path) as f:
            d = json.load(f)
        return isinstance(d, dict) and d.get("enc") == "aes-256-gcm"

    @classmethod
    def load(cls, path, password=None):
        with open(path) as f:
            d = json.load(f)
        if isinstance(d, dict) and d.get("enc") == "aes-256-gcm":
            if not password:
                raise ElectionError("this saved election is encrypted: a password is required")
            try:
                d = keystore.decrypt_state(password, d)
            except ValueError as ex:
                raise ElectionError(str(ex))
        return cls.from_state(d)


# ------------------------------------------------------------------ demo data
DEFAULT_CANDIDATES = ["Aisha Khan", "Bilal Ahmed", "Hira Malik", "Usman Raza", "Zara Sheikh"]


def build_demo_election(n_voters=20, n_cast=14, n_candidates=3, group_bits=512, n_trustees=3, seed=None, threshold=None):
    """Registers every voter, opens voting and casts `n_cast` votes (tokens first, then
    shuffled casting, to avoid a trivial timing link between token issue and ballot)."""
    rnd = random.Random(seed)
    voters = [f"V{str(i + 1).zfill(3)}" for i in range(n_voters)]
    el = Election("Student Council Election 2026", DEFAULT_CANDIDATES[:n_candidates], voters,
                  group_bits=group_bits, n_trustees=n_trustees, threshold=threshold)
    for v in voters:
        el.register_voter(v)
    el.open_voting()
    voting = voters[:n_cast]
    for v in voting:
        el.request_token(v)
    rnd.shuffle(voting)
    weights = [rnd.randint(1, 5) for _ in range(n_candidates)]
    for v in voting:
        el.cast_vote(v, rnd.choices(range(n_candidates), weights)[0])
    return el
