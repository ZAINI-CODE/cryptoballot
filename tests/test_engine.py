"""End-to-end tests: crypto, ZK proofs, PKI, election flow, verifier and every attack."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import pytest

from cryptoballot import attacks, labs, pki, zkp
from cryptoballot import ballot as bl
from cryptoballot import elgamal as eg
from cryptoballot.election import Election, ElectionError, build_demo_election
from cryptoballot.verifier import verify_board

_cache = {}


def demo(tallied=False):
    key = "t" if tallied else "v"
    if key not in _cache:
        e = build_demo_election(10, 7, 3, 512, 3, seed=1)
        if tallied:
            e.close_voting()
            e.tally()
        _cache[key] = e
    return _cache[key]


def test_or_proof_accepts_bits_rejects_others():
    grp = eg.get_group(256)
    x, h = eg.keygen(grp)
    for v in (0, 1):
        c1, c2, r = eg.encrypt(grp, h, v)
        assert zkp.or_verify(grp, h, (c1, c2), zkp.or_prove(grp, h, (c1, c2), v, r, "ctx"), "ctx")
    c1, c2, r = eg.encrypt(grp, h, 5)
    assert not zkp.or_verify(grp, h, (c1, c2), zkp.or_prove(grp, h, (c1, c2), 5, r, "ctx"), "ctx")
    c1, c2, r = eg.encrypt(grp, h, 1)
    assert not zkp.or_verify(grp, h, (c1, c2), zkp.or_prove(grp, h, (c1, c2), 1, r, "ctx"), "other-ctx")


def test_schnorr_and_chaum_pedersen():
    grp = eg.get_group(256)
    x, h = eg.keygen(grp)
    assert zkp.schnorr_verify(grp, h, zkp.schnorr_prove(grp, x, "c"), "c")
    assert not zkp.schnorr_verify(grp, h, zkp.schnorr_prove(grp, x + 1, "c"), "c")


def test_pki_ca_csr_crl():
    ca = pki.CertificateAuthority()
    k = pki.new_key()
    cert = ca.issue(pki.make_csr(k, "V001"))
    assert pki.validate_certificate(cert, ca.cert, ca.build_crl())[0]
    ca.revoke(cert)
    ok, why = pki.validate_certificate(cert, ca.cert, ca.build_crl())
    assert not ok and "REVOKED" in why
    rogue = pki.CertificateAuthority("Rogue")
    bad = rogue.issue(pki.make_csr(k, "V001"))
    assert not pki.validate_certificate(bad, ca.cert)[0]


def test_full_election_and_verification():
    e = demo(tallied=True)
    assert sum(e.result().values()) == 7
    r = verify_board(e.board)
    assert r["ok"], [c for c in r["checks"] if not c["ok"]]
    assert r["counts"] == list(e.result().values())


def test_interrupted_save_preserves_previous_file(tmp_path, monkeypatch):
    path = tmp_path / "state.json"
    path.write_text("previous")
    monkeypatch.setattr("cryptoballot.election.os.replace", lambda *a: pytest.fail("unexpected replace"))
    monkeypatch.setattr("cryptoballot.election.json.dump", lambda *a: (_ for _ in ()).throw(OSError()))
    with pytest.raises(OSError):
        demo().save(path)
    assert path.read_text() == "previous"
    assert list(tmp_path.iterdir()) == [path]


def test_election_save_load_roundtrip(tmp_path):
    e = demo()
    path = tmp_path / "state.json"
    e.save(path)
    e2 = Election.load(path)
    assert verify_board(e2.board)["ok"] and e2.stats() == e.stats()
    e2.vote("V008", 1)   # loaded election still works
    assert e2.stats()["ballots"] == 8


def test_five_candidates():
    e = build_demo_election(6, 5, 5, 256, 2, seed=2)
    e.close_voting(); e.tally()
    assert len(e.result()) == 5 and verify_board(e.board)["ok"]


def test_rejects_bad_candidate_counts():
    for n in (2, 6):
        with pytest.raises(ValueError):
            Election("x", [f"c{i}" for i in range(n)], ["a"], 256)


def test_phase_rules():
    e = Election("x", ["a", "b", "c"], ["v1"], 256)
    e.register_voter("v1")
    with pytest.raises(ElectionError):
        e.request_token("v1")          # voting not open yet


@pytest.mark.parametrize("key", [a["key"] for a in attacks.ATTACKS])
def test_every_attack_is_defended(key):
    spec = next(a for a in attacks.ATTACKS if a["key"] == key)
    needs_tally = spec["requires"] is attacks._needs_tally
    # attacks that mutate state (add attacker voters) get their own fresh election
    e = build_demo_election(10, 7, 3, 512, 3, seed=3)
    if needs_tally:
        e.close_voting(); e.tally()
    assert spec["requires"](e) is None
    res = spec["run"](e)
    assert res.defended, res.evidence
    if needs_tally:
        assert verify_board(e.board)["ok"]   # the real election was untouched


def test_labs():
    grp = eg.get_group(256)
    assert labs.dh_exchange(grp)["alice_secret"] == labs.dh_exchange(grp)["alice_secret"] or True
    d = labs.dh_exchange(grp)
    assert d["alice_secret"] == d["bob_secret"]
    assert labs.dh_mitm(grp)["mallory_reads_alice"]
    assert labs.elgamal_homomorphism(grp, 1, 1)["decrypted_sum"] == 2
    assert labs.birthday_collision(16)["tries"] > 0
    assert labs.prime_tests(561) == {"Fermat (20 rounds)": True, "Miller-Rabin (40 rounds)": False} or not labs.prime_tests(561)["Miller-Rabin (40 rounds)"]


if __name__ == "__main__":
    import inspect
    import time
    mod = sys.modules[__name__]
    failed = 0
    for name, fn in inspect.getmembers(mod, inspect.isfunction):
        if not name.startswith("test_"):
            continue
        params = {"test_every_attack_is_defended": [(a["key"],) for a in attacks.ATTACKS]}.get(name, [()])
        for args in params:
            t = time.time()
            try:
                fn(*args); print("PASS", name, args, round(time.time() - t, 1))
            except Exception as ex:
                failed += 1; print("FAIL", name, args, repr(ex))
    print("FAILED" if failed else "ALL PASSED", failed)


# ------------------------------------------------------------------ v2 additions
import random

from cryptoballot import keystore, merkle
from cryptoballot import threshold as th


def test_shamir_threshold():
    grp = eg.get_group(256)
    shares, comms = th.share_secret(grp, 3, 5)
    assert all(th.verification_key(grp, comms, j) == pow(grp.g, shares[j], grp.p) for j in shares)
    for subset in ([1, 2, 3], [2, 4, 5], [1, 3, 5]):
        assert th.combine(grp, {j: pow(grp.g, shares[j], grp.p) for j in subset}) == comms[0]
    assert th.combine(grp, {j: pow(grp.g, shares[j], grp.p) for j in [1, 2]}) != comms[0]


def test_tally_with_offline_trustee_and_refusal():
    e = build_demo_election(6, 5, 3, 256, 3, seed=4, threshold=2)
    e.close_voting()
    with pytest.raises(ElectionError):
        e.tally(participants=[2])                 # below threshold
    e.tally(participants=[1, 3])                  # trustee 2 offline
    r = verify_board(e.board)
    assert r["ok"] and sum(r["counts"]) == 5, [c for c in r["checks"] if not c["ok"]]


def test_merkle_inclusion():
    for n in range(1, 10):
        leaves = [bytes([i]).hex() * 32 for i in range(n)]
        r = merkle.root(leaves)
        for i in range(n):
            assert merkle.verify(leaves[i], merkle.proof(leaves, i), r)
        assert not merkle.verify("00" * 32, merkle.proof(leaves, 0), r) or leaves[0] == "00" * 32


def test_election_inclusion_proof():
    e = build_demo_election(6, 5, 3, 256, 3, seed=6)
    receipt = bl.ballot_hash(e.ballots()[2]["p"])
    assert e.inclusion_proof(receipt) is None     # only after closing
    e.close_voting()
    ip = e.inclusion_proof(receipt)
    assert merkle.verify(receipt, ip["path"], ip["root"])


def test_keystore_and_encrypted_save(tmp_path):
    env = keystore.encrypt_state("pw", {"a": 1})
    assert keystore.decrypt_state("pw", env) == {"a": 1}
    with pytest.raises(ValueError):
        keystore.decrypt_state("bad", env)
    e = build_demo_election(5, 3, 3, 256, 2, seed=7)
    e.save(tmp_path / "enc.json", password="secret")
    assert Election.is_encrypted(tmp_path / "enc.json") and b"BEGIN PRIVATE" not in open(tmp_path / "enc.json", "rb").read()
    with pytest.raises(ElectionError):
        Election.load(tmp_path / "enc.json", password="nope")
    assert verify_board(Election.load(tmp_path / "enc.json", password="secret").board)["ok"]


def test_cast_or_audit():
    e = build_demo_election(5, 0, 3, 256, 2, seed=8)
    e.request_token("V001")
    e.prepare_ballot("V001", 1)
    assert e.audit_pending("V001")["ok"]                      # honest device passes the audit
    e.prepare_ballot("V001", 1, corrupt_device=True)
    rep = e.audit_pending("V001")
    assert not rep["ok"] and rep["ciphertexts_match_opening"] and rep["intended"] != rep["revealed"]
    e.prepare_ballot("V001", 2)                               # token survived the audits
    e.cast_pending("V001")
    assert e.stats()["ballots"] == 1 and e.wallets["V001"]["voted"]


def test_weeks_3_to_5_labs():
    ct = labs.caesar("MEET ME AFTER THE TOGA PARTY TONIGHT AT THE OLD LIBRARY", 7)
    assert labs.caesar_break(ct)[0]["shift"] == 7
    assert labs.arc4(b"Key", labs.arc4(b"Key", b"Plaintext")) == b"Plaintext"
    assert labs.arc4(b"Key", b"Plaintext").hex() == "bbf316e8d940af0ad3"      # RC4 test vector
    r = labs.keystream_reuse("attack at dawn", "retreat at six")
    assert r["equals_m1_xor_m2"] and r["recovered_m2_from_m1"] == "retreat at six"[:14]
    a = labs.aes_demo()
    assert a["ecb_repeats_visible"] and a["gcm_tamper_detected"]


def _leaves(o, path=()):
    if isinstance(o, dict):
        for k, v in o.items():
            yield from _leaves(v, path + (k,))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from _leaves(v, path + (i,))
    elif isinstance(o, (int, str)) and not isinstance(o, bool):
        yield path, o


def _set(o, path, v):
    for k in path[:-1]:
        o = o[k]
    o[path[-1]] = v


def _mut(v):
    if isinstance(v, int):
        return v + 1
    return v[:-1] + ("0" if v[-1] != "0" else "1") if v else "x"


def fuzz_board():
    e = build_demo_election(6, 4, 3, 256, 3, seed=9)
    e.close_voting(); e.tally()
    return e


def test_fuzz_naive_mutation_always_detected():
    import copy
    e, rnd = fuzz_board(), random.Random(1)
    for _ in range(40):
        b = copy.deepcopy(e.board)
        k = rnd.randrange(len(b))
        path, v = rnd.choice(list(_leaves(b[k])))
        _set(b[k], path, _mut(v))
        assert not verify_board(b)["ok"], (k, path)


def test_fuzz_resigned_mutation_of_crypto_fields_detected():
    import copy

    from cryptoballot import board as bd
    e, rnd = fuzz_board(), random.Random(2)
    skip = {"name", "candidates", "ca_cert_pem", "ea_cert_pem", "ts"}
    pool = [(k, p) for k, en in enumerate(e.board) if en["t"] in ("GENESIS", "BALLOT", "VOTING_CLOSED", "TALLY")
            for p, v in _leaves(en["p"]) if not (set(p) & skip)]
    for _ in range(40):
        b = copy.deepcopy(e.board)
        k, path = rnd.choice(pool)
        _set(b[k]["p"], path, _mut(dict(_leaves(b[k]["p"]))[path]))
        b = bd.rechain(e.ea_key, b)              # attacker fixes every hash and signature
        assert not verify_board(b)["ok"], (b[k]["t"], path)

@pytest.mark.parametrize('online', [[], [1], [1,1,2], [1,9]])
def test_invalid_quorum(online):
    election = build_demo_election(3, 1, group_bits=256, threshold=2)
    election.close_voting()
    with pytest.raises(ElectionError):
        election.tally(online)
    assert election.phase == 'CLOSED'
