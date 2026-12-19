import os
import secrets
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import pytest

from cryptoballot import blind_rsa as br
from cryptoballot import elgamal as eg
from cryptoballot import modmath as mm


def test_gcd_inverse_exp():
    assert mm.gcd(48, 18) == 6
    assert mm.modinv(3, 11) == 4
    with pytest.raises(ValueError):
        mm.modinv(6, 9)
    for _ in range(50):
        b, e, m = secrets.randbits(64), secrets.randbits(64), secrets.randbits(64) | 1
        assert mm.mod_exp(b, e, m) == pow(b, e, m)


def test_primes_and_carmichael():
    assert mm.is_probable_prime(2**127 - 1)
    assert not mm.is_probable_prime(561)          # Carmichael
    assert mm.euler_totient(36) == 12
    assert mm.gen_prime(128).bit_length() == 128


@pytest.fixture(scope="module")
def grp():
    return eg.make_group(128)


def test_elgamal_homomorphic_tally(grp):
    x, h = eg.keygen(grp)
    votes = [1, 0, 1, 1, 0, 1, 1]
    total = None
    for v in votes:
        c1, c2, _ = eg.encrypt(grp, h, v)
        total = (c1, c2) if total is None else eg.add_ciphertexts(grp, total, (c1, c2))
    assert eg.decrypt_small(grp, x, total, len(votes)) == sum(votes)


def test_elgamal_tamper_detected(grp):
    x, h = eg.keygen(grp)
    c1, c2, _ = eg.encrypt(grp, h, 1)
    with pytest.raises(ValueError):
        eg.decrypt_small(grp, x, (c1, (c2 * 7) % grp.p), 20)


@pytest.fixture(scope="module")
def key():
    return br.rsa_keygen(512)


def test_blind_signature(key):
    token = secrets.token_bytes(16)
    blinded, r = br.blind(key.public(), token)
    assert blinded != br.full_domain_hash(token, key.n)   # authority cannot see token
    sig = br.unblind(key.public(), br.sign_blinded(key, blinded), r)
    assert br.verify(key.public(), token, sig)
    assert not br.verify(key.public(), b"other token", sig)
