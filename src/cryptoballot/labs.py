"""Small teaching demos for the Math Lab page (Weeks 6, 9, 10, 11)."""
import hashlib
import secrets

from . import elgamal as eg
from .modmath import egcd, euler_totient, fermat_test, is_probable_prime, mod_exp, modinv


def euclid_steps(a, b):
    rows = []
    x, y = a, b
    while y:
        rows.append({"a": x, "b": y, "q": x // y, "r": x % y})
        x, y = y, x % y
    g, s, t = egcd(a, b)
    return rows, g, s, t


def prime_tests(n):
    return {"Fermat (20 rounds)": fermat_test(n), "Miller-Rabin (40 rounds)": is_probable_prime(n)}


def dh_exchange(grp):
    a, A = eg.keygen(grp)
    b, B = eg.keygen(grp)
    return {"alice_pub": A, "bob_pub": B, "alice_secret": mod_exp(B, a, grp.p), "bob_secret": mod_exp(A, b, grp.p)}


def dh_mitm(grp, authenticated=False):
    a, A = eg.keygen(grp)
    b, B = eg.keygen(grp)
    m, M = eg.keygen(grp)  # Mallory
    if authenticated:
        return {"mallory_fooled": False,
                "note": "Public keys travel inside signed certificates, so Mallory's substituted value fails signature check."}
    ka, kb = mod_exp(M, a, grp.p), mod_exp(M, b, grp.p)
    return {"alice_key": ka, "bob_key": kb, "mallory_reads_alice": mod_exp(A, m, grp.p) == ka,
            "mallory_reads_bob": mod_exp(B, m, grp.p) == kb, "mallory_fooled": True}


def elgamal_homomorphism(grp, v1=1, v2=1):
    x, h = eg.keygen(grp)
    c1, c2 = eg.encrypt(grp, h, v1)[:2], eg.encrypt(grp, h, v2)[:2]
    prod = eg.add_ciphertexts(grp, c1, c2)
    return {"c1": c1, "c2": c2, "product": prod, "decrypted_sum": eg.decrypt_small(grp, x, prod, 10)}


def birthday_collision(bits=24):
    """Find two different inputs whose SHA-256 agrees on the first `bits` bits."""
    seen, n = {}, 0
    while True:
        n += 1
        m = secrets.token_hex(6)
        d = int.from_bytes(hashlib.sha256(m.encode()).digest(), "big") >> (256 - bits)
        if d in seen and seen[d] != m:
            return {"tries": n, "m1": seen[d], "m2": m, "digest_prefix": format(d, f"0{(bits + 3) // 4}x"),
                    "expected": int(1.18 * 2 ** (bits / 2))}
        seen[d] = m


# ---------------------------------------------------------------- Weeks 3-5
import os
import string

EN_FREQ = dict(zip("etaoinshrdlcumwfgypbvkjxqz", [12.7, 9.1, 8.2, 7.5, 7.0, 6.7, 6.3, 6.1, 6.0, 4.3, 4.0, 2.8, 2.8, 2.4, 2.4, 2.2,
                                                    2.0, 2.0, 1.9, 1.5, 1.0, 0.8, 0.15, 0.15, 0.1, 0.07]))


def caesar(text, k):
    out = []
    for ch in text:
        if ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            out.append(chr((ord(ch) - base + k) % 26 + base))
        else:
            out.append(ch)
    return "".join(out)


def caesar_break(ciphertext):
    """Frequency analysis: try all 26 shifts, rank by chi-squared distance to English."""
    rows = []
    for k in range(26):
        pt = caesar(ciphertext, -k)
        letters = [c for c in pt.lower() if c in string.ascii_lowercase]
        n = max(1, len(letters))
        chi = sum((letters.count(c) / n * 100 - f) ** 2 / f for c, f in EN_FREQ.items())
        rows.append({"shift": k, "chi2": round(chi, 1), "plaintext": pt})
    return sorted(rows, key=lambda r: r["chi2"])


def arc4(key: bytes, data: bytes) -> bytes:
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = bytearray()
    for byte in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(byte ^ S[(S[i] + S[j]) % 256])
    return bytes(out)


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def keystream_reuse(m1: str, m2: str):
    """Reusing a one-time pad (or stream key) leaks m1 XOR m2; knowing one message reveals the other."""
    a, b = m1.encode(), m2.encode()
    n = min(len(a), len(b))
    pad = os.urandom(n)
    c1, c2 = _xor(a[:n], pad), _xor(b[:n], pad)
    leak = _xor(c1, c2)
    return {"c1": c1.hex(), "c2": c2.hex(), "c1_xor_c2": leak.hex(), "equals_m1_xor_m2": leak == _xor(a[:n], b[:n]),
            "recovered_m2_from_m1": _xor(leak, a[:n]).decode(errors="replace")}


def aes_demo(text="ATTACK AT DAWN!!"):
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = os.urandom(32)
    block = text.encode()[:16].ljust(16, b" ")
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    ecb = enc.update(block * 3) + enc.finalize()
    blocks = [ecb[i:i + 16].hex() for i in range(0, 48, 16)]
    nonce = os.urandom(12)
    ct = bytearray(AESGCM(key).encrypt(nonce, block, None))
    ct[0] ^= 1
    try:
        AESGCM(key).decrypt(nonce, bytes(ct), None)
        gcm_detected = False
    except InvalidTag:
        gcm_detected = True
    return {"ecb_blocks": blocks, "ecb_repeats_visible": len(set(blocks)) == 1, "gcm_tamper_detected": gcm_detected}
