"""Week 5: AES-256-GCM authenticated encryption of the saved election state,
key derived from a password with PBKDF2-HMAC-SHA256."""
import base64
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ITER = 200_000
AAD = b"cryptoballot-state-v1"


def _key(password, salt, iters):
    return PBKDF2HMAC(hashes.SHA256(), 32, salt, iters).derive(password.encode())


def encrypt_state(password, obj):
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = AESGCM(_key(password, salt, ITER)).encrypt(nonce, json.dumps(obj).encode(), AAD)
    def b64(b):
        return base64.b64encode(b).decode()
    return {"enc": "aes-256-gcm", "kdf": "pbkdf2-sha256", "iter": ITER, "salt": b64(salt), "nonce": b64(nonce), "ct": b64(ct)}


def decrypt_state(password, env):
    try:
        def d(k):
            return base64.b64decode(env[k])
        pt = AESGCM(_key(password, d("salt"), env["iter"])).decrypt(d("nonce"), d("ct"), AAD)
        return json.loads(pt)
    except (InvalidTag, KeyError, ValueError):
        raise ValueError("wrong password or corrupted file")
