"""Small shared helpers (canonical JSON, hashing, time)."""
import datetime
import hashlib
import json


def canon(obj) -> str:
    """Canonical JSON: the exact bytes that get hashed and signed."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def sha256_hex(data) -> str:
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def short(h: str, n: int = 10) -> str:
    return h[:n] + "…" + h[-4:] if len(h) > n + 4 else h
