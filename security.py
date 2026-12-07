"""Sécurité : mots de passe (scrypt), jetons JWT HS256, double authentification TOTP, limitation de débit.
Uniquement la bibliothèque standard, pour réduire la surface d'attaque (aucune dépendance à auditer)."""
import base64
import hashlib
import hmac
import json
import os
import struct
import time
from collections import defaultdict, deque

_SCRYPT = dict(n=2**14, r=8, p=1, dklen=32)


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    h = hashlib.scrypt(password.encode(), salt=salt, **_SCRYPT)
    return f"scrypt${salt.hex()}${h.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, salt, digest = stored.split("$")
        calc = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), **_SCRYPT)
    except ValueError:
        return False
    return hmac.compare_digest(calc.hex(), digest)


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _sign(data: str, secret: str) -> str:
    return _b64(hmac.new(secret.encode(), data.encode(), hashlib.sha256).digest())


def make_token(user_id: int, secret: str, ttl: int = 900, now: float | None = None) -> str:
    now = int(now if now is not None else time.time())
    head = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = _b64(json.dumps({"sub": user_id, "iat": now, "exp": now + ttl}, separators=(",", ":")).encode())
    return f"{head}.{body}.{_sign(head + '.' + body, secret)}"


def read_token(token: str, secret: str, now: float | None = None) -> int | None:
    """Renvoie l'id utilisateur, ou None si le jeton est invalide, falsifié ou expiré."""
    try:
        head, body, sig = token.split(".")
        if json.loads(_unb64(head)).get("alg") != "HS256":  # refuse alg=none et autres
            return None
        if not hmac.compare_digest(sig, _sign(head + "." + body, secret)):
            return None
        claims = json.loads(_unb64(body))
        if claims["exp"] < (now if now is not None else time.time()):
            return None
        return int(claims["sub"])
    except (ValueError, KeyError, TypeError):
        return None


def new_totp_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode()


def totp(secret: str, at: float | None = None, digits: int = 6) -> str:
    counter = int((time.time() if at is None else at) // 30)
    mac = hmac.new(base64.b32decode(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    o = mac[-1] & 15
    return str((struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % 10**digits).zfill(digits)


def verify_totp(secret: str, code: str, at: float | None = None) -> bool:
    at = time.time() if at is None else at
    return any(hmac.compare_digest(totp(secret, at + k * 30), code) for k in (-1, 0, 1))


class RateLimiter:
    """Fenêtre glissante en mémoire. En production : Redis, pour partager entre serveurs."""

    def __init__(self, limit: int, window: float):
        self.limit, self.window, self.hits = limit, window, defaultdict(deque)

    def allow(self, key: str, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        q = self.hits[key]
        while q and q[0] <= now - self.window:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(now)
        return True
