"""Réputation communautaire : les cibles signalées sont stockées sous forme d'empreinte (vie privée)."""
import hashlib
import re
from urllib.parse import urlsplit

KINDS = {"url", "phone", "email"}
CATEGORIES = {"scam", "phishing", "fake_profile", "fake_shop", "fake_job", "investment", "other"}


def normalize(kind: str, value: str) -> str:
    v = value.strip()
    if kind == "url":
        host = (urlsplit(v if "://" in v else "https://" + v).hostname or "").lower()
        if "." not in host:
            raise ValueError("URL invalide")
        return host
    if kind == "phone":
        s = re.sub(r"[\s.\-()]", "", v)
        s = "+" + s[2:] if s.startswith("00") else s
        if not re.fullmatch(r"\+?\d{7,15}", s):
            raise ValueError("Numéro invalide")
        return s
    if kind == "email":
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]{2,}", v):
            raise ValueError("Email invalide")
        return v.lower()
    raise ValueError("Type non pris en charge")


def target_hash(kind: str, value: str) -> str:
    return hashlib.sha256(f"{kind}|{normalize(kind, value)}".encode()).hexdigest()
