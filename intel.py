"""Sources de renseignement (Sprint 3) : certificat SSL, âge du domaine (RDAP), Google Safe Browsing.

Règles de conception :
- Protection SSRF : le serveur ne se connecte jamais à une adresse privée, locale ou interne.
- Une source indisponible n'est JAMAIS interprétée comme « sûr » : on le signale, sans retirer de points.
- Résultats mis en cache une heure ; délais courts ; aucune donnée utilisateur envoyée hors du domaine vérifié
  (sauf l'URL elle-même à Google Safe Browsing, uniquement si une clé est configurée).
"""
import ipaddress
import json
import re
import socket
import ssl
import time
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlsplit

TWO_LEVEL = {"co.uk", "com.au", "co.za", "com.ng", "co.ke", "com.br", "co.in", "com.cn"}
DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")


def public_ip(host: str, resolver=socket.getaddrinfo) -> str | None:
    """Renvoie une IP publique pour ce nom, ou None si une adresse est privée/locale/introuvable."""
    try:
        ips = {i[4][0] for i in resolver(host, 443, proto=socket.IPPROTO_TCP)}
    except OSError:
        return None
    if not ips or not all(ipaddress.ip_address(ip).is_global for ip in ips):
        return None
    return sorted(ips)[0]


def registrable(host: str) -> str:
    p = host.split(".")
    return ".".join(p[-3:]) if len(p) >= 3 and ".".join(p[-2:]) in TWO_LEVEL else ".".join(p[-2:])


def ssl_info(ip: str, host: str, timeout: float = 4.0) -> dict | None:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ip, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                cert = s.getpeercert()
    except ssl.SSLCertVerificationError:
        return {"valid": False}
    except OSError:
        return None
    return {"valid": True, "days_left": int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)}


def rdap_fetch(domain: str, timeout: float = 4.0) -> dict:
    req = urllib.request.Request(f"https://rdap.org/domain/{domain}", headers={"Accept": "application/rdap+json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def domain_age_days(data: dict, now: datetime | None = None) -> int | None:
    now = now or datetime.now(timezone.utc)
    for ev in data.get("events", []):
        if ev.get("eventAction") == "registration":
            d = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
            return (now - d).days
    return None


def safe_browsing_post(url: str, key: str, timeout: float = 4.0) -> bool:
    body = {"client": {"clientId": "vigil", "clientVersion": "0.3"},
            "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                           "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                           "threatEntries": [{"url": url}]}}
    req = urllib.request.Request(f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}",
                                 data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return bool(json.load(r).get("matches"))


class Intel:
    def __init__(self, sb_key: str | None = None, resolver=socket.getaddrinfo, ssl_fn=ssl_info,
                 rdap=rdap_fetch, sb=safe_browsing_post, ttl: int = 3600):
        self.sb_key, self.resolver, self.ssl_fn, self.rdap, self.sb, self.ttl = sb_key, resolver, ssl_fn, rdap, sb, ttl
        self.cache: dict = {}

    def _cached(self, key, fn):
        hit = self.cache.get(key)
        if hit and hit[0] > time.time():
            return hit[1]
        val = fn()
        self.cache[key] = (time.time() + self.ttl, val)
        return val

    def check(self, verdict, raw_url: str) -> None:
        """Complète un Verdict d'URL avec les sources externes. Ne lève jamais d'exception."""
        s = raw_url.strip()
        s = s if re.match(r"^[a-z][a-z0-9+.-]*://", s, re.I) else "https://" + s
        host = (urlsplit(s).hostname or "").lower()
        ip = public_ip(host, self.resolver)
        if not ip:
            verdict.add("info", "Adresse interne ou introuvable : vérifications externes non effectuées.")
            return
        try:
            info = self._cached(("ssl", host), lambda: self.ssl_fn(ip, host))
            if info is None:
                verdict.add("info", "Certificat SSL : vérification indisponible.")
            elif not info["valid"]:
                verdict.add("bad", "Certificat SSL invalide ou non reconnu.", 30)
            elif info["days_left"] < 7:
                verdict.add("bad", "Certificat SSL sur le point d'expirer.", 10)
            else:
                verdict.add("ok", "Certificat SSL valide.")
        except Exception:
            verdict.add("info", "Certificat SSL : vérification indisponible.")
        dom = registrable(host)
        try:
            if not DOMAIN_RE.match(dom):
                raise ValueError
            age = domain_age_days(self._cached(("rdap", dom), lambda: self.rdap(dom)))
            if age is None:
                verdict.add("info", "Âge du domaine : date introuvable.")
            elif age < 30:
                verdict.add("bad", f"Domaine très récent ({age} jours) : typique des faux sites.", 25)
            elif age < 180:
                verdict.add("bad", f"Domaine récent ({age} jours).", 10)
            elif age > 730:
                verdict.add("ok", f"Domaine ancien ({age // 365} ans).")
        except Exception:
            verdict.add("info", "Âge du domaine : vérification indisponible.")
        if self.sb_key:
            try:
                if self._cached(("sb", s), lambda: self.sb(s, self.sb_key)):
                    verdict.add("bad", "Signalé comme dangereux par Google Safe Browsing.", 60)
                else:
                    verdict.add("ok", "Absent des listes noires Google Safe Browsing.")
            except Exception:
                verdict.add("info", "Listes noires : vérification indisponible.")
        else:
            verdict.add("info", "Listes noires : clé Safe Browsing non configurée.")
