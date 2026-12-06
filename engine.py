"""Moteur d'analyse Vigil (Sprint 1) : règles locales, sans service externe.

Chaque analyseur renvoie un Verdict : risque 0-100, score de confiance, constats.
Le score de confiance est plafonné à 92 : aucune analyse ne garantit qu'une chose est sûre.
"""
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

MAX_TRUST = 92


@dataclass
class Verdict:
    risk: int = 0
    findings: list = field(default_factory=list)  # [{"kind": bad|ok|info, "text": str}]

    def add(self, kind: str, text: str, points: int = 0) -> None:
        self.risk += points
        self.findings.append({"kind": kind, "text": text})

    @property
    def trust(self) -> int:
        return min(MAX_TRUST, 100 - min(100, self.risk))

    @property
    def level(self) -> str:
        return "low" if self.trust >= 70 else "medium" if self.trust >= 40 else "high"

    def to_dict(self) -> dict:
        return {"trust": self.trust, "level": self.level, "findings": self.findings}


MESSAGE_RULES = [
    (r"urgent|imm[ée]diat|dernier (avertissement|d[ée]lai)|\b(24|48) ?h|expire", 15, "Pression d'urgence."),
    (r"https?://|www\.|cliqu|appuyez|touchez", 10, "Lien ou demande de cliquer."),
    (r"bit\.ly|tinyurl|t\.co/|cutt\.ly|is\.gd|rb\.gy", 20, "Lien raccourci : destination cachée."),
    (r"mot de passe|password|code (de )?(s[ée]curit[ée]|confirmation|sms|otp)|\bpin\b|cvv|num[ée]ro de carte", 25, "Demande d'informations sensibles."),
    (r"virement|western union|moneygram|mandat|wave|orange money|mtn money|paypal|bitcoin|crypto|usdt|carte cadeau|gift ?card", 20, "Moyen de paiement difficile à récupérer."),
    (r"payez|paiement|r[ée]glez|r[ée]gler|frais [àa] payer", 15, "Demande de paiement."),
    (r"f[ée]licitations|vous avez gagn[ée]|gagnant|tirage au sort|loterie|cadeau gratuit", 25, "Faux concours probable."),
    (r"colis|livraison|douane|frais de (port|livraison|d[ée]douanement)", 15, "Thème colis / frais de livraison."),
    (r"(compte|carte).{0,30}(suspendu|bloqu[ée]|d[ée]sactiv[ée]|verrouill[ée]|pirat[ée])|activit[ée] suspecte", 20, "Usurpation de banque ou de service."),
    (r"offre d'emploi|recrutement|travail [àa] domicile|gagnez \d+|rendement garanti|investissez|\d+ ?% par (jour|semaine)", 20, "Faux emploi ou faux investissement."),
    (r"nouveau num[ée]ro|(maman|papa|mon (fils|neveu)).{0,40}(argent|urgence)", 20, "Usurpation possible d'un proche."),
    (r"ne (le )?dites? [àa] personne|confidentiel|\bsecret\b", 10, "Demande de garder le secret."),
]


def analyze_message(text: str) -> Verdict:
    t = text.replace("\u2019", "'")
    v = Verdict()
    for pattern, points, label in MESSAGE_RULES:
        if re.search(pattern, t, re.I):
            v.add("bad", label, points)
    if t.count("!") >= 3:
        v.add("bad", "Beaucoup de points d'exclamation.", 5)
    if not v.findings:
        v.add("ok", "Aucun signal d'arnaque connu dans le texte.")
    return v


BRANDS = ["paypal", "orange", "wave", "mtn", "moov", "facebook", "instagram", "whatsapp", "tiktok", "google",
          "apple", "amazon", "microsoft", "netflix", "binance", "coinbase", "visa", "mastercard", "dhl",
          "colissimo", "laposte", "ameli", "impots", "ecobank"]
BAD_TLDS = {"xyz", "top", "click", "live", "icu", "shop", "buzz", "work", "rest", "cfd", "sbs"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "rb.gy"}


def analyze_url(raw: str) -> Verdict:
    s = raw.strip()
    if not re.match(r"^[a-z][a-z0-9+.-]*://", s, re.I):
        s = "https://" + s
    try:
        u = urlsplit(s)
        host = (u.hostname or "").lower()
    except ValueError as e:
        raise ValueError("URL invalide") from e
    if "." not in host:
        raise ValueError("URL invalide")
    parts, v = host.split("."), Verdict()
    if u.scheme == "https":
        v.add("ok", "Connexion chiffrée (HTTPS), ce qui ne prouve pas l'honnêteté du site.")
    else:
        v.add("bad", "Connexion non chiffrée.", 25)
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        v.add("bad", "Adresse IP au lieu d'un nom de site.", 35)
    if u.username:
        v.add("bad", "Un « @ » masque la vraie destination.", 30)
    if "xn--" in host:
        v.add("bad", "Caractères déguisés (punycode).", 25)
    if len(parts) > 4:
        v.add("bad", "Trop de sous-domaines.", 15)
    if host.count("-") >= 3:
        v.add("bad", "Trop de tirets dans le domaine.", 15)
    if parts[-1] in BAD_TLDS:
        v.add("bad", "Extension souvent utilisée par des sites jetables.", 15)
    if host in SHORTENERS:
        v.add("bad", "Lien raccourci.", 20)
    registrable = parts[-2]
    for b in BRANDS:
        if b in host and registrable != b:
            v.add("bad", f"Le nom « {b} » apparaît mais ce n'est pas son domaine officiel.", 35)
            break
    if re.search(r"login|signin|verify|verif|secure|update|confirm|account|wallet|connexion", host + u.path):
        v.add("bad", "Mots typiques du phishing.", 10)
    v.add("info", "Âge du domaine, certificat et listes noires : à brancher (Sprint 2).")
    return v


COUNTRIES = {"1": "États-Unis / Canada", "33": "France", "32": "Belgique", "41": "Suisse", "44": "Royaume-Uni",
             "212": "Maroc", "213": "Algérie", "216": "Tunisie", "221": "Sénégal", "223": "Mali",
             "225": "Côte d'Ivoire", "226": "Burkina Faso", "228": "Togo", "229": "Bénin", "234": "Nigeria",
             "237": "Cameroun", "243": "RD Congo"}
PING_AREAS = {"809", "829", "849", "876", "284", "473", "649", "664", "767", "784", "868", "869"}


def analyze_phone(raw: str) -> Verdict:
    s = re.sub(r"[\s.\-()]", "", raw)
    if s.startswith("00"):
        s = "+" + s[2:]
    if not re.fullmatch(r"\+?\d+", s) or not 7 <= len(s.lstrip("+")) <= 15:
        raise ValueError("Numéro invalide")
    intl, d, v = s.startswith("+"), s.lstrip("+"), Verdict()
    if intl:
        code = next((c for c in sorted(COUNTRIES, key=len, reverse=True) if d.startswith(c)), None)
        v.add("info", f"Pays : {COUNTRIES[code]} (+{code})." if code else "Indicatif non reconnu.", 0 if code else 5)
    else:
        v.add("bad", "Pas d'indicatif pays.", 10)
    if intl and d.startswith("1") and d[1:4] in PING_AREAS:
        v.add("bad", "Indicatif souvent utilisé pour les appels « ping » surtaxés.", 30)
    if intl and d.startswith("3389"):
        v.add("bad", "Numéro français 089 : surtaxé.", 20)
    if re.search(r"(\d)\1{5,}", d):
        v.add("bad", "Chiffres répétés.", 15)
    v.add("info", "Opérateur et signalements : à venir (Sprint 3).")
    return v
