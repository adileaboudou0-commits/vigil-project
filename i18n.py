"""Traductions des constats du moteur. Le français est la langue source ; langue inconnue ou phrase absente : français.
Ajouter une langue = ajouter un dictionnaire dans LANGS (ar, es, pt... à compléter par des traducteurs natifs)."""
EN = {
    "Pression d'urgence.": "Urgency pressure.",
    "Lien ou demande de cliquer.": "Contains a link or asks you to click.",
    "Lien raccourci : destination cachée.": "Shortened link: the destination is hidden.",
    "Demande d'informations sensibles.": "Asks for sensitive information.",
    "Moyen de paiement difficile à récupérer.": "Payment method that is hard to reverse.",
    "Demande de paiement.": "Payment request.",
    "Faux concours probable.": "Likely a fake prize draw.",
    "Thème colis / frais de livraison.": "Parcel / delivery fee theme, common in scams.",
    "Usurpation de banque ou de service.": "Impersonates a bank or service.",
    "Faux emploi ou faux investissement.": "Fake job or fake investment.",
    "Usurpation possible d'un proche.": "Possible impersonation of a relative.",
    "Demande de garder le secret.": "Asks you to keep it secret.",
    "Beaucoup de points d'exclamation.": "Many exclamation marks.",
    "Aucun signal d'arnaque connu dans le texte.": "No known scam signal in the text.",
    "Connexion chiffrée (HTTPS), ce qui ne prouve pas l'honnêteté du site.": "Encrypted connection (HTTPS), which does not prove the site is honest.",
    "Connexion non chiffrée.": "Unencrypted connection.",
    "Adresse IP au lieu d'un nom de site.": "IP address instead of a site name.",
    "Un « @ » masque la vraie destination.": "An “@” hides the real destination.",
    "Caractères déguisés (punycode).": "Disguised characters (punycode).",
    "Trop de sous-domaines.": "Too many subdomains.",
    "Trop de tirets dans le domaine.": "Too many hyphens in the domain.",
    "Extension souvent utilisée par des sites jetables.": "Extension often used by throwaway sites.",
    "Lien raccourci.": "Shortened link.",
    "Mots typiques du phishing.": "Typical phishing words.",
    "Pas d'indicatif pays.": "No country code.",
    "Certificat SSL valide.": "Valid SSL certificate.",
    "Certificat SSL invalide ou non reconnu.": "Invalid or untrusted SSL certificate.",
    "Signalé comme dangereux par Google Safe Browsing.": "Flagged as dangerous by Google Safe Browsing.",
    "Absent des listes noires Google Safe Browsing.": "Not on Google Safe Browsing blocklists.",
    "Analyse IA indisponible.": "AI analysis unavailable.",
}
LANGS = {"en": EN}


def translate(findings: list, lang: str) -> list:
    table = LANGS.get(lang)
    if not table:
        return findings
    return [{**f, "text": table.get(f["text"], f["text"])} for f in findings]
