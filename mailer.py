"""Envoi d'emails. Développement : affichage console. Production : variables SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, SMTP_FROM."""
import os
import smtplib
from email.message import EmailMessage


def send(to: str, subject: str, body: str, out=print) -> None:
    host = os.environ.get("SMTP_HOST")
    if not host:
        out(f"[email de développement] à={to} sujet={subject}\n{body}")
        return
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = os.environ.get("SMTP_FROM", "no-reply@vigil.app"), to, subject
    msg.set_content(body)
    with smtplib.SMTP(host, int(os.environ.get("SMTP_PORT", "587")), timeout=10) as s:
        s.starttls()
        s.login(os.environ["SMTP_USER"], os.environ["SMTP_PASS"])
        s.send_message(msg)
