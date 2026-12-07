"""API Vigil v1 (FastAPI). Lancer : VIGIL_ENV=dev uvicorn app.main:app --reload
En production : JWT_SECRET obligatoire (au moins 32 caractères aléatoires)."""
import os
import re
import secrets
import sqlite3
import time

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

import ai, db, engine, i18n, intel, mailer, reputation, security

SECRET = os.environ.get("JWT_SECRET")
if not SECRET:
    if os.environ.get("VIGIL_ENV", "dev") != "dev":
        raise RuntimeError("JWT_SECRET est obligatoire hors développement")
    SECRET = secrets.token_hex(32)

app = FastAPI(title="Vigil API", version="1.0.0-rc1")
_origins = [o for o in os.environ.get("CORS_ORIGINS", "").split(",") if o]  # version Web uniquement ; les applis natives n'en ont pas besoin
if _origins:
    app.add_middleware(CORSMiddleware, allow_origins=_origins, allow_methods=["GET", "POST", "DELETE"], allow_headers=["Authorization", "Content-Type"])
INTEL = intel.Intel(sb_key=os.environ.get("SAFE_BROWSING_KEY")) if os.environ.get("VIGIL_INTEL", "1") == "1" else None
con = db.connect(os.environ.get("DATABASE_URL") or os.environ.get("VIGIL_DB", "vigil.db"))
bearer = HTTPBearer(auto_error=False)
login_limiter = security.RateLimiter(limit=5, window=60)
report_limiter = security.RateLimiter(limit=10, window=3600)
ask_limiter = security.RateLimiter(limit=10, window=60)
AI_CALL = ai.anthropic_call if os.environ.get("ANTHROPIC_API_KEY") else None
EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers.update({
        "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains"})
    if request.url.path not in ("/docs", "/redoc", "/openapi.json"):  # la page /docs a besoin de charger ses scripts
        resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    return resp


def _ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def optional_user(cred: HTTPAuthorizationCredentials | None = Depends(bearer)):
    uid = security.read_token(cred.credentials, SECRET) if cred else None
    return db.user_by_id(con, uid) if uid else None


def current_user(user=Depends(optional_user)):
    if not user:
        raise HTTPException(401, "Connexion requise")
    return user


class TextIn(BaseModel):
    text: str = Field(min_length=1, max_length=5000)


class Credentials(BaseModel):
    email: str = Field(max_length=320)
    password: str = Field(min_length=1, max_length=200)
    totp: str | None = Field(default=None, max_length=8)


class RefreshIn(BaseModel):
    refresh_token: str = Field(max_length=200)


class ForgotIn(BaseModel):
    email: str = Field(max_length=320)


class ResetIn(BaseModel):
    token: str = Field(max_length=200)
    new_password: str = Field(min_length=10, max_length=200)


class PasswordIn(BaseModel):
    password: str = Field(max_length=200)


class ReportIn(BaseModel):
    kind: str
    value: str = Field(min_length=3, max_length=500)
    category: str


class ReviewIn(BaseModel):
    status: str


class Code(BaseModel):
    code: str = Field(min_length=6, max_length=8)


def _session(uid: int) -> dict:
    raw = secrets.token_urlsafe(32)
    db.add_refresh(con, uid, db.token_hash(raw), int(time.time()) + 30 * 86400)
    return {"access_token": security.make_token(uid, SECRET), "refresh_token": raw, "token_type": "bearer", "expires_in": 900}


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/v1/auth/register", status_code=201)
def register(body: Credentials, request: Request):
    if not EMAIL.match(body.email):
        raise HTTPException(422, "Email invalide")
    if len(body.password) < 10:
        raise HTTPException(422, "Mot de passe trop court (10 caractères minimum)")
    try:
        uid = db.create_user(con, body.email, security.hash_password(body.password))
    except db.INTEGRITY_ERRORS:
        raise HTTPException(409, "Un compte existe déjà avec cet email")
    db.audit(con, "register", uid, _ip(request))
    return {"id": uid}


@app.post("/v1/auth/login")
def login(body: Credentials, request: Request):
    if not login_limiter.allow(f"{_ip(request)}|{body.email.lower()}"):
        raise HTTPException(429, "Trop de tentatives, réessayez dans une minute")
    user = db.user_by_email(con, body.email)
    # Même message dans tous les cas d'échec : on ne révèle pas si l'email existe.
    ok = bool(user) and security.verify_password(body.password, user["password_hash"])
    if ok and user["totp_enabled"]:
        ok = bool(body.totp) and security.verify_totp(user["totp_secret"], body.totp)
    if not ok:
        db.audit(con, "login_failed", user["id"] if user else None, _ip(request))
        raise HTTPException(401, "Identifiants incorrects")
    db.audit(con, "login", user["id"], _ip(request))
    return _session(user["id"])


@app.post("/v1/auth/2fa/setup")
def setup_2fa(user=Depends(current_user)):
    secret = security.new_totp_secret()
    db.set_totp(con, user["id"], secret, False)
    return {"secret": secret, "uri": f"otpauth://totp/Vigil:{user['email']}?secret={secret}&issuer=Vigil"}


@app.post("/v1/auth/2fa/enable")
def enable_2fa(body: Code, request: Request, user=Depends(current_user)):
    if not user["totp_secret"] or not security.verify_totp(user["totp_secret"], body.code):
        raise HTTPException(422, "Code incorrect")
    db.set_totp(con, user["id"], user["totp_secret"], True)
    db.audit(con, "2fa_enabled", user["id"], _ip(request))
    return {"two_factor": True}


@app.get("/v1/me/dashboard")
def dashboard(user=Depends(current_user)):
    s = db.stats(con, user["id"])
    score = 40 + (40 if user["totp_enabled"] else 0) + min(20, s["analyses"] * 2)
    tips = [] if user["totp_enabled"] else ["Activez la double authentification (+40 points)."]
    if s["analyses"] < 10:
        tips.append("Vérifiez les messages et liens suspects avant d'agir.")
    return {**s, "security_score": score, "recommendations": tips}


@app.post("/v1/auth/refresh")
def refresh(body: RefreshIn):
    uid = db.use_refresh(con, db.token_hash(body.refresh_token))  # rotation : chaque jeton ne sert qu'une fois
    if not uid:
        raise HTTPException(401, "Session expirée")
    return _session(uid)


@app.post("/v1/auth/logout", status_code=204)
def logout(user=Depends(current_user)):
    db.revoke_all_refresh(con, user["id"])


@app.post("/v1/auth/forgot", status_code=202)
def forgot(body: ForgotIn, request: Request):
    if login_limiter.allow(f"forgot|{_ip(request)}"):
        user = db.user_by_email(con, body.email)
        if user:
            raw = secrets.token_urlsafe(32)
            db.add_reset(con, user["id"], db.token_hash(raw), int(time.time()) + 3600)
            mailer.send(user["email"], "Réinitialisation de votre mot de passe Vigil", f"Code valable 1 heure : {raw}")
    return {"status": "Si ce compte existe, un email a été envoyé."}  # même réponse dans tous les cas


@app.post("/v1/auth/reset")
def reset(body: ResetIn, request: Request):
    uid = db.use_reset(con, db.token_hash(body.token))
    if not uid:
        raise HTTPException(400, "Code invalide ou expiré")
    db.set_password(con, uid, security.hash_password(body.new_password))
    db.revoke_all_refresh(con, uid)
    db.audit(con, "password_reset", uid, _ip(request))
    return {"status": "ok"}


def _reputation(kind: str):
    def check(verdict, text):
        try:
            n = db.approved_reports(con, kind, reputation.target_hash(kind, text))
        except ValueError:
            return
        if n:
            verdict.add("bad", f"Signalé par {n} utilisateur(s) et vérifié par notre équipe.", min(60, 30 * n))
    return check


def _analyze(kind: str, fn, text: str, user, posts=(), lang: str = "fr") -> dict:
    try:
        verdict = fn(text)
    except ValueError as e:
        raise HTTPException(422, str(e))
    for post in posts:
        post(verdict, text)
    if user:  # contenu jamais conservé : seulement le type et le niveau
        db.save_analysis(con, user["id"], kind, verdict.level, verdict.trust)
    out = verdict.to_dict()
    out["findings"] = i18n.translate(out["findings"], lang)
    return out


@app.post("/v1/analyze/message")
def message(body: TextIn, lang: str = "fr", user=Depends(optional_user)):
    posts = [lambda v, t: ai.enrich(v, t, AI_CALL)] if AI_CALL else []
    return _analyze("message", engine.analyze_message, body.text, user, posts, lang)


@app.post("/v1/analyze/url")
def url(body: TextIn, lang: str = "fr", user=Depends(optional_user)):
    posts = ([INTEL.check] if INTEL else []) + [_reputation("url")]
    return _analyze("url", engine.analyze_url, body.text, user, posts, lang)


@app.post("/v1/analyze/phone")
def phone(body: TextIn, lang: str = "fr", user=Depends(optional_user)):
    return _analyze("phone", engine.analyze_phone, body.text, user, [_reputation("phone")], lang)


@app.post("/v1/assistant")
def assistant(body: TextIn, user=Depends(current_user)):
    if not AI_CALL:
        raise HTTPException(503, "Assistant non configuré")
    if not ask_limiter.allow(f"ask|{user['id']}"):
        raise HTTPException(429, "Trop de questions, réessayez dans une minute")
    try:
        return {"answer": ai.ask(body.text, AI_CALL)}
    except Exception:
        raise HTTPException(502, "Assistant momentanément indisponible")


@app.post("/v1/reports", status_code=201)
def report(body: ReportIn, user=Depends(current_user)):
    if body.category not in reputation.CATEGORIES:
        raise HTTPException(422, "Catégorie invalide")
    stats = db.reporter_stats(con, user["id"])
    if stats["rejected"] >= 3 and stats["approved"] == 0:
        raise HTTPException(403, "Signalements suspendus : trop de signalements rejetés")
    if not report_limiter.allow(f"rep|{user['id']}"):
        raise HTTPException(429, "Trop de signalements, réessayez plus tard")
    try:
        th = reputation.target_hash(body.kind, body.value)
    except ValueError as e:
        raise HTTPException(422, str(e))
    return {"id": db.add_report(con, user["id"], body.kind, th, body.category), "status": "pending"}


@app.get("/v1/reputation")
def reputation_lookup(kind: str, value: str):
    try:
        n = db.approved_reports(con, kind, reputation.target_hash(kind, value))
    except ValueError as e:
        raise HTTPException(422, str(e))
    return {"verified_reports": n}


@app.post("/v1/admin/reports/{rid}/review")
def review(rid: int, body: ReviewIn, request: Request, user=Depends(current_user)):
    if not user["is_moderator"]:
        raise HTTPException(403, "Réservé aux modérateurs")
    try:
        done = db.review_report(con, rid, body.status)
    except ValueError as e:
        raise HTTPException(422, str(e))
    if not done:
        raise HTTPException(404, "Signalement introuvable ou déjà traité")
    db.audit(con, f"report_{body.status}", user["id"], _ip(request))
    return {"id": rid, "status": body.status}


@app.get("/v1/me/export")
def export(user=Depends(current_user)):
    return db.export_user(con, user["id"])


@app.delete("/v1/me", status_code=204)
def delete_me(body: PasswordIn, user=Depends(current_user)):
    if not security.verify_password(body.password, user["password_hash"]):
        raise HTTPException(401, "Mot de passe incorrect")
    db.delete_user(con, user["id"])
