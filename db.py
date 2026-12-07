"""Accès aux données (SQLite en développement ; schéma portable vers PostgreSQL au Sprint 3).
Vie privée : on ne stocke JAMAIS le contenu analysé, seulement le type et le niveau de risque."""
import hashlib
import re
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  totp_secret TEXT,
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  is_moderator INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS analyses(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL, level TEXT NOT NULL, trust INTEGER NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER, event TEXT NOT NULL, ip TEXT, created_at INTEGER NOT NULL);
"""


class _Res:
    """Résultat uniforme (rowcount, lastrowid, fetchone, fetchall) pour PostgreSQL."""

    def __init__(self, cur, lastrowid=None):
        self.cur, self.rowcount, self.lastrowid = cur, cur.rowcount, lastrowid

    def fetchone(self):
        return self.cur.fetchone()

    def fetchall(self):
        return self.cur.fetchall()


class PgConn:
    """Adaptateur PostgreSQL (psycopg 3) offrant la même interface que sqlite3 pour ce module."""
    ID_TABLES = ("users", "analyses", "audit_log", "reports")

    def __init__(self, url: str):
        import psycopg
        from psycopg.rows import dict_row
        self.c = psycopg.connect(url, autocommit=True, row_factory=dict_row)

    @staticmethod
    def translate(sql: str) -> str:
        sql = sql.replace("?", "%s")
        m = re.match(r"\s*INSERT INTO (\w+)", sql)
        return sql + " RETURNING id" if m and m.group(1) in PgConn.ID_TABLES else sql

    def execute(self, sql: str, params=()):
        cur = self.c.execute(self.translate(sql), params)
        if "RETURNING id" in self.translate(sql):
            return _Res(cur, cur.fetchone()["id"])
        return _Res(cur)

    def executescript(self, script: str) -> None:
        self.c.execute(script)

    def commit(self) -> None:  # autocommit actif
        pass


def connect(target: str):
    """target : chemin SQLite (développement) ou URL postgres:// (production, variable DATABASE_URL)."""
    if target.startswith(("postgres://", "postgresql://")):
        con = PgConn(target)
        con.executescript(PG_SCHEMA)
        return con
    con = sqlite3.connect(target, check_same_thread=False)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.executescript(SCHEMA)
    return con


INTEGRITY_ERRORS: tuple = (sqlite3.IntegrityError,)
try:  # PostgreSQL : doublon d'email
    import psycopg
    INTEGRITY_ERRORS += (psycopg.errors.IntegrityError,)
except ImportError:
    pass


def create_user(con, email: str, password_hash: str) -> int:
    """Lève sqlite3.IntegrityError si l'email existe déjà."""
    cur = con.execute("INSERT INTO users(email,password_hash,created_at) VALUES(?,?,?)",
                      (email.lower(), password_hash, int(time.time())))
    con.commit()
    return cur.lastrowid


def user_by_email(con, email: str):
    return con.execute("SELECT * FROM users WHERE email=?", (email.lower(),)).fetchone()


def user_by_id(con, uid: int):
    return con.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


def set_totp(con, uid: int, secret: str, enabled: bool) -> None:
    con.execute("UPDATE users SET totp_secret=?, totp_enabled=? WHERE id=?", (secret, int(enabled), uid))
    con.commit()


def save_analysis(con, uid: int, kind: str, level: str, trust: int) -> None:
    con.execute("INSERT INTO analyses(user_id,kind,level,trust,created_at) VALUES(?,?,?,?,?)",
                (uid, kind, level, trust, int(time.time())))
    con.commit()


def stats(con, uid: int) -> dict:
    r = con.execute("SELECT COUNT(*) n, CAST(SUM(CASE WHEN level!='low' THEN 1 ELSE 0 END) AS INTEGER) t FROM analyses WHERE user_id=?", (uid,)).fetchone()
    return {"analyses": r["n"], "threats": r["t"] or 0}


def audit(con, event: str, uid: int | None = None, ip: str | None = None) -> None:
    con.execute("INSERT INTO audit_log(user_id,event,ip,created_at) VALUES(?,?,?,?)",
                (uid, event, ip, int(time.time())))
    con.commit()


SCHEMA += """
CREATE TABLE IF NOT EXISTS refresh_tokens(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS reset_tokens(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, kind TEXT NOT NULL, target_hash TEXT NOT NULL, category TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS reports_target ON reports(kind, target_hash, status);
"""


def token_hash(token: str) -> str:
    """On ne stocke jamais un jeton en clair : seulement son empreinte."""
    return hashlib.sha256(token.encode()).hexdigest()


def add_refresh(con, uid: int, h: str, expires_at: int) -> None:
    con.execute("INSERT INTO refresh_tokens(token_hash,user_id,expires_at) VALUES(?,?,?)", (h, uid, expires_at))
    con.commit()


def _use(con, table: str, flag: str, h: str, now: float | None):
    now = int(now if now is not None else time.time())
    row = con.execute(f"SELECT user_id FROM {table} WHERE token_hash=? AND {flag}=0 AND expires_at>?", (h, now)).fetchone()
    if row:  # à usage unique
        con.execute(f"UPDATE {table} SET {flag}=1 WHERE token_hash=?", (h,))
        con.commit()
    return row["user_id"] if row else None


def use_refresh(con, h: str, now: float | None = None):
    return _use(con, "refresh_tokens", "revoked", h, now)


def revoke_all_refresh(con, uid: int) -> None:
    con.execute("UPDATE refresh_tokens SET revoked=1 WHERE user_id=?", (uid,))
    con.commit()


def add_reset(con, uid: int, h: str, expires_at: int) -> None:
    con.execute("INSERT INTO reset_tokens(token_hash,user_id,expires_at) VALUES(?,?,?)", (h, uid, expires_at))
    con.commit()


def use_reset(con, h: str, now: float | None = None):
    return _use(con, "reset_tokens", "used", h, now)


def set_password(con, uid: int, password_hash: str) -> None:
    con.execute("UPDATE users SET password_hash=? WHERE id=?", (password_hash, uid))
    con.commit()


def add_report(con, uid: int, kind: str, target_hash: str, category: str) -> int:
    cur = con.execute("INSERT INTO reports(user_id,kind,target_hash,category,created_at) VALUES(?,?,?,?,?)",
                      (uid, kind, target_hash, category, int(time.time())))
    con.commit()
    return cur.lastrowid


def review_report(con, rid: int, status: str) -> int:
    if status not in ("approved", "rejected"):
        raise ValueError("statut invalide")
    n = con.execute("UPDATE reports SET status=? WHERE id=? AND status='pending'", (status, rid)).rowcount
    con.commit()
    return n


def approved_reports(con, kind: str, target_hash: str) -> int:
    return con.execute("SELECT COUNT(DISTINCT user_id) FROM reports WHERE kind=? AND target_hash=? AND status='approved'",
                       (kind, target_hash)).fetchone()[0]


def reporter_stats(con, uid: int) -> dict:
    r = con.execute("SELECT CAST(SUM(CASE WHEN status='approved' THEN 1 ELSE 0 END) AS INTEGER) a, CAST(SUM(CASE WHEN status='rejected' THEN 1 ELSE 0 END) AS INTEGER) r FROM reports WHERE user_id=?", (uid,)).fetchone()
    return {"approved": r["a"] or 0, "rejected": r["r"] or 0}


def export_user(con, uid: int) -> dict:
    """RGPD, droit d'accès et de portabilité."""
    u = user_by_id(con, uid)
    rows = lambda q: [dict(r) for r in con.execute(q, (uid,)).fetchall()]
    return {"email": u["email"], "created_at": u["created_at"], "two_factor": bool(u["totp_enabled"]),
            "analyses": rows("SELECT kind,level,trust,created_at FROM analyses WHERE user_id=?"),
            "reports": rows("SELECT kind,category,status,created_at FROM reports WHERE user_id=?")}


def delete_user(con, uid: int) -> None:
    """RGPD, droit à l'effacement : tout est supprimé, le journal d'audit est anonymisé."""
    con.execute("UPDATE audit_log SET user_id=NULL, ip=NULL WHERE user_id=?", (uid,))
    con.execute("DELETE FROM users WHERE id=?", (uid,))
    con.commit()


PG_SCHEMA = (SCHEMA.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY")
             .replace("created_at INTEGER", "created_at BIGINT").replace("expires_at INTEGER", "expires_at BIGINT"))
