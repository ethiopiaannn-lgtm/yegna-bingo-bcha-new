import os
import sys
import time
import random
import pg8000.dbapi as pgdb
from urllib.parse import urlsplit, unquote
import html
import hmac
import hashlib
import re
import secrets
import json
import traceback
import urllib.request
import urllib.error
from collections import defaultdict, deque
from decimal import Decimal, ROUND_HALF_UP
from functools import wraps

from flask import (
    Flask, request, redirect, url_for, session,
    flash, render_template_string, send_from_directory, jsonify
)
from werkzeug.utils import secure_filename
from werkzeug.middleware.proxy_fix import ProxyFix

# Cloudflare Workers' Python runtime may omit hashlib.pbkdf2_hmac.
# Implement PBKDF2-HMAC-SHA256 using hmac + sha256 while retaining
# Werkzeug's stored-hash format for compatible PBKDF2 hashes.
_PASSWORD_HASH_ITERATIONS = 120000


def _pbkdf2_sha256(password, salt, iterations, dklen=32):
    """PBKDF2-HMAC-SHA256, using native Web Crypto inside Cloudflare Workers.

    Cloudflare's Python runtime does not expose hashlib.pbkdf2_hmac. Running
    PBKDF2's iteration loop in Python/WASM can also exceed the Worker CPU limit.
    Web Crypto performs the same derivation natively and keeps existing
    Werkzeug/PBKDF2 password hashes compatible.
    """
    if isinstance(password, str):
        password = password.encode("utf-8")
    if isinstance(salt, str):
        salt = salt.encode("utf-8")
    if iterations < 1 or dklen < 1:
        raise ValueError("Invalid PBKDF2 parameters")

    if os.environ.get("CLOUDFLARE_WORKERS") == "1":
        from js import JSON, Uint8Array, crypto
        from pyodide.ffi import run_sync

        password_view = Uint8Array.new(len(password))
        for index, value in enumerate(password):
            password_view[index] = value

        salt_view = Uint8Array.new(len(salt))
        for index, value in enumerate(salt):
            salt_view[index] = value

        key_algorithm = JSON.parse('{"name":"PBKDF2"}')
        derive_algorithm = JSON.parse(json.dumps({
            "name": "PBKDF2",
            "iterations": int(iterations),
            "hash": "SHA-256",
        }))
        derive_algorithm.salt = salt_view

        key = run_sync(crypto.subtle.importKey(
            "raw", password_view, key_algorithm, False, ["deriveBits"]
        ))
        derived_buffer = run_sync(crypto.subtle.deriveBits(
            derive_algorithm, key, int(dklen) * 8
        ))
        derived_view = Uint8Array.new(derived_buffer)
        return bytes(int(derived_view[index]) for index in range(int(dklen)))

    # Native implementation for local development and non-Workers hosting.
    native_pbkdf2 = getattr(hashlib, "pbkdf2_hmac", None)
    if native_pbkdf2 is not None:
        return native_pbkdf2("sha256", password, salt, int(iterations), dklen=int(dklen))

    # Last-resort compatibility fallback for Python runtimes without PBKDF2.
    digest_size = hashlib.sha256().digest_size
    blocks = (dklen + digest_size - 1) // digest_size
    output = bytearray()
    for block_index in range(1, blocks + 1):
        u = hmac.new(
            password, salt + block_index.to_bytes(4, "big"), hashlib.sha256
        ).digest()
        result = bytearray(u)
        for _ in range(1, iterations):
            u = hmac.new(password, u, hashlib.sha256).digest()
            for index, value in enumerate(u):
                result[index] ^= value
        output.extend(result)
    return bytes(output[:dklen])


def generate_password_hash(password, method="pbkdf2:sha256", salt_length=16):
    if not isinstance(password, (str, bytes)):
        raise TypeError("Password must be a string or bytes")
    if method != "pbkdf2:sha256":
        raise ValueError("Only pbkdf2:sha256 password hashes are supported")
    salt = secrets.token_hex(salt_length)
    derived = _pbkdf2_sha256(password, salt, _PASSWORD_HASH_ITERATIONS)
    return f"pbkdf2:sha256:{_PASSWORD_HASH_ITERATIONS}${salt}${derived.hex()}"


def _generate_telegram_password_hash(password):
    """Fast salted hash for an unshared, high-entropy Telegram-only password.

    Telegram-created accounts receive a random 384-bit password that is never
    shown to the player. A salted SHA-256 digest is appropriate for this
    machine-generated secret and avoids running expensive PBKDF2 in a Worker.
    Normal user-chosen passwords continue to use PBKDF2 below.
    """
    if isinstance(password, str):
        password = password.encode("utf-8")
    salt = secrets.token_hex(16)
    digest = hashlib.sha256(salt.encode("ascii") + b":" + password).hexdigest()
    return f"yegna-telegram-sha256${salt}${digest}"


def check_password_hash(pwhash, password):
    if not pwhash or not isinstance(password, (str, bytes)):
        return False
    try:
        method, salt, expected = pwhash.split("$", 2)
        if method == "yegna-telegram-sha256":
            if isinstance(password, str):
                password = password.encode("utf-8")
            actual = hashlib.sha256(salt.encode("ascii") + b":" + password).hexdigest()
            return hmac.compare_digest(actual, expected)
        if method.startswith("pbkdf2:sha256:"):
            iterations = int(method.rsplit(":", 1)[1])
            actual = _pbkdf2_sha256(password, salt, iterations).hex()
            return hmac.compare_digest(actual, expected)
    except (TypeError, ValueError, OverflowError):
        return False
    # Retain Werkzeug verification for legacy formats if the runtime supports
    # the required hashlib primitive.
    from werkzeug.security import check_password_hash as _werkzeug_check_password_hash
    return _werkzeug_check_password_hash(pwhash, password)


app = Flask(__name__)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
# The local filesystem is used only for local development and temporary files.
# Cloudflare Workers storage is ephemeral; persistent app data lives in PostgreSQL.
DATA_DIR = os.path.abspath(
    os.environ.get("BINGO_DATA_DIR")
    or os.environ.get("RAILWAY_VOLUME_MOUNT_PATH")
    or BASE_DIR
)
if os.environ.get("CLOUDFLARE_WORKERS") != "1":
    os.makedirs(DATA_DIR, exist_ok=True)
if os.environ.get("RENDER"):
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

def load_secret_key():
    """Load a persistent local key; works in Pydroid without environment setup."""
    configured = os.environ.get("BINGO_SECRET", "").strip()
    if configured:
        return configured
    if os.environ.get("CLOUDFLARE_WORKERS") == "1":
        # Cloudflare Workers disallow randomness during module startup.
        # The Worker entrypoint replaces this provisional value with the
        # configured BINGO_SECRET before Flask handles any request.
        return "temporary-cloudflare-worker-secret"
    key_path = os.path.join(DATA_DIR, ".bingo_secret_key")
    try:
        if os.path.exists(key_path):
            with open(key_path, "r", encoding="utf-8") as key_file:
                key = key_file.read().strip()
                if len(key) >= 32:
                    return key
        key = secrets.token_urlsafe(48)
        with open(key_path, "w", encoding="utf-8") as key_file:
            key_file.write(key)
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
        return key
    except OSError:
        return secrets.token_urlsafe(48)

app.secret_key = load_secret_key()
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("BINGO_HTTPS", "0") == "1",
    PERMANENT_SESSION_LIFETIME=60 * 60 * 24 * 7,
    MAX_CONTENT_LENGTH=8 * 1024 * 1024,
)
DB_FILE = os.path.join(DATA_DIR, "bingo_site.db")

# Wallet requests are manually reviewed by the owner. No Telebirr API or automatic transfer is used.


# --------------------------------------------------
# DATABASE
# --------------------------------------------------

class CompatRow(dict):
    """Dictionary-style PostgreSQL row that also supports SQLite-style [0]."""
    def __getitem__(self, key):
        if isinstance(key, int):
            try:
                key = tuple(self.keys())[key]
            except IndexError:
                raise IndexError(key) from None
        return super().__getitem__(key)


class CompatCursor:
    """Small cursor wrapper returning mapping rows for the existing app code."""
    def __init__(self, cursor):
        self._cursor = cursor

    @property
    def rowcount(self):
        return self._cursor.rowcount

    def fetchone(self):
        row = self._cursor.fetchone()
        if row is None:
            return None
        columns = [column[0] for column in (self._cursor.description or ())]
        return CompatRow(zip(columns, row))

    def fetchall(self):
        columns = [column[0] for column in (self._cursor.description or ())]
        return [CompatRow(zip(columns, row)) for row in self._cursor.fetchall()]

    def __getattr__(self, name):
        return getattr(self._cursor, name)


class CompatConnection:
    """SQLite-style connection facade over the pure-Python pg8000 driver.

    The application keeps its existing qmark SQL (?), while PostgreSQL uses
    DB-API %s parameters. This adapter also preserves mapping and [0] row access.
    """
    def __init__(self, connection):
        self._con = connection

    def execute(self, sql, params=None):
        cursor = self._con.cursor()
        cursor.execute(sql.replace("?", "%s"), tuple(params or ()))
        return CompatCursor(cursor)

    def commit(self):
        return self._con.commit()

    def rollback(self):
        return self._con.rollback()

    def close(self):
        return self._con.close()

    def __getattr__(self, name):
        return getattr(self._con, name)


def db():
    """Open PostgreSQL through Hyperdrive or a standard local DATABASE_URL."""
    url = os.environ.get("DATABASE_URL", "").strip()
    if not url:
        raise RuntimeError("DATABASE_URL is required. Configure the Cloudflare HYPERDRIVE binding or a local PostgreSQL URL.")

    parsed = urlsplit(url)
    if parsed.scheme not in ("postgres", "postgresql"):
        raise RuntimeError("DATABASE_URL must use the postgres:// or postgresql:// scheme.")
    query = dict(part.split("=", 1) for part in parsed.query.split("&") if "=" in part)
    cloudflare = os.environ.get("CLOUDFLARE_WORKERS") == "1"
    ssl_mode = query.get("sslmode", "disable" if cloudflare else "require").lower()
    if ssl_mode == "disable":
        ssl_context = False
    elif ssl_mode in ("require", "verify-ca", "verify-full"):
        ssl_context = True
    else:
        ssl_context = None

    connection = pgdb.connect(
        user=unquote(parsed.username or ""),
        password=unquote(parsed.password or ""),
        host=parsed.hostname or "localhost",
        port=parsed.port or 5432,
        database=unquote(parsed.path.lstrip("/")),
        ssl_context=ssl_context,
        timeout=10,
    )
    return CompatConnection(connection)


def is_integrity_error(exc):
    """Recognize PostgreSQL SQLSTATE 23505 across pg8000 DB-API versions."""
    if isinstance(exc, pgdb.IntegrityError):
        return True
    for attr in ("sqlstate", "pgcode", "code"):
        if getattr(exc, attr, None) == "23505":
            return True
    args = getattr(exc, "args", ())
    if "23505" in args:
        return True
    return any(
        isinstance(value, str)
        and "duplicate key value violates unique constraint" in value.lower()
        for value in args
    )


def setup():
    """Create the application schema in the configured PostgreSQL database if absent."""
    con = db()
    try:
        con.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                phone TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                balance NUMERIC(12,2) NOT NULL DEFAULT 0,
                bingo_stake INTEGER,
                bingo_auto INTEGER NOT NULL DEFAULT 0,
                telegram_user_id TEXT
            )
        """)
        con.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_users_telegram_user_id
            ON users(telegram_user_id)
            WHERE telegram_user_id IS NOT NULL AND telegram_user_id <> ''
        """)
        con.execute("""
            CREATE TABLE IF NOT EXISTS transactions (
                id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                user_id BIGINT NOT NULL,
                kind TEXT NOT NULL,
                amount NUMERIC(12,2) NOT NULL,
                status TEXT NOT NULL DEFAULT 'COMPLETED',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                request_id BIGINT
            )
        """)
        con.execute("CREATE INDEX IF NOT EXISTS idx_transactions_request_id ON transactions(request_id)")
        con.execute("""
            CREATE TABLE IF NOT EXISTS bingo_rooms (
                stake_amount INTEGER PRIMARY KEY,
                round_no INTEGER NOT NULL DEFAULT 1,
                phase TEXT NOT NULL DEFAULT 'selecting',
                phase_started DOUBLE PRECISION NOT NULL DEFAULT 0,
                called TEXT NOT NULL DEFAULT '',
                winner_user BIGINT,
                winner_card INTEGER
            )
        """)
        con.execute("""
            CREATE TABLE IF NOT EXISTS bingo_cards (
                id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                round_no INTEGER NOT NULL,
                user_id BIGINT NOT NULL,
                card_no INTEGER NOT NULL,
                numbers TEXT NOT NULL,
                stake_amount INTEGER NOT NULL DEFAULT 5,
                UNIQUE(round_no, stake_amount, card_no)
            )
        """)
        con.execute("CREATE INDEX IF NOT EXISTS idx_bingo_cards_room_user ON bingo_cards(round_no,stake_amount,user_id)")
        con.execute("""
            CREATE TABLE IF NOT EXISTS bingo_commissions (
                id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                round_no INTEGER NOT NULL,
                user_id BIGINT NOT NULL,
                card_no INTEGER NOT NULL,
                stake_amount NUMERIC(12,2) NOT NULL,
                commission_amount NUMERIC(12,2) NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(round_no,stake_amount,card_no)
            )
        """)
        con.execute("""
            CREATE TABLE IF NOT EXISTS admin_accounts (
                id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                phone TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        con.execute("""
            CREATE TABLE IF NOT EXISTS money_requests (
                id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                user_id BIGINT NOT NULL REFERENCES users(id),
                request_type TEXT NOT NULL CHECK(request_type IN ('deposit','withdrawal')),
                amount_etb INTEGER NOT NULL CHECK(amount_etb > 0),
                player_telebirr TEXT,
                account_holder TEXT,
                payment_account TEXT,
                transaction_id TEXT,
                screenshot_file TEXT,
                screenshot_data BYTEA,
                screenshot_mime TEXT,
                status TEXT NOT NULL DEFAULT 'PENDING',
                admin_note TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                reviewed_at TEXT
            )
        """)
        con.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_money_txid_unique
            ON money_requests(transaction_id)
            WHERE transaction_id IS NOT NULL AND transaction_id <> ''
        """)
        con.execute("""
            CREATE TABLE IF NOT EXISTS password_reset_requests (
                id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                user_id BIGINT NOT NULL REFERENCES users(id),
                status TEXT NOT NULL DEFAULT 'PENDING',
                token_hash TEXT,
                expires_at DOUBLE PRECISION,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                issued_at TEXT,
                used_at TEXT
            )
        """)
        con.execute("CREATE INDEX IF NOT EXISTS idx_password_reset_user_status ON password_reset_requests(user_id,status)")
        con.execute("""
            CREATE TABLE IF NOT EXISTS phone_otp_challenges (
                id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                phone TEXT NOT NULL,
                purpose TEXT NOT NULL,
                code_hash TEXT NOT NULL,
                expires_at DOUBLE PRECISION NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                created_at DOUBLE PRECISION NOT NULL,
                consumed_at DOUBLE PRECISION
            )
        """)
        con.execute("CREATE INDEX IF NOT EXISTS idx_phone_otp_lookup ON phone_otp_challenges(phone,purpose,created_at)")
        for stake in BINGO_STAKES:
            con.execute("""
                INSERT INTO bingo_rooms(stake_amount,round_no,phase,phase_started)
                VALUES(?,1,'selecting',0)
                ON CONFLICT (stake_amount) DO NOTHING
            """, (stake,))
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def current_user():
    uid = session.get("uid")
    if not uid:
        return None

    con = db()
    user = con.execute(
        "SELECT * FROM users WHERE id=?", (uid,)
    ).fetchone()
    con.close()
    return user


@app.context_processor
def inject_template_helpers():
    # Expose the current player lookup to the shared Jinja layout.
    return {"current_user": current_user}


def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not current_user():
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapped


# --------------------------------------------------
# DESIGN
# --------------------------------------------------

BASE = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#030914">
<script src="https://telegram.org/js/telegram-web-app.js"></script>
<title>የኛ ቢንጎ</title>

<style>
*{box-sizing:border-box}
:root{
 --bg:#090e16;
 --panel:#151e2d;
 --panel2:#202b3b;
 --gold:#4ba7ff;
 --gold2:#8bc8ff;
 --orange:#2f8cf0;
 --text:#f2f7ff;
 --muted:#9eafc5;
 --line:#263e55;
}
body{
 margin:0;
 background:
 radial-gradient(ellipse at 50% -15%,#39200f 0,transparent 42%),
 var(--bg);
 color:var(--text);
 font-family:Inter,"Noto Sans","Roboto",system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;
 padding-bottom:85px;
}
a{color:inherit;text-decoration:none}
button{font-family:inherit}
.top{
 position:sticky;top:0;z-index:10;
 background:rgba(15,11,8,.97);
 border-bottom:1px solid #57371f;
 padding:12px 15px;
 display:flex;align-items:center;
 justify-content:space-between;
}
.logo{
 font-size:23px;font-weight:1000;
 letter-spacing:1px;color:var(--gold);
 text-shadow:0 0 9px #ff7600,0 0 20px #8b3500;
 white-space:nowrap;
}
.logo span{font-size:31px;color:#ffd18a;margin-right:4px}
.top-right{display:flex;align-items:center;gap:13px}
.top-icon{
 width:36px;height:36px;border-radius:50%;
 display:grid;place-items:center;
 background:#24180f;border:1px solid #70451f;
 color:#ffc477;font-size:17px;
}
.flag{font-size:19px}
.wrap{max-width:900px;margin:auto;padding:14px}
.hero{
 position:relative;overflow:hidden;
 border:1px solid #92521e;border-radius:20px;
 padding:24px 19px;
 background:
 radial-gradient(circle at 85% 25%,#8c3c13 0,transparent 34%),
 linear-gradient(125deg,#321b0c,#17100b 70%);
 box-shadow:0 8px 30px #0008,0 0 20px #a34a1820;
 min-height:190px;
}
.hero:after{
 content:"∞";position:absolute;right:14px;bottom:-34px;
 font-size:155px;font-weight:900;
 color:#ffae4320;pointer-events:none;
}
.kicker{
 color:#ffc477;font-size:10px;
 letter-spacing:3px;font-weight:bold;
}
.hero h1{font-size:30px;line-height:1.12;margin:12px 0 8px}
.hero p{color:#d6bda4;line-height:1.5;font-size:13px;max-width:490px}
.hero-content{position:relative;z-index:1}
.btn{
 display:inline-block;border:0;border-radius:10px;
 padding:12px 17px;
 background:linear-gradient(100deg,#f47b1b,#ffd078);
 color:#271405;font-size:12px;font-weight:900;
 cursor:pointer;margin:5px 4px 4px 0;
}
.btn2{
 background:#24180f;color:#ffc477;
 border:1px solid #86501f;
}
.section{
 display:flex;justify-content:space-between;
 align-items:center;margin:23px 2px 11px;
}
.section h2{font-size:17px;margin:0}
.section small,.muted{color:var(--muted)}
.grid{
 display:grid;grid-template-columns:repeat(2,minmax(0,1fr));
 gap:10px;
}
.tile,.panel{
 background:linear-gradient(145deg,#201811,#110e0b);
 border:1px solid var(--line);
 border-radius:15px;padding:14px;
 box-shadow:0 5px 14px #0003;
}
.tile{transition:.2s}
.tile:active{transform:scale(.98)}
.tile .emoji{font-size:27px}
.tile h3{font-size:14px;margin:8px 0 4px}
.tile p{font-size:11px;color:#bba58f;margin:0;line-height:1.45}
.balance{font-size:27px;font-weight:900;color:var(--gold)}
.balance small{font-size:12px}
.vip{
 border-color:#a76b2b;
 background:linear-gradient(110deg,#39230e,#17100a);
}
.level-line{
 height:7px;border-radius:20px;background:#38291c;
 overflow:hidden;margin:12px 0 7px;
}
.level-line span{
 display:block;width:8%;height:100%;
 background:linear-gradient(90deg,#e87519,#ffd078);
}
.promo{
 min-height:92px;display:flex;flex-direction:column;
 justify-content:space-between;
 background:linear-gradient(145deg,#38200e,#17100b);
 border:1px solid #75451f;border-radius:13px;padding:12px;
}
.promo b{font-size:13px;color:#ffd18a}
.promo span{font-size:24px}
.promo small{font-size:10px;color:#c4a98e}
.field{
 width:100%;padding:13px;margin:7px 0 13px;
 background:#0b0907;border:1px solid #684321;
 border-radius:9px;color:white;
}
label{font-size:12px;color:#e8d1b8}
.msg{
 padding:11px;border-radius:9px;
 background:#33200f;color:#ffd19c;
 margin:10px 0;font-size:13px;
}
.bottom{
 position:fixed;bottom:0;left:0;right:0;z-index:10;
 background:rgba(16,12,9,.98);
 border-top:1px solid #55351f;
 display:flex;justify-content:space-around;
 padding:8px 2px calc(8px + env(safe-area-inset-bottom));
}
.bottom a{font-size:10px;color:#d4b99e;text-align:center;min-width:17%}
.bottom b{display:block;font-size:20px;color:#ff9b32;margin-bottom:3px}
.balls{display:flex;gap:7px;flex-wrap:wrap;margin:12px 0}
.ball{
 width:35px;height:35px;border-radius:50%;
 background:linear-gradient(145deg,#ffd17b,#ef841e);
 color:#281405;display:grid;place-items:center;
 font-weight:900;font-size:12px;
 box-shadow:0 2px 6px #0008;
}
.ball.called{background:#e8dfd1;color:#27190e}
.cardnum{font-size:32px;color:#ffb04b;font-weight:900}
.bingo-numbers{
 display:grid;grid-template-columns:repeat(5,1fr);
 gap:7px;margin:12px 0;
}
.bingo-number{
 background:#302014;border:1px solid #75451f;
 border-radius:9px;text-align:center;
 padding:12px 3px;font-weight:bold;color:#ffd18a;
}
.bingo-number.hit{
 background:#f6a33e;color:#241205;border-color:#ffd18a;
}
.status{
 display:inline-block;padding:6px 10px;
 border-radius:20px;background:#382411;
 color:#ffc477;font-size:11px;font-weight:bold;
}
@media(min-width:650px){
 .grid{grid-template-columns:repeat(3,minmax(0,1fr))}
 .hero{padding:32px}
 .hero h1{font-size:39px}
 .promo-grid{grid-template-columns:repeat(5,minmax(0,1fr))!important}
}

/* BINGO professional interface refinements */
:root{color-scheme:dark;--gold:#ffbd63;--gold2:#ffe0a8;--line:#604126}
body{min-height:100vh;background-attachment:fixed;letter-spacing:.08px}
.top{backdrop-filter:blur(14px);box-shadow:0 5px 24px #0006}
.logo{letter-spacing:1.5px}
.wrap{width:min(100%,940px);padding:18px 15px 28px}
.hero{isolation:isolate;min-height:205px;padding:27px 22px;border-radius:22px;background:radial-gradient(circle at 88% 15%,#a34d19 0,transparent 36%),linear-gradient(125deg,#3c210e,#17100b 72%);}
.hero h1{letter-spacing:-.8px}
.btn{min-height:42px;box-shadow:0 5px 16px #f4771926;transition:transform .16s ease,filter .16s ease}
.btn:hover{filter:brightness(1.08);transform:translateY(-1px)}
.btn:focus-visible,a:focus-visible,button:focus-visible,input:focus-visible{outline:2px solid #ffd18a;outline-offset:3px}
.tile,.panel,.promo{box-shadow:0 8px 24px #0004;transition:border-color .18s ease,transform .18s ease}
.tile:hover{border-color:#a66b35;transform:translateY(-2px)}
.field{min-height:46px;font-size:16px;outline:none}
.field:focus{border-color:#ffbd63;box-shadow:0 0 0 3px #ffad4320}
.section{gap:10px}
.section h2{letter-spacing:.1px}
.bottom{backdrop-filter:blur(14px);padding-top:10px}
.bottom a{transition:color .15s ease}
.bottom a:hover{color:#ffd18a}
.bottom b{line-height:1.1}
.status{border:1px solid #805021}
.msg{border:1px solid #76502d;line-height:1.5}
.bingo-number,.ball{user-select:none}
@media(max-width:420px){.hero h1{font-size:27px}.wrap{padding:12px 11px 25px}.panel{padding:13px}.bottom a{font-size:9px}}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{scroll-behavior:auto!important;transition:none!important;animation:none!important}}

/* Added BINGO help and language tools; original page styles remain unchanged. */
#redu-tools{position:sticky;top:61px;z-index:9;display:flex;gap:9px;justify-content:flex-end;
  padding:9px 14px;background:rgba(9,14,22,.96);border-bottom:1px solid #263e55;backdrop-filter:blur(12px)}
.redu-tool-btn{border:1px solid #42617e;border-radius:11px;padding:10px 14px;background:linear-gradient(135deg,#172b40,#101c2b);
  color:#eaf5ff;font-size:12px;font-weight:800;cursor:pointer;box-shadow:0 4px 14px #0004}
.redu-tool-btn.primary{border-color:#b17a36;color:#ffdc9c}
#redu-guide-overlay{position:fixed;inset:0;z-index:1000;background:#020813d9;display:none;align-items:center;justify-content:center;padding:18px}
#redu-guide{width:min(100%,560px);max-height:85vh;overflow:auto;background:linear-gradient(145deg,#1a2a3d,#0b1421);
  border:1px solid #52708e;border-radius:20px;padding:20px;color:#edf6ff;box-shadow:0 20px 70px #000b}
#redu-guide-head{display:flex;align-items:center;justify-content:space-between;gap:12px;border-bottom:1px solid #344c65;padding-bottom:12px}
#redu-guide h2{margin:0;font-size:20px;color:#ffd18a}
#redu-guide-close{width:38px;height:38px;border:1px solid #6c8299;border-radius:50%;background:#26384c;color:#fff;font-size:23px;cursor:pointer}
#redu-guide-content{line-height:1.65;font-size:13px;color:#d6e4f2}
#redu-guide-content h3{color:#ffcf83;font-size:14px;margin:17px 0 5px}
#redu-translate-status{font-size:11px;color:#9fb5cb;align-self:center;margin-right:auto}
@media(max-width:420px){ #redu-tools{top:58px;padding:8px 10px}.redu-tool-btn{padding:9px 11px;font-size:11px}}
/* Logged-in home dashboard and balance privacy control */
.top{gap:8px;padding:10px 12px}
.top-right{gap:8px;min-width:0}
.top-balance{position:relative;display:grid;grid-template-columns:minmax(0,1fr) 27px 27px;column-gap:5px;align-items:center;
 padding:6px 7px 6px 10px;border:1px solid #775027;border-radius:12px;background:linear-gradient(135deg,#2d1c0d,#17100b);min-width:142px}
.top-balance-label{grid-column:1/2;font-size:8px;letter-spacing:1.3px;color:#d6b58b;font-weight:800}
.top-balance strong{grid-column:1/2;color:#ffd18a;font-size:14px;white-space:nowrap}
.top-balance strong small{font-size:9px}
.balance-toggle,.balance-refresh{width:27px;height:27px;border-radius:50%;border:1px solid #875b30;background:#3a2613;color:#ffd18a;font-size:14px;cursor:pointer;display:grid;place-items:center;padding:0}
.balance-toggle{grid-column:3;grid-row:1/3}
.balance-refresh{grid-column:2;grid-row:1/3;font-size:17px}
.balance-refresh:disabled{opacity:.55;cursor:wait}
.balance-refresh.spinning{animation:balanceSpin .7s linear infinite}
@keyframes balanceSpin{to{transform:rotate(360deg)}}
.ad-section{margin:18px 0 20px}
.ad-slider{position:relative;overflow:hidden;border-radius:19px;border:1px solid #75451f;box-shadow:0 10px 28px #0007;min-height:132px;background:#1c120b}
.ad-slide{display:none;min-height:132px;padding:17px 18px;position:relative;isolation:isolate;overflow:hidden}
.ad-slide.active{display:flex;align-items:center;animation:adFade .45s ease}
.ad-slide:after{content:attr(data-art);position:absolute;right:10px;bottom:-17px;font-size:100px;opacity:.23;z-index:-1;filter:drop-shadow(0 5px 12px #0008)}
.ad-slide .ad-copy{max-width:75%;position:relative;z-index:1}
.ad-slide small{display:block;font-size:9px;letter-spacing:2px;font-weight:900;color:#ffe0aa;margin-bottom:7px}
.ad-slide h3{font-size:20px;line-height:1.1;margin:0 0 5px;color:#fff4df}
.ad-slide p{font-size:11px;line-height:1.4;margin:0;color:#f1d5b4}
.ad-slide.one{background:radial-gradient(circle at 85% 30%,#b85a1c,transparent 38%),linear-gradient(115deg,#4a210d,#17100b)}
.ad-slide.two{background:radial-gradient(circle at 85% 30%,#225e55,transparent 40%),linear-gradient(115deg,#102b28,#101512)}
.ad-slide.three{background:radial-gradient(circle at 85% 30%,#7a3d82,transparent 40%),linear-gradient(115deg,#301b3d,#130f19)}
.ad-slide.four{background:radial-gradient(circle at 85% 30%,#8a6922,transparent 40%),linear-gradient(115deg,#35280d,#151109)}
.ad-controls{position:absolute;left:16px;right:16px;bottom:9px;display:flex;align-items:center;justify-content:space-between;z-index:2}
.ad-dots{display:flex;gap:5px}.ad-dot{width:7px;height:7px;border:0;border-radius:50%;padding:0;background:#ffffff66;cursor:pointer}.ad-dot.active{width:20px;border-radius:8px;background:#ffc36f}
.ad-arrows{display:flex;gap:6px}.ad-arrows button{width:25px;height:25px;border:1px solid #ffffff55;border-radius:50%;background:#120d0a88;color:#fff;cursor:pointer}
.home-hero{min-height:230px;padding:25px 20px;background:radial-gradient(circle at 82% 35%,#a64b17 0,transparent 38%),radial-gradient(circle at 78% 100%,#62401b 0,transparent 30%),linear-gradient(125deg,#42200b,#17100b 72%)}
.home-hero:after{content:'🎱';font-size:118px;right:10px;bottom:4px;opacity:.22;transform:rotate(-13deg)}
.home-hero h1{font-size:32px;max-width:270px}
.home-hero .btn{padding:14px 21px;font-size:13px;border-radius:12px}
.wallet-strip{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:14px 0;padding:15px;border-radius:17px;background:linear-gradient(120deg,#24180f,#15100c);border:1px solid #654222}
.wallet-strip .balance{font-size:25px}.wallet-actions{display:flex;gap:7px;flex-wrap:wrap}
.wallet-actions .btn{margin:0;padding:10px 13px}
.home-tiles .tile{min-height:122px;padding:15px}
@keyframes adFade{from{opacity:.35;transform:translateX(8px)}to{opacity:1;transform:none}}
@media(max-width:380px){.logo{font-size:19px}.logo span{font-size:25px}.top-balance{min-width:108px;padding:5px 6px}.top-balance strong{font-size:12px}.home-hero h1{font-size:27px}.ad-slide h3{font-size:17px}}


/* Premium navigation and consistent Yegna game screens */
.bottom{display:grid;grid-template-columns:repeat(5,1fr);align-items:center;gap:2px;padding:9px 5px calc(9px + env(safe-area-inset-bottom));border-top:1px solid #8a7547;box-shadow:0 -8px 28px #0008}
.bottom a{display:flex;min-width:0;min-height:58px;flex-direction:column;align-items:center;justify-content:center;gap:5px;font-size:11px;font-weight:700;color:#cbd9ce;text-decoration:none}
.bottom a svg{width:27px;height:27px;fill:none;stroke:#e6c879;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;filter:drop-shadow(0 0 5px #0e9e6c66);transition:transform .18s ease,stroke .18s ease}
.bottom a:active svg,.bottom a:hover svg{transform:translateY(-2px) scale(1.08);stroke:#34e0a1}
.bottom a span{font-size:10px}
.logo{font-size:20px;font-weight:900;letter-spacing:.4px}
.stake-gate{max-width:620px;margin:18px auto;padding:24px 18px;border:1px solid #8a7547;border-radius:22px;background:radial-gradient(circle at 85% 0%,#176346 0,transparent 43%),linear-gradient(145deg,#123b2b,#06140f);box-shadow:0 14px 36px #0007;text-align:center}
.stake-gate h1{font-size:25px;line-height:1.2;color:#f4d58d;margin:4px 0 8px}.stake-gate p{color:#c8d8cb;font-size:13px;line-height:1.55}
.stake-gate .stake-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin:20px 0}
.stake-gate .stake-choice{width:100%;min-height:76px;border:1px solid #987b42;border-radius:16px;background:linear-gradient(145deg,#174c36,#071910);color:#ffe3a0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px;box-shadow:0 7px 18px #0005;cursor:pointer}
.stake-gate .stake-choice strong{font-size:26px}.stake-gate .stake-choice small{font-size:10px;letter-spacing:2px;font-weight:900}.stake-gate .stake-grid form:last-child{grid-column:1/-1}
.game-stage-banner{padding:14px 16px;margin:12px 0;border:1px solid #8a7547;border-radius:15px;background:linear-gradient(120deg,#123b2b,#071710);color:#f3d58f;line-height:1.5}
@media(max-width:380px){.bottom a svg{width:25px;height:25px}.bottom a{min-height:54px}.stake-gate{padding:18px 12px}}

/* Yegna Bingo brand theme and uploaded promotional artwork */
:root{--bg:#04130f;--panel:#0d241c;--panel2:#17372b;--gold:#e9c779;--gold2:#ffe8a8;--orange:#17b981;--text:#f5f0df;--muted:#b6c5b5;--line:#315c48}
body{background:radial-gradient(ellipse at 50% -18%,#14553c 0,transparent 45%),linear-gradient(180deg,#04130f,#071812 60%,#030b08);color:var(--text)}
.top{background:rgba(3,18,13,.97);border-bottom:1px solid #8a713d}
.logo{color:#f0d28b;text-shadow:0 0 12px #0b9e68;letter-spacing:1.2px;font-size:20px}
.logo span{color:#26d69a;text-shadow:0 0 12px #17b981}
.top-balance{background:linear-gradient(135deg,#123b2b,#071710);border-color:#806a39}
.top-balance strong{color:#f4d58d}.balance-toggle{background:#17412f;border-color:#987a43;color:#f4d58d}
.btn{background:linear-gradient(110deg,#0a9e6c,#e6c36e);color:#07150f;box-shadow:0 5px 18px #0a9e6c30}
.btn2{background:#10291e;color:#f1d18a;border-color:#94783e}
.tile,.panel,.promo{background:linear-gradient(145deg,#123326,#07140f);border-color:#315c48}
.bottom{background:rgba(3,18,13,.98);border-color:#806a39}.bottom a{color:#d5d9c7}.bottom b{color:#e8c879}
.hero,.home-hero{border-color:#8a713d;background:radial-gradient(circle at 85% 25%,#126a48 0,transparent 40%),linear-gradient(125deg,#123c2b,#06130e 75%)}
.home-hero:after{content:'♛';color:#20c88d22}.hero p{color:#d0dfd0}
.ad-slider.yegna-slider{aspect-ratio:16/9;min-height:0;background:#03110c;border-color:#8b7545}
.yegna-slider .ad-slide{display:none;position:absolute;inset:0;min-height:0;padding:0;background:#03110c}
.yegna-slider .ad-slide.active{display:block;animation:adFade .45s ease}
.yegna-slider .ad-slide img{display:block;width:100%;height:100%;object-fit:cover}
.yegna-slider .ad-controls{bottom:8px;left:10px;right:10px;pointer-events:none}
.yegna-slider .ad-dots,.yegna-slider .ad-arrows{pointer-events:auto}
.yegna-slider .ad-dot{background:#ffffff88}.yegna-slider .ad-dot.active{background:#e8c879}
.yegna-slider .ad-arrows button{background:#03110cbb;border-color:#e4c878;color:#f5df9f}
@media(max-width:480px){.logo{font-size:16px}.ad-slider.yegna-slider{border-radius:13px}.wrap{padding-top:12px}}


/* Accessible show/hide password control */
.password-wrap{position:relative;width:100%;display:block;margin:7px 0 13px}
.password-wrap .field{margin:0;padding-right:58px}
.password-toggle{position:absolute;right:7px;top:50%;transform:translateY(-50%);height:36px;min-width:42px;border:1px solid #547b62;border-radius:9px;background:#123326;color:#f0d28b;display:grid;place-items:center;cursor:pointer}
.password-toggle svg{width:21px;height:21px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.password-help{display:block;margin:12px 0 2px;text-align:center;font-size:13px;color:#e9c779}

body.auth-page{padding-bottom:0}
body.auth-page nav.bottom{display:none!important}
/* Telegram Mini App immersive Bingo mode. Only enabled on /bingo inside Telegram. */
body.telegram-bingo-page{min-height:var(--tg-viewport-stable-height,100dvh);padding:0!important;padding-bottom:0!important;overflow-x:hidden}
body.telegram-bingo-page>.top,body.telegram-bingo-page>#redu-tools,body.telegram-bingo-page>nav.bottom{display:none!important}
body.telegram-bingo-page>.wrap{width:100%;max-width:none;margin:0;padding:calc(6px + env(safe-area-inset-top,0px)) 7px calc(8px + env(safe-area-inset-bottom,0px))}
body.telegram-bingo-page .bingo-app{width:100%;max-width:none}
body.telegram-bingo-page .game-layout{grid-template-columns:minmax(0,1.08fr) minmax(0,.92fr)}
body.telegram-bingo-page .tg-fullscreen-control{position:fixed;z-index:1002;top:calc(7px + env(safe-area-inset-top,0px));right:8px;min-height:34px;padding:7px 10px;border:1px solid #e9c779;border-radius:10px;background:#071a13ed;color:#ffe8a8;font-size:11px;font-weight:900;box-shadow:0 3px 14px #0008;cursor:pointer}
body.telegram-bingo-page.telegram-bingo-fullscreen{padding-top:env(safe-area-inset-top,0px)!important}
body.telegram-bingo-page.telegram-bingo-fullscreen>.wrap{padding-top:calc(6px + env(safe-area-inset-top,0px))}
/* Keep the live statistics clear of Telegram's native top controls. */
body.telegram-bingo-page>.wrap{
  padding-top:calc(88px + env(safe-area-inset-top,0px))!important;
}
body.telegram-bingo-page.telegram-bingo-fullscreen>.wrap{
  padding-top:calc(88px + env(safe-area-inset-top,0px))!important;
}
body.telegram-bingo-page .stats-grid.stats-stack{
  position:relative;
  z-index:1;
  width:100%;
  max-width:760px;
  margin:0 auto 9px;
  box-sizing:border-box;
  justify-content:center;
  align-items:stretch;
}
body.telegram-bingo-page .stat-card{
  min-width:0;
  overflow:hidden;
}
body.telegram-bingo-page .tg-fullscreen-control{
  top:auto!important;
  right:10px;
  bottom:calc(12px + env(safe-area-inset-bottom,0px));
}
@media(max-width:380px){body.telegram-bingo-page>.wrap{padding-left:4px;padding-right:4px}}
</style>
</head>

<body>
<header class="top">
 <a class="logo" href="{{ url_for('home') }}"><span>♛</span> የኛ ቢንጎ</a>
 <div class="top-right">
  <span class="flag">🇪🇹</span>
  {% if session.get('uid') %}
   <div class="top-balance" data-no-translate>
    <span class="top-balance-label">MY BALANCE</span>
    <strong id="top-balance-value" data-balance="{{ '%.2f'|format(current_user()['balance']|float) }}">{{ '%.2f'|format(current_user()['balance']|float) }} <small>ETB</small></strong>
    <button class="balance-refresh" id="balance-refresh" type="button" aria-label="Refresh balance" title="Refresh balance">↻</button>
    <button class="balance-toggle" id="balance-toggle" type="button" aria-label="Hide balance" title="Hide or show balance">◉</button>
   </div>
   <a class="top-icon" href="{{ url_for('wallet') }}" aria-label="Wallet">◈</a>
  {% else %}
   <a class="btn" href="{{ url_for('login') }}">LOGIN</a>
  {% endif %}
 </div>
</header>

<div id="redu-tools" data-no-translate>
 <span id="redu-translate-status" aria-live="polite"></span>
 <button class="redu-tool-btn primary" id="redu-guide-open" type="button">▤ USER GUIDE</button>
 <button class="redu-tool-btn" id="redu-language-toggle" type="button">አማርኛ / ENGLISH</button>
</div>

<div id="redu-guide-overlay" role="dialog" aria-modal="true" aria-labelledby="redu-guide-title" data-no-translate>
 <section id="redu-guide">
  <div id="redu-guide-head">
   <h2 id="redu-guide-title">Bingo — User Guide</h2>
   <button id="redu-guide-close" type="button" aria-label="Close guide">×</button>
  </div>
  <div id="redu-guide-content">
   <p>Welcome to BINGO. This guide explains the Bingo website and its wallet.</p>
   <h3>1. Create an account / Log in</h3>
   <p>Register with your phone number and a password of at least 8 characters. Use the same details to log in later.</p>
   <h3>2. Home</h3>
   <p>The home page shows your Bingo wallet balance and links to the live game.</p>
   <h3>3. Play Bingo</h3>
   <p>Open Bingo to select a cartela and join the shared round.</p>
   <h3>4. Wallet and History</h3>
   <p>The wallet shows ETB balance and admin-reviewed deposit and withdrawal requests.</p>
   <h3>5. Profile</h3>
   <p>Open Profile to review your account details or log out securely.</p>
   <h3>Important wallet information</h3>
   <p>Bingo wallet balances are denominated in Ethiopian Birr. Deposits and withdrawals are manually verified by the administrator.</p>
   <p>Your wallet uses Ethiopian Birr (ETB). Deposit approvals and withdrawal payments are handled manually by the Bingo administrator.</p>
  </div>
 </section>
</div>

<main class="wrap">
{% with messages=get_flashed_messages() %}
 {% for m in messages %}<div class="msg">{{m}}</div>{% endfor %}
{% endwith %}
{{ content|safe }}
</main>

<nav class="bottom" aria-label="Main navigation">
 <a href="{{url_for('home')}}"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="m3 10 9-7 9 7v10a1 1 0 0 1-1 1h-5v-7H9v7H4a1 1 0 0 1-1-1z"/></svg><span>Home</span></a>
 <a href="{{url_for('bingo', choose=1)}}"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="3" width="18" height="18" rx="4"/><path d="M8 8h.01M12 8h.01M16 8h.01M8 12h.01M12 12h.01M16 12h.01M8 16h.01M12 16h.01M16 16h.01"/></svg><span>Bingo</span></a>
 <a href="{{url_for('wallet')}}"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="5" width="18" height="15" rx="3"/><path d="M3 9h18M16 14h2"/></svg><span>Wallet</span></a>
 <a href="{{url_for('history')}}"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 5h16v15H4zM8 9h8M8 13h8M8 17h5"/></svg><span>History</span></a>
 <a href="{{url_for('profile')}}"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/></svg><span>Profile</span></a>
</nav>

<script>
// Add accessible eye buttons to every password input, including admin forms.
document.querySelectorAll('input[type="password"]').forEach(function(input){
  if(input.dataset.eyeReady) return; input.dataset.eyeReady='1';
  const wrap=document.createElement('span'); wrap.className='password-wrap';
  input.parentNode.insertBefore(wrap,input); wrap.appendChild(input);
  const button=document.createElement('button'); button.type='button'; button.className='password-toggle';
  button.setAttribute('aria-label','Show password'); button.setAttribute('title','Show password');
  const eye='<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/></svg>';
  const hiddenEye='<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m3 3 18 18M10.6 10.6a2 2 0 0 0 2.8 2.8"/><path d="M9.9 5.2A10.8 10.8 0 0 1 12 5c6.4 0 10 7 10 7a16 16 0 0 1-3.1 3.8M6.2 6.2C3.5 8 2 12 2 12s3.6 7 10 7a10 10 0 0 0 4-.8"/></svg>';
  button.innerHTML=eye; button.addEventListener('click',function(){const show=input.type==='password';input.type=show?'text':'password';button.innerHTML=show?hiddenEye:eye;button.setAttribute('aria-label',show?'Hide password':'Show password');button.setAttribute('title',show?'Hide password':'Show password');}); wrap.appendChild(button);
});
</script>
<script>
(function(){
  const overlay = document.getElementById('redu-guide-overlay');
  const openBtn = document.getElementById('redu-guide-open');
  const closeBtn = document.getElementById('redu-guide-close');
  const languageBtn = document.getElementById('redu-language-toggle');
  const status = document.getElementById('redu-translate-status');
  let targetLanguage = 'am';
  const originals = new Map();

  function openGuide(){ overlay.style.display='flex'; closeBtn.focus(); }
  function closeGuide(){ overlay.style.display='none'; openBtn.focus(); }
  openBtn.addEventListener('click', openGuide);
  closeBtn.addEventListener('click', closeGuide);
  overlay.addEventListener('click', function(e){ if(e.target===overlay) closeGuide(); });
  document.addEventListener('keydown', function(e){ if(e.key==='Escape' && overlay.style.display==='flex') closeGuide(); });

  function collectText(){
    const nodes=[];
    const walker=document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
      acceptNode(node){
        if(!node.nodeValue.trim()) return NodeFilter.FILTER_REJECT;
        const parent=node.parentElement;
        if(!parent || parent.closest('script,style,noscript,textarea,[contenteditable="true"],[data-no-translate]')) return NodeFilter.FILTER_REJECT;
        return NodeFilter.FILTER_ACCEPT;
      }
    });
    while(walker.nextNode()) nodes.push(walker.currentNode);
    const attrs=[];
    document.querySelectorAll('input[placeholder],button[aria-label],img[alt],input[type="submit"],input[type="button"]').forEach(el=>{
      if(el.closest('[data-no-translate]')) return;
      ['placeholder','aria-label','alt','value'].forEach(a=>{
        if(el.hasAttribute(a) && el.getAttribute(a).trim()) attrs.push([el,a]);
      });
    });
    return {nodes,attrs};
  }

  async function translateText(text, target){
    const source = 'auto';
    const url='https://translate.googleapis.com/translate_a/single?client=gtx&sl='+source+'&tl='+target+'&dt=t&q='+encodeURIComponent(text);
    const response=await fetch(url);
    if(!response.ok) throw new Error('Translation service returned '+response.status);
    const data=await response.json();
    return (data[0]||[]).map(part=>part[0]||'').join('') || text;
  }

  async function runPool(items, worker, limit){
    let index=0;
    const runners=Array.from({length:Math.min(limit,items.length)},async()=>{
      while(index<items.length){const item=items[index++]; await worker(item);}
    });
    await Promise.all(runners);
  }

  languageBtn.addEventListener('click', async function(){
    languageBtn.disabled=true;
    languageBtn.style.opacity='.65';
    const label=targetLanguage==='am'?'Amharic':'English';
    status.textContent='Translating to '+label+'…';
    try{
      const {nodes,attrs}=collectText();
      const tasks=[];
      nodes.forEach(node=>{
        tasks.push(async()=>{
          const current=node.nodeValue;
          node.nodeValue=await translateText(current,targetLanguage);
        });
      });
      attrs.forEach(([el,attr])=>{
        tasks.push(async()=>{el.setAttribute(attr,await translateText(el.getAttribute(attr),targetLanguage));});
      });
      await runPool(tasks, task=>task(), 3);
      status.textContent='✓ '+label;
      targetLanguage=targetLanguage==='am'?'en':'am';
      languageBtn.textContent=targetLanguage==='am'?'Translate to Amharic':'Translate to English';
    }catch(error){
      status.textContent='Translation unavailable. Check your internet and try again.';
      console.error('REDU translation error:',error);
    }finally{
      languageBtn.disabled=false;
      languageBtn.style.opacity='1';
    }
  });

  // Home-page advertising carousel: four built-in visual slides, no external image dependency.
  const slider=document.getElementById('home-ad-slider');
  if(slider){
    const slides=Array.from(slider.querySelectorAll('.ad-slide'));
    const dots=Array.from(slider.querySelectorAll('.ad-dot'));
    let active=0, timer=null;
    function showSlide(index){active=(index+slides.length)%slides.length;slides.forEach((el,i)=>el.classList.toggle('active',i===active));dots.forEach((el,i)=>el.classList.toggle('active',i===active));}
    function restart(){if(timer)clearInterval(timer);timer=setInterval(()=>showSlide(active+1),4500);}
    dots.forEach((dot,i)=>dot.addEventListener('click',()=>{showSlide(i);restart();}));
    document.getElementById('ad-prev').addEventListener('click',()=>{showSlide(active-1);restart();});
    document.getElementById('ad-next').addEventListener('click',()=>{showSlide(active+1);restart();});
    slider.addEventListener('mouseenter',()=>{if(timer)clearInterval(timer);});
    slider.addEventListener('mouseleave',restart);restart();
  }

  // Hide/reveal the exact wallet amount in the sticky top bar.
  const balanceToggle=document.getElementById('balance-toggle');
  const balanceValue=document.getElementById('top-balance-value');
  if(balanceToggle && balanceValue){
    let hidden=false;
    function renderBalance(){
      balanceValue.innerHTML=hidden?'•••••• <small>ETB</small>':balanceValue.dataset.balance+' <small>ETB</small>';
    }
    balanceToggle.addEventListener('click',function(){
      hidden=!hidden;
      renderBalance();
      balanceToggle.textContent=hidden?'◎':'◉';
      balanceToggle.setAttribute('aria-label',hidden?'Show balance':'Hide balance');
    });
    const refreshButton=document.getElementById('balance-refresh');
    if(refreshButton){
      refreshButton.addEventListener('click',async function(){
        if(refreshButton.disabled) return;
        refreshButton.disabled=true;
        refreshButton.classList.add('spinning');
        refreshButton.setAttribute('aria-label','Refreshing balance');
        try{
          const response=await fetch('/api/wallet/balance',{method:'GET',credentials:'same-origin',cache:'no-store',headers:{'Accept':'application/json'}});
          if(!response.ok) throw new Error('Balance refresh failed');
          const data=await response.json();
          if(!data.ok || typeof data.balance!=='number') throw new Error('Invalid balance response');
          balanceValue.dataset.balance=data.balance.toFixed(2);
          renderBalance();
          refreshButton.title='Balance updated';
        }catch(error){
          refreshButton.title='Could not refresh. Please try again.';
          console.error('Balance refresh:',error);
        }finally{
          refreshButton.disabled=false;
          refreshButton.classList.remove('spinning');
          refreshButton.setAttribute('aria-label','Refresh balance');
        }
      });
    }
  }
})();
</script>
<script>
// Telegram Mini App setup and optional immersive mode for the Bingo screen.
(function(){
  var tg = window.Telegram && window.Telegram.WebApp;
  if (!tg) return; // Keep ordinary browser use unchanged.
  try { tg.ready(); tg.expand(); } catch (e) { console.warn('Telegram viewport setup:', e); }
  try { if (tg.setHeaderColor) tg.setHeaderColor('#04130f'); } catch (e) {}
  try { if (tg.setBackgroundColor) tg.setBackgroundColor('#04130f'); } catch (e) {}

  var isBingo = window.location.pathname === '/bingo' || window.location.pathname === '/bingo/';
  if (!isBingo) return;
  document.body.classList.add('telegram-bingo-page');

  var control = document.createElement('button');
  control.type = 'button';
  control.className = 'tg-fullscreen-control';
  control.setAttribute('aria-label', 'Enter or exit Telegram fullscreen');
  control.textContent = '⛶ FULL SCREEN';
  document.body.appendChild(control);

  function syncFullscreen(){
    var active = !!tg.isFullscreen;
    document.body.classList.toggle('telegram-bingo-fullscreen', active);
    control.textContent = active ? '↙ EXIT FULL SCREEN' : '⛶ FULL SCREEN';
    control.setAttribute('aria-label', active ? 'Exit fullscreen' : 'Enter fullscreen');
  }
  control.addEventListener('click', function(){
    try {
      if (tg.isFullscreen && typeof tg.exitFullscreen === 'function') tg.exitFullscreen();
      else if (typeof tg.requestFullscreen === 'function') tg.requestFullscreen();
      else tg.expand();
    } catch (e) {
      console.warn('Telegram fullscreen request failed:', e);
      try { tg.expand(); } catch (_) {}
    }
    window.setTimeout(syncFullscreen, 250);
  });
  if (typeof tg.onEvent === 'function') {
    tg.onEvent('fullscreenChanged', syncFullscreen);
    tg.onEvent('fullscreenFailed', function(){ syncFullscreen(); try { tg.expand(); } catch(e) {} });
  }
  syncFullscreen();
  // Request immersive mode when the player opens Bingo. The visible control
  // remains available if this Telegram client requires a user tap or lacks support.
  if (!tg.isFullscreen && typeof tg.requestFullscreen === 'function') {
    try { tg.requestFullscreen(); } catch (e) { console.info('Use the fullscreen button:', e); }
  }
})();
</script>
</body>
</html>
"""


def csrf_token():
    """Return a session-bound CSRF token without changing the database."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def page(content):
    # Inject the token into every form centrally so existing routes and forms
    # remain unchanged and all POST requests receive CSRF protection.
    rendered = render_template_string(BASE, content=content, csrf_token=csrf_token())
    token_field = '<input type="hidden" name="_csrf_token" value="' + html.escape(csrf_token()) + '">'
    rendered = re.sub(r"(<form\b[^>]*>)", lambda match: match.group(1) + token_field, rendered, flags=re.IGNORECASE)
    # Keep the main navigation on every player/admin page except the four auth screens.
    if request.endpoint in {"login", "register", "forgot_password", "reset_password"}:
        rendered = rendered.replace("<body>", '<body class="auth-page">', 1)
    return rendered


# Lightweight per-process rate limits for credential and admin-setup endpoints.
# In-memory rate limiting is best-effort per process/isolate; configure edge rate limits too.
_AUTH_ATTEMPTS = defaultdict(deque)
class _WorkerSafeNoOpLock:
    """No-op context manager: Python Workers do not support threading locks.

    Auth throttling remains best-effort per isolate. Production-wide abuse
    protection should additionally use Cloudflare WAF/rate limiting rules.
    """
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

_AUTH_ATTEMPTS_LOCK = _WorkerSafeNoOpLock()
_AUTH_LIMITS = {"login": 10, "register": 5, "admin_login": 8, "owner_setup": 5, "forgot_password": 4, "reset_password": 6, "admin_issue_password_reset": 5}

@app.before_request
def limit_auth_attempts():
    if request.method != "POST" or request.endpoint not in _AUTH_LIMITS:
        return None
    now = time.time()
    key = (request.endpoint, request.remote_addr or "unknown")
    with _AUTH_ATTEMPTS_LOCK:
        attempts = _AUTH_ATTEMPTS[key]
        while attempts and now - attempts[0] > 60:
            attempts.popleft()
        if len(attempts) >= _AUTH_LIMITS[request.endpoint]:
            return "Too many attempts. Please wait one minute and try again.", 429
        attempts.append(now)
    return None


@app.before_request
def protect_post_requests():
    # These two routes are machine-to-machine Telegram endpoints, not browser
    # form submissions. Telegram webhooks are authenticated by the optional
    # X-Telegram-Bot-Api-Secret-Token header below, while Mini App login is
    # authenticated by Telegram initData HMAC in telegram_mini_app_auth().
    # Requiring a Flask form CSRF token here would reject every Telegram POST
    # before either endpoint can perform its own authentication.
    if request.endpoint in {"telegram_webhook", "telegram_mini_app_auth"}:
        return None

    if request.method == "POST":
        expected = session.get("_csrf_token", "")
        supplied = request.form.get("_csrf_token", "")
        if not expected or not supplied or not hmac.compare_digest(expected, supplied):
            return "Your session form token is invalid or expired. Please go back, refresh, and try again.", 400


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if request.endpoint == "bingo_banner_asset":
        response.headers["Cache-Control"] = "public, max-age=2592000, immutable"
    else:
        response.headers.setdefault("Cache-Control", "no-store")
    if request.is_secure or request.headers.get("X-Forwarded-Proto", "").lower() == "https":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response



# --------------------------------------------------
# TELEGRAM BOT + MINI APP AUTHENTICATION
# --------------------------------------------------

def _log_telegram_webhook_exception(exc, update_id=None, phone_value=None, stage=None):
    """Write sanitized exception details directly to Worker stderr and Flask logs."""
    rendered = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    for secret_name in (
        "DATABASE_URL", "TELEGRAM_BOT_TOKEN", "TELEGRAM_WEBHOOK_SECRET",
        "BINGO_SECRET", "BINGO_ADMIN_SETUP_TOKEN", "SMSETHIOPIA_API_KEY",
    ):
        secret_value = os.environ.get(secret_name, "")
        if secret_value:
            rendered = rendered.replace(secret_value, "[REDACTED]")
    if phone_value:
        rendered = rendered.replace(str(phone_value), "[PHONE REDACTED]")
        try:
            normalized = normalize_player_phone(str(phone_value))
            if normalized:
                rendered = rendered.replace(normalized, "[PHONE REDACTED]")
        except Exception:
            pass
    safe_message = str(exc)
    if phone_value:
        safe_message = safe_message.replace(str(phone_value), "[PHONE REDACTED]")
    diagnostic = (
        "[YEGNA_TELEGRAM_WEBHOOK_EXCEPTION] "
        "update_id={}; stage={}; exception_type={}; exception={}\\n{}"
    ).format(
        update_id if update_id is not None else "unknown",
        stage or "unknown",
        type(exc).__name__,
        safe_message,
        rendered,
    )
    # Cloudflare collects Worker stdout/stderr. Do not rely on Flask logging alone.
    print(diagnostic, file=sys.stderr, flush=True)
    try:
        app.logger.error("%s", diagnostic)
    except Exception:
        pass


def telegram_bot_token():
    return os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()


def telegram_webapp_url():
    """Get the configured Mini App URL, falling back to this HTTPS Worker host.

    The fallback makes the Telegram launch button work even if a dashboard
    variable was added to the wrong Cloudflare environment or was omitted.
    """
    configured = os.environ.get("TELEGRAM_WEBAPP_URL", "").strip()
    if configured:
        parsed = urlsplit(configured)
        if parsed.scheme == "https" and parsed.netloc and not parsed.username and not parsed.password:
            return configured.rstrip("/")
    try:
        root = request.url_root.strip()
        parsed_root = urlsplit(root)
        if parsed_root.scheme == "https" and parsed_root.netloc:
            return root.rstrip("/") + "/telegram/app"
    except RuntimeError:
        pass
    return configured.rstrip("/")


def telegram_webhook_url():
    """Return the public Telegram webhook URL, deriving it when possible."""
    explicit = os.environ.get("TELEGRAM_WEBHOOK_URL", "").strip()
    if explicit:
        return explicit

    # Cloudflare Workers uses the public Mini App URL to derive its webhook.

    app_url = telegram_webapp_url()
    if app_url.startswith("https://") and app_url.endswith("/telegram/app"):
        return app_url[:-len("/telegram/app")] + "/telegram/webhook"
    return ""


def http_post_bytes(url, body, headers, timeout=12):
    """POST bytes using the Worker Fetch API on Cloudflare, urllib locally.

    Python Workers route outbound HTTP through the JavaScript Fetch API. The
    Flask handlers are synchronous, so run_sync bridges the Worker Promise.
    """
    if os.environ.get("CLOUDFLARE_WORKERS") == "1":
        from pyodide.ffi import run_sync
        from workers import fetch

        response = run_sync(fetch(
    url,
    method="POST",
    headers=headers,
    body=body.decode("utf-8"),
))
        return int(response.status), run_sync(response.text())

    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            return int(response.status), response.read(16384).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read(16384).decode("utf-8", errors="replace")


def telegram_api(method, payload):
    """Call Telegram Bot API without exposing the bot token to the browser."""
    token = telegram_bot_token()
    if not token:
        raise RuntimeError("Telegram bot is not configured.")
    url = "https://api.telegram.org/bot{}/{}".format(token, method)
    body = json.dumps(payload).encode("utf-8")
    status, raw = http_post_bytes(
        url, body, {"Content-Type": "application/json"}, timeout=12
    )
    if not 200 <= status < 300:
        raise RuntimeError("Telegram API request failed.")
    result = json.loads(raw)
    if not result.get("ok"):
        raise RuntimeError("Telegram API request failed.")
    return result.get("result")


def telegram_banner_url():
    """Return the public URL for the existing Yegna Bingo banner image."""
    app_url = telegram_webapp_url().strip()
    if not app_url.startswith("https://"):
        return ""
    if app_url.endswith("/telegram/app"):
        base_url = app_url[:-len("/telegram/app")]
    else:
        base_url = app_url.rstrip("/")
    return base_url + "/bingo-banners/play-win.webp"


def telegram_send_photo_or_message(chat_id, text, reply_markup=None):
    """Send the platform banner first, with the Amharic response as its caption.

    If Telegram cannot fetch the banner, keep the bot workflow working by
    falling back to a regular text message with the same buttons.
    """
    photo_url = telegram_banner_url()
    if photo_url:
        try:
            payload = {"chat_id": chat_id, "photo": photo_url, "caption": text}
            if reply_markup is not None:
                payload["reply_markup"] = reply_markup
            return telegram_api("sendPhoto", payload)
        except Exception:
            pass
    payload = {"chat_id": chat_id, "text": text}
    if reply_markup is not None:
        payload["reply_markup"] = reply_markup
    return telegram_api("sendMessage", payload)


def telegram_send_contact_prompt(chat_id):
    telegram_send_photo_or_message(
        chat_id,
        (
            "🎱 ወደ የኛ ቢንጎ እንኳን በደህና መጡ!\n\n"
            "የቢንጎ መለያዎን በደህና ለማገናኘት፣ ከታች ያለውን "
            "«ስልክ ቁጥሬን አጋራ» ይጫኑ። ቴሌግራም ከመለያዎ ጋር "
            "የተያያዘውን ስልክ ቁጥር ያጋራል።\n\n"
            "የቴሌግራም መግቢያ ኮድዎን በፍጹም አንጠይቅም።"
        ),
        {
            "keyboard": [[{
                "text": "📱 ስልክ ቁጥሬን አጋራ",
                "request_contact": True
            }]],
            "resize_keyboard": True,
            "one_time_keyboard": True
        }
    )


def telegram_send_menu(chat_id, first_name="Player", returning=False):
    """Show the persistent Amharic game menu to a newly linked or returning player."""
    player_name = first_name or "ተጫዋች"
    if returning:
        message_text = "👋 እንኳን በደህና ተመለሱ፣ {}! የየኛ ቢንጎ መለያዎ አስቀድሞ ተገናኝቷል።".format(player_name)
    else:
        message_text = "✅ የየኛ ቢንጎ መለያዎ ተገናኝቷል፣ {}!".format(player_name)
    telegram_send_photo_or_message(chat_id, message_text, {
        "keyboard": [
            [{"text": "🎱 መጫወት ጀምር"}],
            [{"text": "🎮 ጨዋታዎች"}, {"text": "👥 ጓደኞችን ጋብዝ"}],
            [{"text": "🆘 እርዳታ / ድጋፍ"}]
        ],
        "resize_keyboard": True,
        "is_persistent": True
    })

def telegram_player_is_linked(telegram_user_id):
    """Return True only when this Telegram user is already linked in our DB."""
    con = db()
    try:
        row = con.execute(
            "SELECT id FROM users WHERE telegram_user_id=? LIMIT 1",
            (str(telegram_user_id),)
        ).fetchone()
        return row is not None
    finally:
        con.close()


def telegram_send_open_game(chat_id):
    """Send the Mini App launch button with the banner and Amharic wording."""
    app_url = telegram_webapp_url()
    parsed = urlsplit(app_url)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise RuntimeError("A valid public HTTPS Mini App URL is required.")
    telegram_send_photo_or_message(
        chat_id,
        "🎱 ለመጫወት ዝግጁ ነዎት? የኛ ቢንጎን ለመክፈት ከታች ያለውን ቁልፍ ይጫኑ።",
        {
            "inline_keyboard": [[{
                "text": "🎱 የኛ ቢንጎን ክፈት",
                "web_app": {"url": app_url}
            }]]
        }
    )

def telegram_link_player(telegram_user_id, phone):
    """Link a verified Telegram-shared contact to one existing or new player."""
    phone = normalize_player_phone(phone)
    if not re.fullmatch(r"0[79][0-9]{8}", phone):
        raise ValueError("እባክዎ ትክክለኛ የኢትዮጵያ ሞባይል ቁጥር ያጋሩ።")
    tid = str(telegram_user_id)
    con = db()
    try:
        by_telegram = con.execute(
            "SELECT * FROM users WHERE telegram_user_id=?", (tid,)
        ).fetchone()
        by_phone = con.execute(
            "SELECT * FROM users WHERE phone=?", (phone,)
        ).fetchone()

        if by_telegram and by_phone and int(by_telegram["id"]) != int(by_phone["id"]):
            raise ValueError("ይህ የቴሌግራም መለያና ስልክ ቁጥር ከተለያዩ የተጫዋች መለያዎች ጋር ተገናኝተዋል።")
        if by_telegram:
            if by_telegram["phone"] != phone:
                raise ValueError("This Telegram account is already linked to another phone number.")
            con.commit()
            return int(by_telegram["id"]), False
        if by_phone:
            if by_phone["telegram_user_id"] and str(by_phone["telegram_user_id"]) != tid:
                raise ValueError("This player account is already connected to another Telegram account.")
            con.execute(
                "UPDATE users SET telegram_user_id=? WHERE id=?",
                (tid, by_phone["id"])
            )
            con.commit()
            return int(by_phone["id"]), False

        # New Telegram player: generate an unguessable password hash so the
        # account cannot be accessed through the website password form by default.
        random_password = secrets.token_urlsafe(48)
        cur = con.execute(
            "INSERT INTO users(phone,password,balance,telegram_user_id) VALUES(?,?,10,?) RETURNING id",
            (phone, _generate_telegram_password_hash(random_password), tid)
        )
        uid = int(cur.fetchone()["id"])
        con.execute(
            "INSERT INTO transactions(user_id,kind,amount,status) VALUES(?,?,?,'COMPLETED')",
            (uid, "REGISTRATION_BONUS", 10)
        )
        con.commit()
        return uid, True
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def validate_telegram_init_data(init_data):
    """Validate Telegram Mini App initData using Telegram's documented HMAC scheme."""
    token = telegram_bot_token()
    if not token or not init_data:
        return None
    from urllib.parse import parse_qsl
    try:
        pairs = parse_qsl(init_data, keep_blank_values=True, strict_parsing=True)
        values = dict(pairs)
        received_hash = values.pop("hash", "")
        if not received_hash:
            return None
        data_check_string = "\n".join(
            "{}={}".format(k, v) for k, v in sorted(values.items())
        )
        secret_key = hmac.new(
            b"WebAppData", token.encode("utf-8"), hashlib.sha256
        ).digest()
        calculated_hash = hmac.new(
            secret_key, data_check_string.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(calculated_hash, received_hash):
            return None
        auth_date = int(values.get("auth_date", "0"))
        if auth_date <= 0 or abs(time.time() - auth_date) > 86400:
            return None
        user_data = json.loads(values.get("user", "{}"))
        if not user_data.get("id"):
            return None
        return user_data
    except (ValueError, TypeError, json.JSONDecodeError):
        return None


@app.route("/telegram/webhook", methods=["POST"])
def telegram_webhook():
    # If a webhook secret is configured, require Telegram's matching header.
    # Keeping the secret optional makes first deployment easier; the endpoint
    # is still protected by the bot token because only Telegram can be told
    # which URL to call. A secret is strongly recommended for production.
    expected_secret = os.environ.get("TELEGRAM_WEBHOOK_SECRET", "").strip()
    supplied_secret = request.headers.get("X-Telegram-Bot-Api-Secret-Token", "")
    if expected_secret and not hmac.compare_digest(expected_secret, supplied_secret):
        return {"ok": False}, 403
    update = request.get_json(silent=True) or {}
    message = update.get("message") or {}
    sender = message.get("from") or {}
    chat = message.get("chat") or {}
    chat_id = chat.get("id")
    if not chat_id or not sender.get("id"):
        return {"ok": True}
    text_message = (message.get("text") or "").strip()
    contact = message.get("contact")
    diagnostic_stage = "webhook_update_parsed"

    try:
        if text_message.startswith("/start"):
            # Registration/contact linking is one-time per Telegram account.
            # Returning players are recognized from users.telegram_user_id and
            # go straight to the persistent game menu without seeing Share Contact.
            if telegram_player_is_linked(sender["id"]):
                telegram_send_menu(chat_id, sender.get("first_name", "Player"), returning=True)
            else:
                telegram_send_contact_prompt(chat_id)
        elif text_message.startswith("/app") or text_message in {"🎱 መጫወት ጀምር", "🎮 ጨዋታዎች", "🎱 Start Playing", "🎮 Play Games"}:
            # Require a previously linked Telegram account before offering the Mini App.
            con = db()
            linked = con.execute(
                "SELECT id FROM users WHERE telegram_user_id=?", (str(sender["id"]),)
            ).fetchone()
            con.close()
            if linked:
                telegram_send_open_game(chat_id)
            else:
                telegram_send_contact_prompt(chat_id)
        elif text_message in {"👥 ጓደኞችን ጋብዝ", "🆘 እርዳታ / ድጋፍ", "👥 Invite Friends", "🆘 SOS / Support"}:
            telegram_send_photo_or_message(
                chat_id,
                "👥 ጓደኞችዎን ይጋብዙ፦ የየኛ ቢንጎን የቦት ሊንክ ለጓደኞችዎ ያጋሩ።\n\n"
                "🆘 እርዳታ ይፈልጋሉ? እባክዎ የየኛ ቢንጎ አስተዳዳሪን ያነጋግሩ።"
            )
        elif contact:
            diagnostic_stage = "contact_payload_validation"
            # Telegram's contact button must share the sender's own contact.
            if str(contact.get("user_id", "")) != str(sender["id"]):
                telegram_send_photo_or_message(
                    chat_id,
                    "🔒 ለመለያዎ ደህንነት፣ የራስዎን የቴሌግራም ስልክ ቁጥር ለማጋራት «ስልክ ቁጥሬን አጋራ» የሚለውን ቁልፍ ይጠቀሙ።"
                )
            else:
                diagnostic_stage = "telegram_link_player"
                uid, created = telegram_link_player(sender["id"], contact.get("phone_number", ""))
                diagnostic_stage = "telegram_send_menu_after_link"
                # Show the persistent Telegram menu after the account is linked.
                # The previous build called a non-existent telegram_send_app_button()
                # here, which caused the contact flow to fail silently.
                telegram_send_menu(chat_id, sender.get("first_name", "Player"))
    except ValueError as exc:
        telegram_send_photo_or_message(chat_id, "⚠️ " + str(exc))
    except Exception as exc:
        # Keep Telegram's reply generic; log sanitized exception details for diagnosis.
        _log_telegram_webhook_exception(
            exc,
            update.get("update_id"),
            (contact or {}).get("phone_number") if isinstance(contact, dict) else None,
            diagnostic_stage,
        )
        try:
            telegram_send_photo_or_message(
                chat_id,
                "ይቅርታ፣ መለያዎን አሁን ማገናኘት አልተቻለም። እባክዎ ቆይተው እንደገና ይሞክሩ።"
            )
        except Exception:
            pass
    return {"ok": True}


@app.route("/telegram/app")
def telegram_mini_app():
    app_html = r"""
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#061a13">
<title>Yegna Bingo</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;background:#061a13;color:#f5f1df;font:16px system-ui,sans-serif;display:grid;place-items:center;padding:24px}
main{width:min(100%,460px);background:#102b20;border:1px solid #315b46;border-radius:22px;padding:28px;box-shadow:0 18px 60px #0006;text-align:center}
.logo{font-size:48px}h1{margin:8px 0;color:#f0d58a}p{line-height:1.55;color:#d5ddcf}.status{padding:14px;border-radius:12px;background:#183d2c;margin-top:18px}
</style>
<script src="https://telegram.org/js/telegram-web-app.js"></script>
</head>
<body><main><div class="logo">🎱</div><h1>Yegna Bingo</h1><p id="message">Connecting your Telegram account securely…</p><div class="status" id="status">Please wait</div></main>
<script>
(async function(){
  const tg=window.Telegram&&window.Telegram.WebApp;
  const message=document.getElementById('message');
  const status=document.getElementById('status');
  if(!tg||!tg.initData){
    message.textContent='Please open Yegna Bingo using the button inside our Telegram bot.';
    status.textContent='Telegram Mini App required';
    return;
  }
  tg.ready(); tg.expand();
  try{
    const response=await fetch('/telegram/auth',{
      method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({initData:tg.initData}),credentials:'same-origin'
    });
    const data=await response.json();
    if(!response.ok||!data.ok) throw new Error(data.message||'Authentication failed');
    message.textContent='Welcome to Yegna Bingo!';
    status.textContent='Account connected. Opening your game…';
    window.location.replace('/');
  }catch(e){
    message.textContent='We could not verify your Telegram session.';
    status.textContent=e.message||'Please return to the bot and try again.';
  }
})();
</script></body></html>
"""
    return app_html, 200, {"Content-Type": "text/html; charset=utf-8"}


@app.route("/telegram/auth", methods=["POST"])
def telegram_mini_app_auth():
    body = request.get_json(silent=True) or {}
    telegram_user = validate_telegram_init_data(body.get("initData", ""))
    if not telegram_user:
        return {"ok": False, "message": "Telegram authentication is invalid or expired."}, 401
    con = db()
    user = con.execute(
        "SELECT id FROM users WHERE telegram_user_id=?",
        (str(telegram_user["id"]),)
    ).fetchone()
    con.close()
    if not user:
        return {"ok": False, "message": "Your phone number is not connected yet. Return to the bot and share your contact."}, 403
    session.clear()
    session["uid"] = int(user["id"])
    session.permanent = True
    return {"ok": True}


# --------------------------------------------------
# HOME / ORIGINAL-STYLE LOBBY
# --------------------------------------------------

@app.route("/healthz")
def healthz():
    return {"status": "ok", "mode": "manual-wallet"}, 200


@app.route("/")
def home():
    if not current_user():
        return redirect(url_for("login"))
    u = current_user()
    content = f"""
    <section class="ad-section" aria-label="Yegna Bingo promotions">
      <div class="ad-slider yegna-slider" id="home-ad-slider">
        <article class="ad-slide active"><img src="{url_for('bingo_banner_asset', filename='play-win.webp')}" alt="Play and win at Yegna Bingo" fetchpriority="high" decoding="async"></article>
        <article class="ad-slide"><img src="{url_for('bingo_banner_asset', filename='choose-cartela.webp')}" alt="Choose your Bingo cartela" loading="lazy" decoding="async"></article>
        <article class="ad-slide"><img src="{url_for('bingo_banner_asset', filename='live-bingo.webp')}" alt="Live Yegna Bingo game" loading="lazy" decoding="async"></article>
        <article class="ad-slide"><img src="{url_for('bingo_banner_asset', filename='big-winner.webp')}" alt="Be a big winner at Yegna Bingo" loading="lazy" decoding="async"></article>
        <article class="ad-slide"><img src="{url_for('bingo_banner_asset', filename='be-a-big-winner.webp')}" alt="Your winning moment starts here at Yegna Bingo" loading="lazy" decoding="async"></article>
        <div class="ad-controls"><div class="ad-dots" id="ad-dots"><button class="ad-dot active" type="button" aria-label="Show slide 1"></button><button class="ad-dot" type="button" aria-label="Show slide 2"></button><button class="ad-dot" type="button" aria-label="Show slide 3"></button><button class="ad-dot" type="button" aria-label="Show slide 4"></button><button class="ad-dot" type="button" aria-label="Show slide 5"></button></div>
          <div class="ad-arrows"><button type="button" id="ad-prev" aria-label="Previous promotion">‹</button><button type="button" id="ad-next" aria-label="Next promotion">›</button></div></div>
      </div>
    </section>
    <section class="hero home-hero"><div class="hero-content">
      <div class="kicker">WELCOME TO የኛ ቢንጎ</div><h1>PLAY WITH YEGNA.<br><span style="color:#e9c779">WIN YOUR MOMENT.</span></h1>
      <p>Choose your playing price and select your cartela to join the shared live round.</p>
      <a class="btn" href="{url_for('bingo', choose=1)}">PLAY BINGO <span aria-hidden="true">→</span></a>
    </div></section>
    <section class="wallet-strip">
      <div><div class="muted" style="font-size:10px;letter-spacing:1.5px">AVAILABLE BALANCE</div>
        <div class="balance">{float(u['balance']):,.2f} <small>ETB</small></div></div>
      <div class="wallet-actions"><a class="btn" href="{url_for('deposit')}">＋ DEPOSIT</a><a class="btn btn2" href="{url_for('withdraw')}">WITHDRAW</a></div>
    </section>
    <div class="section"><h2>YOUR BINGO</h2><small>Quick access</small></div>
    <div class="grid home-tiles"><a class="tile" href="{url_for('bingo')}"><div class="emoji">🎱</div><h3>Live Bingo</h3><p>Choose 5, 10, 25, 50 or 100 Birr and select your cartela.</p></a>
    <a class="tile" href="{url_for('wallet')}"><div class="emoji">◈</div><h3>My wallet</h3><p>Manage Birr deposits and withdrawals.</p></a></div>
    """
    return page(content)


# --------------------------------------------------
# ACCOUNT
# --------------------------------------------------

def normalize_player_phone(value):
    value = re.sub(r"[\s()-]", "", value or "")
    if value.startswith("+251"):
        value = "0" + value[4:]
    elif value.startswith("251"):
        value = "0" + value[3:]
    return value


def send_player_otp(phone, code, purpose):
    """Send a verification SMS through SMSEthiopia. The API key stays server-side."""
    token = os.environ.get("SMSETHIOPIA_API_KEY", "").strip()
    # Pydroid-friendly private fallback: one-line key in .smsethiopia_api_key.
    # This file is local-only and is deliberately not included in project ZIPs.
    if not token:
        key_path = os.path.join(BASE_DIR, ".smsethiopia_api_key")
        try:
            with open(key_path, "r", encoding="utf-8") as key_file:
                token = key_file.read().strip()
        except OSError:
            token = ""
    if not token:
        return False, "SMS is not configured yet. The administrator must add the SMSEthiopia API key."

    # SMSEthiopia's example uses an international MSISDN without the leading +.
    recipient = re.sub(r"[\s()-]", "", phone or "")
    if recipient.startswith("+251"):
        recipient = recipient[1:]
    elif recipient.startswith("0") and len(recipient) == 10:
        recipient = "251" + recipient[1:]
    elif recipient.startswith("251"):
        pass
    else:
        return False, "Please enter a valid Ethiopian mobile number."

    message = f"Your Yegna Bingo {purpose} verification code is {code}. It expires in 5 minutes. Do not share it."
    payload = json.dumps({"msisdn": recipient, "text": message}).encode("utf-8")
    try:
        status, raw = http_post_bytes(
            "https://smsethiopia.com/api/sms/send",
            payload,
            {
                "KEY": token,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            timeout=20,
        )
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            data = {}

        status_value = str(data.get("status", "")).strip().lower()
        accepted = (
            200 <= status < 300
            and status_value not in ("failed", "failure", "error", "rejected")
            and data.get("success") is not False
        )

        if accepted:
            return True, ""

        app.logger.warning(
            "SMSEthiopia did not accept an OTP request (HTTP %s).", status
        )
        return False, "The SMS provider did not accept the message. Please check your SMSEthiopia account and try again."
    except Exception:
        app.logger.exception("SMSEthiopia SMS request failed.")
        return False, "SMS delivery could not be requested. Please try again later."


def issue_phone_otp(phone, purpose):
    con = db()
    recent = con.execute("SELECT created_at FROM phone_otp_challenges WHERE phone=? AND purpose=? ORDER BY id DESC LIMIT 1", (phone, purpose)).fetchone()
    if recent and time.time() - float(recent["created_at"]) < 60:
        con.close()
        return False, "Please wait one minute before requesting another code."
    code = f"{secrets.randbelow(10000):04d}"
    digest = hmac.new(app.secret_key.encode("utf-8"), (phone + ":" + purpose + ":" + code).encode("utf-8"), hashlib.sha256).hexdigest()
    ok, message = send_player_otp(phone, code, purpose)
    if not ok:
        con.close()
        return False, message
    con.execute("UPDATE phone_otp_challenges SET consumed_at=? WHERE phone=? AND purpose=? AND consumed_at IS NULL", (time.time(), phone, purpose))
    con.execute("INSERT INTO phone_otp_challenges(phone,purpose,code_hash,expires_at,created_at) VALUES(?,?,?,?,?)", (phone, purpose, digest, time.time()+300, time.time()))
    con.commit(); con.close()
    return True, "A four-digit verification code has been sent. It expires in 5 minutes."


def check_phone_otp(phone, purpose, code):
    con = db()
    row = con.execute("SELECT * FROM phone_otp_challenges WHERE phone=? AND purpose=? AND consumed_at IS NULL ORDER BY id DESC LIMIT 1", (phone, purpose)).fetchone()
    if not row or float(row["expires_at"]) < time.time() or int(row["attempts"]) >= 5:
        con.close(); return False
    digest = hmac.new(app.secret_key.encode("utf-8"), (phone + ":" + purpose + ":" + code).encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(row["code_hash"], digest):
        con.execute("UPDATE phone_otp_challenges SET attempts=attempts+1 WHERE id=?", (row["id"],)); con.commit(); con.close(); return False
    con.execute("UPDATE phone_otp_challenges SET consumed_at=? WHERE id=?", (time.time(), row["id"]))
    con.commit(); con.close(); return True


@app.route("/register", methods=["GET", "POST"])
def register():
    # New accounts are created after Telegram verifies the player's own contact.
    bot_username = os.environ.get("TELEGRAM_BOT_USERNAME", "").strip().lstrip("@")
    bot_link = "https://t.me/" + bot_username if bot_username else ""
    if bot_link:
        content = f"""<div class='panel'><h2>Create your Yegna Bingo account</h2><p>To protect player accounts and avoid SMS verification codes, registration is now completed through our official Telegram bot.</p><a class='btn' href='{html.escape(bot_link, quote=True)}'>CONTINUE WITH TELEGRAM</a><p>Open the bot, press Start, then tap Share Contact. Your account will be connected automatically.</p><p><a href='{url_for('login')}'>Already have a password? Log in</a></p></div>"""
    else:
        content = """<div class='panel'><h2>Registration through Telegram</h2><p>Telegram registration is being configured. Please try again shortly or contact support.</p></div>"""
    return page(content)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        raw_phone = re.sub(r"[\s()-]", "", request.form.get("phone", ""))
        normalized_phone = normalize_player_phone(raw_phone)
        con = db(); u = con.execute("SELECT * FROM users WHERE phone IN (?,?) ORDER BY CASE WHEN phone=? THEN 0 ELSE 1 END LIMIT 1", (raw_phone, normalized_phone, raw_phone)).fetchone(); con.close()
        if u and check_password_hash(u["password"], request.form.get("password", "")):
            session.clear(); session["uid"] = u["id"]; session.permanent = True
            return redirect(url_for("home"))
        flash("Phone number or password is incorrect.")
    return page(f"""<div class='panel'><h2>Welcome back</h2><form method='post'><label>Phone number</label><input class='field' name='phone' type='tel' autocomplete='tel' required><label>Password</label><input class='field' name='password' type='password' autocomplete='current-password' required><button class='btn'>LOGIN</button></form><p class='password-help'><a href='{url_for('forgot_password')}'>Forgot your password?</a></p><p><a href='{url_for('register')}'>Create an account</a></p></div>""")


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    bot_username = os.environ.get("TELEGRAM_BOT_USERNAME", "").strip().lstrip("@")
    bot_link = "https://t.me/" + bot_username if bot_username else ""
    if bot_link:
        content = f"""<div class='panel'><h2>Recover account access</h2><p>No SMS verification code is needed. Open the official Yegna Bingo Telegram bot, share your own contact, and launch the Mini App. Your linked account will sign in automatically.</p><a class='btn' href='{html.escape(bot_link, quote=True)}'>OPEN YEGNA BINGO BOT</a><p>After signing in, open My Profile to set a new website password.</p><p><a href='{url_for('login')}'>Back to login</a></p></div>"""
    else:
        content = """<div class='panel'><h2>Recover account access</h2><p>Telegram account recovery is being configured. Please try again shortly or contact support.</p></div>"""
    return page(content)


@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    # Keep old bookmarks working; the new SMS reset flow lives on /forgot-password.
    return redirect(url_for("forgot_password"))


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# --------------------------------------------------
# WALLET AND HISTORY
# --------------------------------------------------

# Telebirr receiving accounts. A different account is selected on each
# deposit-page load; the selected index is carried in the form so the request
# records the exact account shown to the player.
PAYMENT_ACCOUNTS = [
    {"holder": "biniyam", "number": "0934538944"},
    {"holder": "mahlet", "number": "0981130002"},
    {"holder": "rediet", "number": "0922427297"},
]
# Deposit receipt images are stored in PostgreSQL BYTEA (same workflow as source).
UPLOAD_DIR = "payment_receipts"
ALLOWED_RECEIPT_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}

def _valid_amount(raw):
    try:
        value = int(raw)
        return value if 1 <= value <= 1000000 else None
    except (TypeError, ValueError):
        return None

@app.route("/api/wallet/balance", methods=["GET"])
@login_required
def wallet_balance_api():
    # Read the latest committed balance so players can see admin approvals
    # without reloading the whole page. Never cache wallet data.
    user = current_user()
    response = jsonify({"ok": True, "balance": float(user["balance"])})
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    return response


@app.route("/wallet")
@login_required
def wallet():
    u = current_user()
    con = db()
    recent = con.execute("SELECT * FROM money_requests WHERE user_id=? ORDER BY id DESC LIMIT 8", (u["id"],)).fetchall()
    con.close()
    rows = "".join("<div class='tile'><b>" + html.escape(r["request_type"].title()) + " · " + str(r["amount_etb"]) + " ETB</b><p>" + html.escape(r["status"]) + " · " + html.escape(r["created_at"]) + "</p></div>" for r in recent) or "<p class='muted'>No wallet requests yet.</p>"
    return page(f"""<div class='panel'><h2>◈ My wallet</h2><div class='muted'>AVAILABLE BALANCE</div><div class='balance'>{float(u['balance']):,.2f} <small>ETB</small></div><p class='muted'>Your balance updates after your deposit is approved. Withdrawals are checked and paid manually by Bingo administration. Minimum withdrawal: 300 Birr.</p><div class='grid'><a class='btn' href='{url_for('deposit')}'>DEPOSIT</a><a class='btn btn2' href='{url_for('withdraw')}'>WITHDRAW</a></div></div><div class='section'><h2>Recent requests</h2></div>{rows}""")

@app.route("/deposit", methods=["GET", "POST"])
@login_required
def deposit():
    if request.method == "POST":
        try:
            account_index = int(request.form.get("payment_account_index", "-1"))
        except (TypeError, ValueError):
            account_index = -1
        if not 0 <= account_index < len(PAYMENT_ACCOUNTS):
            flash("Please refresh the deposit page and select the receiving account shown.")
            return redirect(url_for("deposit"))
        account = PAYMENT_ACCOUNTS[account_index]
        amount = _valid_amount(request.form.get("amount"))
        txid = request.form.get("transaction_id", "").strip()
        image = request.files.get("receipt")
        if not amount or not txid or len(txid) > 100:
            flash("Enter a valid amount and Telebirr transaction ID.")
        elif not image or not image.filename:
            flash("Please upload your payment screenshot.")
        else:
            ext = image.filename.rsplit(".", 1)[-1].lower() if "." in image.filename else ""
            if ext not in ALLOWED_RECEIPT_EXTENSIONS:
                flash("Upload a JPG, PNG or WEBP screenshot.")
            else:
                filename = secrets.token_hex(16) + "." + ext
                receipt_data = image.read()
                if not receipt_data:
                    flash("The uploaded screenshot is empty. Please choose it again.")
                else:
                    u = current_user()
                    con = db()
                    try:
                        cur = con.execute(
                            "INSERT INTO money_requests(user_id,request_type,amount_etb,payment_account,transaction_id,screenshot_file,screenshot_data,screenshot_mime) VALUES(?,?,?,?,?,?,?,?) RETURNING id",
                            (u["id"], "deposit", amount, account["number"] + " - " + account["holder"], txid, filename, receipt_data, "image/" + ("jpeg" if ext == "jpg" else ext))
                        )
                        request_id = int(cur.fetchone()["id"])
                        con.execute(
                            "INSERT INTO transactions(user_id,kind,amount,status,request_id) VALUES(?,?,?,'PENDING REVIEW',?)",
                            (u["id"], "ETB deposit request", amount, request_id)
                        )
                        con.commit()
                        print(f"\n[BINGO ALERT] NEW DEPOSIT REQUEST #{request_id}: player={u['phone']} amount={amount} ETB transaction_id={txid}. Verify receipt in Telebirr before approval.\n", flush=True)
                        flash("Deposit request submitted. Your balance will change only after your Bingo admin verifies and approves it.")
                        return redirect(url_for("wallet"))
                    except Exception as exc:
                        con.rollback()
                        if is_integrity_error(exc):
                            flash("That transaction ID has already been submitted.")
                        else:
                            app.logger.exception("Deposit receipt storage or database operation failed")
                            flash("We could not submit your deposit right now. Please try again or contact the administrator.")
                    finally:
                        con.close()

    account_index = random.randrange(len(PAYMENT_ACCOUNTS))
    account = PAYMENT_ACCOUNTS[account_index]
    safe_holder = html.escape(account["holder"])
    safe_number = html.escape(account["number"])
    choices = "".join(f"<button class='btn btn2' type='button' onclick=\"document.getElementById('amount').value='{v}'\">{v} ETB</button>" for v in [50,100,200,300,400,500,1000])
    return page(f"""<div class='panel'><h2>Deposit by Telebirr</h2><p>Send money manually to the account below, then submit your receipt. This app does not connect to or verify Telebirr automatically.</p><div class='tile'><h3>{safe_holder}</h3><div class='balance' id='telebirr-number'>{safe_number}</div><button class='btn btn2' type='button' onclick=\"(function(){{var n=document.getElementById('telebirr-number').textContent;if(navigator.clipboard&&navigator.clipboard.writeText){{navigator.clipboard.writeText(n).then(function(){{document.getElementById('copy-status').textContent='Copied!';}}).catch(function(){{var r=document.createRange();r.selectNodeContents(document.getElementById('telebirr-number'));var s=window.getSelection();s.removeAllRanges();s.addRange(r);document.getElementById('copy-status').textContent='Select and copy the number';}});}}else{{var r=document.createRange();r.selectNodeContents(document.getElementById('telebirr-number'));var s=window.getSelection();s.removeAllRanges();s.addRange(r);document.getElementById('copy-status').textContent='Select and copy the number';}}}})()\">COPY NUMBER</button><small id='copy-status'>Telebirr payment number · Copy before sending</small></div><form method='post' enctype='multipart/form-data'><input type='hidden' name='payment_account_index' value='{account_index}'><label>Choose amount (ETB)</label><div class='grid'>{choices}</div><input id='amount' class='field' name='amount' type='number' min='1' max='1000000' placeholder='Enter another amount' required><label>Telebirr transaction ID</label><input class='field' name='transaction_id' required maxlength='100'><label>Payment screenshot</label><input class='field' type='file' name='receipt' accept='image/png,image/jpeg,image/webp' required><button class='btn'>SUBMIT FOR VERIFICATION</button></form></div>""")

@app.route("/withdraw", methods=["GET", "POST"])
@login_required
def withdraw():
    u = current_user()
    if request.method == "POST":
        amount = _valid_amount(request.form.get("amount")); phone = request.form.get("telebirr_phone", "").strip(); holder = request.form.get("account_holder", "").strip()
        if not amount or amount < 300 or not re.fullmatch(r"(?:\+251|0)9\d{8}", phone.replace(" ", "")) or not holder:
            flash("Minimum withdrawal is 300 Birr. Enter a valid amount, Telebirr number and account holder name.")
        else:
            con=db()
            try:
                fresh=con.execute("SELECT balance FROM users WHERE id=?",(u["id"],)).fetchone()
                if not fresh or Decimal(str(fresh["balance"])) < Decimal(amount):
                    con.rollback(); flash("Insufficient available balance.")
                else:
                    con.execute("UPDATE users SET balance=balance-? WHERE id=?",(amount,u["id"]))
                    cur=con.execute("INSERT INTO money_requests(user_id,request_type,amount_etb,player_telebirr,account_holder,status) VALUES(?,?,?,?,?,'PENDING') RETURNING id",(u["id"],"withdrawal",amount,phone,holder))
                    request_id = int(cur.fetchone()["id"])
                    con.execute("INSERT INTO transactions(user_id,kind,amount,status,request_id) VALUES(?,?,?,'PENDING REVIEW',?)",(u["id"],"ETB withdrawal request",amount,request_id))
                    con.commit()
                    print(f"\n[BINGO ALERT] NEW WITHDRAWAL REQUEST #{request_id}: player={u['phone']} amount={amount} ETB send_to={holder} {phone}. Amount reserved pending admin action.\n",flush=True)
                    flash("Withdrawal request sent to the owner. The amount is reserved until paid or rejected."); return redirect(url_for("wallet"))
            finally: con.close()
    return page(f"""<div class='panel'><h2>Withdraw by Telebirr</h2><p>Enter the Telebirr number that should receive your withdrawal. The Bingo admin will send the money manually.</p><div class='muted'>AVAILABLE BALANCE</div><div class='balance'>{float(u['balance']):,.2f} ETB</div><form method='post'><label>Amount (ETB)</label><input class='field' name='amount' type='number' min='300' max='1000000' required><small>Minimum withdrawal: 300 Birr</small><label>Your Telebirr number</label><input class='field' name='telebirr_phone' type='tel' placeholder='09...' required><label>Account holder name</label><input class='field' name='account_holder' required><button class='btn'>REQUEST WITHDRAWAL</button></form></div>""")

# Read owner setup values at request time. Cloudflare bindings/secrets are only
# available on the Worker entrypoint, after this module has been imported.
def owner_setup_token():
    configured = os.environ.get("BINGO_ADMIN_SETUP_TOKEN", "").strip()
    if configured:
        return configured
    secret = os.environ.get("BINGO_SECRET", "").strip()
    if secret:
        return hashlib.sha256((secret + ":yegna-bingo-owner-setup").encode("utf-8")).hexdigest()
    return ""


def owner_phone():
    return os.environ.get("BINGO_ADMIN_PHONE", "").strip()

def normalize_owner_phone(value):
    value = re.sub(r"\s+", "", value or "")
    if value.startswith("0") and len(value) == 10:
        value = "+251" + value[1:]
    return value

def owner_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("admin_id"): return redirect(url_for("admin_login"))
        return fn(*args, **kwargs)
    return wrapped

@app.route("/admin-setup", methods=["GET", "POST"])
def owner_setup():
    con=db(); exists=con.execute("SELECT 1 FROM admin_accounts LIMIT 1").fetchone(); con.close()
    if exists: return "Owner setup is already complete.", 403
    if request.method == "POST":
        phone=request.form.get("phone", "").strip(); token=request.form.get("setup_token", ""); password=request.form.get("password", "")
        normalized=normalize_owner_phone(phone)
        if not hmac.compare_digest(token, owner_setup_token()) or normalized != normalize_owner_phone(owner_phone()) or len(password)<14:
            flash("Check the setup token, owner phone number and password (14+ characters).")
        else:
            con=db(); con.execute("INSERT INTO admin_accounts(phone,password_hash) VALUES(?,?)",(normalized,generate_password_hash(password))); con.commit(); con.close()
            print("[BINGO] Separate Bingo administrator account configured.",flush=True); return redirect(url_for("admin_login"))
    configured_phone = owner_phone()
    return page(f"<div class='panel'><h2>Initial Bingo admin setup</h2><p>Use the configured Bingo admin phone and one-time setup code. Create a strong admin password.</p><form method='post'><label>Owner phone</label><input class='field' name='phone' value='{html.escape(configured_phone, quote=True)}' required><label>One-time setup code</label><input class='field' name='setup_token' required><label>New admin password (14+ chars)</label><input class='field' type='password' name='password' minlength='14' required><button class='btn'>CREATE ADMIN LOGIN</button></form></div>")

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        phone=normalize_owner_phone(request.form.get("phone", ""))
        con=db(); a=con.execute("SELECT * FROM admin_accounts WHERE phone=?",(phone,)).fetchone(); con.close()
        if a and check_password_hash(a["password_hash"],request.form.get("password", "")):
            session.clear(); session["admin_id"]=a["id"]; session.permanent=True; return redirect(url_for("admin_dashboard"))
        flash("Administrator phone or password is incorrect.")
    return page("<div class='panel'><h2>Bingo Admin Login</h2><form method='post'><label>Owner phone</label><input class='field' name='phone' required><label>Admin password</label><input class='field' type='password' name='password' required><button class='btn'>ADMIN LOGIN</button></form></div>")

@app.route("/admin")
@owner_required
def admin_dashboard():
    # A paginated queue avoids loading an ever-growing request table at once.
    try:
        page_no = max(1, int(request.args.get("page", "1")))
    except (TypeError, ValueError):
        page_no = 1
    per_page = 25
    status_filter = request.args.get("status", "").upper()
    type_filter = request.args.get("type", "").lower()
    search_term = request.args.get("q", "").strip()[:80]
    if status_filter not in ("", "PENDING", "APPROVED", "PAID", "REJECTED"):
        status_filter = ""
    if type_filter not in ("", "deposit", "withdrawal"):
        type_filter = ""

    where = []
    params = []
    if status_filter:
        where.append("r.status=?"); params.append(status_filter)
    if type_filter:
        where.append("r.request_type=?"); params.append(type_filter)
    if search_term:
        where.append("(u.phone LIKE ? OR CAST(r.id AS TEXT)=? OR COALESCE(r.transaction_id,'') LIKE ?)")
        params.extend(("%" + search_term + "%", search_term, "%" + search_term + "%"))
    where_sql = (" WHERE " + " AND ".join(where)) if where else ""

    con = db()
    pending = con.execute("SELECT COUNT(*) n FROM money_requests WHERE status='PENDING'").fetchone()["n"]
    pending_deposits = con.execute("SELECT COUNT(*) n FROM money_requests WHERE status='PENDING' AND request_type='deposit'").fetchone()["n"]
    pending_withdrawals = con.execute("SELECT COUNT(*) n FROM money_requests WHERE status='PENDING' AND request_type='withdrawal'").fetchone()["n"]
    total = con.execute("SELECT COUNT(*) n FROM money_requests r JOIN users u ON u.id=r.user_id" + where_sql, params).fetchone()["n"]
    pages = max(1, (total + per_page - 1) // per_page)
    page_no = min(page_no, pages)
    offset = (page_no - 1) * per_page
    rows = con.execute(
        "SELECT r.*,u.phone AS player_phone FROM money_requests r JOIN users u ON u.id=r.user_id" +
        where_sql + " ORDER BY CASE r.status WHEN 'PENDING' THEN 0 ELSE 1 END,r.id DESC LIMIT ? OFFSET ?",
        params + [per_page, offset]
    ).fetchall()
    reset_rows = con.execute("SELECT r.id,r.status,r.created_at,u.phone AS player_phone FROM password_reset_requests r JOIN users u ON u.id=r.user_id WHERE r.status='PENDING' ORDER BY r.id DESC LIMIT 30").fetchall()
    con.close()

    cards = []
    for r in rows:
        extra = ("<p>Destination: " + html.escape(r["payment_account"] or "") + "</p><p>Transaction ID: " + html.escape(r["transaction_id"] or "") + "</p>"
                 if r["request_type"] == "deposit" else
                 "<p>Send to: " + html.escape(r["account_holder"] or "") + " · " + html.escape(r["player_telebirr"] or "") + "</p>")
        receipt = (f"<p><a href='{url_for('admin_receipt', request_id=r['id'])}'>View payment screenshot</a></p>" if r["screenshot_file"] else "")
        approve_text = ("APPROVE DEPOSIT AFTER TELEBIRR CHECK" if r["request_type"] == "deposit" else "MARK PAID AFTER SENDING TELEBIRR")
        actions = (f"<form method='post' action='{url_for('admin_decide',request_id=r['id'])}'><button class='btn' name='decision' value='approve'>{approve_text}</button><button class='btn btn2' name='decision' value='reject'>REJECT</button></form>" if r["status"] == "PENDING" else "")
        cards.append(f"<div class='panel'><b>#{r['id']} · {r['request_type'].upper()} · {r['amount_etb']} ETB</b><p>Player: {html.escape(r['player_phone'])}</p><p>Status: {html.escape(r['status'])} · {html.escape(r['created_at'])}</p>{extra}{receipt}{actions}</div>")

    reset_cards = []
    for rr in reset_rows:
        reset_cards.append(f"<div class='panel'><b>Password reset request #{rr['id']}</b><p>Player phone: {html.escape(rr['player_phone'])}</p><p>Submitted: {html.escape(rr['created_at'])}</p><p>Verify the player's identity using a contact method already associated with their account before issuing a code.</p><form method='post' action='{url_for('admin_issue_password_reset', request_id=rr['id'])}'><button class='btn' name='decision' value='issue'>VERIFY &amp; ISSUE ONE-TIME CODE</button></form></div>")
    reset_section = "<div class='section'><h2>PASSWORD RECOVERY</h2><small>Admin verification required</small></div>" + (''.join(reset_cards) if reset_cards else "<div class='panel'><p>No pending password-reset requests.</p></div>")

    filters = f"""<div class='panel'><h2>Request queue</h2>
    <form method='get' action='{url_for('admin_dashboard')}'>
      <label>Search player phone, request ID or transaction ID</label>
      <input class='field' name='q' value='{html.escape(search_term, quote=True)}' placeholder='Search requests'>
      <label>Status</label><select class='field' name='status'><option value=''>All statuses</option>{''.join(f"<option value='{v}' {'selected' if status_filter == v else ''}>{v}</option>" for v in ('PENDING','APPROVED','PAID','REJECTED'))}</select>
      <label>Request type</label><select class='field' name='type'><option value=''>All types</option><option value='deposit' {'selected' if type_filter == 'deposit' else ''}>Deposits</option><option value='withdrawal' {'selected' if type_filter == 'withdrawal' else ''}>Withdrawals</option></select>
      <button class='btn'>FILTER REQUESTS</button> <a class='btn btn2' href='{url_for('admin_dashboard')}'>CLEAR</a>
    </form></div>"""
    nav = "<div class='panel' style='display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap'>"
    nav += f"<span>Showing {((page_no-1)*per_page)+1 if total else 0}–{min(page_no*per_page,total)} of {total}</span>"
    if page_no > 1:
        nav += f"<a class='btn btn2' href='{url_for('admin_dashboard', page=page_no-1, q=search_term, status=status_filter, type=type_filter)}'>← Previous</a>"
    nav += f"<span>Page {page_no} / {pages}</span>"
    if page_no < pages:
        nav += f"<a class='btn' href='{url_for('admin_dashboard', page=page_no+1, q=search_term, status=status_filter, type=type_filter)}'>Next →</a>"
    nav += "</div>"
    dashboard = (f"<div class='panel'><h2>Bingo admin dashboard</h2><div class='balance'>{pending} pending requests</div>"
                 f"<p>{total} requests match the current filters. This page displays 25 at a time.</p>"
                 f"<p>Deposits awaiting Telebirr verification: <b>{pending_deposits}</b> · Withdrawals awaiting manual payment: <b>{pending_withdrawals}</b></p>"
                 "<p>Approve a deposit only after confirming the incoming Telebirr transaction. For a withdrawal, send the money first, then mark it paid. Rejection releases a reserved withdrawal balance.</p>"
                 f"<a href='{url_for('admin_logout')}'>Log out</a></div>")
    empty = "<div class='panel'>No requests match these filters.</div>" if not cards else ""
    return page(dashboard + reset_section + filters + nav + ''.join(cards) + empty + nav + "<script>setTimeout(function(){location.reload()},30000);</script>")

@app.route("/admin/password-reset/<int:request_id>/issue", methods=["POST"])
@owner_required
def admin_issue_password_reset(request_id):
    con = db()
    row = con.execute("SELECT id,user_id FROM password_reset_requests WHERE id=? AND status='PENDING'", (request_id,)).fetchone()
    if not row:
        con.close(); flash("That password-reset request is no longer pending."); return redirect(url_for("admin_dashboard"))
    code = secrets.token_urlsafe(9)
    digest = hashlib.sha256((code + app.secret_key).encode("utf-8")).hexdigest()
    con.execute("UPDATE password_reset_requests SET status='ISSUED',token_hash=?,expires_at=?,issued_at=CURRENT_TIMESTAMP WHERE id=?", (digest, time.time()+1800, request_id))
    con.commit(); con.close()
    flash("ONE-TIME RESET CODE for request #" + str(request_id) + ": " + code + " — verify the player first, share this code privately, and note it expires in 30 minutes. It will not be shown again.")
    return redirect(url_for("admin_dashboard"))

@app.route("/admin/receipt/<int:request_id>")
@owner_required
def admin_receipt(request_id):
    con = db()
    r = con.execute("SELECT screenshot_data,screenshot_mime FROM money_requests WHERE id=?", (request_id,)).fetchone()
    con.close()
    if not r or not r["screenshot_data"]:
        return "Receipt not found", 404
    from flask import Response
    return Response(bytes(r["screenshot_data"]), mimetype=r["screenshot_mime"] or "application/octet-stream")

def update_request_transaction(con, request_id, request_row, new_status):
    """Update the exact linked transaction; safely match one unique legacy row if needed."""
    cur = con.execute(
        "UPDATE transactions SET status=? WHERE request_id=? AND status='PENDING REVIEW'",
        (new_status, request_id),
    )
    if cur.rowcount:
        return
    # Older database rows predate request_id. Only update a legacy match when
    # exactly one candidate exists; never guess between duplicate amounts.
    kind = "ETB deposit request" if request_row["request_type"] == "deposit" else "ETB withdrawal request"
    candidates = con.execute(
        "SELECT id FROM transactions WHERE request_id IS NULL AND user_id=? AND kind=? AND amount=? AND status='PENDING REVIEW'",
        (request_row["user_id"], kind, request_row["amount_etb"]),
    ).fetchall()
    if len(candidates) == 1:
        con.execute(
            "UPDATE transactions SET status=?, request_id=? WHERE id=? AND request_id IS NULL",
            (new_status, request_id, candidates[0]["id"]),
        )


@app.route("/admin/request/<int:request_id>/decision", methods=["POST"])
@owner_required
def admin_decide(request_id):
    decision=request.form.get("decision")
    if decision not in ("approve","reject"): return "Invalid decision",400
    con=db()
    try:
        r=con.execute("SELECT * FROM money_requests WHERE id=? FOR UPDATE",(request_id,)).fetchone()
        if not r or r["status"]!="PENDING": con.rollback(); flash("Request is not pending."); return redirect(url_for("admin_dashboard"))
        if decision=="approve":
            if r["request_type"]=="deposit": con.execute("UPDATE users SET balance=balance+? WHERE id=?",(r["amount_etb"],r["user_id"]))
            new_status="APPROVED" if r["request_type"]=="deposit" else "PAID"
            update_request_transaction(con, request_id, r, new_status)
            con.execute("UPDATE money_requests SET status=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=?",(new_status,request_id))
        else:
            if r["request_type"]=="withdrawal": con.execute("UPDATE users SET balance=balance+? WHERE id=?",(r["amount_etb"],r["user_id"]))
            update_request_transaction(con, request_id, r, "REJECTED")
            con.execute("UPDATE money_requests SET status='REJECTED',reviewed_at=CURRENT_TIMESTAMP WHERE id=?",(request_id,))
        con.commit(); flash("Request updated. Player wallet and history were updated as appropriate.")
    finally: con.close()
    return redirect(url_for("admin_dashboard"))

@app.route("/admin/logout")
def admin_logout():
    session.pop("admin_id",None); return redirect(url_for("admin_login"))


@app.route("/history")
@login_required
def history():
    # Small pages keep the mobile view fast even with a long transaction table.
    try:
        page_no = max(1, int(request.args.get("page", "1")))
    except (TypeError, ValueError):
        page_no = 1
    page_size = 25
    uid = session["uid"]

    con = db()
    total = con.execute(
        "SELECT COUNT(*) FROM transactions WHERE user_id=?", (uid,)
    ).fetchone()[0]
    page_count = max(1, (total + page_size - 1) // page_size)
    page_no = min(page_no, page_count)
    rows = con.execute(
        """SELECT * FROM transactions
           WHERE user_id=? ORDER BY id DESC LIMIT ? OFFSET ?""",
        (uid, page_size, (page_no - 1) * page_size)
    ).fetchall()
    con.close()

    
    items = ""
    for r in rows:
        items += (
            "<div class='tile'><b>" + html.escape(str(r["kind"])) +
            "</b><p>" + f"{float(r['amount']):,.2f} ETB · " +
            html.escape(str(r["status"])) + " · " +
            html.escape(str(r["created_at"])) + "</p></div>"
        )
    if not items:
        items = "<p class='muted'>No wallet activity yet.</p>"


    nav = "<div class='section'><h2>Transaction history</h2><small>"
    nav += f"Page {page_no} of {page_count} · {total} records</small></div>"
    if page_no > 1:
        nav += f"<a class='btn btn2' href='{url_for('history', page=page_no - 1)}'>NEWER</a>"
    if page_no < page_count:
        nav += f"<a class='btn btn2' href='{url_for('history', page=page_no + 1)}'>OLDER</a>"
    return page(nav + items)


@app.route("/profile/password", methods=["POST"])
@login_required
def change_profile_password():
    password = request.form.get("password", "")
    confirm = request.form.get("confirm_password", "")
    if len(password) < 8:
        flash("Password must be at least 8 characters.")
    elif password != confirm:
        flash("Passwords do not match.")
    else:
        user = current_user()
        con = db()
        con.execute("UPDATE users SET password=? WHERE id=?",
                    (generate_password_hash(password), user["id"]))
        con.commit()
        con.close()
        flash("Your website password has been updated.")
    return redirect(url_for("profile"))


@app.route("/profile")
@login_required
def profile():
    u = current_user()
    return page(f"""
    <div class="panel">
     <h2>My profile</h2>
     <p>Phone: {html.escape(u['phone'])}</p>
     <p>Wallet balance: <b class="balance">{float(u['balance']):,.2f}</b></p>
     <h3>Set website password</h3>
     <form method="post" action="{url_for('change_profile_password')}">
      <label>New password (8+ characters)</label>
      <input class="field" type="password" name="password" minlength="8" autocomplete="new-password" required>
      <label>Confirm new password</label>
      <input class="field" type="password" name="confirm_password" minlength="8" autocomplete="new-password" required>
      <button class="btn btn2">UPDATE PASSWORD</button>
     </form>
     <form method="post" action="{url_for('logout')}">
      <button class="btn btn2" type="submit">LOG OUT</button>
     </form>
    </div>
    """)


# --------------------------------------------------
# GAMES
# --------------------------------------------------

@app.route("/games")
@login_required
def games():
    game_list = [
        ("🎰", "REDU Slots", "slots", "Spin the demo reels"),
        ("🍀", "Lucky Number", "lucky", "Choose a number"),
        ("🎲", "Dice", "dice", "Roll a virtual die"),
        ("🃏", "Lucky Cards", "cards", "Reveal a card"),
        ("🔵", "Plinko", "plinko", "Drop a virtual ball"),
        ("✈️", "Aviator Demo", "aviator", "Watch a demo flight"),
        ("🎱", "Bingo", "bingo", "Join the shared bingo round")
    ]

    tiles = ""
    for emoji, name, endpoint, desc in game_list:
        tiles += (
            f"<a class='tile' href='{url_for(endpoint)}'>"
            f"<div class='emoji'>{emoji}</div>"
            f"<h3>{name}</h3><p>{desc}</p></a>"
        )

    return page(
        "<div class='section'><h2>🎮 Game lobby</h2></div>"
        "<div class='grid'>" + tiles + "</div>"
    )


def game_page(title, emoji, description, result=""):
    return page(f"""
    <div class="panel">
     <div class="emoji" style="font-size:35px">{emoji}</div>
     <h2>{title}</h2>
     <p class="muted">{description}</p>
     {result}
     <a class="btn btn2" href="{url_for('bingo')}">BACK TO GAMES</a>
    </div>
    """)


@app.route("/lucky", methods=["GET", "POST"])
@login_required
def lucky():
    result = ""

    if request.method == "POST":
        pick = request.form.get("pick")
        if pick in ["1", "2", "3", "4", "5"]:
            drawn = random.randint(1, 5)
            message = "You matched!" if int(pick) == drawn else "Try again!"
            result = (
                f"<div class='msg'>You picked {pick}. "
                f"Number drawn: <b>{drawn}</b>. {message}</div>"
            )

    form = """
    <form method="post">
     <label>Choose a number from 1 to 5</label>
     <input class="field" type="number" name="pick" min="1" max="5" required>
     <button class="btn">DRAW NUMBER</button>
    </form>
    """

    return game_page("Lucky Number", "🍀", "A simple random-number demo.", form + result)


@app.route("/dice", methods=["GET", "POST"])
@login_required
def dice():
    result = ""
    if request.method == "POST":
        result = f"<div class='msg'>You rolled <b style='font-size:30px'>{random.randint(1,6)}</b></div>"

    return game_page(
        "Dice", "🎲", "Roll a virtual die. No stakes or prizes.",
        "<form method='post'><button class='btn'>ROLL DICE</button></form>" + result
    )


@app.route("/slots", methods=["GET", "POST"])
@login_required
def slots():
    result = ""

    if request.method == "POST":
        symbols = ["🍒", "🍋", "🔔", "⭐", "7️⃣"]
        reels = "　".join(random.choices(symbols, k=3))
        result = (
            "<div class='msg' style='font-size:32px'>" +
            reels + "</div><p>Demo spin complete. No credits were wagered.</p>"
        )

    return game_page(
        "REDU Slots", "🎰", "Spin three virtual reels.",
        "<form method='post'><button class='btn'>SPIN REELS</button></form>" + result
    )


@app.route("/cards", methods=["GET", "POST"])
@login_required
def cards():
    result = ""

    if request.method == "POST":
        card = random.choice(["A♠", "K♥", "Q♦", "J♣", "10♠", "7♥"])
        result = f"<div class='msg' style='font-size:30px'>{card}</div>"

    return game_page(
        "Lucky Cards", "🃏", "Reveal one random demo card.",
        "<form method='post'><button class='btn'>REVEAL CARD</button></form>" + result
    )


@app.route("/plinko", methods=["GET", "POST"])
@login_required
def plinko():
    result = ""

    if request.method == "POST":
        result = f"<div class='msg'>Your demo ball landed in lane <b>{random.randint(1,9)}</b>.</div>"

    return game_page(
        "Plinko", "🔵", "Drop a virtual ball through the board.",
        "<form method='post'><button class='btn'>DROP BALL</button></form>" + result
    )


@app.route("/aviator", methods=["GET", "POST"])
@login_required
def aviator():
    result = ""

    if request.method == "POST":
        result = (
            f"<div class='msg'>Demo flight ended at "
            f"<b>{random.uniform(1.0,8.0):.2f}x</b>. "
            "No cash-out or wager.</div>"
        )

    return game_page(
        "Aviator Demo", "✈️", "Watch a random flight multiplier. No wagering.",
        "<form method='post'><button class='btn'>START DEMO FLIGHT</button></form>" + result
    )


# --------------------------------------------------
# BINGO ENGINE — FIVE INDEPENDENT STAKE ROOMS
# Original visual layout, board, current-ball display, countdown, and controls
# are retained below. Only room state and stake-specific database queries differ.
# --------------------------------------------------
BINGO_STAKES = (5, 10, 25, 50, 100)
BINGO_CARTELA_COUNT = 500
BINGO_SELECT_SECONDS = 30
BINGO_START_SECONDS = 0
BINGO_CALL_INTERVAL = 2
BINGO_WINNER_SECONDS = 5


def get_bingo_state(con, stake, for_update=False):
    sql = "SELECT * FROM bingo_rooms WHERE stake_amount=?"
    if for_update:
        sql += " FOR UPDATE"
    return con.execute(sql, (int(stake),)).fetchone()


def parse_card(raw):
    values=[int(x) for x in (raw or '').split(',') if x.strip()]
    if len(values)==25: return [values[i:i+5] for i in range(0,25,5)]
    if len(values)==5:
        return [[values[0],0,0,0,0],[0,values[1],0,0,0],[0,0,0,0,0],[0,0,0,values[3],0],[0,0,0,0,values[4]]]
    return [[0]*5 for _ in range(5)]


def make_bingo_card(existing_cards=()):
    used=set(existing_cards)
    while True:
        cols=[random.sample(range(a,b),5) for a,b in ((1,16),(16,31),(31,46),(46,61),(61,76))]
        grid=[[cols[c][r] for c in range(5)] for r in range(5)]; grid[2][2]=0
        flat=[n for row in grid for n in row]
        if ','.join(map(str,flat)) not in used: return flat


def card_has_bingo(raw, called):
    grid=parse_card(raw); hit=lambda n:n==0 or n in called
    lines=list(grid)+[[grid[r][c] for r in range(5)] for c in range(5)]
    lines += [[grid[i][i] for i in range(5)],[grid[i][4-i] for i in range(5)]]
    return any(all(hit(n) for n in line) for line in lines)


def bingo_round_totals(con, round_no, stake):
    rows=con.execute("SELECT COUNT(*) AS entries,COALESCE(SUM(stake_amount),0) AS gross FROM bingo_cards WHERE round_no=? AND stake_amount=?",(int(round_no),int(stake))).fetchone()
    fees=con.execute("SELECT COALESCE(SUM(commission_amount),0) AS fees FROM bingo_commissions WHERE round_no=? AND stake_amount=?",(int(round_no),int(stake))).fetchone()['fees']
    gross_cents=int((Decimal(str(rows['gross']))*100).quantize(Decimal('1'),rounding=ROUND_HALF_UP))
    fee_cents=int((Decimal(str(fees))*100).quantize(Decimal('1'),rounding=ROUND_HALF_UP))
    return int(rows['entries']),gross_cents/100,fee_cents/100,max(0,gross_cents-fee_cents)/100


def update_bingo(stake=None):
    con=db()
    try:
        now=time.time()
        stakes=(int(stake),) if stake is not None else BINGO_STAKES
        for room_stake in stakes:
            state=get_bingo_state(con,room_stake,for_update=True)
            if not state:
                con.execute("INSERT INTO bingo_rooms(stake_amount,round_no,phase,phase_started) VALUES(?,1,'selecting',0)",(room_stake,)); continue
            elapsed=now-float(state['phase_started'])
            if state['phase']=='selecting' and float(state['phase_started'])>0 and elapsed>=BINGO_SELECT_SECONDS:
                con.execute("UPDATE bingo_rooms SET phase='calling',phase_started=? WHERE stake_amount=?",(now,room_stake))
            elif state['phase']=='starting' and elapsed>=BINGO_START_SECONDS:
                con.execute("UPDATE bingo_rooms SET phase='calling',phase_started=? WHERE stake_amount=?",(now,room_stake))
            elif state['phase']=='calling' and elapsed>=BINGO_CALL_INTERVAL:
                called=[int(x) for x in state['called'].split(',') if x.strip()]
                remaining=[n for n in range(1,76) if n not in called]
                if remaining: called.append(random.choice(remaining))
                con.execute("UPDATE bingo_rooms SET called=?,phase_started=? WHERE stake_amount=?",(','.join(map(str,called)),now,room_stake))
                if len(called)>=75: con.execute("UPDATE bingo_rooms SET phase='winner',winner_user=NULL,winner_card=NULL,phase_started=? WHERE stake_amount=?",(now,room_stake))
            elif state['phase']=='winner' and elapsed>=BINGO_WINNER_SECONDS:
                nxt=int(state['round_no'])+1
                con.execute("DELETE FROM bingo_cards WHERE round_no=? AND stake_amount=?",(state['round_no'],room_stake))
                con.execute("DELETE FROM bingo_commissions WHERE round_no=? AND stake_amount=?",(state['round_no'],room_stake))
                con.execute("UPDATE bingo_rooms SET round_no=?,phase='selecting',phase_started=?,called='',winner_user=NULL,winner_card=NULL WHERE stake_amount=?",(nxt,0,room_stake))
        con.commit()
    except Exception:
        con.rollback(); raise
    finally: con.close()


def bingo_page_url(): return url_for('bingo')


@app.route('/bingo', methods=['GET','POST'])
@login_required
def bingo():
    uid=int(session['uid']); now=time.time(); con=db()

    def post_response():
        # AJAX callers need an unambiguous acknowledgement after the database
        # transaction has completed. Traditional form posts keep their redirect.
        if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
            return jsonify({'ok': True})
        return redirect(bingo_page_url())

    user_row=con.execute("SELECT bingo_auto,balance FROM users WHERE id=?",(uid,)).fetchone()
    auto_bingo=bool(user_row['bingo_auto']) if user_row else False
    selected_stake=session.get('bingo_selected_stake')
    if selected_stake not in BINGO_STAKES: selected_stake=None
    if request.method=='GET' and request.args.get('choose')=='1':
        session.pop('bingo_selected_stake',None); selected_stake=None
    if request.method=='POST':
        action=request.form.get('action','')
        # The combined selection screen carries the chosen room stake with each
        # cartela action, so players do not need a separate price-selection page.
        if action in ('cartela','toggle_cartela','cancel_cartela'):
            posted_stake=request.form.get('stake', '')
            if posted_stake.isdigit() and int(posted_stake) in BINGO_STAKES:
                selected_stake=int(posted_stake)
                session['bingo_selected_stake']=selected_stake
        if action=='stake_step':
            # Step through the platform's existing stake rooms only.
            # Server-side handling works reliably in Telegram WebViews.
            raw_step=request.form.get('step','')
            if raw_step in ('-1','1'):
                current_stake = selected_stake if selected_stake in BINGO_STAKES else 5
                current_index = BINGO_STAKES.index(current_stake)
                next_index = max(0, min(len(BINGO_STAKES)-1, current_index + int(raw_step)))
                selected_stake = BINGO_STAKES[next_index]
                session['bingo_selected_stake'] = selected_stake
            con.close()
            return post_response()
        if action=='stake':
            raw=request.form.get('stake','')
            if raw.isdigit() and int(raw) in BINGO_STAKES:
                selected_stake=int(raw); session['bingo_selected_stake']=selected_stake
                flash(f'You selected the {selected_stake} Birr room. Now choose your cartela.')
            else: flash('Choose one of the available Birr amounts.')
            con.close(); return post_response()
        if action=='back_to_prices':
            session.pop('bingo_selected_stake',None); con.close(); return post_response()
        if action=='auto_bingo':
            enabled=request.form.get('enabled','0')=='1'
            con.execute('UPDATE users SET bingo_auto=? WHERE id=?',(1 if enabled else 0,uid)); con.commit()
            flash('Automatic BINGO announcement is ON.' if enabled else 'Manual BINGO mode is ON.')
            con.close(); return post_response()
        if action in ('cartela','toggle_cartela','cancel_cartela','claim'):
            if selected_stake not in BINGO_STAKES:
                flash('Choose your playing price first.'); con.close(); return post_response()
            stake=int(selected_stake); update_bingo(stake)
            try:
                room=get_bingo_state(con,stake,for_update=True); round_no=int(room['round_no'])
                if action in ('cartela','toggle_cartela'):
                    raw=request.form.get('card_no','')
                    if room['phase']!='selecting': raise ValueError('Cartela selection is closed for this room.')
                    if not raw.isdigit() or not 1<=int(raw)<=500: raise ValueError('Select a valid cartela number.')
                    card_no=int(raw)
                    owned=con.execute('SELECT id FROM bingo_cards WHERE round_no=? AND stake_amount=? AND user_id=? AND card_no=?',(round_no,stake,uid,card_no)).fetchone()
                    if owned:
                        con.execute('UPDATE users SET balance=balance+? WHERE id=?',(stake,uid))
                        con.execute("INSERT INTO transactions(user_id,kind,amount,status) VALUES(?,?,?,'COMPLETED')",(uid,f'BINGO_CANCEL_S{stake}_R{round_no}_C{card_no}',stake))
                        con.execute('DELETE FROM bingo_commissions WHERE round_no=? AND stake_amount=? AND user_id=? AND card_no=?',(round_no,stake,uid,card_no))
                        con.execute('DELETE FROM bingo_cards WHERE id=?',(owned['id'],))
                        flash(f'100% refund credited. Cartela #{card_no:03d} is available again.')
                    else:
                        if con.execute('SELECT 1 FROM bingo_cards WHERE round_no=? AND stake_amount=? AND card_no=?',(round_no,stake,card_no)).fetchone():
                            raise ValueError('That cartela is already taken in this room. Choose another.')
                        count=con.execute('SELECT COUNT(*) AS n FROM bingo_cards WHERE round_no=? AND stake_amount=? AND user_id=?',(round_no,stake,uid)).fetchone()['n']
                        if count>=3: raise ValueError('You can select up to 3 cartelas in this room.')
                        player=con.execute('SELECT balance FROM users WHERE id=?',(uid,)).fetchone()
                        if not player or Decimal(str(player['balance']))<Decimal(stake): raise ValueError('Not enough Birr in your wallet.')
                        existing=[r['numbers'] for r in con.execute('SELECT numbers FROM bingo_cards WHERE round_no=? AND stake_amount=?',(round_no,stake)).fetchall()]
                        nums=make_bingo_card(existing)
                        con.execute('UPDATE users SET balance=balance-? WHERE id=?',(stake,uid))
                        con.execute('INSERT INTO bingo_cards(round_no,user_id,card_no,numbers,stake_amount) VALUES(?,?,?,?,?)',(round_no,uid,card_no,','.join(map(str,nums)),stake))
                        if float(room['phase_started']) <= 0:
                            con.execute("UPDATE bingo_rooms SET phase_started=? WHERE stake_amount=? AND phase='selecting' AND phase_started<=0",(time.time(),stake))
                        con.execute("INSERT INTO transactions(user_id,kind,amount,status) VALUES(?,?,?,'COMPLETED')",(uid,f'BINGO_ENTRY_S{stake}_R{round_no}',stake))
                        fee=float((Decimal(stake)*Decimal('0.10')).quantize(Decimal('0.01')))
                        con.execute('INSERT INTO bingo_commissions(round_no,user_id,card_no,stake_amount,commission_amount) VALUES(?,?,?,?,?)',(round_no,uid,card_no,stake,fee))
                        flash(f'Cartela #{card_no:03d} reserved. Tap it again to cancel and receive a 100% refund.')
                elif action=='cancel_cartela':
                    if room['phase']!='selecting': raise ValueError('Cancellation is closed because this room has started.')
                    raw=request.form.get('card_no','')
                    if not raw.isdigit(): raise ValueError('Invalid cartela.')
                    card_no=int(raw)
                    card=con.execute('SELECT id FROM bingo_cards WHERE round_no=? AND stake_amount=? AND user_id=? AND card_no=?',(round_no,stake,uid,card_no)).fetchone()
                    if not card: raise ValueError('That cartela is not yours in this room.')
                    con.execute('UPDATE users SET balance=balance+? WHERE id=?',(stake,uid))
                    con.execute("INSERT INTO transactions(user_id,kind,amount,status) VALUES(?,?,?,'COMPLETED')",(uid,f'BINGO_CANCEL_S{stake}_R{round_no}_C{card_no}',stake))
                    con.execute('DELETE FROM bingo_commissions WHERE round_no=? AND stake_amount=? AND user_id=? AND card_no=?',(round_no,stake,uid,card_no))
                    con.execute('DELETE FROM bingo_cards WHERE id=?',(card['id'],))
                    flash(f'100% refund credited. Cartela #{card_no:03d} is available again in this room.')
                else:
                    cards=con.execute('SELECT * FROM bingo_cards WHERE round_no=? AND stake_amount=? AND user_id=? ORDER BY card_no',(round_no,stake,uid)).fetchall()
                    called_set={int(x) for x in room['called'].split(',') if x.strip()}
                    win=next((c for c in cards if card_has_bingo(c['numbers'],called_set)),None)
                    if room['phase']!='calling': raise ValueError('BINGO claims are only accepted while numbers are being called.')
                    if not win: raise ValueError('Not Bingo yet! None of your cartelas has a completed line.')
                    _,_,_,pool=bingo_round_totals(con,round_no,stake)
                    changed=con.execute("UPDATE bingo_rooms SET phase='winner',winner_user=?,winner_card=?,phase_started=? WHERE stake_amount=? AND phase='calling'",(uid,win['card_no'],time.time(),stake)).rowcount
                    if changed:
                        con.execute('UPDATE users SET balance=balance+? WHERE id=?',(pool,uid))
                        con.execute("INSERT INTO transactions(user_id,kind,amount,status) VALUES(?,?,?,'COMPLETED')",(uid,f'BINGO_PRIZE_S{stake}_R{round_no}',pool))
                        flash('BINGO! Your prize has been credited to your wallet!')
                con.commit()
            except Exception as exc:
                con.rollback()
                if isinstance(exc, ValueError):
                    flash(str(exc))
                elif is_integrity_error(exc):
                    flash('That cartela was just taken. Please choose another.')
                else:
                    con.close()
                    raise
            con.close(); return post_response()

    # First visit defaults to the existing 5 Birr room, while the inline
    # stepper lets the player change among the platform's existing room stakes.
    if selected_stake is None:
        selected_stake = 5
        session['bingo_selected_stake'] = selected_stake

    update_bingo(selected_stake)
    room=get_bingo_state(con,selected_stake)
    if room and room['phase']=='selecting' and float(room['phase_started'])<=0:
        con.execute("UPDATE bingo_rooms SET phase_started=? WHERE stake_amount=? AND phase='selecting' AND phase_started<=0",(time.time(),selected_stake))
        con.commit()
        room=get_bingo_state(con,selected_stake)
    round_no=int(room['round_no']); phase=room['phase']
    # Preserve the original automatic-BINGO preference, scoped to this room.
    if request.method == 'GET' and auto_bingo and phase == 'calling':
        try:
            latest=get_bingo_state(con,selected_stake)
            auto_cards=con.execute('SELECT * FROM bingo_cards WHERE round_no=? AND stake_amount=? AND user_id=? ORDER BY card_no',(int(latest['round_no']),selected_stake,uid)).fetchall()
            auto_called={int(x) for x in latest['called'].split(',') if x.strip()}
            auto_win=next((c for c in auto_cards if card_has_bingo(c['numbers'],auto_called)),None)
            if auto_win:
                _,_,_,auto_pool=bingo_round_totals(con,int(latest['round_no']),selected_stake)
                changed=con.execute("UPDATE bingo_rooms SET phase='winner',winner_user=?,winner_card=?,phase_started=? WHERE stake_amount=? AND phase='calling'",(uid,int(auto_win['card_no']),time.time(),selected_stake)).rowcount
                if changed:
                    con.execute('UPDATE users SET balance=balance+? WHERE id=?',(auto_pool,uid))
                    con.execute("INSERT INTO transactions(user_id,kind,amount,status) VALUES(?,?,?,'COMPLETED')",(uid,f"BINGO_PRIZE_S{selected_stake}_R{int(latest['round_no'])}",auto_pool))
            con.commit()
        except Exception:
            con.rollback(); con.close(); raise
        room=get_bingo_state(con,selected_stake); round_no=int(room['round_no']); phase=room['phase']
    mine=con.execute('SELECT * FROM bingo_cards WHERE round_no=? AND stake_amount=? AND user_id=? ORDER BY card_no',(round_no,selected_stake,uid)).fetchall()
    entries,gross_pool,commission_total,prize_pool=bingo_round_totals(con,round_no,selected_stake)
    taken_rows=con.execute('SELECT card_no FROM bingo_cards WHERE round_no=? AND stake_amount=?',(round_no,selected_stake)).fetchall()
    taken={int(r['card_no']) for r in taken_rows}; called=[int(x) for x in room['called'].split(',') if x.strip()]
    current_ball=called[-1] if called else None; winner_name=None
    if room['winner_user']:
        winner=con.execute('SELECT phone FROM users WHERE id=?',(room['winner_user'],)).fetchone()
        winner_name=('Player ' + winner['phone'][:3] + '•••••' + winner['phone'][-2:]) if winner else f"Player #{room['winner_user']}"
    balance=con.execute('SELECT balance FROM users WHERE id=?',(uid,)).fetchone()['balance']; con.close()
    s=room; saved_stake=int(selected_stake); my_stake=saved_stake
    elapsed=max(0,int(now-float(s['phase_started'])))

    # Shared countdown and state content.
    elapsed = max(0, int(now - float(s['phase_started'])))
    if phase == 'selecting':
        countdown = BINGO_SELECT_SECONDS if float(s['phase_started']) <= 0 else max(0, BINGO_SELECT_SECONDS - elapsed)
        phase_label = 'CARTELA SELECTION'
        phase_hint = 'Tap an available cartela to reserve it. Your selected cartela turns red. Tap it again to cancel and receive a 100% refund. Up to 3 cartelas.'
    elif phase == 'starting':
        countdown = max(0, BINGO_START_SECONDS - elapsed)
        phase_label = 'GAME STARTING'
        phase_hint = 'Cartela selection is closed. Get ready!'
    elif phase == 'calling':
        countdown = max(0, BINGO_CALL_INTERVAL - elapsed)
        phase_label = 'LIVE BINGO'
        phase_hint = 'Watch your card and call BINGO when you complete a line.'
    else:
        countdown = max(0, BINGO_WINNER_SECONDS - elapsed)
        phase_label = 'ROUND WINNER'
        phase_hint = 'The next cartela selection opens automatically.'

    # Render all selected personal 5×5 B-I-N-G-O cards.
    if mine:
        my_card_html = ""
        for card in mine:
            matrix = parse_card(card['numbers'])
            my_card_html += (
                f"<div class='subtle' style='margin:8px 0 4px'>CARTELA #{int(card['card_no']):03d}</div>"
                "<div class='ticket-head'><span>B</span><span>I</span><span>N</span>"
                "<span>G</span><span>O</span></div><div class='ticket-grid'>"
            )
            for row in matrix:
                for n in row:
                    hit = 'hit' if n == 0 or n in called else ''
                    my_card_html += f"<div class='ticket-cell {hit}'>{'★' if n == 0 else n}</div>"
            my_card_html += "</div>"
    else:
        my_card_html = (
            "<div class='empty-ticket'>Your personal 5×5 cartelas appear here after you select them.</div>"
        )


    # Full number board: 5 vertical columns, 15 numbers per B-I-N-G-O column.
    board_html = "<div class='call-board'>"
    for letter, lo, hi in [
        ('B', 1, 15), ('I', 16, 30), ('N', 31, 45),
        ('G', 46, 60), ('O', 61, 75)
    ]:
        board_html += f"<div class='call-column'><b>{letter}</b>"
        for n in range(lo, hi + 1):
            css = 'called' if n in called else ''
            board_html += f"<span class='{css}'>{n}</span>"
        board_html += "</div>"
    board_html += "</div>"

    recent_html = (
        ''.join(f"<span class='recent-ball'>{n}</span>" for n in reversed(called[-5:]))
        or "<span class='subtle'>Waiting for first call…</span>"
    )

    if phase == 'calling' and len(mine) > 0:
        auto_toggle = (
            "<form method='post' class='auto-bingo-form'><input type='hidden' name='action' value='auto_bingo'>"
            f"<input type='hidden' name='enabled' value='{0 if auto_bingo else 1}'>"
            f"<button class='auto-bingo-toggle {'enabled' if auto_bingo else ''}' type='submit'>"
            f"<span class='switch-dot'></span> AUTO BINGO: {'ON' if auto_bingo else 'OFF'} · TAP TO {'TURN OFF' if auto_bingo else 'TURN ON'}</button></form>"
        )
        if auto_bingo:
            claim_button = auto_toggle + "<div class='need-ticket'>Automatic BINGO checking is active.</div>"
        else:
            claim_button = auto_toggle + (
                "<form method='post' class='claim-form'>"
                "<input type='hidden' name='action' value='claim'>"
                "<button class='bingo-claim' type='submit'>✓ &nbsp; BINGO</button></form>"
            )
    elif phase == 'calling':
        claim_button = "<div class='need-ticket'>Reserve a cartela to play.</div>"
    else:
        claim_button = ""

    if phase == 'winner':
        if winner_name:
            winner_html = (
                "<div class='winner-screen has-winner'><div class='winner-confetti' aria-hidden='true'></div><div class='winner-crown'>♛</div>"
                "<div class='winner-title'>BINGO!</div>"
                f"<h2>{html.escape(winner_name)}</h2>"
                f"<p>Winning cartela #{int(s['winner_card'] or 0):03d}</p>"
                f"<strong>{prize_pool:,.2f} ETB</strong>"
                f"<p>New round in <b id='winnerTimer'>{countdown}</b> seconds</p></div>"
            )
        else:
            winner_html = (
                "<div class='winner-screen'><div class='winner-title'>ROUND COMPLETE</div>"
                "<h2>No winner this round</h2>"
                f"<p>New round in <b id='winnerTimer'>{countdown}</b> seconds</p></div>"
            )
    else:
        winner_html = ""

    if phase == 'winner':
        current_display = "BINGO"
    elif current_ball is None:
        current_display = "—"
    else:
        current_letter = (
            'B' if current_ball <= 15 else
            'I' if current_ball <= 30 else
            'N' if current_ball <= 45 else
            'G' if current_ball <= 60 else
            'O'
        )
        current_display = f"{current_letter}-{current_ball}" 
    stake_display = f"{my_stake} ETB" if my_stake is not None else (
        f"{saved_stake} ETB saved" if saved_stake in BINGO_STAKES else "—"
    )
    phase_caption = {
        'selecting': 'Cartela Selection',
        'starting': 'Game Starting',
        'calling': 'Number Calling',
        'winner': 'Winner Announcement'
    }.get(phase, phase.upper())

    # Stake and cartela selection are presented together on the same page.
    flow_ready = selected_stake in BINGO_STAKES
    if phase == 'selecting':
        cards_html = "<div class='cartela-grid'>"
        own_card_numbers = {int(card['card_no']) for card in mine}
        for card_no in range(1, BINGO_CARTELA_COUNT + 1):
            if card_no in own_card_numbers:
                cards_html += ("<form method='post' class='cartela-toggle-form'><input type='hidden' name='action' value='toggle_cartela'>"
                    f"<input type='hidden' name='stake' value='{selected_stake}'>"
                    f"<input type='hidden' name='card_no' value='{card_no}'>"
                    f"<button class='cartela-tile reserved' type='submit' aria-label='Cancel your reservation for cartela {card_no}' title='Tap again to cancel and receive a 100% refund'><b>{card_no:03d}</b></button></form>")
            elif card_no in taken or len(mine) >= 3:
                cards_html += f"<div class='cartela-tile taken'><b>{card_no:03d}</b></div>"
            else:
                cards_html += ("<form method='post' class='cartela-toggle-form'><input type='hidden' name='action' value='toggle_cartela'>"
                    f"<input type='hidden' name='stake' value='{selected_stake}'>"
                    f"<input type='hidden' name='card_no' value='{card_no}'>"
                    f"<button class='cartela-tile available' type='submit' aria-label='Reserve cartela {card_no}'><b>{card_no:03d}</b></button></form>")
        cards_html += "</div>"
        own_numbers = ''.join(f"<span class='selected-chip'>#{int(card['card_no']):03d}</span>" for card in mine)
        preview_html = "<div class='selected-previews'><h3>YOUR SELECTED CARTELA PREVIEW</h3>"
        for selected_card in mine:
            preview_matrix = parse_card(selected_card['numbers'])
            preview_html += f"<div class='preview-card'><b>CARTELA #{int(selected_card['card_no']):03d}</b><div class='preview-head'><span>B</span><span>I</span><span>N</span><span>G</span><span>O</span></div><div class='preview-grid'>"
            for preview_num in preview_matrix:
                for preview_cell in preview_num:
                    preview_html += f"<span>{'★' if preview_cell == 0 else preview_cell}</span>"
            preview_html += "</div></div>"
        preview_html += "</div>" if mine else ""
        select_section = ("<h2 class='section-title'>SELECT YOUR CARTELAS</h2>"
            "<div class='stake-picker'><span class='stake-picker-label'>PLAYING PRICE</span>"
            "<form method='post' class='stake-stepper' id='stakeStepForm'>"
            "<input type='hidden' name='action' value='stake_step'>"
            f"<input type='hidden' name='stake' id='stakeFormValue' value='{selected_stake}'>"
            "<button type='submit' class='stake-step' name='step' value='-1' aria-label='Decrease stake'>−</button>"
            f"<strong id='stakeValue' data-stake='{selected_stake}'>{selected_stake} <small>BIRR</small></strong>"
            "<button type='submit' class='stake-step' name='step' value='1' aria-label='Increase stake'>＋</button></form>"
            "<small class='stake-options-hint'>Choose 5, 10, 25, 50 or 100 Birr per cartela</small></div>"
            f"<div class='selection-countdown {'urgent' if countdown <= 10 else ''}' id='selectionCountdown' data-seconds='{countdown}'><span class='countdown-pulse'>●</span> CARTELA SELECTION CLOSES IN <strong id='selectionTimer'>{countdown:02d}</strong> SEC</div>"
            "<div class='legend'><span><b class='dot free'></b> Available</span><span><b class='dot own'></b> Yours (tap to cancel)</span><span><b class='dot locked'></b> Taken</span></div>"
            f"<p class='subtle'>Selected: <strong>{len(mine)} / 3</strong>. Your selected cartelas: {own_numbers or 'None yet'}.</p>"
            + cards_html + preview_html)
        phase_content = f"""<div class='selection-page'><div class='selection-heading'>CHOOSE YOUR PRICE & CARTELAS</div><div class='section-panel'>{select_section}</div></div>"""
    else:
        # Keep the live game / winner display visible after the required price choice.
        phase_content = "<div class='game-stage-spacer' aria-hidden='true'></div>"
        if phase == 'calling':
            phase_content += f"""<div class='stats-grid stats-stack'><div class='stat-card'><small>CARTELAS TAKEN</small><strong>{entries} / 500</strong></div><div class='stat-card'><small>DERASH</small><strong class='gold'>{prize_pool:,.2f} ETB</strong></div><div class='stat-card'><small>ROUND NUMBER</small><strong class='gold'>#{round_no}</strong></div><div class='stat-card'><small>YOUR STAKE</small><strong class='green'>{html.escape(stake_display)}</strong></div></div>
            <div class='live-row'><div class='live-panel'><h2 class='live-heading'>RECENT CALLS</h2><div class='recent-row'>{recent_html}</div></div><div class='live-panel'><h2 class='live-heading'>CURRENT NUMBER</h2><div class='current-ball'>{current_display}</div></div></div>
            <div class='game-layout'><div class='game-panel'><h3>YOUR CARTELAS ({len(mine)}/3)</h3>{my_card_html}{claim_button}</div><div class='game-panel'><h3>BINGO NUMBER BOARD</h3>{board_html}</div></div><div class='game-status'><b>GAME STATUS:</b><br>LIVE BINGO · {html.escape(phase_hint)}</div>"""
        elif phase == 'winner':
            phase_content += f"<div class='winner-page'>{winner_html}</div>"
        else:
            phase_content += f"<div class='game-status'>GAME STARTING · {html.escape(phase_hint)}<br>Round #{round_no}</div>"


    content = f"""
    <style>
    :root {{
      --b-bg:#04130f; --b-panel:#0d241c; --b-panel2:#17372b;
      --b-blue:#17b981; --b-cyan:#42e0a3; --b-green:#00d98b;
      --b-gold:#e9c779; --b-text:#f4f8ff; --b-muted:#9cb5ce;
    }}
    body {{
      background:radial-gradient(ellipse at 50% -15%,#14553c 0,transparent 46%),#030b08;
      color:var(--b-text); padding-bottom:82px;
    }}
    .top {{
      background:rgba(3,10,23,.97);border-bottom:1px solid #315c48;
      box-shadow:0 4px 24px #000000;
    }}
    .logo {{color:#f0d28b;text-shadow:0 0 8px #17b981,0 0 20px #17b98144}}
    .top-icon {{background:#101b2b;border-color:#80551d;color:#ffd36b}}
    .wrap {{width:min(100%,900px);padding:9px 9px 22px}}
    .bottom {{
      background:rgba(3,10,22,.98);border-top:1px solid #315c48;
      backdrop-filter:blur(12px);
    }}
    .bottom a {{color:#a9bdd2}}
    .bottom b {{color:#e9c779;text-shadow:0 0 10px #17b98144}}
    .bottom a {{color:#d9e6d9;min-height:58px;gap:5px;font-weight:700}}
    .bottom a svg {{width:27px;height:27px;fill:none;stroke:#e6c879;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}}
    .bottom a span {{font-size:10px}}
    .stake-gate {{max-width:620px;margin:18px auto;padding:24px 18px;border:1px solid #8a7547;border-radius:22px;background:radial-gradient(circle at 85% 0%,#176346 0,transparent 43%),linear-gradient(145deg,#123b2b,#06140f);text-align:center}}
    .stake-gate h1 {{color:#f4d58d;font-size:25px}}
    .stake-gate .stake-grid {{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin:20px 0}}
    .stake-gate .stake-choice {{min-height:76px;border:1px solid #987b42;border-radius:16px;background:linear-gradient(145deg,#174c36,#071910);color:#ffe3a0}}
    .stake-gate .stake-choice strong {{font-size:26px}}
    .stake-gate .stake-grid form:last-child {{grid-column:1/-1}}
    .game-stage-banner {{padding:14px 16px;margin:12px 0;border:1px solid #8a7547;border-radius:15px;background:linear-gradient(120deg,#123b2b,#071710);color:#f3d58f}}
    .bingo-app {{max-width:760px;margin:0 auto}}
    .stats-grid {{
      display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:7px;margin:7px 0;
    }}
    .stats-grid.stats-stack {{
      grid-template-columns:repeat(4,minmax(0,1fr));
    }}
    .stat-card {{
      min-width:0;text-align:center;padding:10px 4px;border-radius:15px;
      background:linear-gradient(145deg,#17372b,#071710);
      border:1px solid #315c48;box-shadow:inset 0 0 15px #17b98112,0 0 12px #17b98118;
    }}
    .stat-card small {{display:block;color:#b6c5b5;font-size:9px;font-weight:800;line-height:1.25}}
    .stat-card strong {{display:block;color:#42e0a3;font-size:clamp(13px,4vw,21px);font-weight:950;margin-top:5px;white-space:nowrap}}
    .stat-card .green {{color:#42e0a3}}
    .stat-card .gold {{color:#e9c779}}
    .phase-text {{font-size:9px;color:#d6e7f8;margin-top:3px}}
    .section-panel {{
      margin:10px 0;padding:11px;border-radius:17px;
      background:linear-gradient(145deg,#071a30,#041020);
      border:1px solid #315c48;box-shadow:0 0 15px #007bff14;
    }}
    .section-title {{font-size:clamp(13px,3.8vw,18px);margin:0 0 10px;font-weight:950;line-height:1.3}}
    .section-title i {{
      display:inline-grid;place-items:center;width:24px;height:24px;border-radius:50%;
      background:linear-gradient(140deg,#ffe078,#ffae22);color:#172033;font-style:normal;margin-right:5px;
    }}
    .subtle {{color:var(--b-muted);font-size:11px;line-height:1.45}}
    .stake-grid {{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:6px}}
    .stake-grid form {{margin:0;min-width:0}}
    .stake-choice {{
      width:100%;min-height:66px;border-radius:12px;border:1px solid #52785f;
      background:linear-gradient(145deg,#123b2b,#071710);color:#fff;cursor:pointer;
      box-shadow:inset 0 0 12px #008cff15;padding:7px 2px;
    }}
    .stake-choice strong {{display:block;font-size:clamp(18px,5vw,26px);color:#fff}}
    .stake-choice small {{display:block;color:#cbd9ce;font-size:9px;font-weight:900}}
    .cartela-grid {{
      display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:5px;
      max-height:48vh;overflow:auto;padding:3px;overscroll-behavior:contain;
    }}
    .cartela-grid form {{margin:0;min-width:0}}
    .cartela-tile {{
      width:100%;height:43px;border-radius:9px;display:grid;place-items:center;
      background:#071b30;border:1px solid #245174;color:#eaf6ff;font-size:12px;
    }}
    .cartela-tile.available {{cursor:pointer;border-color:#00a96d;background:#063526;touch-action:manipulation;-webkit-tap-highlight-color:transparent;pointer-events:auto}}
    .cartela-toggle-form {{touch-action:manipulation}}
    .cartela-tile.tap-pending {{filter:brightness(1.45);transform:scale(.96);outline:2px solid #42e0a3;outline-offset:1px}}
    .cartela-tile.available:active {{transform:scale(.95);background:#08764c}}
    .cartela-tile.taken {{background:#321b25;border-color:#8d3545;color:#a77b85;opacity:.78}}
    .selected-chip {{display:inline-block;margin:2px 3px;padding:4px 7px;border:1px solid #ff6474;border-radius:7px;color:#fff;background:#791d2b;font-weight:900}}
    .legend {{display:flex;gap:15px;font-size:10px;color:#d0e3f4;margin:5px 0}}
    .legend span {{display:flex;align-items:center;gap:5px}}
    .dot {{width:9px;height:9px;border-radius:50%;display:inline-block}}
    .dot.free {{background:#00d98b}} .dot.own {{background:#ff3047}} .dot.locked {{background:#ff5967}}
    .cartela-toggle-form {{margin:0;min-width:0}} .cartela-tile.reserved {{background:linear-gradient(145deg,#f04455,#a8172b);border:2px solid #ff8791;color:#fff;box-shadow:0 0 10px #ff304766}}\n    .cancel-cartela-form {{display:inline-block;margin:3px 4px 3px 0}} .cancel-cartela-btn {{border:1px solid #c85b62;border-radius:8px;background:#702b35;color:#fff;padding:7px 9px;font-size:10px;font-weight:900}} .reserved-note {{padding:11px;border:1px solid #00b978;border-radius:11px;color:#4dffb1;background:#062d25;font-size:11px;font-weight:900}}
    .round-title {{text-align:center;margin:12px 0 8px}}
    .round-title .eyebrow {{color:#e9c779;letter-spacing:3px;font-size:9px;font-weight:900}}
    .round-title h1 {{font-size:clamp(23px,7vw,34px);margin:5px 0;color:#f6f9ff;text-shadow:0 0 15px #7ccfff44}}
    .round-title p {{font-size:11px;color:#a8bfd7;margin:4px 0}}
    .live-row {{display:grid;grid-template-columns:1.25fr .9fr;gap:7px;margin:9px 0}}
    .live-panel {{
      min-width:0;padding:10px 7px;border:1px solid #087fbd;border-radius:15px;
      background:linear-gradient(145deg,#071b30,#041020);text-align:center;
    }}
    .live-heading {{font-size:clamp(10px,3vw,14px);font-weight:950;margin:0 0 8px}}
    .recent-row {{display:flex;justify-content:center;gap:5px;flex-wrap:nowrap}}
    .recent-ball {{
      width:clamp(28px,8vw,43px);height:clamp(28px,8vw,43px);flex:0 1 43px;
      border-radius:50%;display:grid;place-items:center;background:#08784f;color:#fff;
      border:2px solid #48ffb1;box-shadow:0 0 12px #00d98b77;font-weight:950;
      font-size:clamp(10px,3.2vw,16px);
    }}
    .current-ball {{
      width:clamp(70px,22vw,112px);height:clamp(70px,22vw,112px);margin:4px auto 0;
      border-radius:50%;display:grid;place-items:center;
      background:radial-gradient(circle,#fff 0 43%,#9effd0 48%,#00d982 70%,#00683f 100%);
      color:#061a1c;font-size:clamp(29px,9vw,48px);font-weight:1000;
      box-shadow:0 0 18px #00f59c,0 0 42px #00d98277;
    }}
    .current-ball.pop-call,.recent-ball.pop-call {{animation:numberPop .62s cubic-bezier(.18,.85,.25,1.35) both}}
    @keyframes numberPop {{
      0% {{transform:scale(.18) rotate(-18deg);opacity:0;filter:brightness(1.8)}}
      65% {{transform:scale(1.18) rotate(4deg);opacity:1;filter:brightness(1.25)}}
      100% {{transform:scale(1) rotate(0);opacity:1;filter:brightness(1)}}
    }}
    @media(prefers-reduced-motion:reduce) {{.current-ball.pop-call,.recent-ball.pop-call {{animation:none}}}}
    .game-layout {{display:grid;grid-template-columns:minmax(0,1.08fr) minmax(0,.92fr);gap:7px;align-items:start}}
    .game-panel {{
      min-width:0;padding:8px 6px;border-radius:15px;
      background:linear-gradient(145deg,#071a30,#041020);border:1px solid #315c48;
      box-shadow:0 0 14px #008cff12;
    }}
    .game-panel h3 {{font-size:clamp(10px,3.2vw,14px);margin:2px 0 9px;text-align:center;color:#e9c779;line-height:1.25}}
    .ticket-head,.ticket-grid {{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:1px}}
    .ticket-head span {{text-align:center;padding:7px 0;color:white;font-weight:1000;font-size:clamp(12px,3.8vw,19px);background:#0879e8}}
    .ticket-head span:nth-child(2) {{background:#5824e7}}
    .ticket-head span:nth-child(3) {{background:#a322df}}
    .ticket-head span:nth-child(4) {{background:#00bb68}}
    .ticket-head span:nth-child(5) {{background:#f18a13}}
    .ticket-cell {{
      min-width:0;aspect-ratio:1/1;display:grid;place-items:center;
      background:#07182c;border:1px solid #173b5d;color:#eff7ff;
      font-size:clamp(11px,3.4vw,18px);font-weight:850;
    }}
    .ticket-cell.hit {{background:#00a85d;color:#fff;box-shadow:inset 0 0 12px #aaffd977,0 0 8px #00d98b66}}
    .ticket-cell.free-cell {{color:#19d9ff}}
    .empty-ticket {{padding:24px 5px;text-align:center;font-size:10px;color:#9db5cc}}
    .claim-form {{margin:9px 0 0}}
    .bingo-claim {{
      width:100%;padding:12px 2px;border:1px solid #3eeaff;border-radius:12px;
      background:linear-gradient(100deg,#078eff,#064be8);color:#fff;
      font-size:clamp(15px,4.8vw,22px);font-weight:1000;
      box-shadow:0 0 18px #078eff77;cursor:pointer;
    }}
    .need-ticket {{padding:10px 2px;text-align:center;color:#9bb7cf;font-size:10px}}
    .call-board {{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:2px}}
    .call-column {{display:grid;grid-template-rows:27px repeat(15,minmax(22px,1fr));gap:2px;min-width:0}}
    .call-column>b {{
      display:grid;place-items:center;background:#0879e8;color:#fff;font-size:12px;
      border-radius:4px;font-weight:1000;
    }}
    .call-column:nth-child(2)>b {{background:#5824e7}}
    .call-column:nth-child(3)>b {{background:#a322df}}
    .call-column:nth-child(4)>b {{background:#00bb68}}
    .call-column:nth-child(5)>b {{background:#f18a13}}
    .call-column span {{
      display:grid;place-items:center;min-width:0;min-height:22px;
      background:#06162a;border:1px solid #173a5a;border-radius:4px;
      color:#c8d9e9;font-size:clamp(8px,2.7vw,12px);font-weight:700;
    }}
    .call-column span.called {{background:#00a85d;border-color:#4bffb3;color:#fff;box-shadow:0 0 7px #00d98b77;font-weight:1000}}
    .game-status {{
      margin:9px 0;padding:11px 9px;text-align:center;border:1px solid #315c48;
      border-radius:13px;background:#06172a;color:#e8f5ff;font-size:11px;
    }}
    .game-status b {{color:#ffc84f}}
    .selection-page,.winner-page {{max-width:760px;margin:18px auto;padding:12px;border:1px solid #315c48;border-radius:16px;background:#0d241c}}
    .selection-heading {{font-size:22px;font-weight:1000;text-align:center;color:#e9c779;margin:8px}}
    .selection-page>p {{text-align:center;color:#a8bfd7;font-size:12px}}
    .selected-previews {{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin:12px 0;padding:10px;border:1px solid #00b978;border-radius:12px;background:#06251f}}
    .selected-previews h3 {{grid-column:1/-1;color:#62ffc1;text-align:center;font-size:12px}}
    .preview-card {{min-width:0;max-width:none;margin:0;padding:6px;background:#06172a;border-radius:10px}}
    .preview-card>b {{display:block;text-align:center;color:#e9c779;font-size:11px;margin-bottom:5px}}
    .preview-head,.preview-grid {{display:grid;grid-template-columns:repeat(5,1fr);gap:2px}}
    .preview-head span {{text-align:center;padding:4px 0;background:#0879e8;color:white;font-weight:900;font-size:11px}}
    .preview-head span:nth-child(2) {{background:#5824e7}} .preview-head span:nth-child(3) {{background:#a322df}} .preview-head span:nth-child(4) {{background:#00bb68}} .preview-head span:nth-child(5) {{background:#f18a13}}
    .preview-grid span {{aspect-ratio:1;display:grid;place-items:center;background:#17372b;border:1px solid #234765;color:#fff;font-size:clamp(7px,2.2vw,12px);font-weight:800}}
    .auto-bingo-form {{margin:9px 0}}
    .auto-bingo-toggle {{width:100%;padding:11px;border:1px solid #54708c;border-radius:12px;background:#18283a;color:#eaf6ff;font-weight:900;font-size:12px}}
    .auto-bingo-toggle.enabled {{border-color:#00d98b;background:#063b2a;color:#69ffc0}}
    .switch-dot {{display:inline-block;width:11px;height:11px;border-radius:50%;background:#9bb0c5;margin-right:8px}}
    .auto-bingo-toggle.enabled .switch-dot {{background:#00d98b;box-shadow:0 0 9px #00d98b}}
    .winner-screen {{
      margin:12px 0;text-align:center;padding:23px 12px;border-radius:18px;
      background:radial-gradient(circle at 50% 25%,#145b49,#07182a 70%);
      border:1px solid #2ee99b;box-shadow:0 0 25px #00d98b33;
    }}
    .winner-crown {{font-size:40px;color:#ffcf58}}
    .winner-title {{font-size:clamp(36px,12vw,56px);font-weight:1000;letter-spacing:5px;color:#fff;text-shadow:0 0 20px #fff}}
    .winner-screen strong {{display:inline-block;margin:9px;padding:11px 18px;border:1px solid #ffc84f;border-radius:12px;color:#ffda77;font-size:24px}}
    .winner-screen p {{color:#d2e4f4;font-size:12px}}

    /* Compact typography and responsive winner reveal for narrow Telegram screens. */
    body.telegram-bingo-page {{font-family:Inter,"Noto Sans","Roboto",system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}}
    body.telegram-bingo-page .bingo-app {{font-size:13px;line-height:1.4}}
    body.telegram-bingo-page .section-title {{font-size:clamp(12px,3.4vw,16px)}}
    body.telegram-bingo-page .stat-card strong {{font-size:clamp(12px,3.6vw,18px)}}
    body.telegram-bingo-page .live-heading {{font-size:clamp(9px,2.8vw,12px)}}
    body.telegram-bingo-page .ticket-cell {{font-size:clamp(10px,3vw,16px)}}
    body.telegram-bingo-page .winner-page {{width:100%;max-width:100%;min-width:0;margin:8px auto;padding:clamp(7px,2.4vw,13px);overflow:visible}}
    body.telegram-bingo-page .winner-screen {{position:relative;isolation:isolate;width:100%;max-width:100%;min-width:0;box-sizing:border-box;margin:0;padding:clamp(14px,4vw,22px) clamp(10px,3vw,18px);overflow:hidden}}
    body.telegram-bingo-page .winner-title {{font-size:clamp(30px,9vw,50px);line-height:1.05;letter-spacing:clamp(1px,1vw,4px);overflow-wrap:anywhere}}
    body.telegram-bingo-page .winner-screen h2 {{max-width:100%;font-size:clamp(18px,5vw,25px);line-height:1.2;overflow-wrap:anywhere;word-break:break-word}}
    body.telegram-bingo-page .winner-crown {{font-size:clamp(30px,8vw,42px);line-height:1.1}}
    body.telegram-bingo-page .winner-screen strong {{max-width:100%;box-sizing:border-box;font-size:clamp(17px,4.8vw,22px);overflow-wrap:anywhere}}
    body.telegram-bingo-page .winner-screen p {{font-size:clamp(11px,3vw,12px);line-height:1.45;overflow-wrap:anywhere}}
    .winner-screen.celebrate-in {{animation:winnerEntrance .75s cubic-bezier(.18,.85,.25,1.2) both}}
    .winner-screen.celebrate-in .winner-crown {{animation:crownCelebrate 1.1s ease-in-out 2}}
    .winner-screen.celebrate-in .winner-title {{animation:winnerShine 1.8s ease-in-out infinite alternate}}
    .winner-confetti {{position:absolute;inset:0;z-index:-1;overflow:hidden;pointer-events:none}}
    .winner-confetti span {{position:absolute;top:-14px;width:7px;height:12px;border-radius:2px;opacity:0;animation:confettiFall var(--duration,3s) linear var(--delay,0s) forwards;will-change:transform,opacity}}
    @keyframes winnerEntrance {{0% {{transform:scale(.88) translateY(12px);opacity:0}} 100% {{transform:scale(1) translateY(0);opacity:1}}}}
    @keyframes crownCelebrate {{0%,100% {{transform:translateY(0) rotate(0)}} 35% {{transform:translateY(-10px) rotate(-9deg)}} 70% {{transform:translateY(-4px) rotate(8deg)}}}}
    @keyframes winnerShine {{from {{text-shadow:0 0 8px #fff,0 0 16px #ffe17a}} to {{text-shadow:0 0 18px #fff,0 0 34px #00e99a}}}}
    @keyframes confettiFall {{0% {{opacity:0;transform:translate3d(0,-10px,0) rotate(0)}} 10% {{opacity:1}} 100% {{opacity:.9;transform:translate3d(var(--drift,20px),105vh,0) rotate(var(--spin,600deg))}}}}
    @media(prefers-reduced-motion:reduce) {{
      .winner-screen.celebrate-in,.winner-screen.celebrate-in .winner-crown,.winner-screen.celebrate-in .winner-title,.winner-confetti span {{animation:none!important}}
    }}
    @media(min-width:650px) {{
      .wrap {{padding:16px}}
      .stats-grid {{gap:10px}}
      .stat-card {{padding:14px}}
      .game-layout {{grid-template-columns:1fr 1fr;gap:12px}}
      .game-panel {{padding:13px}}
      .call-column {{grid-template-rows:32px repeat(15,30px);gap:3px}}
      .call-column span {{font-size:13px}}
      .ticket-cell {{font-size:20px}}
    }}
    @media(max-width:360px) {{
      .wrap {{padding-left:5px;padding-right:5px}}
      .stats-grid {{gap:4px}}
      .stat-card {{padding:8px 2px}}
      .game-layout {{grid-template-columns:minmax(0,1.03fr) minmax(0,.97fr);gap:5px}}
      .game-panel {{padding:6px 4px}}
      .call-column {{grid-template-rows:23px repeat(15,20px);gap:1px}}
      .call-column span {{font-size:8px;border-radius:3px}}
      .ticket-head span {{padding:5px 0}}
    }}
    @media(prefers-reduced-motion:no-preference) {{
      .current-ball {{animation:pulseGlow 2.2s ease-in-out infinite}}
      @keyframes pulseGlow {{50% {{box-shadow:0 0 28px #00f59c,0 0 52px #00d98299}}}}
    }}
    /* Restore original Yegna Bingo dark navy/green/gold appearance. */
    :root {{
      --selection-green:#16b981;
      --selection-green-bright:#55e6b0;
      --selection-gold:#e9c779;
      --selection-panel:#071a2b;
    }}
    .stake-picker {{
      display:flex;flex-direction:column;align-items:center;gap:6px;margin:8px 0 13px;
      padding:12px 14px;border:1px solid #28634f;border-radius:16px;
      background:linear-gradient(145deg,#102c25,#071a20);
      box-shadow:0 6px 18px #0005;
    }}
    .stake-picker-label,.stake-options-hint {{
      font-size:10px;color:#c5d4cf;letter-spacing:1px;font-weight:800;
    }}
    .stake-stepper {{display:flex;align-items:center;justify-content:center;gap:18px;margin:0}}
    .stake-step {{
      width:44px;height:44px;border-radius:50%;border:1px solid #3c9d7d;
      background:linear-gradient(145deg,#14654d,#092b26);color:#eafff7;
      font-size:25px;font-weight:900;cursor:pointer;box-shadow:0 4px 12px #0005;
      touch-action:manipulation;
    }}
    .stake-step:active {{transform:scale(.94);filter:brightness(1.2)}}
    .stake-stepper strong {{
      min-width:105px;text-align:center;font-size:24px;color:#55e6b0;
      text-shadow:0 0 12px #00c98a55;
    }}
    .stake-stepper strong small {{font-size:10px;letter-spacing:1px;color:#e9c779}}
    .selection-countdown {{
      display:flex;justify-content:center;align-items:center;gap:7px;margin:10px auto 12px;
      padding:9px 12px;max-width:340px;border:1px solid rgba(83,228,184,.45);
      border-radius:14px;background:rgba(14,105,83,.18);color:#d9f7ed;
      font-size:10px;font-weight:900;letter-spacing:.6px;
      box-shadow:inset 0 1px rgba(255,255,255,.08),0 6px 18px #0003;
    }}
    .selection-countdown strong {{font-size:19px;color:#65f0bf;font-variant-numeric:tabular-nums}}
    .countdown-pulse {{color:#55edb7;animation:countPulse 1s ease-in-out infinite}}
    .selection-countdown.urgent {{
      border-color:#ff5264;background:rgba(130,12,32,.28);
      animation:countAlert .65s ease-in-out infinite alternate;
    }}
    .selection-countdown.urgent strong,.selection-countdown.urgent .countdown-pulse {{color:#ff5366}}
    @keyframes countPulse {{50%{{opacity:.35;transform:scale(.8)}}}}
    @keyframes countAlert {{to{{box-shadow:0 0 18px rgba(255,50,75,.38),inset 0 1px rgba(255,255,255,.1)}}}}
    .winner-page {{
      min-height:calc(100dvh - 170px);display:flex;align-items:center;justify-content:center;
      width:100%;max-width:760px;margin:0 auto;padding:12px;box-sizing:border-box;
    }}
    .winner-screen {{
      position:relative;width:min(100%,560px);margin:0 auto!important;min-height:250px;
      display:flex;flex-direction:column;align-items:center;justify-content:center;
      box-sizing:border-box;padding:clamp(18px,5vw,30px)!important;border-radius:24px;
      background:linear-gradient(145deg,#102a35,#071827)!important;
      border:1px solid #b18b4a!important;box-shadow:0 12px 34px #0008,0 0 24px #0a8f6b22!important;
      text-align:center;overflow:hidden;
    }}
    .winner-screen h2 {{font-size:clamp(17px,4.5vw,24px);overflow-wrap:anywhere}}
    .winner-screen strong {{color:#e9c779!important}}
    .winner-screen p {{color:#d2dfeb}}
    .winner-confetti {{z-index:0}}
    .winner-screen>*:not(.winner-confetti) {{position:relative;z-index:1}}
    .cartela-tile.available {{background:#0c624b!important;color:#eafff7!important}}
    .cartela-tile.taken {{background:#3b2630!important}}
    @media(max-width:420px) {{
      .winner-page {{min-height:calc(100dvh - 145px);padding:8px}}
      .winner-screen {{min-height:220px}}
    }}
    @media(prefers-reduced-motion:reduce) {{
      .countdown-pulse,.selection-countdown.urgent {{animation:none}}
    }}
    </style>

    <div class='bingo-app' data-bingo-phase='{phase}:{round_no}:{int(selected_stake or 0)}'>
      {phase_content}
    </div>
    <script>
      // Reliable Mini App interaction: cartela taps are never blocked by a poll.
      (function() {{
        if (window.__yegnaBingoLiveSyncInstalled) return;
        window.__yegnaBingoLiveSyncInstalled = true;
        const rootSelector = '.bingo-app';
        let actionBusy = false;
        let pollBusy = false;
        let pollTimer = null;
        let pollController = null;
        let lastUserActionAt = 0;
        let uiVersion = 0;

        function initBingoWidgets() {{
          const counter = document.getElementById('selectionCountdown');
          if (counter) {{
            if (counter._tick) clearInterval(counter._tick);
            let seconds = Math.max(0, Number(counter.dataset.seconds) || 0);
            const number = document.getElementById('selectionTimer');
            function paint() {{
              if (number) number.textContent = String(seconds).padStart(2, '0');
              counter.classList.toggle('urgent', seconds <= 10);
            }}
            paint();
            counter._tick = setInterval(function() {{
              seconds = Math.max(0, seconds - 1);
              paint();
              if (seconds <= 0) clearInterval(counter._tick);
            }}, 1000);
          }}

          const current = document.querySelector('.current-ball');
          if (current) {{
            const number = current.textContent.trim();
            const key = 'redu-bingo-last-call-' + {int(selected_stake or 0)} + '-' + {round_no};
            try {{
              const previous = sessionStorage.getItem(key);
              if (number && number !== '—' && number !== 'BINGO' && number !== previous) {{
                current.classList.add('pop-call');
                const latest = document.querySelector('.recent-row .recent-ball');
                if (latest) latest.classList.add('pop-call');
              }}
              if (number) sessionStorage.setItem(key, number);
            }} catch (e) {{}}
          }}

          const winner = document.querySelector('.winner-screen');
          if (winner) {{
            const celebrationKey = 'redu-bingo-winner-celebrated-' + {int(selected_stake or 0)} + '-' + {round_no};
            let remaining = Math.max(0, Number((document.getElementById('winnerTimer') || {{textContent:'0'}}).textContent) || 0);
            const timer = document.getElementById('winnerTimer');
            try {{
              if (sessionStorage.getItem(celebrationKey) !== '1' && winner.classList.contains('has-winner')) {{
                sessionStorage.setItem(celebrationKey, '1');
                winner.classList.add('celebrate-in');
                const layer = winner.querySelector('.winner-confetti');
                if (layer) {{
                  const colors = ['#ffd45e','#42e0a3','#ffffff','#ff6b8a','#64b8ff','#c58bff'];
                  for (let i = 0; i < 42; i++) {{
                    const piece = document.createElement('span');
                    piece.style.left = (Math.random() * 100) + '%';
                    piece.style.background = colors[i % colors.length];
                    piece.style.setProperty('--drift', ((Math.random() - .5) * 150) + 'px');
                    piece.style.setProperty('--spin', (360 + Math.random() * 900) + 'deg');
                    piece.style.setProperty('--delay', (Math.random() * .65) + 's');
                    piece.style.setProperty('--duration', (2.4 + Math.random() * 1.4) + 's');
                    layer.appendChild(piece);
                  }}
                }}
              }}
            }} catch (e) {{ winner.classList.add('celebrate-in'); }}
            if (winner._tick) clearInterval(winner._tick);
            winner._tick = setInterval(function() {{
              remaining = Math.max(0, remaining - 1);
              if (timer) timer.textContent = remaining;
              if (remaining <= 0) clearInterval(winner._tick);
            }}, 1000);
          }}
        }}

        function addTapFeedback(button) {{
          if (!button) return;
          button.classList.add('tap-pending');
          button.setAttribute('aria-busy', 'true');
        }}

        async function patchGameArea(response, expectedVersion) {{
          if (!response.ok) throw new Error('Game update failed (' + response.status + ')');
          const html = await response.text();
          if (expectedVersion !== undefined && expectedVersion !== uiVersion) return;
          const parsed = new DOMParser().parseFromString(html, 'text/html');
          const freshRoot = parsed.querySelector(rootSelector);
          const currentRoot = document.querySelector(rootSelector);
          if (!freshRoot || !currentRoot) throw new Error('Game view unavailable');
          currentRoot.innerHTML = freshRoot.innerHTML;
          currentRoot.setAttribute('data-bingo-phase', freshRoot.getAttribute('data-bingo-phase') || '');
          initBingoWidgets();
        }}

        function showActionNote(message) {{
          const root = document.querySelector(rootSelector);
          if (!root) return;
          const note = document.createElement('div');
          note.className = 'msg';
          note.textContent = message;
          root.prepend(note);
        }}

        function responseMessage(text) {{
          return String(text || '').replace(/<[^>]*>/g, ' ').replace(/\\s+/g, ' ').trim().slice(0, 180);
        }}

        async function refreshAfterAction(expectedVersion) {{
          const response = await fetch(window.location.pathname + window.location.search, {{
            method: 'GET', credentials: 'same-origin', cache: 'no-store',
            headers: {{'X-Requested-With': 'XMLHttpRequest', 'Cache-Control': 'no-cache'}}
          }});
          await patchGameArea(response, expectedVersion);
        }}

        // Remember the exact button clicked. FormData(form) works on older
        // Android WebViews; manually add the submit button's name/value.
        document.addEventListener('click', function(event) {{
          const button = event.target.closest('button[type="submit"],button:not([type])');
          if (!button || !button.form || !button.form.closest(rootSelector)) return;
          // Stake changes are calculated by the server from the session value.
          // Do not rewrite the action or hidden stake field here: doing so made
          // the browser submit a stale amount on repeated Telegram WebView taps.
          button.form.__yegnaSubmitter = button;
          lastUserActionAt = Date.now();
          if (button.classList.contains('cartela-tile')) addTapFeedback(button);
          else button.classList.add('tap-pending');
        }}, true);

        document.addEventListener('submit', async function(event) {{
          const form = event.target;
          if (!(form instanceof HTMLFormElement) || !form.closest(rootSelector)) return;
          if ((form.method || 'get').toLowerCase() !== 'post') return;
          event.preventDefault();
          if (actionBusy || form.dataset.submitting === '1') return;

          actionBusy = true;
          lastUserActionAt = Date.now();
          uiVersion += 1;
          const thisVersion = uiVersion;
          if (pollController) {{ pollController.abort(); pollController = null; }}
          const submitter = event.submitter || form.__yegnaSubmitter || null;
          const formData = new FormData(form);
          if (submitter && submitter.name && !formData.has(submitter.name)) {{
            formData.append(submitter.name, submitter.value);
          }}
          form.dataset.submitting = '1';
          const buttons = Array.from(form.querySelectorAll('button[type="submit"],button:not([type])'));
          buttons.forEach(button => {{ button.disabled = true; button.setAttribute('aria-busy', 'true'); }});
          try {{
            const response = await fetch(form.getAttribute('action') || window.location.pathname, {{
              method: 'POST', body: formData,
              credentials: 'same-origin', cache: 'no-store', redirect: 'follow',
              headers: {{'X-Requested-With': 'XMLHttpRequest', 'Accept': 'application/json'}}
            }});
            const responseText = await response.text();
            if (!response.ok) {{
              const detail = responseMessage(responseText);
              throw new Error('Server returned ' + response.status + (detail ? ': ' + detail : ''));
            }}
            let acknowledgement;
            try {{ acknowledgement = JSON.parse(responseText); }}
            catch (parseError) {{ throw new Error('The server reply was not a valid confirmation.'); }}
            if (!acknowledgement || acknowledgement.ok !== true) {{
              throw new Error((acknowledgement && acknowledgement.message) || 'The server did not confirm this action.');
            }}
            // The server has confirmed the POST. Load the authoritative page state.
            try {{
              await refreshAfterAction(thisVersion);
            }} catch (refreshError) {{
              console.warn('Action saved; refreshing the Mini App view:', refreshError);
              window.location.reload();
            }}
          }} catch (error) {{
            if (error.name !== 'AbortError') {{
              console.error('Yegna Bingo action could not be confirmed:', error);
              // Never automatically repeat a cartela toggle: its second POST
              // could cancel/refund the cartela. Reconcile from the server instead.
              try {{
                await refreshAfterAction(thisVersion);
                showActionNote('Game status refreshed. Check whether the cartela is marked Yours before tapping it again. ' + error.message);
              }} catch (syncError) {{
                showActionNote('Your tap could not be confirmed. Do not tap the same cartela again yet. Refresh or reopen the Mini App, then check whether it is marked Yours.');
              }}
            }}
          }} finally {{
            actionBusy = false;
            form.dataset.submitting = '0';
            buttons.forEach(button => {{ button.disabled = false; button.removeAttribute('aria-busy'); button.classList.remove('tap-pending'); }});
          }}
        }});

        async function backgroundRefresh() {{
          if (pollBusy || actionBusy || document.visibilityState !== 'visible') return;
          // Do not replace the DOM immediately after a user's tap.
          if (Date.now() - lastUserActionAt < 1400) return;
          pollBusy = true;
          const versionAtStart = uiVersion;
          pollController = new AbortController();
          try {{
            const response = await fetch(window.location.pathname + window.location.search, {{
              method: 'GET', credentials: 'same-origin', cache: 'no-store',
              signal: pollController.signal,
              headers: {{'X-Requested-With': 'XMLHttpRequest', 'Cache-Control': 'no-cache'}}
            }});
            if (!actionBusy && versionAtStart === uiVersion) await patchGameArea(response, versionAtStart);
          }} catch (error) {{
            if (error.name !== 'AbortError') console.warn('Yegna Bingo background sync paused:', error);
          }} finally {{
            pollBusy = false;
            pollController = null;
          }}
        }}

        pollTimer = setInterval(backgroundRefresh, 5000);
        document.addEventListener('visibilitychange', function() {{
          if (document.visibilityState === 'visible') backgroundRefresh();
        }});
        window.addEventListener('online', backgroundRefresh);
        window.addEventListener('pageshow', function() {{
          if (document.visibilityState === 'visible') backgroundRefresh();
        }});
        initBingoWidgets();
      }})();
    </script>
    """
    response = app.make_response(page(content))
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    return response


@app.before_request
def standalone_bingo_route_guard():
    allowed = {"home", "healthz", "register", "login", "logout", "wallet", "deposit", "withdraw",
               "owner_setup", "admin_login", "admin_dashboard", "admin_receipt", "admin_decide",
               "admin_logout", "history", "profile", "bingo", "static",
               # Explicitly allow the password-recovery routes; otherwise the
               # standalone route guard turns their valid Flask routes into 404s.
               "forgot_password", "reset_password", "admin_issue_password_reset", "wallet_balance_api",
               # Telegram endpoints must pass this allow-list; otherwise webhook
               # updates and Mini App authentication are all rejected with 404.
               "telegram_webhook", "telegram_mini_app", "telegram_mini_app_auth", "bingo_banner_asset"}
    if request.endpoint and request.endpoint not in allowed:
        return "Not found", 404

# --------------------------------------------------
# START SERVER
# --------------------------------------------------

def register_telegram_webhook():
    """Register the webhook on first application request when configured."""
    token = telegram_bot_token()
    webhook_url = telegram_webhook_url()
    if not token or not webhook_url.startswith("https://"):
        print("[TELEGRAM] Webhook not auto-registered: configure TELEGRAM_BOT_TOKEN and a public HTTPS URL.", flush=True)
        return

    payload = {
        "url": webhook_url,
        "allowed_updates": ["message"]
    }
    secret = os.environ.get("TELEGRAM_WEBHOOK_SECRET", "").strip()
    if secret:
        payload["secret_token"] = secret

    try:
        telegram_api("setWebhook", payload)
        print("[TELEGRAM] Webhook registered: {}".format(webhook_url), flush=True)
    except Exception as exc:
        # Startup must not fail just because Telegram is temporarily unavailable.
        print("[TELEGRAM] Webhook registration failed: {}".format(exc), flush=True)




@app.route('/bingo-banners/<path:filename>')
def bingo_banner_asset(filename):
    allowed={'play-win.webp','choose-cartela.webp','live-bingo.webp','big-winner.webp','be-a-big-winner.webp'}
    if filename not in allowed:
        return ('Not found',404)
    project_root=os.path.dirname(BASE_DIR)
    candidates=(
        os.path.join(project_root,'static','banners'),
        os.path.join(BASE_DIR,'static','banners'),
        project_root,
        BASE_DIR,
    )
    for folder in candidates:
        if os.path.isfile(os.path.join(folder,filename)):
            return send_from_directory(folder,filename)
    return ('Banner image not found',404)

# Cloudflare snapshots Worker modules at deploy time. Do not open a database
# connection during module import; initialize the schema on the first live request.
_runtime_initialized = False

@app.before_request
def initialize_runtime_once():
    global _runtime_initialized
    if not _runtime_initialized:
        setup()
        register_telegram_webhook()
        _runtime_initialized = True

if __name__ == "__main__":
    setup()
    register_telegram_webhook()
    _runtime_initialized = True
    print("\n[YEGNA BINGO BUILD] Telegram Mini App contact login enabled; website password login retained.", flush=True)
    _con = db()
    _has_admin = _con.execute("SELECT 1 FROM admin_accounts LIMIT 1").fetchone()
    _con.close()
    if not _has_admin:
        print("\n[BINGO OWNER SETUP] Open http://127.0.0.1:5000/admin-setup\nONE-TIME SETUP CODE: " + owner_setup_token() + "\nBingo admin phone: " + owner_phone() + "\n", flush=True)
    # Pydroid 3: open http://127.0.0.1:5000 in the phone browser.
    # Change BINGO_HOST / BINGO_PORT only when intentionally needed.
    app.run(
        host=os.environ.get("BINGO_HOST", "0.0.0.0"),
        port=int(os.environ.get("BINGO_PORT", "5000")),
        debug=False,
        use_reloader=False,
        threaded=True
    )
   
