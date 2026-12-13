"""CanteenCard - the campus canteen card.

Practice app for the EPITA Computer Security course.
Do not deploy this anywhere real.
"""
import os
import json
import hmac
import time
import base64
import hashlib
import secrets
import subprocess
from datetime import timedelta
from decimal import Decimal, InvalidOperation

import psycopg2
import psycopg2.extras
from flask import (
    Flask, request, session, redirect, url_for,
    render_template, jsonify, flash, g,
)
from werkzeug.security import check_password_hash, generate_password_hash

# --- Configuration ------------------------------------------------------------
DB_HOST = os.environ.get("DB_HOST", "db")
DB_NAME = os.environ.get("DB_NAME", "canteencard")
DB_USER = os.environ.get("DB_USER", "canteencard")
DB_PASSWORD = os.environ.get("POSTGRES_PASSWORD", "")
JWT_SECRET = os.environ.get("JWT_SECRET", "supersecret")


def signing_key(name):
    value = os.environ.get(name)
    if not value:
        return secrets.token_bytes(32)
    key = value.encode()
    if len(key) < 32:
        raise RuntimeError(f"{name} must contain at least 32 bytes")
    return key

LOG_FILE = os.environ.get("CANTEENCARD_LOG", "/var/log/canteencard/app.log")
EXPORT_DIR = "/app/exports/"

app = Flask(__name__)
SESSION_DURATION = timedelta(hours=8)
app.config.update(
    SECRET_KEY=signing_key("SECRET_KEY"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=SESSION_DURATION,
)


def log(msg):
    try:
        with open(LOG_FILE, "a") as fh:
            fh.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}\n")
    except OSError:
        pass


# --- Database -----------------------------------------------------------------
def get_db():
    conn = psycopg2.connect(
        host=DB_HOST, dbname=DB_NAME, user=DB_USER, password=DB_PASSWORD,
        cursor_factory=psycopg2.extras.RealDictCursor,
    )
    conn.autocommit = True
    return conn


def query(sql, params=None):
    """Run one statement and return all rows (an empty list for writes)."""
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute(sql, params)
        return cur.fetchall() if cur.description else []
    finally:
        conn.close()


# --- Passwords ----------------------------------------------------------------
LEGACY_PASSWORD_PREFIX = "md5-wrapped:"
DUMMY_PASSWORD_HASH = generate_password_hash("unused login placeholder", method="scrypt")


def upgrade_password_storage():
    # Keep existing passwords usable without leaving raw legacy hashes in the database.
    rows = query("SELECT id, password FROM users WHERE password ~ '^[0-9a-f]{32}$'")
    for row in rows:
        legacy_hash = row["password"]
        wrapped = LEGACY_PASSWORD_PREFIX + generate_password_hash(legacy_hash, method="scrypt")
        query("UPDATE users SET password = %s WHERE id = %s AND password = %s",
              (wrapped, row["id"], legacy_hash))


def verify_password(user, password):
    if user is None:
        check_password_hash(DUMMY_PASSWORD_HASH, password)
        return False
    stored = user["password"]
    if not stored.startswith(LEGACY_PASSWORD_PREFIX):
        return check_password_hash(stored, password)

    # Upgrade accounts whose original plaintext is available only at login.
    legacy_hash = hashlib.md5(password.encode(), usedforsecurity=False).hexdigest()
    if not check_password_hash(stored.removeprefix(LEGACY_PASSWORD_PREFIX), legacy_hash):
        return False
    query("UPDATE users SET password = %s WHERE id = %s AND password = %s",
          (generate_password_hash(password, method="scrypt"), user["id"], stored))
    return True


# --- Browser sessions ---------------------------------------------------------
def init_sessions():
    query("""
        CREATE TABLE IF NOT EXISTS auth_sessions (
            id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            expires_at TIMESTAMPTZ NOT NULL
        )
    """)


def lookup_session(session_id):
    rows = query(
        "SELECT u.id AS user_id, u.username, u.role FROM auth_sessions AS s "
        "JOIN users AS u ON u.id = s.user_id WHERE s.id = %s AND s.expires_at > NOW()",
        (session_id,),
    )
    return rows[0] if rows else None


@app.before_request
def load_browser_identity():
    session_id = session.get("auth_session_id")
    g.browser_identity = lookup_session(session_id) if session_id else None
    if g.browser_identity is not None:
        if any(session.get(key) != value for key, value in g.browser_identity.items()):
            session.update(g.browser_identity)
    elif session_id or "user_id" in session:
        session.clear()


def end_session():
    session_id = session.get("auth_session_id")
    if session_id:
        query("DELETE FROM auth_sessions WHERE id = %s", (session_id,))
    session.clear()


def start_session(user):
    end_session()
    session_id = secrets.token_urlsafe(32)
    query("DELETE FROM auth_sessions WHERE expires_at <= NOW()")
    query("INSERT INTO auth_sessions (id, user_id, expires_at) VALUES (%s, %s, NOW() + %s)",
          (session_id, user["id"], SESSION_DURATION))
    session.update(auth_session_id=session_id, user_id=user["id"],
                   username=user["username"], role=user["role"])


# --- API tokens (JWT, HS256) --------------------------------------------------
def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(s: str) -> bytes:
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def _sign(signing_input: str) -> str:
    digest = hmac.new(JWT_SECRET.encode(), signing_input.encode(), hashlib.sha256).digest()
    return _b64url(digest)


def make_jwt(payload: dict) -> str:
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64url(json.dumps(payload).encode())
    return f"{header}.{body}.{_sign(header + '.' + body)}"


def verify_jwt(token: str):
    """Return the payload of a valid token, or None."""
    try:
        header_b64, body_b64, signature = token.split(".")
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(body_b64))
    except Exception:
        return None
    if header.get("alg") != "HS256":
        return None
    if not hmac.compare_digest(_sign(header_b64 + "." + body_b64), signature):
        return None
    return payload


def current_identity():
    """The caller: from a Bearer token if there is one, else from the session."""
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return verify_jwt(auth[7:].strip())
    return g.browser_identity


def login_required(role=None):
    identity = g.browser_identity
    return identity is not None and (role is None or identity["role"] == role)


def parse_amount(text):
    """Read a money amount typed by the user. Returns None if it is not a number."""
    try:
        return Decimal(text).quantize(Decimal("0.01"))
    except (InvalidOperation, TypeError):
        return None


# --- Login --------------------------------------------------------------------
@app.route("/")
def index():
    role = session.get("role")
    if role == "student":
        return redirect(url_for("wallet"))
    if role == "cashier":
        return redirect(url_for("cashier"))
    if role == "admin":
        return redirect(url_for("admin"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        rows = query(
            "SELECT id, username, role, password FROM users WHERE username = %s",
            (username,),
        )
        user = rows[0] if rows else None
        if verify_password(user, password):
            start_session(user)
            session["token"] = make_jwt({
                "user_id": user["id"], "username": user["username"], "role": user["role"],
            })
            log(f"login success user={user['username']} role={user['role']}")
            return redirect(url_for("index"))
        error = "Wrong username or password."
        log(f"login failure username={username!r}")
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    end_session()
    return redirect(url_for("login"))


# --- Student: wallet, transfers, search ---------------------------------------
@app.route("/wallet")
def wallet():
    if not login_required("student"):
        return redirect(url_for("login"))
    me = session["user_id"]
    balance = query("SELECT balance FROM users WHERE id = %s", (me,))[0]["balance"]
    history = query(
        "SELECT t.id, t.kind, t.amount, t.message, t.created_at, "
        "f.username AS sender, d.username AS receiver "
        "FROM transactions t JOIN users f ON f.id = t.from_id "
        "JOIN users d ON d.id = t.to_id "
        "WHERE t.from_id = %s OR t.to_id = %s ORDER BY t.id DESC",
        (me, me),
    )
    return render_template("wallet.html", balance=balance, history=history,
                           token=session.get("token"))


@app.route("/transfer", methods=["POST"])
def transfer():
    if not login_required("student"):
        return redirect(url_for("login"))
    me = session["user_id"]
    amount = parse_amount(request.form.get("amount"))
    message = request.form.get("message", "")
    friend = query(
        "SELECT id FROM users WHERE username = %s AND role = 'student'",
        (request.form.get("to", "").strip(),),
    )
    if amount is None or not friend or friend[0]["id"] == me:
        flash("Transfer refused: check the name and the amount.")
        return redirect(url_for("wallet"))
    query("UPDATE users SET balance = balance - %s WHERE id = %s", (amount, me))
    query("UPDATE users SET balance = balance + %s WHERE id = %s", (amount, friend[0]["id"]))
    query(
        "INSERT INTO transactions (kind, from_id, to_id, amount, message) "
        "VALUES ('transfer', %s, %s, %s, %s)",
        (me, friend[0]["id"], amount, message),
    )
    log(f"transfer from={session['username']} to_id={friend[0]['id']} amount={amount}")
    flash("Money sent.")
    return redirect(url_for("wallet"))


@app.route("/search")
def search():
    if not login_required():
        return redirect(url_for("login"))
    q = request.args.get("q", "")
    results, error = [], None
    if q:
        sql = (
            "SELECT id, username FROM users "
            "WHERE role = 'student' AND username ILIKE '%" + q + "%' "
            "ORDER BY username"
        )
        try:
            results = query(sql)
        except Exception as e:
            error = f"Search error: {e}"
    return render_template("search.html", q=q, results=results, error=error)


@app.route("/api/receipt/<int:receipt_id>")
def api_receipt(receipt_id):
    ident = current_identity()
    if not ident:
        return jsonify({"error": "unauthorized"}), 401
    rows = query(
        "SELECT t.id, t.kind, t.amount, t.message, t.created_at, "
        "f.username AS sender, d.username AS receiver "
        "FROM transactions t JOIN users f ON f.id = t.from_id "
        "JOIN users d ON d.id = t.to_id WHERE t.id = %s",
        (receipt_id,),
    )
    if not rows:
        return jsonify({"error": "not found"}), 404
    receipt = rows[0]
    receipt["amount"] = str(receipt["amount"])
    receipt["created_at"] = receipt["created_at"].isoformat(sep=" ", timespec="seconds")
    return jsonify(receipt)


# --- Cashier: top-ups ---------------------------------------------------------
def credit_card(cashier_id, username, amount):
    """Add money to a student card. Returns False if the card does not exist."""
    card = query(
        "SELECT id FROM users WHERE username = %s AND role = 'student'", (username,),
    )
    if not card:
        return False
    query("UPDATE users SET balance = balance + %s WHERE id = %s", (amount, card[0]["id"]))
    query(
        "INSERT INTO transactions (kind, from_id, to_id, amount, message) "
        "VALUES ('topup', %s, %s, %s, 'Top-up at the desk')",
        (cashier_id, card[0]["id"], amount),
    )
    log(f"topup by_id={cashier_id} card={username} amount={amount}")
    return True


@app.route("/cashier")
def cashier():
    if not login_required("cashier"):
        return redirect(url_for("login"))
    topups = query(
        "SELECT t.id, t.amount, t.created_at, f.username AS cashier, d.username AS card "
        "FROM transactions t JOIN users f ON f.id = t.from_id "
        "JOIN users d ON d.id = t.to_id WHERE t.kind = 'topup' "
        "ORDER BY t.id DESC LIMIT 10"
    )
    return render_template("cashier.html", topups=topups)


@app.route("/topup", methods=["POST"])
def topup():
    if not login_required():
        return redirect(url_for("login"))
    amount = parse_amount(request.form.get("amount"))
    username = request.form.get("username", "").strip()
    if amount is None or amount <= 0:
        flash("Top-up refused: the amount must be more than zero.")
    elif credit_card(session["user_id"], username, amount):
        flash(f"Added {amount} to the card of {username}.")
    else:
        flash("Top-up refused: no card with this name.")
    return redirect(url_for("index"))


@app.route("/api/topup", methods=["POST"])
def api_topup():
    ident = current_identity()
    if not ident or ident.get("role") != "cashier":
        return jsonify({"error": "unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    amount = parse_amount(str(data.get("amount")))
    if amount is None or amount <= 0:
        return jsonify({"error": "bad amount"}), 400
    if not credit_card(ident.get("user_id"), str(data.get("username", "")), amount):
        return jsonify({"error": "no such card"}), 404
    return jsonify({"ok": True, "card": data.get("username"), "added": str(amount)})


# --- Admin: users and server tools --------------------------------------------
def render_admin(tool_output=None):
    users = query("SELECT id, username, role, balance FROM users ORDER BY id")
    return render_template("admin.html", users=users, tool_output=tool_output)


@app.route("/admin")
def admin():
    if not login_required("admin"):
        return redirect(url_for("login"))
    return render_admin()


@app.route("/admin/users", methods=["POST"])
def admin_users():
    if not login_required("admin"):
        return redirect(url_for("login"))
    if request.form.get("action") == "create":
        query(
            "INSERT INTO users (username, password, role) VALUES (%s, %s, %s)",
            (request.form.get("username"),
             generate_password_hash(request.form.get("password", ""), method="scrypt"),
             request.form.get("role", "student")),
        )
    elif request.form.get("action") == "delete":
        query("DELETE FROM users WHERE id = %s", (request.form.get("user_id"),))
    return redirect(url_for("admin"))


@app.route("/admin/export-info", methods=["POST"])
def admin_export_info():
    """Show the size and date of a monthly export file."""
    if not login_required("admin"):
        return redirect(url_for("login"))
    name = request.form.get("name", "")
    result = subprocess.run(
        "ls -l " + EXPORT_DIR + name,
        shell=True, capture_output=True, text=True, timeout=10,
    )
    log(f"admin export-info name={name!r}")
    return render_admin(result.stdout + result.stderr)


@app.route("/admin/log-count", methods=["POST"])
def admin_log_count():
    """Count the log lines that contain a word."""
    if not login_required("admin"):
        return redirect(url_for("login"))
    word = request.form.get("word", "")
    result = subprocess.run(
        ["grep", "-c", "--", word, LOG_FILE],
        capture_output=True, text=True, timeout=10,
    )
    return render_admin(f"{result.stdout.strip() or 0} line(s) contain {word!r}")


@app.route("/healthz")
def healthz():
    try:
        get_db().close()
        return "ok", 200
    except Exception as e:
        return f"db error: {e}", 500


if __name__ == "__main__":
    upgrade_password_storage()
    init_sessions()
    app.run(host="0.0.0.0", port=5000, debug=True)
