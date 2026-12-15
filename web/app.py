"""CanteenCard - the campus canteen card.

Practice app for the EPITA Computer Security course.
Do not deploy this anywhere real.
"""
import os
import hmac
import time
import hashlib
import secrets
import subprocess
from collections import OrderedDict
from contextlib import closing, contextmanager
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
from math import ceil
from pathlib import Path
from threading import Lock

import jwt
import psycopg2
import psycopg2.extras
from flask import (
    Flask, request, session, redirect, url_for,
    render_template, jsonify, flash, g, abort,
)
from werkzeug.security import check_password_hash, generate_password_hash

# --- Configuration ------------------------------------------------------------
DB_HOST = os.environ.get("DB_HOST", "db")
DB_NAME = os.environ.get("DB_NAME", "canteencard")
DB_USER = os.environ.get("DB_USER", "canteencard")
DB_PASSWORD_FILE = os.environ.get("DB_PASSWORD_FILE")
DB_PASSWORD = (Path(DB_PASSWORD_FILE).read_text().strip() if DB_PASSWORD_FILE
               else os.environ.get("POSTGRES_PASSWORD", ""))
ADMIN_PASSWORD_FILE = os.environ.get("ADMIN_PASSWORD_FILE")


def signing_key(name):
    value = os.environ.get(name)
    if not value:
        return secrets.token_bytes(32)
    key = value.encode()
    if len(key) < 32:
        raise RuntimeError(f"{name} must contain at least 32 bytes")
    return key

LOG_FILE = os.environ.get("CANTEENCARD_LOG", "/var/log/canteencard/app.log")
EXPORT_DIR = Path("/app/exports")

app = Flask(__name__)
SESSION_DURATION = timedelta(hours=8)
JWT_DURATION_SECONDS = 15 * 60
JWT_SECRET = signing_key("JWT_SECRET")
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


@contextmanager
def write_transaction():
    with closing(get_db()) as conn:
        conn.autocommit = False
        with conn, conn.cursor() as cur:
            yield cur


# --- Passwords ----------------------------------------------------------------
LEGACY_PASSWORD_PREFIX = "md5-wrapped:"
DUMMY_PASSWORD_HASH = generate_password_hash("unused login placeholder", method="scrypt")


def provision_admin_password():
    """Set the built-in administrator password and revoke its old sessions."""
    if not ADMIN_PASSWORD_FILE:
        raise RuntimeError("ADMIN_PASSWORD_FILE is required. Start the app with Docker Compose.")
    password = Path(ADMIN_PASSWORD_FILE).read_text().strip()
    if len(password) < 32:
        raise RuntimeError("The generated administrator password is invalid")

    with write_transaction() as cur:
        cur.execute("SELECT id, password FROM users WHERE username = %s AND role = 'admin' FOR UPDATE",
                    ("admin",))
        admin = cur.fetchone()
        if admin is None:
            return
        stored = admin["password"]
        if stored.startswith("scrypt:") and check_password_hash(stored, password):
            return

        cur.execute("UPDATE users SET password = %s WHERE id = %s",
                    (generate_password_hash(password, method="scrypt"), admin["id"]))
        cur.execute("DELETE FROM auth_sessions WHERE user_id = %s", (admin["id"],))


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
def make_jwt(identity, session_id):
    now = int(time.time())
    return jwt.encode(
        {**identity, "sid": session_id, "iat": now, "exp": now + JWT_DURATION_SECONDS,
         "iss": "canteencard", "aud": "canteencard-api"},
        JWT_SECRET, algorithm="HS256",
    )


def verify_jwt(token):
    """Resolve a valid token to the current identity of its active session."""
    try:
        claims = jwt.decode(
            token, JWT_SECRET, algorithms=["HS256"], issuer="canteencard",
            audience="canteencard-api", options={"require": ["iat", "exp", "sid", "user_id"]},
        )
    except (jwt.InvalidTokenError, TypeError, ValueError, OverflowError):
        return None
    if not isinstance(claims["sid"], str) or type(claims["user_id"]) is not int:
        return None
    identity = lookup_session(claims["sid"])
    return identity if identity and identity["user_id"] == claims["user_id"] else None


def current_identity():
    """The caller: from a Bearer token if there is one, else from the session."""
    auth = request.headers.get("Authorization")
    if auth is None:
        return g.browser_identity
    scheme, _, token = auth.partition(" ")
    return verify_jwt(token.strip()) if scheme.lower() == "bearer" and token.strip() else None


def login_required(role=None):
    identity = g.browser_identity
    return identity is not None and (role is None or identity["role"] == role)


# --- CSRF protection ----------------------------------------------------------
@app.template_global()
def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


def valid_csrf_token(token):
    expected = session.get("csrf_token")
    return bool(expected and token and hmac.compare_digest(expected.encode(), token.encode()))


def require_form_csrf():
    if not valid_csrf_token(request.form.get("csrf_token")):
        abort(400, description="Invalid CSRF token. Reload the page and try again.")


CENT = Decimal("0.01")
MAX_BALANCE = Decimal("999999.99")  # NUMERIC(8,2) in PostgreSQL


def parse_amount(text):
    """Return a positive amount that fits the schema exactly, or None."""
    if type(text) not in (str, int, Decimal):
        return None
    try:
        amount = Decimal(text)
        if not amount.is_finite() or not CENT <= amount <= MAX_BALANCE:
            return None
        cents = amount.quantize(CENT)
        return cents if cents == amount else None
    except (InvalidOperation, TypeError):
        return None


# --- Login --------------------------------------------------------------------
LOGIN_ATTEMPT_LIMIT = 10
LOGIN_WINDOW_SECONDS = 60
LOGIN_CLIENT_LIMIT = 1024
login_windows = OrderedDict()
login_windows_lock = Lock()


def reserve_login_attempt(source):
    """Return the retry delay, or zero when this attempt can proceed."""
    with login_windows_lock:
        now = time.monotonic()
        while login_windows and next(iter(login_windows.values()))[0] <= now:
            login_windows.popitem(last=False)
        if source not in login_windows and len(login_windows) >= LOGIN_CLIENT_LIMIT:
            return ceil(next(iter(login_windows.values()))[0] - now)
        expires_at, count = login_windows.get(source, (now + LOGIN_WINDOW_SECONDS, 0))
        if count >= LOGIN_ATTEMPT_LIMIT:
            return ceil(expires_at - now)
        login_windows[source] = (expires_at, count + 1)
        return 0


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
        require_form_csrf()
        retry_after = reserve_login_attempt(request.remote_addr)
        if retry_after:
            error = "Too many login attempts. Wait a minute and try again."
            return render_template("login.html", error=error), 429, {"Retry-After": str(retry_after)}
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        rows = query(
            "SELECT id, username, role, password FROM users WHERE username = %s",
            (username,),
        )
        user = rows[0] if rows else None
        if verify_password(user, password):
            start_session(user)
            log(f"login success user={user['username']} role={user['role']}")
            return redirect(url_for("index"))
        error = "Wrong username or password."
        log(f"login failure username={username!r}")
    return render_template("login.html", error=error)


@app.route("/logout", methods=["GET", "POST"])
def logout():
    if not login_required():
        return redirect(url_for("login"))
    if request.method != "POST":
        return render_template("logout.html")
    require_form_csrf()
    end_session()
    return redirect(url_for("login"))


# --- Student: wallet, transfers, search ---------------------------------------
@app.route("/wallet")
def wallet():
    if not login_required("student"):
        return redirect(url_for("login"))
    me = session["user_id"]
    rows = query(
        "SELECT card.balance, history.* FROM users AS card "
        "LEFT JOIN LATERAL ("
        "  SELECT t.id, t.kind, t.amount, t.message, t.created_at, "
        "  f.username AS sender, d.username AS receiver "
        "  FROM transactions t JOIN users f ON f.id = t.from_id "
        "  JOIN users d ON d.id = t.to_id WHERE t.from_id = card.id OR t.to_id = card.id"
        ") AS history ON TRUE WHERE card.id = %s ORDER BY history.id DESC",
        (me,),
    )
    if not rows:
        return redirect(url_for("login"))
    history = [row for row in rows if row["id"] is not None]
    return render_template("wallet.html", balance=rows[0]["balance"], history=history,
                           token=make_jwt(g.browser_identity, session["auth_session_id"]))


@app.route("/transfer", methods=["POST"])
def transfer():
    if not login_required("student"):
        return redirect(url_for("login"))
    require_form_csrf()
    me = session["user_id"]
    amount = parse_amount(request.form.get("amount"))
    username = request.form.get("to", "").strip()
    message = request.form.get("message", "")
    if amount is None or not username or "\x00" in username or "\x00" in message:
        flash("Transfer refused: check the name and the amount.")
        return redirect(url_for("wallet"))

    try:
        with write_transaction() as cur:
            # Lock both accounts in the same order, including for reverse transfers.
            cur.execute(
                "SELECT id, balance FROM users WHERE (id = %s OR username = %s) "
                "AND role = 'student' ORDER BY id FOR NO KEY UPDATE",
                (me, username),
            )
            accounts = {row["id"]: row for row in cur.fetchall()}
            if me not in accounts or len(accounts) != 2:
                flash("Transfer refused: check the name and the amount.")
                return redirect(url_for("wallet"))
            friend = next(row for row in accounts.values() if row["id"] != me)
            if accounts[me]["balance"] < amount:
                flash("Transfer refused: insufficient balance.")
                return redirect(url_for("wallet"))
            if friend["balance"] > MAX_BALANCE - amount:
                flash("Transfer refused: the recipient's card would exceed its balance limit.")
                return redirect(url_for("wallet"))
            cur.execute("UPDATE users SET balance = balance - %s WHERE id = %s", (amount, me))
            cur.execute("UPDATE users SET balance = balance + %s WHERE id = %s", (amount, friend["id"]))
            cur.execute(
                "INSERT INTO transactions (kind, from_id, to_id, amount, message) "
                "VALUES ('transfer', %s, %s, %s, %s)",
                (me, friend["id"], amount, message),
            )
    except psycopg2.Error:
        app.logger.exception("Transfer transaction failed")
        flash("Transfer failed. Try again later.")
        return redirect(url_for("wallet"))

    log(f"transfer from={session['username']} to_id={friend['id']} amount={amount}")
    flash("Money sent.")
    return redirect(url_for("wallet"))


@app.route("/search")
def search():
    if not login_required():
        return redirect(url_for("login"))
    q = request.args.get("q", "")
    results, error = [], None
    if q:
        # Treat search text literally, including PostgreSQL pattern characters.
        pattern = q.replace("!", "!!").replace("%", "!%").replace("_", "!_")
        try:
            results = query(
                "SELECT id, username FROM users "
                "WHERE role = 'student' AND username ILIKE %s ESCAPE '!' "
                "ORDER BY username",
                (f"%{pattern}%",),
            )
        except psycopg2.Error:
            app.logger.exception("Student search failed")
            error = "Search is temporarily unavailable."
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
        "JOIN users d ON d.id = t.to_id WHERE t.id = %s AND (t.from_id = %s OR t.to_id = %s)",
        (receipt_id, ident["user_id"], ident["user_id"]),
    )
    if not rows:
        return jsonify({"error": "not found"}), 404
    receipt = rows[0]
    receipt["amount"] = str(receipt["amount"])
    receipt["created_at"] = receipt["created_at"].isoformat(sep=" ", timespec="seconds")
    return jsonify(receipt)


# --- Cashier: top-ups ---------------------------------------------------------
def credit_card(cashier_id, username, amount):
    """Add money and record the top-up. Return an error string or None on success."""
    if not isinstance(username, str) or not username or "\x00" in username:
        return "no such card"
    try:
        with write_transaction() as cur:
            cur.execute(
                "SELECT id, balance FROM users WHERE username = %s AND role = 'student' "
                "FOR NO KEY UPDATE",
                (username,),
            )
            card = cur.fetchone()
            if card is None:
                return "no such card"
            if card["balance"] > MAX_BALANCE - amount:
                return "balance limit exceeded"
            cur.execute("UPDATE users SET balance = balance + %s WHERE id = %s",
                        (amount, card["id"]))
            cur.execute(
                "INSERT INTO transactions (kind, from_id, to_id, amount, message) "
                "VALUES ('topup', %s, %s, %s, 'Top-up at the desk')",
                (cashier_id, card["id"], amount),
            )
    except psycopg2.Error:
        app.logger.exception("Top-up transaction failed")
        return "top-up failed"
    log(f"topup by_id={cashier_id} card={username} amount={amount}")
    return None


TOPUP_ERRORS = {
    "no such card": ("Top-up refused: no card with this name.", 404),
    "balance limit exceeded": ("Top-up refused: the card would exceed its balance limit.", 400),
    "top-up failed": ("Top-up failed. Try again later.", 503),
}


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
    if not login_required("cashier"):
        return redirect(url_for("login"))
    require_form_csrf()
    amount = parse_amount(request.form.get("amount"))
    username = request.form.get("username", "").strip()
    if amount is None:
        flash("Top-up refused: enter a positive amount in cents within the card limit.")
    else:
        error = credit_card(session["user_id"], username, amount)
        flash(TOPUP_ERRORS[error][0] if error else f"Added {amount} to the card of {username}.")
    return redirect(url_for("index"))


@app.route("/api/topup", methods=["POST"])
def api_topup():
    ident = current_identity()
    if not ident or ident.get("role") != "cashier":
        return jsonify({"error": "unauthorized"}), 401
    if request.headers.get("Authorization") is None and not valid_csrf_token(
        request.headers.get("X-CSRF-Token")
    ):
        return jsonify({"error": "invalid csrf token"}), 400
    if not request.is_json:
        return jsonify({"error": "bad amount"}), 400
    try:
        data = app.json.loads(request.get_data(), parse_float=Decimal, parse_int=Decimal)
    except (ValueError, InvalidOperation, RecursionError):
        data = None
    if not isinstance(data, dict):
        return jsonify({"error": "bad amount"}), 400
    amount = parse_amount(data.get("amount"))
    if amount is None:
        return jsonify({"error": "bad amount"}), 400
    username = data.get("username")
    error = credit_card(ident["user_id"], username, amount)
    if error:
        return jsonify({"error": error}), TOPUP_ERRORS[error][1]
    return jsonify({"ok": True, "card": username, "added": str(amount)})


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
    require_form_csrf()
    if request.form.get("action") == "create":
        role = request.form.get("role", "student")
        if role not in {"student", "cashier", "admin"}:
            flash("Unknown user role.")
            return redirect(url_for("admin"))
        query(
            "INSERT INTO users (username, password, role) VALUES (%s, %s, %s)",
            (request.form.get("username"),
             generate_password_hash(request.form.get("password", ""), method="scrypt"),
             role),
        )
    elif request.form.get("action") == "delete":
        query("DELETE FROM users WHERE id = %s", (request.form.get("user_id"),))
    return redirect(url_for("admin"))


@app.route("/admin/export-info", methods=["POST"])
def admin_export_info():
    """Show the size and date of a monthly export file."""
    if not login_required("admin"):
        return redirect(url_for("login"))
    require_form_csrf()
    name = request.form.get("name", "")
    export_dir = EXPORT_DIR.resolve()
    try:
        # Only direct regular files in the export directory are available.
        if not name or Path(name).name != name or name in {".", ".."}:
            return render_admin("Export file not found.")
        export = (export_dir / name).resolve(strict=True)
        if export.parent != export_dir or not export.is_file():
            return render_admin("Export file not found.")
        info = export.stat()
    except (OSError, ValueError, RuntimeError):
        return render_admin("Export file not found.")

    log(f"admin export-info name={name!r}")
    modified = datetime.fromtimestamp(info.st_mtime).astimezone().isoformat(timespec="seconds")
    return render_admin(f"{name}: {info.st_size} bytes, modified {modified}")


@app.route("/admin/log-count", methods=["POST"])
def admin_log_count():
    """Count the log lines that contain a word."""
    if not login_required("admin"):
        return redirect(url_for("login"))
    require_form_csrf()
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
    except psycopg2.Error:
        app.logger.exception("Database health check failed")
        return "db unavailable", 500


if __name__ == "__main__":
    provision_admin_password()
    upgrade_password_storage()
    app.run(host="0.0.0.0", port=5000, debug=False)
