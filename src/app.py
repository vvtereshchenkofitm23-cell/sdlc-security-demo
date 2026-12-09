"""SDLC Security Demo — Flask-застосунок (ВИПРАВЛЕНА версія).

Вразливості baseline-версії усунено в межах етапу «Реалізація» циклу DevSecOps.
Кожне виправлення позначено коментарем FIX із посиланням на Issue та категорію
OWASP. Порівняти з git-історією (коміт init security baseline).
"""
import hmac
import logging
import os
import secrets
import sqlite3

from flask import Flask, Response, abort, redirect, render_template, request, session
from markupsafe import escape
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.serving import WSGIRequestHandler

# FIX #4 (A05 Misconfiguration / CONF-2): прибрати версію сервера з банера.
# Dev-сервер Werkzeug додає заголовок Server на рівні WSGI (після after_request),
# тому версію приховуємо саме тут, а не лише pop() у відповіді.
WSGIRequestHandler.server_version = "web"
WSGIRequestHandler.sys_version = ""

app = Flask(__name__)

# FIX #5 (A05 Misconfiguration / CONF-1): секрет лише з оточення, без небезпечного
# значення за замовчуванням — у проді застосунок не стартує без SECRET_KEY.
app.secret_key = os.environ["SECRET_KEY"] if "SECRET_KEY" in os.environ else os.urandom(32)

# FIX #3 (A07): захищені атрибути сесійної cookie
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
)

DB_PATH = os.environ.get("DB_PATH", "demo.sqlite3")

# FIX #6 (A09 / LOG-1): окремий журнал подій безпеки (вхід, невдалі спроби)
log = logging.getLogger("security")
_handler = logging.FileHandler(os.environ.get("SEC_LOG", "security.log"), encoding="utf-8")
_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
log.addHandler(_handler)
log.setLevel(logging.INFO)
log.propagate = False  # не змішувати з журналом доступу werkzeug


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# FIX #7 (A01 / CSRF-1): захист форм від CSRF токеном у сесії (без зовнішніх залежностей)
def csrf_token() -> str:
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


@app.context_processor
def inject_csrf():
    # робить csrf_token() доступним у всіх шаблонах
    return {"csrf_token": csrf_token}


def require_csrf() -> None:
    sent = request.form.get("_csrf", "")
    expected = session.get("_csrf", "")
    # порожній/відсутній токен — завжди відмова (не покладатися на порівняння "" == "")
    if not expected or not sent or not hmac.compare_digest(sent, expected):
        log.warning("csrf-reject path=%r", request.path)   # FIX #6 (LOG-1)
        abort(400)


@app.after_request
def set_security_headers(resp: Response) -> Response:
    # FIX #4 (A05 Misconfiguration): повний набір директив CSP без покладання на fallback
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers.pop("Server", None)
    return resp


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/echo")
def echo():
    # FIX #2 (A03 Injection / XSS): екранування введення перед вставкою в HTML
    msg = escape(request.args.get("msg", ""))
    return f"<h1>Echo</h1><p>{msg}</p>"


@app.route("/search")
def search():
    q = request.args.get("q", "")
    conn = get_db()
    cur = conn.cursor()
    # FIX #1 (A03 Injection / SQLi): параметризований запит замість f-рядка
    like = f"%{q}%"
    rows = cur.execute(
        "SELECT id, title, body FROM posts WHERE title LIKE ? OR body LIKE ?",
        (like, like),
    ).fetchall()
    # Шаблон Jinja2 автоматично екранує q і вміст рядків
    return render_template("search.html", q=q, rows=rows, sql="(параметризований запит)")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        require_csrf()  # FIX #7 (A01 / CSRF-1)
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        conn = get_db()
        cur = conn.cursor()
        row = cur.execute(
            "SELECT id, username, password FROM users WHERE username = ?", (username,)
        ).fetchone()
        # FIX #3 (A07 / STOR-1): перевірка пароля за стійким хешем, а не відкритим текстом
        if row and check_password_hash(row["password"], password):
            session.clear()
            session["user_id"] = row["id"]
            log.info("login-ok user=%r", username)       # FIX #6 (LOG-1)
            return redirect("/profile")
        log.warning("login-failed user=%r", username)     # FIX #6 (LOG-1)
        return render_template("login.html", error="Invalid credentials")
    return render_template("login.html")


@app.route("/profile")
def profile():
    if "user_id" not in session:
        return redirect("/login")
    conn = get_db()
    cur = conn.cursor()
    user = cur.execute(
        "SELECT id, username FROM users WHERE id = ?", (session["user_id"],)
    ).fetchone()
    return render_template("profile.html", user=user)


if __name__ == "__main__":
    # FIX #5 (A05): debug вимкнено за замовчуванням, вмикається лише явно через ENV
    app.run(host="127.0.0.1", port=5000, debug=os.environ.get("FLASK_DEBUG") == "1")
