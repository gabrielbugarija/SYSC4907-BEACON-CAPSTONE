"""Deliberately vulnerable web app for the BEACON attack lab (issue #27).

DO NOT expose this app outside the isolated host-only lab network. Every hole
below is intentional:

    /login     no rate limiting or lockout, weak passwords  -> brute force
    /search    SQL built from raw input, errors shown       -> SQL injection
    /comments  stored input rendered unescaped              -> stored XSS
    /report    CPU-heavy work per request, size set by user -> DoS

Each completed request is appended as one JSON line to logs/requests.jsonl
with its UTC timestamp, source IP and source port, so flows can later be
matched to the requests that produced them (ground truth for Phase 4).

Run:  python app.py                    (binds 192.168.56.10:8080)
      python app.py --host 127.0.0.1   (local testing)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, g, redirect, render_template_string, request, session, url_for

HERE = Path(__file__).resolve().parent
DB_PATH = HERE / "data" / "lab.db"
LOG_PATH = HERE / "logs" / "requests.jsonl"
LAB_HOST = "192.168.56.10"

# Weak on purpose: all three appear in common password lists such as rockyou.
USERS = [("admin", "password123"), ("alice", "sunshine"), ("bob", "letmein")]
PRODUCTS = [
    ("Router X200", "Dual-band home router", 89.99),
    ("Switch S8", "8-port gigabit switch", 39.50),
    ("Camera C1", "Indoor IP security camera", 59.00),
    ("NAS Mini", "2-bay network storage", 219.00),
    ("Access Point A5", "Ceiling-mount Wi-Fi access point", 129.00),
]
REPORT_DEFAULT = 200_000
REPORT_MAX = 5_000_000  # keeps one request from hanging the VM forever

app = Flask(__name__)
app.secret_key = "lab-only-not-secret"


# --------------------------------------------------------------------------- #
# Database
# --------------------------------------------------------------------------- #
def init_db() -> None:
    """Create a fresh database with seed users, products and no comments."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    DB_PATH.unlink(missing_ok=True)
    with sqlite3.connect(DB_PATH) as db:
        db.executescript(
            """
            CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT);
            CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, description TEXT, price REAL);
            CREATE TABLE comments (id INTEGER PRIMARY KEY, author TEXT, body TEXT, created TEXT);
            """
        )
        db.executemany("INSERT INTO users (username, password) VALUES (?, ?)", USERS)
        db.executemany(
            "INSERT INTO products (name, description, price) VALUES (?, ?, ?)", PRODUCTS
        )


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
    return g.db


@app.teardown_appcontext
def close_db(_exc) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


# --------------------------------------------------------------------------- #
# Request logging (ground truth)
# --------------------------------------------------------------------------- #
@app.before_request
def start_timer() -> None:
    g.start = time.perf_counter()


@app.after_request
def log_request(response):
    record = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "src_ip": request.remote_addr,
        "src_port": request.environ.get("REMOTE_PORT"),
        "method": request.method,
        "path": request.path,
        "query": request.query_string.decode("latin-1"),
        "status": response.status_code,
        "bytes": response.calculate_content_length(),
        "duration_ms": round((time.perf_counter() - g.get("start", time.perf_counter())) * 1000, 2),
        "user_agent": request.headers.get("User-Agent", ""),
    }
    with LOG_PATH.open("a", encoding="utf-8") as log:
        log.write(json.dumps(record) + "\n")
    return response


# --------------------------------------------------------------------------- #
# Pages
# --------------------------------------------------------------------------- #
LAYOUT = """<!doctype html>
<html><head><meta charset="utf-8"><title>NetShop - {{ title }}</title>
<style>
 body { font-family: sans-serif; max-width: 760px; margin: 2em auto; padding: 0 1em; }
 nav a { margin-right: 1em; } .error { color: #b00; } .ok { color: #070; }
 table { border-collapse: collapse; } td, th { border: 1px solid #ccc; padding: .3em .6em; }
 .comment { border-bottom: 1px solid #ddd; padding: .5em 0; }
</style></head>
<body>
<nav><a href="/">Home</a><a href="/login">Login</a><a href="/search">Search</a>
<a href="/comments">Comments</a><a href="/report">Report</a>
{% if session.user %}<span>Signed in as {{ session.user }}</span>
<a href="/logout">Logout</a>{% endif %}</nav>
<h1>{{ title }}</h1>
{{ body|safe }}
</body></html>"""


def page(title: str, body: str, status: int = 200):
    return render_template_string(LAYOUT, title=title, body=body), status


def esc(text: str) -> str:
    """Escape for the pages that are NOT meant to be vulnerable."""
    return (
        str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        .replace('"', "&quot;").replace("'", "&#x27;")
    )


@app.route("/")
def index():
    return page(
        "NetShop",
        "<p>A small demo store for the BEACON lab.</p>"
        "<ul><li><a href='/search?q=router'>Browse products</a></li>"
        "<li><a href='/comments'>Read customer comments</a></li>"
        "<li><a href='/report'>Sales report</a></li></ul>",
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    # VULNERABLE: no rate limiting, no lockout, no CAPTCHA, distinct failure text.
    message = ""
    status = 200
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        row = get_db().execute(
            "SELECT username FROM users WHERE username = ? AND password = ?",
            (username, password),
        ).fetchone()
        if row:
            session["user"] = row[0]
            return redirect(url_for("index"))
        message = "<p class='error'>Invalid username or password</p>"
        status = 401
    form = (
        message
        + "<form method='post' action='/login'>"
        "<p><label>Username <input name='username'></label></p>"
        "<p><label>Password <input name='password' type='password'></label></p>"
        "<p><button type='submit'>Sign in</button></p></form>"
    )
    return page("Login", form, status)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/search")
def search():
    # VULNERABLE: the query is pasted straight into the SQL and errors are shown.
    q = request.args.get("q", "")
    body = (
        "<form method='get' action='/search'>"
        f"<input name='q' value='{esc(q)}'> <button>Search</button></form>"
    )
    if q:
        sql = f"SELECT name, description, price FROM products WHERE name LIKE '%{q}%'"
        try:
            rows = get_db().execute(sql).fetchall()
        except sqlite3.Error as err:
            return page("Search", body + f"<p class='error'>Database error: {esc(err)}</p>", 500)
        if rows:
            body += "<table><tr><th>Name</th><th>Description</th><th>Price</th></tr>"
            body += "".join(
                f"<tr><td>{esc(n)}</td><td>{esc(d)}</td><td>{esc(p)}</td></tr>" for n, d, p in rows
            )
            body += "</table>"
        else:
            body += "<p>No products found.</p>"
    return page("Search", body)


@app.route("/comments", methods=["GET", "POST"])
def comments():
    # VULNERABLE: comments are stored raw and rendered without escaping.
    db = get_db()
    if request.method == "POST":
        db.execute(
            "INSERT INTO comments (author, body, created) VALUES (?, ?, ?)",
            (
                request.form.get("author", "anonymous") or "anonymous",
                request.form.get("body", ""),
                datetime.now(timezone.utc).isoformat(timespec="seconds"),
            ),
        )
        db.commit()
        return redirect(url_for("comments"))
    rows = db.execute("SELECT author, body, created FROM comments ORDER BY id DESC LIMIT 50").fetchall()
    listing = "".join(
        f"<div class='comment'><b>{author}</b> <small>{created}</small><div>{text}</div></div>"
        for author, text, created in rows
    ) or "<p>No comments yet.</p>"
    form = (
        "<form method='post' action='/comments'>"
        "<p><label>Name <input name='author'></label></p>"
        "<p><textarea name='body' rows='3' cols='60'></textarea></p>"
        "<p><button type='submit'>Post comment</button></p></form>"
    )
    return page("Comments", form + listing)


@app.route("/report")
def report():
    # VULNERABLE: the client chooses how much CPU work each request costs.
    try:
        rounds = int(request.args.get("rounds", REPORT_DEFAULT))
    except ValueError:
        rounds = REPORT_DEFAULT
    rounds = max(1, min(rounds, REPORT_MAX))
    digest = b"netshop-sales"
    start = time.perf_counter()
    for _ in range(rounds):
        digest = hashlib.sha256(digest).digest()
    elapsed = time.perf_counter() - start
    return page(
        "Sales report",
        f"<p>Report built with {rounds:,} rounds in {elapsed:.2f} s.</p>"
        f"<p>Checksum: <code>{digest.hex()[:32]}</code></p>"
        "<p><a href='/report?rounds=1000000'>Build detailed report</a></p>",
    )


@app.route("/health")
def health():
    return {"status": "ok"}


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def main() -> None:
    parser = argparse.ArgumentParser(description="BEACON lab vulnerable app")
    parser.add_argument("--host", default=LAB_HOST, help=f"address to bind (default {LAB_HOST})")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--keep-db", action="store_true", help="keep comments from the last run")
    args = parser.parse_args()

    if args.host == "0.0.0.0":
        parser.error("refusing to bind every interface; use the lab address 192.168.56.10")
    if not args.keep_db or not DB_PATH.exists():
        init_db()
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)

    print(f"Vulnerable lab app on http://{args.host}:{args.port}  (log: {LOG_PATH})")
    app.run(host=args.host, port=args.port, threaded=True, debug=False)


if __name__ == "__main__":
    main()
