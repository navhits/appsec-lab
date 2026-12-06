"""VulnLab - `app-fix` branch: the intentional flaws on main are fixed here.
Never put real data in it. Never expose it without an access gate (see README).

Storage is Cloudflare D1 (binding `DB`). Schema and seed users live in
migrations/ and are applied with wrangler, not by this file."""
from flask import Flask, jsonify, redirect, render_template, request, session
from pyodide.ffi import run_sync
from workers import wsgi

app = Flask(__name__)
app.secret_key = "dev-secret"  # weak on purpose


def query(sql, params=()):
    """Run SQL on D1. Returns (rows as list of dicts, meta as dict)."""
    stmt = request.environ["workers.env"].DB.prepare(sql)
    if params:
        stmt = stmt.bind(*params)
    res = run_sync(stmt.run())  # already a Python-friendly dict-like
    rows = [dict(r) for r in (res["results"] or [])]
    return rows, dict(res["meta"])


def one(sql, params=()):
    rows, _ = query(sql, params)
    return rows[0] if rows else None


def safe_next(target, default="/"):
    """Allow only same-site relative paths ("/x"), never "//host", "/\\host" or full URLs."""
    if (
        not target
        or not target.startswith("/")
        or target.startswith("//")
        or "\\" in target
        or "\r" in target
        or "\n" in target
    ):
        return default
    return target


def session_user_id():
    return (session.get("user") or {}).get("id")


@app.context_processor
def inject_user():
    return {"me": session.get("user")}


@app.route("/")
def index():
    return render_template("index.html")


# ---------------------------------------------------------------- auth
@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "GET":
        return render_template("signup.html")

    # Only user-writable fields are read; `role` is always set server-side.
    body = request.get_json(silent=True) or request.form.to_dict()
    if not isinstance(body, dict):
        return jsonify(error="invalid body"), 400
    try:
        _, meta = query(
            "INSERT INTO users (name, email, phone, role, password) VALUES (?, ?, ?, ?, ?)",
            (body.get("name"), body.get("email"), body.get("phone"), "member", body.get("password")),
        )
    except Exception:
        return jsonify(error="could not create account"), 400
    created = one("SELECT id, name, email, phone, role FROM users WHERE id=?", (meta["last_row_id"],))
    if request.is_json:
        return jsonify(message="created", user=created), 201
    return render_template("signup.html", created=created)


@app.route("/login", methods=["GET", "POST"])
def login():
    nxt = safe_next(request.values.get("next"), "/profile")
    error = None
    if request.method == "POST":
        try:
            u = one(
                "SELECT * FROM users WHERE email=? AND password=?",
                (request.form.get("email", ""), request.form.get("password", "")),
            )
        except Exception:
            u = None
        if u:
            session["user"] = {"id": u["id"], "name": u["name"], "role": u["role"]}
            return redirect(nxt)
        error = "Invalid email or password"
    return render_template("login.html", error=error, next=nxt)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/redirect")
def go():
    # Local paths only; external URLs fall back to "/".
    return redirect(safe_next(request.args.get("url"), "/"))


# ---------------------------------------------------------------- profile
@app.route("/profile")
def profile():
    # A user only ever sees their own profile; there is no id parameter.
    uid = session_user_id()
    if not uid:
        return redirect("/login?next=/profile")
    u = one("SELECT * FROM users WHERE id=?", (uid,))
    if not u:
        return render_template("profile.html", u=None), 404
    return render_template("profile.html", u=u)


@app.route("/api/profile")
def api_profile():
    uid = session_user_id()
    if not uid:
        return jsonify(error="login required"), 401
    u = one("SELECT id, name, email, phone, role FROM users WHERE id=?", (uid,))
    return jsonify(u) if u else (jsonify(error="not found"), 404)


# ---------------------------------------------------------------- directory
@app.route("/directory")
def directory():
    q = request.args.get("name", "")
    rows, error = [], None
    if q:
        try:
            rows, _ = query(
                "SELECT id, name, email, role FROM users WHERE name LIKE ?", (f"%{q}%",)
            )
        except Exception:
            error = "Search failed."
    return render_template("directory.html", q=q, rows=rows, error=error)


# ---------------------------------------------------------------- search
@app.route("/search")
def search():
    # `q` is autoescaped by Jinja in the template.
    return render_template("search.html", q=request.args.get("q", ""))


# ---------------------------------------------------------------- admin
@app.route("/admin")
def admin():
    if (session.get("user") or {}).get("role") != "admin":
        return render_template("admin.html", users=None), 403
    users, _ = query("SELECT id, name, email, phone, role FROM users")
    return render_template("admin.html", users=users)


Default = wsgi.entrypoint(app)
