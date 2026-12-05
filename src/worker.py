"""VulnLab - an INTENTIONALLY VULNERABLE Flask app for AppSec training.
Never put real data in it. Never expose it without an access gate (see README).

Storage is Cloudflare D1 (binding `DB`). Schema and seed users live in
migrations/ and are applied with wrangler, not by this file."""
from flask import Flask, jsonify, redirect, render_template, request, session
from pyodide.ffi import run_sync
from workers import wsgi

app = Flask(__name__)
app.secret_key = "dev-secret"  # weak on purpose

# The "model": every field a User has. Used for mass assignment on signup.
USER_FIELDS = ["name", "email", "phone", "role", "password"]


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

    # VULN: mass assignment. The whole body is fed to the model.
    data = request.get_json(silent=True) or request.form.to_dict()
    data.setdefault("role", "member")  # form defaults to member...
    # ...but any client-supplied role (e.g. "admin") is kept.
    fields = {k: v for k, v in data.items() if k in USER_FIELDS}
    cols = ", ".join(fields)
    marks = ", ".join("?" for _ in fields)
    try:
        _, meta = query(
            f"INSERT INTO users ({cols}) VALUES ({marks})", list(fields.values())
        )
    except Exception as e:
        return jsonify(error=str(e)), 400
    body = one("SELECT * FROM users WHERE id=?", (meta["last_row_id"],))
    if request.is_json:
        return jsonify(message="created", user=body), 201
    return render_template("signup.html", created=body)


@app.route("/login", methods=["GET", "POST"])
def login():
    nxt = request.values.get("next", "/profile")
    error = None
    if request.method == "POST":
        # VULN: SQL injection via string concatenation (auth bypass).
        sql = (
            "SELECT * FROM users WHERE email='" + request.form.get("email", "")
            + "' AND password='" + request.form.get("password", "") + "'"
        )
        try:
            u = one(sql)
        except Exception as e:
            u = None
            error = "SQL error: " + str(e)  # verbose errors help the tester
        if u:
            session["user"] = {"id": u["id"], "name": u["name"], "role": u["role"]}
            # VULN: open redirect, `next` is not validated.
            return redirect(nxt)
        error = error or "Invalid email or password"
    return render_template("login.html", error=error, next=nxt)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/redirect")
def go():
    # VULN: open redirect, used by "external link" style tracking URLs.
    return redirect(request.args.get("url", "/"))


# ---------------------------------------------------------------- IDOR
@app.route("/profile")
def profile():
    # VULN: IDOR. Id comes from the query, no ownership check.
    uid = request.args.get("id") or (session.get("user") or {}).get("id")
    if not uid:
        return redirect("/login?next=/profile")
    u = one("SELECT * FROM users WHERE id=?", (uid,))
    if not u:
        return render_template("profile.html", u=None), 404
    return render_template("profile.html", u=u)


@app.route("/api/profile")
def api_profile():
    u = one("SELECT * FROM users WHERE id=?", (request.args.get("id"),))
    return jsonify(u) if u else (jsonify(error="not found"), 404)


# ---------------------------------------------------------------- SQLi
@app.route("/directory")
def directory():
    q = request.args.get("name", "")
    rows, error, sql = [], None, None
    if q:
        # VULN: SQL injection via string concatenation.
        sql = "SELECT id, name, email, role FROM users WHERE name LIKE '%" + q + "%'"
        try:
            rows, _ = query(sql)
        except Exception as e:
            error = str(e)  # verbose errors help the tester
    return render_template("directory.html", q=q, rows=rows, error=error, sql=sql)


# ---------------------------------------------------------------- XSS
@app.route("/search")
def search():
    # VULN: reflected XSS, `q` is rendered with |safe in the template.
    return render_template("search.html", q=request.args.get("q", ""))


# ---------------------------------------------------------------- admin
@app.route("/admin")
def admin():
    if (session.get("user") or {}).get("role") != "admin":
        return render_template("admin.html", users=None), 403
    users, _ = query("SELECT * FROM users")
    return render_template("admin.html", users=users)


Default = wsgi.entrypoint(app)
