"""Digital Document Verification System
Flask + SQLite. Issuers upload documents -> SHA-256 fingerprint stored in a
hash-chained ledger. Anyone can verify a document by ID or by re-uploading it.
"""
import base64
import hashlib
import io
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_from_directory, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

try:  # optional dependency
    import qrcode
except ImportError:  # pragma: no cover
    qrcode = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "verification.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
ALLOWED_EXT = {"pdf", "png", "jpg", "jpeg", "txt", "doc", "docx"}

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB


def _secret_key():
    path = os.path.join(BASE_DIR, ".secret_key")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))
    return open(path).read().strip()


app.secret_key = os.environ.get("SECRET_KEY") or _secret_key()

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  organization TEXT,
  role TEXT NOT NULL DEFAULT 'issuer',      -- admin | issuer
  approved INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS documents(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  verify_id TEXT UNIQUE NOT NULL,
  title TEXT NOT NULL,
  doc_type TEXT NOT NULL,
  holder_name TEXT NOT NULL,
  filename TEXT NOT NULL,
  stored_name TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  issuer_id INTEGER NOT NULL REFERENCES users(id),
  status TEXT NOT NULL DEFAULT 'valid',      -- valid | revoked
  issued_at TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  record_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS verification_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  verify_id TEXT,
  method TEXT NOT NULL,
  result TEXT NOT NULL,
  ip TEXT,
  checked_at TEXT NOT NULL
);
"""


# ---------------------------------------------------------------- helpers
def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    db = g.pop("db", None)
    if db:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript(SCHEMA)
    if not db.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
        db.execute(
            "INSERT INTO users(username,password_hash,organization,role,approved,created_at)"
            " VALUES(?,?,?,?,1,?)",
            ("admin", generate_password_hash("admin123"), "System Admin", "admin", now()),
        )
    db.commit()
    db.close()


def sha256_stream(stream):
    h = hashlib.sha256()
    for chunk in iter(lambda: stream.read(8192), b""):
        h.update(chunk)
    stream.seek(0)
    return h.hexdigest()


def compute_record_hash(prev_hash, verify_id, sha256, holder, title, issuer_id, issued_at):
    payload = "|".join([prev_hash, verify_id, sha256, holder, title, str(issuer_id), issued_at])
    return hashlib.sha256(payload.encode()).hexdigest()


def current_user():
    uid = session.get("uid")
    if not uid:
        return None
    return get_db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


@app.context_processor
def inject_user():
    return {"user": current_user()}


def login_required(role=None):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            u = current_user()
            if not u:
                flash("Please log in first.", "warning")
                return redirect(url_for("login", next=request.path))
            if role and u["role"] != role:
                abort(403)
            if u["role"] == "issuer" and not u["approved"]:
                flash("Your issuer account is awaiting admin approval.", "warning")
                return redirect(url_for("index"))
            return fn(*a, **kw)
        return wrapper
    return deco


def log_check(verify_id, method, result):
    db = get_db()
    db.execute(
        "INSERT INTO verification_log(verify_id,method,result,ip,checked_at) VALUES(?,?,?,?,?)",
        (verify_id, method, result, request.remote_addr, now()),
    )
    db.commit()


def make_qr_data_uri(url):
    if qrcode is None:
        return None
    buf = io.BytesIO()
    qrcode.make(url).save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()


def ledger_ok():
    """Re-compute the whole hash chain. Returns (ok, broken_verify_id)."""
    prev = "GENESIS"
    rows = get_db().execute("SELECT * FROM documents ORDER BY id").fetchall()
    for r in rows:
        expected = compute_record_hash(prev, r["verify_id"], r["sha256"], r["holder_name"],
                                       r["title"], r["issuer_id"], r["issued_at"])
        if r["prev_hash"] != prev or r["record_hash"] != expected:
            return False, r["verify_id"]
        prev = r["record_hash"]
    return True, None


# ---------------------------------------------------------------- public
@app.route("/")
def index():
    db = get_db()
    stats = {
        "documents": db.execute("SELECT COUNT(*) FROM documents").fetchone()[0],
        "checks": db.execute("SELECT COUNT(*) FROM verification_log").fetchone()[0],
        "issuers": db.execute("SELECT COUNT(*) FROM users WHERE role='issuer' AND approved=1").fetchone()[0],
    }
    return render_template("index.html", stats=stats)


@app.route("/verify", methods=["GET", "POST"])
def verify():
    result = None
    if request.method == "POST":
        db = get_db()
        vid = request.form.get("verify_id", "").strip().upper()
        file = request.files.get("file")
        has_file = file and file.filename
        if not vid and not has_file:
            flash("Enter a Verification ID or upload a document.", "danger")
            return render_template("verify.html", result=None)

        uploaded_hash = sha256_stream(file.stream) if has_file else None
        doc = None
        method = ""

        if vid:
            doc = db.execute("SELECT d.*, u.organization, u.username FROM documents d "
                             "JOIN users u ON u.id=d.issuer_id WHERE verify_id=?", (vid,)).fetchone()
            method = "id+file" if has_file else "id"
        else:
            doc = db.execute("SELECT d.*, u.organization, u.username FROM documents d "
                             "JOIN users u ON u.id=d.issuer_id WHERE sha256=?", (uploaded_hash,)).fetchone()
            method = "file"

        if not doc:
            status, msg = "not_found", "No matching record. This document is NOT registered."
        elif doc["status"] == "revoked":
            status, msg = "revoked", "This document was issued but has been REVOKED by the issuer."
        elif has_file and uploaded_hash != doc["sha256"]:
            status, msg = "tampered", "The file does NOT match the registered fingerprint. It may have been altered."
        else:
            status, msg = "valid", "Document is authentic and unmodified." if has_file else \
                "A record exists and is valid. Upload the file to also confirm it is unaltered."
        log_check(doc["verify_id"] if doc else vid or None, method, status)
        result = {"status": status, "message": msg, "doc": doc, "uploaded_hash": uploaded_hash}
    return render_template("verify.html", result=result)


@app.route("/v/<verify_id>")
def public_record(verify_id):
    doc = get_db().execute("SELECT d.*, u.organization FROM documents d JOIN users u "
                           "ON u.id=d.issuer_id WHERE verify_id=?", (verify_id.upper(),)).fetchone()
    if not doc:
        log_check(verify_id.upper(), "link", "not_found")
        abort(404)
    log_check(doc["verify_id"], "link", doc["status"])
    return render_template("document.html", doc=doc, qr=None, public=True)


# ---------------------------------------------------------------- auth
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        org = request.form["organization"].strip()
        if len(username) < 3 or len(password) < 6 or not org:
            flash("Username ≥3 chars, password ≥6 chars, organization required.", "danger")
        else:
            try:
                db = get_db()
                db.execute("INSERT INTO users(username,password_hash,organization,role,approved,created_at)"
                           " VALUES(?,?,?,'issuer',0,?)",
                           (username, generate_password_hash(password), org, now()))
                db.commit()
                flash("Registered! An admin must approve your account before you can issue documents.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("Username already taken.", "danger")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = get_db().execute("SELECT * FROM users WHERE username=?",
                             (request.form["username"].strip(),)).fetchone()
        if u and check_password_hash(u["password_hash"], request.form["password"]):
            session.clear()
            session["uid"] = u["id"]
            flash(f"Welcome, {u['username']}!", "success")
            return redirect(request.args.get("next") or url_for("dashboard"))
        flash("Invalid username or password.", "danger")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out.", "info")
    return redirect(url_for("index"))


# ---------------------------------------------------------------- issuer
@app.route("/dashboard")
@login_required()
def dashboard():
    u = current_user()
    db = get_db()
    if u["role"] == "admin":
        docs = db.execute("SELECT d.*, u.organization FROM documents d JOIN users u ON u.id=d.issuer_id "
                          "ORDER BY d.id DESC").fetchall()
    else:
        docs = db.execute("SELECT d.*, u.organization FROM documents d JOIN users u ON u.id=d.issuer_id "
                          "WHERE issuer_id=? ORDER BY d.id DESC", (u["id"],)).fetchall()
    return render_template("dashboard.html", docs=docs)


@app.route("/issue", methods=["GET", "POST"])
@login_required()
def issue():
    u = current_user()
    if u["role"] == "admin":
        flash("Admins manage the system; log in as an issuer to issue documents.", "info")
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        title = request.form["title"].strip()
        doc_type = request.form["doc_type"].strip()
        holder = request.form["holder_name"].strip()
        file = request.files.get("file")
        if not (title and doc_type and holder and file and file.filename):
            flash("All fields and a file are required.", "danger")
            return render_template("issue.html")
        ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else ""
        if ext not in ALLOWED_EXT:
            flash(f"File type .{ext} not allowed. Allowed: {', '.join(sorted(ALLOWED_EXT))}", "danger")
            return render_template("issue.html")

        digest = sha256_stream(file.stream)
        db = get_db()
        if db.execute("SELECT verify_id FROM documents WHERE sha256=?", (digest,)).fetchone():
            flash("This exact file is already registered.", "warning")
            return render_template("issue.html")

        verify_id = secrets.token_hex(6).upper()
        stored = f"{verify_id}.{ext}"
        file.save(os.path.join(UPLOAD_DIR, stored))

        last = db.execute("SELECT record_hash FROM documents ORDER BY id DESC LIMIT 1").fetchone()
        prev = last["record_hash"] if last else "GENESIS"
        issued_at = now()
        rec = compute_record_hash(prev, verify_id, digest, holder, title, u["id"], issued_at)
        db.execute("INSERT INTO documents(verify_id,title,doc_type,holder_name,filename,stored_name,sha256,"
                   "issuer_id,issued_at,prev_hash,record_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                   (verify_id, title, doc_type, holder, file.filename, stored, digest,
                    u["id"], issued_at, prev, rec))
        db.commit()
        flash("Document registered successfully.", "success")
        return redirect(url_for("document", verify_id=verify_id))
    return render_template("issue.html")


@app.route("/document/<verify_id>")
@login_required()
def document(verify_id):
    u = current_user()
    doc = get_db().execute("SELECT d.*, u.organization FROM documents d JOIN users u "
                           "ON u.id=d.issuer_id WHERE verify_id=?", (verify_id,)).fetchone()
    if not doc or (u["role"] != "admin" and doc["issuer_id"] != u["id"]):
        abort(404)
    link = url_for("public_record", verify_id=doc["verify_id"], _external=True)
    return render_template("document.html", doc=doc, qr=make_qr_data_uri(link), link=link, public=False)


@app.route("/document/<verify_id>/download")
@login_required()
def download(verify_id):
    u = current_user()
    doc = get_db().execute("SELECT * FROM documents WHERE verify_id=?", (verify_id,)).fetchone()
    if not doc or (u["role"] != "admin" and doc["issuer_id"] != u["id"]):
        abort(404)
    return send_from_directory(UPLOAD_DIR, doc["stored_name"], as_attachment=True,
                               download_name=doc["filename"])


@app.route("/document/<verify_id>/toggle", methods=["POST"])
@login_required()
def toggle(verify_id):
    u = current_user()
    db = get_db()
    doc = db.execute("SELECT * FROM documents WHERE verify_id=?", (verify_id,)).fetchone()
    if not doc or (u["role"] != "admin" and doc["issuer_id"] != u["id"]):
        abort(404)
    new = "revoked" if doc["status"] == "valid" else "valid"
    db.execute("UPDATE documents SET status=? WHERE id=?", (new, doc["id"]))
    db.commit()
    flash(f"Document marked {new}.", "info")
    return redirect(url_for("document", verify_id=verify_id))


# ---------------------------------------------------------------- admin
@app.route("/admin")
@login_required("admin")
def admin():
    db = get_db()
    users = db.execute("SELECT * FROM users WHERE role='issuer' ORDER BY approved, id DESC").fetchall()
    logs = db.execute("SELECT * FROM verification_log ORDER BY id DESC LIMIT 50").fetchall()
    ok, broken = ledger_ok()
    return render_template("admin.html", users=users, logs=logs, ledger_ok=ok, broken=broken)


@app.route("/admin/approve/<int:uid>", methods=["POST"])
@login_required("admin")
def approve(uid):
    db = get_db()
    action = request.form.get("action")
    db.execute("UPDATE users SET approved=? WHERE id=? AND role='issuer'",
               (1 if action == "approve" else 0, uid))
    db.commit()
    flash("Issuer updated.", "success")
    return redirect(url_for("admin"))


if __name__ == "__main__":
    init_db()
    app.run(debug=True)
else:
    init_db()
