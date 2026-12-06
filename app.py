import hashlib
import hmac
import math
import os
import re
import secrets
import uuid
from datetime import datetime, timezone
from functools import wraps

import psycopg
from flask import (
    Flask, abort, flash, g, jsonify, redirect, render_template, request,
    send_from_directory, session, url_for,
)
from psycopg.rows import dict_row
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

ON_VERCEL = bool(os.environ.get("VERCEL"))
if ON_VERCEL and not os.environ.get("SECRET_KEY"):
    raise RuntimeError("SECRET_KEY doit être défini dans les variables d'environnement Vercel.")

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", "dev-only-change-me"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=ON_VERCEL,
    MAX_CONTENT_LENGTH=1_000_000,
)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
STATUSES = {"online", "offline", "interface_unavailable"}
MIN_AGENTS_PER_OPERATOR = 3
OPERATOR_SHARE = 0.5
PERIODS = {"24h": ("24 heures", "24 hours"), "7j": ("7 jours", "7 days"), "30j": ("30 jours", "30 days")}

def db():
    if "db" not in g:
        g.db = psycopg.connect(os.environ["DATABASE_URL"], autocommit=True, row_factory=dict_row, prepare_threshold=None)
    return g.db


@app.teardown_appcontext
def close_db(_error):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def sha(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def safe_equal(a, b):
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def public_url():
    return os.environ.get("PUBLIC_URL") or request.host_url.rstrip("/")


def parse_ts(value):
    moment = datetime.fromisoformat(str(value))
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def num(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return None
    return float(value)


def text(value, limit=200):
    return None if value is None else str(value)[:limit]


def truncate_ip(ip):
    if not ip:
        return None
    ip = str(ip)[:60]
    if "." in ip:
        return ".".join(ip.split(".")[:3] + ["0"])
    return ":".join(ip.split(":")[:3]) + "::"


@app.template_filter("compact")
def compact_filter(n):
    n = int(n or 0)
    if n < 1000:
        return str(n)
    if n < 1_000_000:
        return f"{n / 1000:.1f}".replace(".", ",").replace(",0", "") + " k"
    return f"{n / 1_000_000:.1f}".replace(".", ",").replace(",0", "") + " M"


@app.context_processor
def branding():
    exists = lambda name: os.path.exists(os.path.join(app.static_folder, name))
    return {"has_logo_dark": exists("Minerve-full-dark.png"), "has_hero": exists("hero.png")}


@app.template_filter("duration")
def duration_filter(seconds):
    if seconds is None:
        return "en cours"
    minutes, secs = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours} h {minutes} min"
    return f"{minutes} min {secs} s" if minutes else f"{secs} s"


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(24)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def web_guards():
    g.user = None
    if request.path.startswith("/api/"):
        return
    if request.method == "POST":
        expected = session.get("csrf")
        if not expected or not safe_equal(request.form.get("csrf", ""), expected):
            abort(400)
    if session.get("user_id"):
        g.user = db().execute(
            "SELECT id, email FROM users WHERE id = %s", (session["user_id"],)
        ).fetchone()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def start_session(user_id):
    pending = session.get("claim")
    session.clear()
    session["user_id"] = user_id
    if pending:
        session["claim"] = pending


def link_pending_claim(user_id):
    """Lie à ce compte l'agent dont le code de liaison est en attente dans la session."""
    code = session.pop("claim", None)
    if not code:
        return None
    row = db().execute(
        "UPDATE agents SET user_id = %s, claim_hash = NULL "
        "WHERE claim_hash = %s AND user_id IS NULL RETURNING hostname",
        (user_id, sha(code)),
    ).fetchone()
    return (row["hostname"] or "Appareil") if row else None

@app.route("/")
def index():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    try:
        stats = db().execute(
            "SELECT (SELECT count(*) FROM agents WHERE user_id IS NOT NULL) AS devices, "
            "(SELECT count(*) FROM measures) AS measures, "
            "(SELECT count(DISTINCT asn) FROM measures WHERE asn IS NOT NULL) AS operators, "
            "(SELECT count(*) FROM incidents) AS incidents"
        ).fetchone()
    except (psycopg.Error, KeyError):
        stats = None
    return render_template("landing.html", stats=stats)

@app.route("/download")
def download():
    app_dir = os.path.join(app.static_folder, "app")
    files = []
    if os.path.isdir(app_dir):
        with os.scandir(app_dir) as entries:
            files = sorted(
                entry.name for entry in entries
                if entry.is_file(follow_symlinks=False) and not entry.name.startswith(".")
            )
    return render_template("download.html", files=files)


@app.route("/download/<path:filename>")
def download_file(filename):
    return send_from_directory(
        os.path.join(app.static_folder, "app"), filename, as_attachment=True
    )

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()[:200]
        password = request.form.get("password", "")
        if not EMAIL_RE.match(email):
            flash("Adresse e-mail invalide.", "error")
        elif len(password) < 8:
            flash("Le mot de passe doit contenir au moins 8 caractères.", "error")
        else:
            try:
                row = db().execute(
                    "INSERT INTO users (email, password_hash) VALUES (%s, %s) RETURNING id",
                    (email, generate_password_hash(password)),
                ).fetchone()
            except psycopg.errors.UniqueViolation:
                flash("Un compte existe déjà avec cet e-mail.", "error")
            else:
                start_session(row["id"])
                host = link_pending_claim(row["id"])
                flash(f"Compte créé. « {host} » est lié à ton compte." if host else "Compte créé.", "ok")
                return redirect(url_for("dashboard"))
    return render_template("register.html", claim=bool(session.get("claim")))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        user = db().execute(
            "SELECT id, password_hash FROM users WHERE email = %s", (email,)
        ).fetchone()
        if user and check_password_hash(user["password_hash"], request.form.get("password", "")):
            start_session(user["id"])
            host = link_pending_claim(user["id"])
            if host:
                flash(f"« {host} » est lié à ton compte.", "ok")
            return redirect(url_for("dashboard"))
        flash("E-mail ou mot de passe incorrect.", "error")
    return render_template("login.html", claim=bool(session.get("claim")))


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/link/<code>", methods=["GET", "POST"])
def link(code):
    """Page ouverte par l'agent à sa première connexion."""
    agent = db().execute(
        "SELECT hostname, os, interface, kind FROM agents WHERE claim_hash = %s AND user_id IS NULL",
        (sha(code),),
    ).fetchone()
    if agent is None:
        return render_template(
            "message.html", title="Lien invalide",
            text="Ce lien de liaison est invalide ou a déjà été utilisé. Relance l'agent avec --reset pour en obtenir un nouveau.",
        ), 404
    if g.user is None:
        session["claim"] = code
        flash(f"Crée un compte, ou connecte-toi, pour lier « {agent['hostname']} » à ton compte.", "ok")
        return redirect(url_for("register"))
    if request.method == "POST":
        session["claim"] = code
        host = link_pending_claim(g.user["id"])
        flash(f"« {host} » est lié à ton compte." if host else "Liaison impossible.", "ok" if host else "error")
        return redirect(url_for("dashboard"))
    return render_template("link.html", agent=agent)

def incident_scope(incident, user_id):
    end = incident["ended_at"] or datetime.now(timezone.utc)
    if incident["asn"]:
        active = db().execute(
            "SELECT count(DISTINCT agent_uid) AS n FROM measures "
            "WHERE asn = %s AND ts > now() - interval '24 hours'", (incident["asn"],),
        ).fetchone()["n"]
        affected = db().execute(
            "SELECT count(DISTINCT agent_uid) AS n FROM incidents "
            "WHERE asn = %s AND started_at <= %s AND coalesce(ended_at, now()) >= %s",
            (incident["asn"], end, incident["started_at"]),
        ).fetchone()["n"]
        if active >= MIN_AGENTS_PER_OPERATOR and affected >= MIN_AGENTS_PER_OPERATOR \
                and affected / active >= OPERATOR_SHARE:
            return "opérateur"
    same_home = db().execute(
        "SELECT count(DISTINCT i.agent_uid) AS n FROM incidents i "
        "JOIN agents a ON a.uid = i.agent_uid "
        "WHERE a.user_id = %s AND i.agent_uid <> %s AND i.started_at <= %s "
        "AND coalesce(i.ended_at, now()) >= %s",
        (user_id, incident["agent_uid"], end, incident["started_at"]),
    ).fetchone()["n"]
    return "foyer" if same_home else "appareil"


def window_stats(where, params):
    row = db().execute(
        "SELECT count(*) AS total, count(*) FILTER (WHERE status = 'online') AS online, "
        "avg(latency_ms) FILTER (WHERE status = 'online') AS latency, "
        "count(DISTINCT agent_uid) AS agents "
        f"FROM measures WHERE ts > now() - interval '24 hours' AND {where}", params,
    ).fetchone()
    return {
        "availability": 100 * row["online"] / row["total"] if row["total"] else None,
        "latency": row["latency"],
        "agents": row["agents"],
    }


@app.route("/dashboard")
@login_required
def dashboard():
    user_id = g.user["id"]
    devices = db().execute(
        "SELECT uid, hostname, os, interface, kind, last_seen FROM agents "
        "WHERE user_id = %s ORDER BY created_at", (user_id,),
    ).fetchall()

    operators = {}
    for device in devices:
        device.update(window_stats("agent_uid = %s", (device["uid"],)))
        last = db().execute(
            "SELECT status, latency_ms, fai, asn, ts FROM measures "
            "WHERE agent_uid = %s ORDER BY ts DESC LIMIT 1", (device["uid"],),
        ).fetchone()
        bandwidth = db().execute(
            "SELECT bandwidth_mbps FROM measures WHERE agent_uid = %s "
            "AND bandwidth_mbps IS NOT NULL ORDER BY ts DESC LIMIT 1", (device["uid"],),
        ).fetchone()
        device["last"] = last
        device["bandwidth"] = bandwidth["bandwidth_mbps"] if bandwidth else None
        fresh = last and (datetime.now(timezone.utc) - last["ts"]).total_seconds() < 900
        device["state"] = "inactif" if not fresh else ("en ligne" if last["status"] == "online" else "hors ligne")
        if last and last["asn"] and last["asn"] not in operators:
            stats = window_stats("asn = %s", (last["asn"],))
            stats["name"] = last["fai"] or last["asn"]
            stats["enough"] = stats["agents"] >= MIN_AGENTS_PER_OPERATOR
            operators[last["asn"]] = stats

    home = window_stats(
        "agent_uid IN (SELECT uid FROM agents WHERE user_id = %s)", (user_id,)
    ) if devices else None

    incidents = db().execute(
        "SELECT i.*, a.hostname FROM incidents i JOIN agents a ON a.uid = i.agent_uid "
        "WHERE a.user_id = %s ORDER BY i.started_at DESC LIMIT 20", (user_id,),
    ).fetchall()
    for incident in incidents:
        incident["scope"] = incident_scope(incident, user_id)

    hours = db().execute(
        "SELECT g.h AS hour, "
        "avg(m.latency_ms) FILTER (WHERE m.status = 'online') AS latency, "
        "avg(m.bandwidth_mbps) AS bandwidth "
        "FROM generate_series(date_trunc('hour', now()) - interval '23 hours', "
        "date_trunc('hour', now()), interval '1 hour') AS g(h) "
        "LEFT JOIN measures m ON m.ts >= g.h AND m.ts < g.h + interval '1 hour' "
        "AND m.agent_uid IN (SELECT uid FROM agents WHERE user_id = %s) "
        "GROUP BY g.h ORDER BY g.h", (user_id,),
    ).fetchall()
    chart_labels = [row["hour"].strftime("%H:%M") for row in hours]
    chart_latency = [round(row["latency"], 1) if row["latency"] is not None else None for row in hours]
    chart_bandwidth = [round(row["bandwidth"], 1) if row["bandwidth"] is not None else None for row in hours]

    return render_template(
        "dashboard.html", devices=devices, home=home, operators=list(operators.values()),
        incidents=incidents, chart_labels=chart_labels, chart_latency=chart_latency,
        chart_bandwidth=chart_bandwidth,
    )

@app.route("/operateurs")
@login_required
def operators_page():
    key = request.args.get("periode", "24h")
    if key not in PERIODS:
        key = "24h"
    label, interval = PERIODS[key]

    rows = db().execute(
        "SELECT asn, max(fai) AS name, count(DISTINCT agent_uid) AS agents, count(*) AS total, "
        "count(*) FILTER (WHERE status = 'online') AS online, "
        "avg(latency_ms) FILTER (WHERE status = 'online') AS latency, "
        "percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms) FILTER (WHERE status = 'online') AS median, "
        "avg(bandwidth_mbps) AS bandwidth "
        "FROM measures WHERE asn IS NOT NULL AND ts > now() - %s::interval GROUP BY asn",
        (interval,),
    ).fetchall()
    incidents = {
        r["asn"]: r for r in db().execute(
            "SELECT asn, count(*) AS incidents, count(DISTINCT agent_uid) AS affected, "
            "coalesce(sum(duration_s), 0) AS downtime FROM incidents "
            "WHERE asn IS NOT NULL AND started_at > now() - %s::interval GROUP BY asn",
            (interval,),
        ).fetchall()
    }
    mine = {
        r["asn"] for r in db().execute(
            "SELECT DISTINCT ON (m.agent_uid) m.asn FROM measures m JOIN agents a ON a.uid = m.agent_uid "
            "WHERE a.user_id = %s AND m.asn IS NOT NULL ORDER BY m.agent_uid, m.ts DESC",
            (g.user["id"],),
        ).fetchall()
    }

    ranked, hidden = [], []
    for row in rows:
        row["name"] = row["name"] or row["asn"]
        row["availability"] = 100 * row["online"] / row["total"] if row["total"] else None
        row.update(incidents.get(row["asn"], {"incidents": 0, "affected": 0, "downtime": 0}))
        row["mine"] = row["asn"] in mine
        (ranked if row["agents"] >= MIN_AGENTS_PER_OPERATOR else hidden).append(row)
    ranked.sort(key=lambda r: (-(r["availability"] or 0), r["median"] if r["median"] is not None else 1e9))

    best_availability = ranked[0] if ranked else None
    with_latency = [r for r in ranked if r["median"] is not None]
    best_latency = min(with_latency, key=lambda r: r["median"]) if with_latency else None
    return render_template(
        "operators.html", ranked=ranked, hidden=hidden, periods=PERIODS, period=key, label=label,
        best_availability=best_availability, best_latency=best_latency, minimum=MIN_AGENTS_PER_OPERATOR,
    )

def agent_auth():
    uid = request.headers.get("X-Agent-UID", "")
    header = request.headers.get("Authorization", "")
    token = header[7:] if header.startswith("Bearer ") else ""
    if not uid or not token:
        return None
    agent = db().execute("SELECT uid, user_id, token_hash FROM agents WHERE uid = %s", (uid,)).fetchone()
    if agent and safe_equal(agent["token_hash"], sha(token)):
        return agent
    return None


@app.post("/api/agents/register")
def api_register():
    data = request.get_json(silent=True) or {}
    uid = str(data.get("uid", ""))
    try:
        uuid.UUID(uid)
    except ValueError:
        return jsonify(error="uid invalide"), 400
    token = secrets.token_urlsafe(32)
    claim = secrets.token_urlsafe(16)
    try:
        db().execute(
            "INSERT INTO agents (uid, token_hash, claim_hash, hostname, os, interface, kind) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (uid, sha(token), sha(claim), text(data.get("hostname")), text(data.get("os")),
             text(data.get("interface")), text(data.get("kind"))),
        )
    except psycopg.errors.UniqueViolation:
        return jsonify(error="agent déjà enregistré"), 409
    return jsonify(token=token, claim_url=f"{public_url()}/link/{claim}"), 201


@app.get("/api/agents/status")
def api_status():
    agent = agent_auth()
    if agent is None:
        return jsonify(error="non autorisé"), 401
    return jsonify(linked=agent["user_id"] is not None)


@app.post("/api/measures")
def api_measures():
    agent = agent_auth()
    if agent is None:
        return jsonify(error="non autorisé"), 401
    items = (request.get_json(silent=True) or {}).get("measures")
    if not isinstance(items, list) or len(items) > 500:
        return jsonify(error="format invalide"), 400

    rows = []
    for item in items:
        try:
            moment = parse_ts(item["timestamp"])
            status = item["status"]
        except (KeyError, ValueError, TypeError):
            continue
        if status not in STATUSES:
            continue
        rows.append((agent["uid"], moment, status, num(item.get("latency_ms")),
                     num(item.get("bandwidth_mbps")), truncate_ip(item.get("public_ip")),
                     text(item.get("fai")), text(item.get("asn")), text(item.get("interface"))))
    if rows:
        with db().transaction(), db().cursor() as cur:
            cur.executemany(
                "INSERT INTO measures (agent_uid, ts, status, latency_ms, bandwidth_mbps, "
                "public_ip, fai, asn, interface) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) "
                "ON CONFLICT (agent_uid, ts) DO NOTHING", rows)
    db().execute("UPDATE agents SET last_seen = now() WHERE uid = %s", (agent["uid"],))
    return jsonify(stored=len(rows))


@app.post("/api/incidents")
def api_incidents():
    agent = agent_auth()
    if agent is None:
        return jsonify(error="non autorisé"), 401
    data = request.get_json(silent=True) or {}
    try:
        started = parse_ts(data["started_at"])
        ended = parse_ts(data["ended_at"]) if data.get("ended_at") else None
        kind = data["type"]
    except (KeyError, ValueError, TypeError):
        return jsonify(error="format invalide"), 400
    if kind not in ("outage_start", "outage_end"):
        return jsonify(error="type inconnu"), 400

    duration = data.get("duration_s")
    duration = int(duration) if isinstance(duration, (int, float)) and not isinstance(duration, bool) else None
    fai, asn, reason = text(data.get("fai")), text(data.get("asn")), text(data.get("reason"))

    if kind == "outage_end":
        updated = db().execute(
            "UPDATE incidents SET ended_at = %s, duration_s = %s WHERE agent_uid = %s AND started_at = %s",
            (ended, duration, agent["uid"], started),
        ).rowcount
        if updated:
            return jsonify(ok=True)
    db().execute(
        "INSERT INTO incidents (agent_uid, started_at, ended_at, duration_s, reason, fai, asn) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT (agent_uid, started_at) DO NOTHING",
        (agent["uid"], started, ended, duration, reason, fai, asn),
    )
    return jsonify(ok=True)


if __name__ == "__main__":
    app.run(debug=True)
