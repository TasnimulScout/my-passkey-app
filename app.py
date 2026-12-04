"""Passkey and Login Risk Assistant - basic MVP (Flask + SQLite + py_webauthn).

Nijossho rule:
  * Passkey verification = py_webauthn library (deterministic). Amra nijer crypto likhi nai.
  * Risk score = sudhu advisory hint. Kokhono invalid signature bypass korte pare na.
"""
import os, json, uuid, hmac, hashlib, secrets, sqlite3, pickle, re
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import Flask, request, jsonify, g, render_template, send_from_directory
from werkzeug.middleware.proxy_fix import ProxyFix

from webauthn import (
    generate_registration_options, verify_registration_response,
    generate_authentication_options, verify_authentication_response,
    options_to_json,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (
    PublicKeyCredentialDescriptor, UserVerificationRequirement,
    AuthenticatorSelectionCriteria, ResidentKeyRequirement,
)

RP_ID = os.environ.get("RP_ID", "localhost")
RP_NAME = "Passkey Login Risk Assistant"
ORIGIN = os.environ.get("ORIGIN", "http://localhost:5000")
DB_PATH = os.environ.get("DB_PATH", "passkey.db")
TENANT = "demo"
SECRET = os.environ.get("APP_SECRET", "dev-secret-change-me").encode()
MODEL_PATH = "risk_model.pkl"
CHALLENGE_TTL_MIN = 5
SESSION_TTL_HOURS = 8

app = Flask(__name__)
if os.environ.get("TRUST_PROXY") == "1":   # tunnel (cloudflared/ngrok) er pichone chalale real client IP pete
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)

SCHEMA = """
CREATE TABLE IF NOT EXISTS identity_accounts(
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, user_ref TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user', state TEXT NOT NULL,
  enroll_code_hash TEXT, version INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL,
  UNIQUE(tenant_id, user_ref));
CREATE TABLE IF NOT EXISTS webauthn_credentials(
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
  account_id TEXT NOT NULL REFERENCES identity_accounts(id),
  credential_id TEXT NOT NULL UNIQUE, public_key BLOB NOT NULL,
  sign_count INTEGER NOT NULL, state TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
  account_id TEXT NOT NULL REFERENCES identity_accounts(id),
  token_hash TEXT NOT NULL UNIQUE, risk_score REAL, risk_flag TEXT NOT NULL,
  expires_at TEXT NOT NULL, revoked_at TEXT,
  version INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS recovery_requests(
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
  account_id TEXT NOT NULL REFERENCES identity_accounts(id),
  evidence_ref TEXT, state TEXT NOT NULL, approved_by TEXT,
  version INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS challenges(
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, purpose TEXT NOT NULL,
  user_ref TEXT NOT NULL, challenge TEXT NOT NULL,
  expires_at TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS login_events(
  id TEXT PRIMARY KEY, account_id TEXT NOT NULL, ip_prefix TEXT, ua_hash TEXT,
  hour INTEGER, success INTEGER NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS jobs(
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, account_id TEXT NOT NULL,
  state TEXT NOT NULL, output TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_log(
  id TEXT PRIMARY KEY, actor TEXT, action TEXT NOT NULL,
  resource_id TEXT, detail TEXT, created_at TEXT NOT NULL);
"""


# ---------- small helpers ----------
def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def later(**kw):
    return (datetime.now(timezone.utc) + timedelta(**kw)).isoformat(timespec="seconds")


def new_id():
    return str(uuid.uuid4())


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def make_code():
    return secrets.token_hex(4)  # one-time enroll code


def valid_ref(v):
    return isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9_.-]{3,40}", v) is not None


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d is not None:
        d.close()


def init_db():
    con = sqlite3.connect(DB_PATH)
    con.executescript(SCHEMA)
    con.execute("INSERT OR IGNORE INTO settings(key,value) VALUES('risk_threshold','0.6')")
    con.commit()
    con.close()


def audit(actor, action, resource_id=None, detail=None, audit_id=None):
    db().execute(
        "INSERT INTO audit_log(id,actor,action,resource_id,detail,created_at) VALUES(?,?,?,?,?,?)",
        (audit_id or new_id(), actor, action, resource_id, detail, now()))
    db().commit()


def get_account(user_ref):
    return db().execute(
        "SELECT * FROM identity_accounts WHERE tenant_id=? AND user_ref=?",
        (TENANT, user_ref)).fetchone()


def code_ok(acc, code):
    return bool(acc["enroll_code_hash"] and isinstance(code, str)
                and hmac.compare_digest(acc["enroll_code_hash"], sha(code)))


# ---------- sessions and roles ----------
def issue_session(account_id, score, flag):
    token = secrets.token_urlsafe(32)
    sid = new_id()
    db().execute(
        "INSERT INTO sessions(id,tenant_id,account_id,token_hash,risk_score,risk_flag,expires_at,created_at) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (sid, TENANT, account_id, sha(token), score, flag, later(hours=SESSION_TTL_HOURS), now()))
    db().commit()
    return token, sid


def attach_cookie(resp, token):
    resp.set_cookie("sid", token, httponly=True, samesite="Strict",
                    secure=ORIGIN.startswith("https"), max_age=SESSION_TTL_HOURS * 3600)
    return resp


def current_user():
    token = request.cookies.get("sid")
    if not token:
        return None
    return db().execute(
        """SELECT s.id AS session_id, s.risk_flag, a.*
           FROM sessions s JOIN identity_accounts a ON a.id = s.account_id
           WHERE s.token_hash=? AND s.revoked_at IS NULL AND s.expires_at>?
             AND a.state='active' AND s.tenant_id=?""",
        (sha(token), now(), TENANT)).fetchone()


def require_role(*roles):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            u = current_user()
            if u is None:
                return jsonify(error="not_authenticated"), 401
            if roles and u["role"] not in roles:
                return jsonify(error="forbidden"), 403
            g.user = u
            return fn(*a, **kw)
        return wrapper
    return deco


# ---------- risk hints (advisory only) ----------
_model = None


def load_model():
    global _model
    if _model is None and os.path.exists(MODEL_PATH):
        with open(MODEL_PATH, "rb") as f:
            _model = pickle.load(f)
    return _model


def get_threshold():
    row = db().execute("SELECT value FROM settings WHERE key='risk_threshold'").fetchone()
    return float(row["value"]) if row else 0.6


def risk_features(account_id):
    d = db()
    ua_h = sha(request.headers.get("User-Agent", ""))[:16]
    ip_prefix = ".".join((request.remote_addr or "").split(".")[:3])  # full IP rakhi na (privacy)
    any_ok = d.execute("SELECT 1 FROM login_events WHERE account_id=? AND success=1", (account_id,)).fetchone()
    seen_dev = d.execute("SELECT 1 FROM login_events WHERE account_id=? AND success=1 AND ua_hash=?",
                         (account_id, ua_h)).fetchone()
    seen_ip = d.execute("SELECT 1 FROM login_events WHERE account_id=? AND success=1 AND ip_prefix=?",
                        (account_id, ip_prefix)).fetchone()
    failed = d.execute("SELECT COUNT(*) c FROM login_events WHERE account_id=? AND success=0 AND created_at>?",
                       (account_id, later(hours=-1))).fetchone()["c"]
    hour = datetime.now().hour
    feats = [hour, 0 if (seen_dev or not any_ok) else 1, 0 if (seen_ip or not any_ok) else 1, failed]
    return feats, ip_prefix, ua_h


def score_risk(feats):
    try:
        m = load_model()
        if m is None:
            raise RuntimeError("no model")
        return float(-m.score_samples([feats])[0]), "isolation_forest"
    except Exception:
        # model nai / fail: approved fallback rule, verification bypass kora hoy na
        bad = (feats[1] and feats[2]) or feats[3] >= 3
        return (0.9 if bad else 0.1), "fallback_rule"


def log_event(account_id, ip_prefix, ua_h, success):
    db().execute(
        "INSERT INTO login_events(id,account_id,ip_prefix,ua_hash,hour,success,created_at) VALUES(?,?,?,?,?,?,?)",
        (new_id(), account_id, ip_prefix, ua_h, datetime.now().hour, success, now()))
    db().commit()


# ---------- pages ----------
@app.get("/sw.js")
def service_worker():  # root scope lagbe, tai /static theke na
    resp = send_from_directory("static", "sw.js", mimetype="application/javascript")
    resp.headers["Cache-Control"] = "no-cache"
    return resp


@app.get("/")
def index():
    return render_template("index.html")


# ---------- 1) challenge ----------
@app.post("/api/v1/p70/passkey-challenges")
def create_challenge():
    body = request.get_json(silent=True) or {}
    purpose = body.get("purpose")
    d = db()
    if purpose not in ("register", "login", "add_credential"):
        return jsonify(error="invalid_input"), 422

    if purpose == "add_credential":
        u = current_user()
        if u is None:
            return jsonify(error="not_authenticated"), 401
        if u["risk_flag"] == "review":
            return jsonify(error="step_up_required"), 403  # risky session e sensitive kaj bondho
        user_ref = u["user_ref"]
    else:
        user_ref = body.get("user_ref")
        if not valid_ref(user_ref):
            return jsonify(error="invalid_input"), 422

    acc = get_account(user_ref)

    if purpose in ("register", "add_credential"):
        exclude = []
        if purpose == "register":
            if acc is not None:
                allowed = acc["state"] in ("invited", "recovering") and code_ok(acc, body.get("enroll_code"))
                if not allowed:
                    return jsonify(error="cannot_register"), 409
        else:
            for r in d.execute("SELECT credential_id FROM webauthn_credentials WHERE account_id=? AND state!='revoked'",
                               (acc["id"],)):
                exclude.append(PublicKeyCredentialDescriptor(id=base64url_to_bytes(r["credential_id"])))
        opts = generate_registration_options(
            rp_id=RP_ID, rp_name=RP_NAME, user_id=uuid.uuid4().bytes, user_name=user_ref,
            authenticator_selection=AuthenticatorSelectionCriteria(
                user_verification=UserVerificationRequirement.REQUIRED,
                resident_key=ResidentKeyRequirement.PREFERRED),
            exclude_credentials=exclude)
    else:  # login: user thakuk ba na thakuk, same shape er response (enumeration resistance)
        ids = []
        if acc is not None and acc["state"] == "active":
            ids = [r["credential_id"] for r in d.execute(
                "SELECT credential_id FROM webauthn_credentials WHERE account_id=? AND state='active'", (acc["id"],))]
        if not ids:
            ids = [bytes_to_base64url(hmac.new(SECRET, user_ref.encode(), hashlib.sha256).digest())]
        opts = generate_authentication_options(
            rp_id=RP_ID,
            allow_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(i)) for i in ids],
            user_verification=UserVerificationRequirement.REQUIRED)

    cid = new_id()
    d.execute("INSERT INTO challenges(id,tenant_id,purpose,user_ref,challenge,expires_at) VALUES(?,?,?,?,?,?)",
              (cid, TENANT, purpose, user_ref, bytes_to_base64url(opts.challenge), later(minutes=CHALLENGE_TTL_MIN)))
    d.commit()
    return jsonify(challenge_id=cid, public_options=json.loads(options_to_json(opts)))


# ---------- 2) verification ----------
def fail():
    return jsonify(error="verification_failed"), 401  # sob failure er same message


@app.post("/api/v1/p70/passkey-verifications")
def verify():
    body = request.get_json(silent=True) or {}
    cid, cred = body.get("challenge_id"), body.get("credential_response")
    if not isinstance(cid, str) or not isinstance(cred, dict):
        return jsonify(error="invalid_input"), 422
    d = db()
    ch = d.execute("SELECT * FROM challenges WHERE id=? AND tenant_id=?", (cid, TENANT)).fetchone()
    # one-use + expiry: ek SQL e atomic. Replay hole rowcount 0 hobe.
    cur = d.execute("UPDATE challenges SET used=1 WHERE id=? AND used=0 AND expires_at>?", (cid, now()))
    d.commit()
    if ch is None or cur.rowcount != 1:
        return fail()
    expected = base64url_to_bytes(ch["challenge"])
    if ch["purpose"] == "login":
        return finish_login(ch, cred, expected)
    return finish_registration(ch, cred, expected)


def finish_registration(ch, cred, expected):
    d = db()
    ref = ch["user_ref"]
    if ch["purpose"] == "add_credential":
        u = current_user()
        if u is None or u["user_ref"] != ref:
            return fail()
    try:
        result = verify_registration_response(
            credential=cred, expected_challenge=expected, expected_rp_id=RP_ID,
            expected_origin=ORIGIN, require_user_verification=True)
    except Exception:
        return fail()

    acc = get_account(ref)
    try:
        if ch["purpose"] == "register":
            if acc is None:
                aid = new_id()
                d.execute("INSERT INTO identity_accounts(id,tenant_id,user_ref,role,state,version,created_at) "
                          "VALUES(?,?,?,?,?,1,?)", (aid, TENANT, ref, "user", "active", now()))
            elif acc["state"] in ("invited", "recovering"):
                aid = acc["id"]
                d.execute("UPDATE identity_accounts SET state='active', enroll_code_hash=NULL, version=version+1 WHERE id=?",
                          (aid,))
            else:
                return fail()
            cstate = "active"
        else:
            aid, cstate = acc["id"], "pending"  # extra passkey: reviewer approve korle active hobe
        d.execute("INSERT INTO webauthn_credentials(id,tenant_id,account_id,credential_id,public_key,sign_count,state,created_at) "
                  "VALUES(?,?,?,?,?,?,?,?)",
                  (new_id(), TENANT, aid, bytes_to_base64url(result.credential_id),
                   result.credential_public_key, result.sign_count, cstate, now()))
        d.commit()
    except sqlite3.IntegrityError:
        d.rollback()
        return fail()

    audit(ref, "credential_" + ch["purpose"], aid)
    if ch["purpose"] == "add_credential":
        return jsonify(state="pending_approval"), 202
    token, sid = issue_session(aid, 0.0, "ok")
    return attach_cookie(jsonify(session_ref=sid, risk_flag="ok"), token)


def finish_login(ch, cred, expected):
    d = db()
    acc = get_account(ch["user_ref"])
    feats = ip_prefix = ua_h = None
    if acc is not None:
        feats, ip_prefix, ua_h = risk_features(acc["id"])

    row = d.execute(
        """SELECT c.* FROM webauthn_credentials c JOIN identity_accounts a ON a.id=c.account_id
           WHERE c.credential_id=? AND c.state='active' AND a.state='active' AND c.tenant_id=?""",
        (cred.get("id"), TENANT)).fetchone()

    ok = row is not None and acc is not None and row["account_id"] == acc["id"]
    if ok:
        try:
            result = verify_authentication_response(
                credential=cred, expected_challenge=expected, expected_rp_id=RP_ID,
                expected_origin=ORIGIN, credential_public_key=bytes(row["public_key"]),
                credential_current_sign_count=row["sign_count"], require_user_verification=True)
        except Exception:
            ok = False
    if not ok:
        if acc is not None:
            log_event(acc["id"], ip_prefix, ua_h, 0)
        return fail()

    # --- verification pass. Ekhon-i shudhu risk hint ---
    d.execute("UPDATE webauthn_credentials SET sign_count=?, version=version+1 WHERE id=?",
              (result.new_sign_count, row["id"]))
    d.commit()
    score, source = score_risk(feats)
    flag = "review" if score > get_threshold() else "ok"
    log_event(acc["id"], ip_prefix, ua_h, 1)
    token, sid = issue_session(acc["id"], score, flag)
    job_id = new_id()
    d.execute("INSERT INTO jobs(id,tenant_id,account_id,state,output,created_at) VALUES(?,?,?,?,?,?)",
              (job_id, TENANT, acc["id"], "done",
               json.dumps({"risk_score": round(score, 3), "source": source, "flag": flag}), now()))
    d.commit()
    audit(acc["user_ref"], "login", sid, f"flag={flag}")
    return attach_cookie(jsonify(session_ref=sid, risk_flag=flag, job_id=job_id), token)


# ---------- session info ----------
@app.get("/api/v1/p70/me")
@require_role()
def me():
    u = g.user
    return jsonify(user_ref=u["user_ref"], role=u["role"], risk_flag=u["risk_flag"])


@app.post("/api/v1/p70/logout")
@require_role()
def logout():
    db().execute("UPDATE sessions SET revoked_at=? WHERE id=?", (now(), g.user["session_id"]))
    db().commit()
    resp = jsonify(status="logged_out")
    resp.delete_cookie("sid")
    return resp


@app.get("/api/v1/jobs/<job_id>")
@require_role()
def get_job(job_id):
    j = db().execute("SELECT * FROM jobs WHERE id=? AND tenant_id=?", (job_id, TENANT)).fetchone()
    if j is None or (j["account_id"] != g.user["id"] and g.user["role"] not in ("reviewer", "admin")):
        return jsonify(error="not_found"), 404
    return jsonify(state=j["state"], progress=100, output_refs=[], error_code=None,
                   output=json.loads(j["output"] or "{}"))


# ---------- recovery request (public, generic response) ----------
@app.post("/api/v1/p70/recovery-requests")
def recovery_request():
    body = request.get_json(silent=True) or {}
    ref, evidence = body.get("user_ref"), str(body.get("evidence", ""))[:500]
    if not valid_ref(ref) or not evidence.strip():
        return jsonify(error="invalid_input"), 422
    acc = get_account(ref)
    d = db()
    if acc is not None and acc["state"] == "active":
        dup = d.execute("SELECT 1 FROM recovery_requests WHERE account_id=? AND state='pending'", (acc["id"],)).fetchone()
        if not dup:
            d.execute("INSERT INTO recovery_requests(id,tenant_id,account_id,evidence_ref,state,created_at) "
                      "VALUES(?,?,?,?,?,?)", (new_id(), TENANT, acc["id"], evidence, "pending", now()))
            d.commit()
    return jsonify(status="received"), 202  # account ache kina bola hoy na


# ---------- reviewer queue + decisions ----------
@app.get("/api/v1/p70/review-queue")
@require_role("reviewer", "admin")
def review_queue():
    d = db()
    items = []
    for r in d.execute("""SELECT r.id, r.version, r.evidence_ref, r.created_at, a.user_ref
                          FROM recovery_requests r JOIN identity_accounts a ON a.id=r.account_id
                          WHERE r.state='pending' AND r.tenant_id=?""", (TENANT,)):
        items.append(dict(resource_id=r["id"], kind="recovery", user_ref=r["user_ref"],
                          version=r["version"], detail="evidence: " + (r["evidence_ref"] or ""),
                          created_at=r["created_at"]))
    for r in d.execute("""SELECT c.id, c.version, c.created_at, a.user_ref
                          FROM webauthn_credentials c JOIN identity_accounts a ON a.id=c.account_id
                          WHERE c.state='pending' AND c.tenant_id=?""", (TENANT,)):
        items.append(dict(resource_id=r["id"], kind="new-passkey", user_ref=r["user_ref"],
                          version=r["version"], detail="new passkey waiting approval",
                          created_at=r["created_at"]))
    for r in d.execute("""SELECT s.id, s.version, s.risk_score, s.created_at, a.user_ref
                          FROM sessions s JOIN identity_accounts a ON a.id=s.account_id
                          WHERE s.risk_flag='review' AND s.revoked_at IS NULL AND s.tenant_id=?""", (TENANT,)):
        items.append(dict(resource_id=r["id"], kind="risky-session", user_ref=r["user_ref"],
                          version=r["version"], detail=f"risk score {r['risk_score']:.2f}",
                          created_at=r["created_at"]))
    return jsonify(items=items)


@app.post("/api/v1/reviews")
@require_role("reviewer", "admin")
def review():
    body = request.get_json(silent=True) or {}
    rid, ver = body.get("resource_id"), body.get("expected_version")
    decision, reason = body.get("decision"), str(body.get("reason", "")).strip()
    if (not isinstance(rid, str) or not isinstance(ver, int) or isinstance(ver, bool)
            or decision not in ("approve", "reject") or not reason):
        return jsonify(error="invalid_input"), 422

    d = db()
    table = row = None
    for t in ("recovery_requests", "webauthn_credentials", "sessions"):
        r = d.execute(f"SELECT * FROM {t} WHERE id=? AND tenant_id=?", (rid, TENANT)).fetchone()
        if r:
            table, row = t, r
            break
    if row is None:
        return jsonify(error="not_found"), 404
    if row["account_id"] == g.user["id"]:
        return jsonify(error="forbidden"), 403  # nijer item nijei approve korte parbe na

    pending = (row["risk_flag"] == "review") if table == "sessions" else (row["state"] == "pending")
    if not pending or row["version"] != ver:
        return jsonify(error="conflict"), 409  # stale approval

    actor, did, aid = g.user["user_ref"], new_id(), row["account_id"]
    out = {"decision_id": did, "approved_version": None}
    if table == "recovery_requests":
        if decision == "approve":
            code = make_code()
            d.execute("UPDATE recovery_requests SET state='approved', approved_by=?, version=version+1 WHERE id=?",
                      (g.user["id"], rid))
            d.execute("UPDATE sessions SET revoked_at=? WHERE account_id=? AND revoked_at IS NULL", (now(), aid))
            d.execute("UPDATE webauthn_credentials SET state='revoked', version=version+1 WHERE account_id=?", (aid,))
            d.execute("UPDATE identity_accounts SET state='recovering', enroll_code_hash=?, version=version+1 WHERE id=?",
                      (sha(code), aid))
            out.update(approved_version=ver + 1, enroll_code=code)
        else:
            d.execute("UPDATE recovery_requests SET state='rejected', approved_by=?, version=version+1 WHERE id=?",
                      (g.user["id"], rid))
    elif table == "webauthn_credentials":
        d.execute("UPDATE webauthn_credentials SET state=?, version=version+1 WHERE id=?",
                  ("active" if decision == "approve" else "revoked", rid))
        if decision == "approve":
            out["approved_version"] = ver + 1
    else:  # risky session
        if decision == "approve":
            d.execute("UPDATE sessions SET risk_flag='cleared', version=version+1 WHERE id=?", (rid,))
            out["approved_version"] = ver + 1
        else:
            d.execute("UPDATE sessions SET revoked_at=?, version=version+1 WHERE id=?", (now(), rid))
    d.commit()
    audit(actor, f"review_{table}_{decision}", rid, reason, audit_id=did)
    return jsonify(out)


# ---------- admin policy ----------
@app.get("/api/v1/p70/policy")
@require_role("admin")
def get_policy():
    return jsonify(risk_threshold=get_threshold())


@app.put("/api/v1/p70/policy")
@require_role("admin")
def set_policy():
    v = (request.get_json(silent=True) or {}).get("risk_threshold")
    if not isinstance(v, (int, float)) or isinstance(v, bool) or not 0 <= v <= 1:
        return jsonify(error="invalid_input"), 422
    db().execute("UPDATE settings SET value=? WHERE key='risk_threshold'", (str(v),))
    db().commit()
    audit(g.user["user_ref"], "policy_update", None, f"risk_threshold={v}")
    return jsonify(risk_threshold=v)


if __name__ == "__main__":
    init_db()
    app.run(host="localhost", port=5000, debug=False)
