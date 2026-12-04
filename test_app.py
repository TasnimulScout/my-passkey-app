import os, sys, tempfile, sqlite3, uuid
os.environ["DB_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import pytest
import app as A


@pytest.fixture
def client():
    A.init_db()
    A.app.config["TESTING"] = True
    with A.app.test_client() as c:
        yield c


def make_account(role="user", state="active"):
    ref = "u" + uuid.uuid4().hex[:8]
    aid = A.new_id()
    con = sqlite3.connect(A.DB_PATH)
    con.execute("INSERT INTO identity_accounts(id,tenant_id,user_ref,role,state,version,created_at) VALUES(?,?,?,?,?,1,?)",
                (aid, A.TENANT, ref, role, state, A.now()))
    con.commit(); con.close()
    return aid, ref


def make_session(aid, flag="ok"):
    with A.app.app_context():
        token, _ = A.issue_session(aid, 0.1, flag)
    return token


def as_user(token):
    c = A.app.test_client()
    c.set_cookie("sid", token)
    return c


def garbage_verify(client, cid):
    return client.post("/api/v1/p70/passkey-verifications",
                       json={"challenge_id": cid, "credential_response": {"id": "abc", "response": {}}})


def test_replayed_challenge_fails(client):
    _, ref = make_account()
    cid = client.post("/api/v1/p70/passkey-challenges", json={"purpose": "login", "user_ref": ref}).get_json()["challenge_id"]
    assert garbage_verify(client, cid).status_code == 401
    con = sqlite3.connect(A.DB_PATH)
    assert con.execute("SELECT used FROM challenges WHERE id=?", (cid,)).fetchone()[0] == 1  # one-use
    assert garbage_verify(client, cid).status_code == 401


def test_invalid_response_gives_no_session(client):
    # risk score jai hok, invalid signature e session pawa jabe na
    _, ref = make_account()
    cid = client.post("/api/v1/p70/passkey-challenges", json={"purpose": "login", "user_ref": ref}).get_json()["challenge_id"]
    r = garbage_verify(client, cid)
    assert r.status_code == 401
    assert "sid" not in (r.headers.get("Set-Cookie") or "")


def test_no_account_enumeration(client):
    _, real = make_account()
    fake = "nosuchuser" + uuid.uuid4().hex[:6]
    out = []
    for ref in (real, fake):
        ch = client.post("/api/v1/p70/passkey-challenges", json={"purpose": "login", "user_ref": ref})
        assert ch.status_code == 200
        j = ch.get_json()
        assert set(j["public_options"].keys()) >= {"challenge", "allowCredentials"}
        v = garbage_verify(client, j["challenge_id"])
        out.append((v.status_code, v.get_json()))
    assert out[0] == out[1]


def test_wrong_role_and_no_login_blocked(client):
    assert client.get("/api/v1/p70/review-queue").status_code == 401
    aid, _ = make_account("user")
    assert as_user(make_session(aid)).get("/api/v1/p70/review-queue").status_code == 403
    assert as_user(make_session(aid)).put("/api/v1/p70/policy", json={"risk_threshold": 0.5}).status_code == 403


def test_recovery_revokes_sessions_and_credentials(client):
    uid, uref = make_account("user")
    rid, _ = make_account("reviewer")
    user_token = make_session(uid)
    con = sqlite3.connect(A.DB_PATH)
    con.execute("INSERT INTO webauthn_credentials(id,tenant_id,account_id,credential_id,public_key,sign_count,state,created_at) "
                "VALUES(?,?,?,?,?,0,'active',?)", (A.new_id(), A.TENANT, uid, "cred" + uid, b"x", A.now()))
    con.commit(); con.close()

    assert client.post("/api/v1/p70/recovery-requests", json={"user_ref": uref, "evidence": "my staff id 123"}).status_code == 202
    rev = as_user(make_session(rid))
    item = [i for i in rev.get("/api/v1/p70/review-queue").get_json()["items"]
            if i["kind"] == "recovery" and i["user_ref"] == uref][0]

    stale = rev.post("/api/v1/reviews", json={"resource_id": item["resource_id"], "expected_version": 99,
                                              "decision": "approve", "reason": "ok"})
    assert stale.status_code == 409                      # stale approval
    ok = rev.post("/api/v1/reviews", json={"resource_id": item["resource_id"], "expected_version": item["version"],
                                           "decision": "approve", "reason": "verified by phone"})
    assert ok.status_code == 200 and "enroll_code" in ok.get_json()

    assert as_user(user_token).get("/api/v1/p70/me").status_code == 401   # session revoked
    con = sqlite3.connect(A.DB_PATH)
    assert con.execute("SELECT state FROM webauthn_credentials WHERE account_id=?", (uid,)).fetchone()[0] == "revoked"


def test_recovery_response_same_for_unknown_user(client):
    r = client.post("/api/v1/p70/recovery-requests", json={"user_ref": "ghostuser99", "evidence": "x"})
    assert r.status_code == 202 and r.get_json() == {"status": "received"}


def test_reviewer_cannot_approve_own_item(client):
    rid, rref = make_account("reviewer")
    client.post("/api/v1/p70/recovery-requests", json={"user_ref": rref, "evidence": "self"})
    rev = as_user(make_session(rid))
    item = [i for i in rev.get("/api/v1/p70/review-queue").get_json()["items"] if i["user_ref"] == rref][0]
    r = rev.post("/api/v1/reviews", json={"resource_id": item["resource_id"], "expected_version": item["version"],
                                          "decision": "approve", "reason": "me"})
    assert r.status_code == 403
