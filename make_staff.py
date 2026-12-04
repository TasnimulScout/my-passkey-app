"""Staff account toiri korar script (reviewer / admin).
Usage:  python make_staff.py alice reviewer
        python make_staff.py bob admin
Eta ekta one-time enroll code print kore. Browser e Register e oi code dite hobe.
"""
import sys, sqlite3
import app as A

if len(sys.argv) != 3 or sys.argv[2] not in ("user", "reviewer", "admin"):
    sys.exit("Usage: python make_staff.py <username> <user|reviewer|admin>")

A.init_db()
user_ref, role = sys.argv[1], sys.argv[2]
code = A.make_code()
con = sqlite3.connect(A.DB_PATH)
try:
    con.execute(
        "INSERT INTO identity_accounts(id,tenant_id,user_ref,role,state,enroll_code_hash,version,created_at) "
        "VALUES(?,?,?,?,?,?,1,?)",
        (A.new_id(), A.TENANT, user_ref, role, "invited", A.sha(code), A.now()),
    )
    con.commit()
    print(f"Created {role} '{user_ref}'. One-time enroll code: {code}")
except sqlite3.IntegrityError:
    print("This username already exists.")
