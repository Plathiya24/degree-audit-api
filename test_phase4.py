import time

import jwt
import pytest
from fastapi.testclient import TestClient

import main
import security
from recommend import build_pathway, next_term, start_term

SID = "123456789"

CATALOG = """
<table>
<tr><th>Course Code</th><th>Title</th><th>Credits</th><th>Prerequisites</th><th>Cross-listed</th></tr>
<tr><td>COSC 1046</td><td>Intro</td><td>3</td><td></td><td></td></tr>
<tr><td>COSC 2006</td><td>Data Structures</td><td>3</td><td>COSC 1046</td><td></td></tr>
<tr><td>MATH 1056</td><td>Discrete</td><td>3</td><td></td><td></td></tr>
<tr><td>COSC 3506</td><td>Software Eng</td><td>3</td><td>COSC 2006, MATH 1056</td><td></td></tr>
<tr><td>COSC 4086</td><td>Capstone</td><td>3</td><td>COSC 3506</td><td></td></tr>
</table>
"""

TRANSCRIPT = """
<table>
<tr><th>Status</th><th>Course</th><th>Title</th><th>Grade</th><th>Term</th><th>Credits</th></tr>
<tr><td>Completed</td><td>COSC-1046</td><td>Intro</td><td>A</td><td>26W</td><td>3</td></tr>
</table>
"""


@pytest.fixture
def client():
    main.COURSES.clear()
    main.students.clear()
    security.USERS.clear()
    security.seed_admin()
    security.audit_limiter.reset()
    return TestClient(main.app)


def register(client, username, password="Pass1!"):
    return client.post("/api/v1/auth/register", json={"username": username, "password": password})


def token(client, username, password="Pass1!"):
    register(client, username, password)
    r = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    return r.json()["access_token"]


def auth(tok):
    return {"Authorization": f"Bearer {tok}"}


def setup_student(client):
    client.post("/api/v1/admin/catalog/import", files={"file": ("c.html", CATALOG, "text/html")})
    tok = token(client, SID)
    r = client.post(
        f"/api/v1/students/{SID}/history/import",
        files={"file": ("t.html", TRANSCRIPT, "text/html")},
        headers=auth(tok),
    )
    assert r.status_code == 201
    return tok


def test_auth_lifecycle(client):
    assert register(client, "s12345").status_code == 201
    assert register(client, "s12345").status_code == 409
    assert register(client, "admin", "admin").status_code == 409
    assert register(client, "  ").status_code == 400
    assert "password_hash" in security.USERS["s12345"]
    assert security.USERS["s12345"]["password_hash"] != b"Pass1!"
    bad = client.post("/api/v1/auth/login", json={"username": "s12345", "password": "nope"})
    assert bad.status_code == 401
    assert client.post("/api/v1/auth/login", json={"username": "ghost", "password": "x"}).status_code == 401
    ok = client.post("/api/v1/auth/login", json={"username": "s12345", "password": "Pass1!"})
    assert ok.status_code == 200 and ok.json()["token_type"] == "bearer"
    claims = jwt.decode(ok.json()["access_token"], security.JWT_SECRET, algorithms=["HS256"])
    assert claims["sub"] == "s12345" and claims["role"] == "student"
    admin = client.post("/api/v1/auth/login", json={"username": "admin", "password": "admin"}).json()
    assert jwt.decode(admin["access_token"], security.JWT_SECRET, algorithms=["HS256"])["role"] == "admin"


def test_bola_history_import(client):
    tok = setup_student(client)
    url = f"/api/v1/students/{SID}/history/import"
    files = {"file": ("t.html", TRANSCRIPT, "text/html")}
    assert client.post(url, files=files).status_code == 401
    assert client.post(url, files=files, headers=auth(token(client, "999"))).status_code == 401
    assert client.post(url, files=files, headers={"Authorization": "Bearer garbage"}).status_code == 401
    assert client.post(url, files=files, headers={"Authorization": tok}).status_code == 401
    expired = jwt.encode(
        {"sub": SID, "role": "student", "exp": int(time.time()) - 10}, security.JWT_SECRET, algorithm="HS256"
    )
    assert client.post(url, files=files, headers=auth(expired)).status_code == 401
    assert client.post(url, files=files, headers=auth(tok)).status_code == 201


def test_rbac_profile_plan(client):
    tok = setup_student(client)
    admin = token(client, "admin", "admin")
    other = token(client, "999")
    for path in ("profile", "plan"):
        url = f"/api/v1/students/{SID}/{path}"
        assert client.get(url).status_code == 401
        assert client.get(url, headers=auth(other)).status_code == 401
        assert client.get(url, headers=auth(tok)).status_code == 200
        assert client.get(url, headers=auth(admin)).status_code == 200
    assert client.get("/api/v1/students/nobody/profile", headers=auth(admin)).status_code == 404


def test_rate_limit_audit(client):
    tok = setup_student(client)
    codes = [client.get(f"/api/v1/students/{SID}/audit-report", headers=auth(tok)).status_code for _ in range(11)]
    assert codes == [200] * 10 + [429]


def test_sliding_window_and_keys():
    limiter = security.SlidingWindowLimiter(limit=2, window=60)
    assert limiter.allow("k", 0) and limiter.allow("k", 1)
    assert not limiter.allow("k", 30)
    assert limiter.allow("other", 30)
    assert limiter.allow("k", 60.5)

    class Req:
        def __init__(self, headers, host="1.2.3.4"):
            self.headers = headers
            self.client = type("C", (), {"host": host})()

    assert security.client_key(Req({})) == "ip:1.2.3.4"
    assert security.client_key(Req({"X-Forwarded-For": "9.9.9.9, 10.0.0.1"})) == "ip:9.9.9.9"
    tok = security.create_token("abc", "student")
    assert security.client_key(Req({"Authorization": f"Bearer {tok}"})) == "user:abc"


def test_recommendations_endpoint(client):
    tok = setup_student(client)
    url = f"/api/v1/students/{SID}/recommendations"
    assert client.get(url).status_code == 401
    assert client.get(url, headers=auth(token(client, "999"))).status_code == 401
    body = client.get(url, headers=auth(tok)).json()
    assert body == {
        "student_id": SID,
        "recommended_pathway": [
            {"term": "26F", "courses": ["COSC 2006", "MATH 1056"]},
            {"term": "27W", "courses": ["COSC 3506"]},
            {"term": "27F", "courses": ["COSC 4086"]},
        ],
    }
    admin = token(client, "admin", "admin")
    assert client.get(url, headers=auth(admin)).status_code == 200


def test_pathway_rules():
    catalog = {
        "A1": {"course_code": "A 1", "prerequisites": []},
        "B1": {"course_code": "B 1", "prerequisites": ["A 1"]},
        "C1": {"course_code": "C 1", "prerequisites": ["B 1", "X 9"]},
        "D1": {"course_code": "D 1", "prerequisites": ["E 1"]},
        "E1": {"course_code": "E 1", "prerequisites": ["D 1"]},
    }
    out = build_pathway("s", [], [], catalog, max_per_term=1)
    terms = {c: i for i, t in enumerate(out["recommended_pathway"]) for c in t["courses"]}
    assert terms["A 1"] < terms["B 1"] < terms["C 1"]
    assert "D 1" not in terms and "E 1" not in terms  # cycle cannot be scheduled
    assert next_term("26F") == "27W" and next_term("27W") == "27F" and next_term("27S") == "27F"
    assert start_term([], []) == "26F"
    assert start_term([{"term": "25F"}, {"term": "26W"}], [{"term": "bogus"}]) == "26F"
