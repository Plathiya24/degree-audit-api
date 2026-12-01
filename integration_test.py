"""API integration test against a running server (CI boots one locally).

Usage:
    python scripts/integration_test.py http://127.0.0.1:8000
"""

import sys
import time
from pathlib import Path

import requests

DATA = Path(__file__).resolve().parent
SID = "770001"


def wait_for(base, timeout=90):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if requests.get(f"{base}/health", timeout=10).ok:
                return
        except requests.RequestException:
            pass
        time.sleep(2)
    raise SystemExit(f"Server at {base} did not start")


def upload(url, path, token=None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    with open(path, "rb") as fh:
        return requests.post(url, files={"file": (path.name, fh, "text/html")}, headers=headers, timeout=60)


def bearer(token):
    return {"Authorization": f"Bearer {token}"} if token else {}


def get_token(api, username, password):
    requests.post(f"{api}/auth/register", json={"username": username, "password": password}, timeout=30)
    r = requests.post(f"{api}/auth/login", json={"username": username, "password": password}, timeout=30)
    return r.json().get("access_token") if r.ok else None


def main(base):
    base = base.rstrip("/")
    api = f"{base}/api/v1"
    wait_for(base)
    results = []

    def check(name, condition, detail=""):
        results.append(bool(condition))
        print(f"{'PASS' if condition else 'FAIL'}  {name}  {detail}")

    r = upload(f"{api}/admin/catalog/import", DATA / "grader_like_catalog.html")
    check("Phase 1 catalog import", r.status_code == 200, r.text)
    r = requests.get(f"{api}/catalog/courses/cosc-3506", timeout=30)
    check("Phase 1 course lookup", r.ok and r.json()["cross_listed"] == ["ITEC 3506"])

    # ---- Phase 4 auth lifecycle
    user, pw = f"{SID}", "Secr3t!pass"
    r = requests.post(f"{api}/auth/register", json={"username": user, "password": pw}, timeout=30)
    check("P4-A register -> 201", r.status_code == 201, r.text)
    r = requests.post(f"{api}/auth/register", json={"username": user, "password": pw}, timeout=30)
    check("P4-A duplicate -> 4xx", 400 <= r.status_code < 500, str(r.status_code))
    r = requests.post(f"{api}/auth/login", json={"username": user, "password": "wrong"}, timeout=30)
    check("P4-A wrong password -> 401", r.status_code == 401)
    r = requests.post(f"{api}/auth/login", json={"username": user, "password": pw}, timeout=30)
    tok = r.json().get("access_token", "")
    check("P4-A login -> JWT", r.status_code == 200 and tok.count(".") == 2 and r.json()["token_type"] == "bearer")
    admin = get_token(api, "admin", "admin")
    check("P4 admin login", bool(admin))
    other = get_token(api, "intruder999", "x1y2z3")

    r = upload(f"{api}/students/{SID}/history/import", DATA / "grader_like_transcript.html")
    check("P4-B import no token -> 401", r.status_code == 401)
    r = upload(f"{api}/students/{SID}/history/import", DATA / "grader_like_transcript.html", other)
    check("P4-B import other token -> 401", r.status_code == 401)
    r = upload(f"{api}/students/{SID}/history/import", DATA / "grader_like_transcript.html", tok)
    check("Phase 2 history import (own token)", r.status_code == 201, r.text)
    plan = {
        "planned_courses": [
            {"course_code": "COSC-4426", "term": "26F"},
            {"course_code": "ITEC 3506", "term": "26F"},
            {"course_code": "cosc4086", "term": "26W"},
        ]
    }
    r = requests.post(f"{api}/students/{SID}/plan", json=plan, timeout=30)
    check("Phase 2 plan", r.ok, r.text)
    prof = f"{api}/students/{SID}/profile"
    check("P4-C profile no token -> 401", requests.get(prof, timeout=30).status_code == 401)
    check("P4-C profile other -> 401", requests.get(prof, headers=bearer(other), timeout=30).status_code == 401)
    check("P4-C profile owner -> 200", requests.get(prof, headers=bearer(tok), timeout=30).status_code == 200)
    check("P4-C profile admin -> 200", requests.get(prof, headers=bearer(admin), timeout=30).status_code == 200)
    check("P4 plan owner -> 200", requests.get(f"{api}/students/{SID}/plan", headers=bearer(tok), timeout=30).ok)

    recs_url = f"{api}/students/{SID}/recommendations"
    check("P4-E recs no token -> 401", requests.get(recs_url, timeout=30).status_code == 401)
    recs = requests.get(recs_url, headers=bearer(tok), timeout=30)
    body = recs.json()
    shape_ok = recs.ok and body["student_id"] == SID and isinstance(body["recommended_pathway"], list)
    check("P4-E recs 200 + shape", shape_ok)
    print("     pathway:", body.get("recommended_pathway"))

    report = requests.get(f"{api}/students/{SID}/audit-report", timeout=30).json()
    keys = {"student_id", "status", "timeline_validation", "cross_list_violations", "credit_summary"}
    check("A. audit schema", keys <= set(report))
    check("A. default status warning", report.get("status") == "warning")
    strict = requests.get(f"{api}/students/{SID}/audit-report?strict=true", timeout=30).json()
    check("A. strict=true -> failed", strict.get("status") == "failed")
    errors = [e for t in report.get("timeline_validation", []) for e in t["errors"]]
    check(
        "B. missing prerequisite",
        any(e["course_code"] == "COSC-4426" and e["type"] == "MISSING_PREREQUISITE" for e in errors),
    )
    check(
        "C. cross-list violation",
        any(v["course_code"] == "ITEC-3506" for v in report.get("cross_list_violations", [])),
    )
    summary = report.get("credit_summary", {})
    check("D. retake not double counted", summary.get("total_earned") == 12, str(summary))
    check("E. total_planned", summary.get("total_planned") == 9)
    check("E. remaining for graduation", summary.get("total_remaining_for_graduation") == 99)

    r = upload(f"{api}/students/5123456/history/import", DATA / "student-example.html", get_token(api, "5123456", "pw"))
    check("Sample Ellucian transcript import", r.status_code == 201, r.text)
    sample = requests.get(f"{api}/students/5123456/audit-report", timeout=30).json()
    check("Sample transcript earned credits = 81", sample["credit_summary"]["total_earned"] == 81)

    codes = [
        requests.get(f"{api}/students/{SID}/audit-report", headers=bearer(admin), timeout=30).status_code
        for _ in range(11)
    ]
    check("P4-D first 10 -> 200", codes[:10] == [200] * 10, str(codes))
    check("P4-D 11th -> 429", codes[10] == 429)

    print(f"\n{sum(results)}/{len(results)} checks passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"))
