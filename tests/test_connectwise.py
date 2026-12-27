"""ConnectWise lookup tests: company matching, ticket scoring, credential filtering, API failures and the report.

Run:  python -m tests.test_connectwise
"""
import os
import tempfile
from pathlib import Path

TMP = Path(tempfile.mkdtemp(prefix="fwbackup-cw-"))
os.environ.update(DATA_DIR=str(TMP / "data"), APP_SECRET_KEY="test-secret", ADMIN_PASSWORD="pw",
                  SOPHOS_CLIENT_ID="", SOPHOS_CLIENT_SECRET="", CW_SITE="api-na.myconnectwise.net",
                  CW_COMPANY_ID="msp", CW_PUBLIC_KEY="pub", CW_PRIVATE_KEY="priv", CW_CLIENT_ID="cid")

import httpx  # noqa: E402

from app import connectwise as cw, db, job, report, storage  # noqa: E402
from app.diff import diff_configs  # noqa: E402
from app.normalize import parse_config  # noqa: E402
from tests import sample_configs as S  # noqa: E402

cw.time.sleep = lambda s: None
COMPANIES = [{"id": 1, "identifier": "AcmeHealth", "name": "Acme Health, Inc."},
             {"id": 2, "identifier": "BetaCU", "name": "Beta Federal Credit Union"},
             {"id": 3, "identifier": "GammaEast", "name": "Gamma Pharmacy East"},
             {"id": 4, "identifier": "GammaWest", "name": "Gamma Pharmacy West"}]


def entry(tid, title, notes, who="Sam Tech", hours=0.5, kind="ServiceTicket"):
    return {"id": tid * 10, "chargeToId": tid, "chargeToType": kind, "member": {"name": who}, "actualHours": hours,
            "notes": notes, "ticket": {"id": tid, "summary": title}, "ticketStatus": "Completed"}


ENTRIES = [
    entry(101, "Vendor needs remote access to camera system",
          "SUMMARY\nAdded a firewall rule so the camera vendor can connect.\n\nWORK PERFORMED\n"
          "- Created host Vendor-Support for 203.0.113.25 on the Sophos firewall.\n"
          "- Admin password is Sup3rSecret!\n\nOUTCOME\nVendor confirmed access.", hours=1),
    entry(101, "Vendor needs remote access to camera system", "Joined the call with the vendor.", who="Pat  Senior", hours=0.2),
    entry(102, "Printer offline", "SUMMARY\nReplaced toner and restarted the printer."),
    entry(103, "Laptop slow", "Checked the firewall logs, nothing was blocked."),
]
TICKETS = [{"id": 201, "summary": "Critical-Firewall Down: Acme Main", "status": {"name": "New"}},
           {"id": 202, "summary": "Firewall changes for Vendor-Support", "status": {"name": "Cancelled"},
            "owner": {"name": "Sam Tech"}}]
CALLS, FAIL = [], {}


def handler(req):
    path = req.url.path.split("/apis/3.0")[1]
    CALLS.append((path, dict(req.url.params)))
    assert req.headers["clientId"] == "cid" and req.headers["Authorization"].startswith("Basic ")
    if path in FAIL:
        return httpx.Response(FAIL[path], text="secret detail from server")
    if path == "/company/companies":
        return httpx.Response(200, json=COMPANIES)
    assert "company/id = 1 and" in req.url.params["conditions"], req.url
    return httpx.Response(200, json=ENTRIES if path == "/time/entries" else TICKETS)


def client():
    return cw.ConnectWiseClient(httpx.Client(transport=httpx.MockTransport(handler)))


def test_company_matching():
    m = lambda n, o=None: (cw.match_company(n, COMPANIES, o) or {}).get("id")
    assert m("Acme Health") == 1 and m("ACME HEALTH INC") == 1
    assert m("Beta Credit Union") == 2
    assert m("Gamma Pharmacy") is None            # two candidates: never guess
    assert m("Acme") is None and m("Delta Dental") is None and m("") is None
    links = cw.parse_company_map("Gamma Pharmacy = GammaWest\nHQ=1\nbroken line")
    assert m("gamma  pharmacy", links) == 4 and m("HQ", links) == 1


def test_scoring():
    changes = diff_configs(parse_config(S.config(S.baseline())), parse_config(S.config(S.changed())))
    fw = {"name": "Acme Main", "hostname": "acme-main", "serial": "X1100AAA111"}
    found = cw.find_tickets(changes, fw, "Acme Health", ENTRIES, TICKETS)
    assert [t["id"] for t in found] == [101], found
    t = found[0]
    assert t["match"] == "likely" and t["techs"] == ["Sam Tech", "Pat Senior"], t
    assert "camera vendor" in t["summary"] and "Vendor-Support" in t["summary"], t
    assert "service_recid=101" in t["url"] and t["url"].startswith("https://na.myconnectwise.net/")
    # a ticket nobody has logged time on yet still counts once someone owns it
    own = [{"id": 203, "summary": "Add Vendor-Support to firewall", "status": {"name": "New"}, "owner": {"name": "Lee"}}]
    assert cw.find_tickets(changes, fw, "Acme Health", [], own)[0]["techs"] == ["Lee"]


def test_credentials_removed():
    for bad in ("The admin password is Hunter2!", "PSK: abc123xyz", "Log in with admin / Summer2026",
                "username root", "Token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9abc", "PIN 4321",
                "Key -----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----"):
        assert cw.safe_sentences(bad) == [] or not any(
            x in " ".join(cw.safe_sentences(bad)) for x in ("Hunter2", "abc123", "Summer", "root", "eyJ", "4321", "MIIE")), bad
    assert cw.safe_sentences("Opened port 8443. The password is x1.") == ["Opened port 8443."]
    title = cw.safe_title("VPN down, password: Hunter2! see https://x.test/reset?t=abc")
    assert "Hunter2" not in title and "t=abc" not in title and "VPN down" in title


def backups(fid):
    with db.tx() as c:
        c.execute("INSERT INTO firewalls(id, tenant_name, name, serial, enabled) VALUES (?,?,?,?,1)",
                  (fid, "Acme Health", "Acme <Main>", "X1100AAA111"))
        rid = c.execute("INSERT INTO runs(started_at, trigger, status) VALUES (?,?,?)",
                        (db.now_iso(), "test", "running")).lastrowid
    a = storage.save_backup(fid, S.config(S.baseline()), "central", 1, "2026-01-05T07:00:00+00:00")
    b = storage.save_backup(fid, S.config(S.changed()), "central", 1, "2026-01-06T07:00:00+00:00")
    ch = diff_configs(storage.load_parsed(storage.get_backup(a)), storage.load_parsed(storage.get_backup(b)))
    row = {"run_id": rid, "firewall_id": fid, "status": "ok", "backup_id": b, "prev_backup_id": a,
           "change_count": len(ch), "review_count": 0, "changes_json": db.dumps(ch)}
    with db.tx() as c:
        c.execute("INSERT INTO run_results(run_id, firewall_id, status, backup_id, prev_backup_id, change_count, "
                  "review_count, changes_json) VALUES (:run_id,:firewall_id,:status,:backup_id,:prev_backup_id,"
                  ":change_count,:review_count,:changes_json)", row)
    return rid, row


def test_report_and_failures():
    rid, row = backups("fw-1")
    assert "ConnectWise" not in report.build(rid)["html"]          # not configured / older runs: nothing shown
    assert job.find_tickets(rid, [row], client()) == []
    cond = next(p["conditions"] for path, p in CALLS if path == "/time/entries")
    assert "timeStart >= [2026-01-05T06:00:00Z]" in cond and "timeStart <= [2026-01-06T07:00:00Z]" in cond, cond
    html = report.build(rid)["html"]
    assert "Likely ticket" in html and "#101" in html and "Sam Tech, Pat Senior" in html
    assert "Sup3rSecret" not in html and "Printer offline" not in html
    # ConnectWise problems are reported but never break the report or echo the response
    for path, code in (("/company/companies", 401), ("/time/entries", 403), ("/service/tickets", 500)):
        FAIL.clear()
        FAIL[path] = code
        notes = job.find_tickets(rid, [row], client())
        assert len(notes) == 1 and str(code) in notes[0] and "secret detail" not in notes[0], notes
        assert "couldn&#39;t be checked" in report.build(rid)["html"] or "couldn't be checked" in report.build(rid)["html"]
    FAIL.clear()
    with db.tx() as c:
        c.execute("UPDATE firewalls SET tenant_name='Unknown Co'")
    assert "Unknown Co" in job.find_tickets(rid, [row], client())[0]
    assert "no company matches" in report.build(rid)["html"]


def test_settings_page():
    from fastapi.testclient import TestClient
    from app import web
    real = cw.ConnectWiseClient
    cw.ConnectWiseClient = lambda *a: real(httpx.Client(transport=httpx.MockTransport(handler)))
    web.auth.audit = lambda *a, **k: None
    try:
        class Req:
            session, client = {}, None
            headers = {}
        web.actor = web.client_ip = lambda r: "test"
        with db.tx() as c:
            c.execute("UPDATE firewalls SET tenant_name='Unknown Co'")
        web.test_connectwise(Req)
        assert "0 of 1" in Req.session["flash"] and "Unknown Co" in Req.session["flash"], Req.session
        with TestClient(web.app) as tc:        # admin-only like the rest of Settings
            assert tc.post("/settings/test-connectwise", follow_redirects=False).status_code in (303, 401, 403)
    finally:
        cw.ConnectWiseClient = real


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
