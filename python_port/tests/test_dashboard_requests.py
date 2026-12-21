"""The privacy dashboard lists the logged-in principal's own open rights requests.

list_user_dpr_requests reads dpr_request for one principal: the requests whose
identifier is theirs and that are not closed. It gives the
reference, the right, the dates and the status, and nothing a third party who
filed on their behalf may have written.
"""

from pathlib import Path

import pytest
from dpdpcms_py import main
from dpdpcms_py.kernel import security
from dpdpcms_py.kernel.context import RequestContext
from dpdpcms_py.kernel.errors import ApiError
from dpdpcms_py.modules.grievance import requests as dpr
from dpdpcms_py.modules.grievance.service import GrievanceService
from tests.test_dpr_intake import _insert_request, _pin
from tests.test_integration_db import _DB_READY

needs_db = pytest.mark.skipif(not _DB_READY, reason="no live Postgres configured")

FID = "11111111-1111-1111-1111-111111111111"
USER = "asha@example.com"
SHOWN = {"request_ref", "right_code", "right_name", "status", "submitted_at", "due_date", "days_left"}


def _ctx(payload=None, token=None):
    return RequestContext(
        path="/api/v1/client/grievance",
        category="client",
        service="grievance",
        payload={"_func": "list_user_dpr_requests", **(payload or {})},
        headers={"Authorization": f"Bearer {token}"} if token else {},
    )


class FakeDb:
    def __init__(self, rows=()):
        self.rows = list(rows)
        self.sql = None
        self.params = None

    def all(self, sql, params=()):
        self.sql, self.params = sql, tuple(params)
        return [dict(r) for r in self.rows]


@pytest.fixture
def fake(monkeypatch):
    db = FakeDb(
        [
            {
                "request_id": 7,
                "request_ref": "DPR00000007",
                "right_code": "DATA_ACCESS_REQUEST",
                "right_name": "Right to Access Information",
                "status": "NEW",
                "submitted_at": "2026-12-21T10:00:00+00:00",
                "due_date": "2027-01-20",
                "days_left": 30,
            }
        ]
    )
    monkeypatch.setattr(dpr.db, "all", db.all)
    monkeypatch.setattr(dpr.db, "to_jsonable", lambda rows: rows)
    monkeypatch.setattr(dpr, "resolve_fiduciary", lambda ctx: FID)
    return db


def _as_principal(payload=None, user=USER):
    ctx = _ctx(payload, security.principal_token(FID, user, login_method="EMAIL_OTP"))
    main._authenticate(ctx)
    return ctx


def test_a_principal_gets_their_own_open_requests(fake):
    rows = GrievanceService().list_user_dpr_requests(_as_principal())
    assert [r["request_ref"] for r in rows] == ["DPR00000007"]
    assert set(rows[0]) == SHOWN


def test_the_query_takes_open_requests_of_that_identifier_only(fake):
    GrievanceService().list_user_dpr_requests(_as_principal(user="Asha@Example.com"))
    sql = " ".join(fake.sql.split())
    assert "d.status <> 'CLOSED'" in sql
    assert "lower(d.identifier) = lower(%s)" in sql
    # Only the identifier decides whose a request is: not the email the form verified.
    assert "verified_email" not in sql
    assert fake.params.count("Asha@Example.com") == 1


def test_the_list_is_ordered_by_status_then_by_submitted_date(fake):
    GrievanceService().list_user_dpr_requests(_as_principal())
    sql = " ".join(fake.sql.split())
    order = sql[sql.index("ORDER BY") :]
    # Statuses in the order a request moves through them, newest request first within one.
    assert order.startswith("ORDER BY CASE d.status WHEN 'NEW' THEN 0 WHEN 'AWAITING_VERIFICATION' THEN 1")
    assert "ELSE 99 END, d.submitted_at DESC, d.request_id DESC" in order
    assert "due_date" not in order


def test_nothing_a_third_party_wrote_is_read(fake):
    GrievanceService().list_user_dpr_requests(_as_principal())
    for column in (
        "request_details",
        "full_name",
        "requester_details",
        "requester_contact",
        "client_ip",
        "outcome_reason",
        "assigned_to",
        "patient_uuid",
    ):
        assert column not in fake.sql


def test_a_principal_cannot_ask_for_someone_elses(fake):
    with pytest.raises(ApiError) as err:
        _as_principal({"user_id": "mallory@example.com"})
    assert err.value.status == 403
    assert fake.sql is None


def test_the_tokens_own_id_is_used_whatever_the_body_says(fake):
    ctx = _as_principal()
    ctx.payload["user_id"] = "mallory@example.com"  # changed after authentication
    with pytest.raises(ApiError) as err:
        GrievanceService().list_user_dpr_requests(ctx)
    assert err.value.status == 403
    assert fake.sql is None


def test_a_caller_with_no_user_id_is_refused(fake):
    ctx = _ctx()
    ctx.fiduciary_id = FID  # as an API key call would be
    with pytest.raises(ApiError) as err:
        GrievanceService().list_user_dpr_requests(ctx)
    assert err.value.status == 400
    assert fake.sql is None


def test_the_list_is_capped(fake):
    GrievanceService().list_user_dpr_requests(_as_principal({"limit": 100000}))
    assert fake.params[-1] == 200


def test_the_function_is_on_the_client_allow_list_as_a_read():
    assert "list_user_dpr_requests" in main.CLIENT_ALLOWED_FUNCS
    assert main.CLIENT_FUNC_SCOPES["list_user_dpr_requests"] == "READ"


# ---- the dashboard page ----------------------------------------------------------------------

DASHBOARD_JS = Path(__file__).resolve().parents[2] / "web" / "rights" / "dashboard.js"


def test_the_dashboard_tab_lists_open_requests_from_dpr_request():
    text = DASHBOARD_JS.read_text(encoding="utf-8")
    start = text.index("async function renderGrievanceTab(")
    tab = text[start : text.index("function toggleGrievanceForm()")]
    assert "'list_user_dpr_requests'" in tab
    assert "'list_user_grievances'" not in tab
    assert "Open requests" in tab
    assert "No open requests." in tab


# ---- against a real database -----------------------------------------------------------------


@needs_db
def test_db_only_the_principals_own_open_requests_come_back(tx):
    with tx.cursor() as cur:
        fid = _pin(cur)
        mine = _insert_request(cur, "u-1", right="DATA_ACCESS_REQUEST", identifier="Asha@Example.com")
        mine_too = _insert_request(cur, "u-5", right="ERASURE_REQUEST", identifier="asha@example.com")
        # Verified by this person's email on the form, but about someone else's identifier.
        about_another = _insert_request(
            cur, "u-2", right="ERASURE_REQUEST", identifier="OPENMRS-9", verified_email="asha@example.com"
        )
        closed = _insert_request(cur, "u-3", identifier="asha@example.com")
        cur.execute("UPDATE dpr_request SET status = 'CLOSED' WHERE request_ref = %s", (closed["request_ref"],))
        other = _insert_request(cur, "u-4", identifier="ravi@example.com", verified_email="ravi@example.com")
    ctx = _ctx({"user_id": "asha@example.com"})
    ctx.fiduciary_id = fid
    rows = GrievanceService().list_user_dpr_requests(ctx)
    refs = {r["request_ref"] for r in rows}
    assert refs == {mine["request_ref"], mine_too["request_ref"]}
    assert other["request_ref"] not in refs and about_another["request_ref"] not in refs
    assert all(set(r) == SHOWN for r in rows)
    assert {r["right_name"] for r in rows} == {"Right to Access Information", "Right to PD Erasure"}


def test_the_dashboard_header_names_the_organisation_once_beside_the_logo():
    # The logo already carries the name; the brand-name text (rewritten to
    # BRAND_NAME by the server) said it again, right before the organisation's name.
    html = (DASHBOARD_JS.parent / "dashboard.html").read_text(encoding="utf-8")
    header = html[html.index('class="header-inner"') : html.index('data-action="handleLogout"')]
    assert "TSI DPDP CMS" not in header
    assert 'id="header-fiduciary"' in header and 'id="header-user"' in header
    assert "intelehealth-logo.png" in header
