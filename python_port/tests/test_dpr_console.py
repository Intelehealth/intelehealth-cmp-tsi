"""The DPO console's view of rights requests: counts, lists by right, status changes.

The console reads each right's own table (db/43) and changes a request's status
in dpr_request and in that table together. Most tests need a live Postgres.
"""

import pytest
from tests.test_dpr_intake import RIGHT_TABLES, _insert_request, _pin
from tests.test_integration_db import _DB_READY, _ctx, _seed_tenant

needs_db = pytest.mark.skipif(not _DB_READY, reason="no live Postgres configured")

FID = "11111111-1111-1111-1111-111111111111"


def _service():
    from dpdpcms_py.modules.grievance.service import GrievanceService

    return GrievanceService()


def _one_of_each(cur, prefix="c"):
    """One request of every right; returns {right_code: request_ref}."""
    refs = {}
    for right in sorted(RIGHT_TABLES):
        extra = (
            {"nominee_identifier": "ravi", "nominee_relationship_code": "SPOUSE"} if right == "NOMINATE_REQUEST" else {}
        )
        refs[right] = _insert_request(cur, f"{prefix}-{right}", right=right, **extra)["request_ref"]
    return refs


def _status(cur, table, ref):
    column = "request_ref" if table in ("data_correction_requests", "nominations") else "reference_number"
    cur.execute(f"SELECT status FROM {table} WHERE {column} = %s", (ref,))
    return cur.fetchone()["status"]


def _request(cur, ref):
    cur.execute("SELECT * FROM dpr_request WHERE request_ref = %s", (ref,))
    return cur.fetchone()


# ---- pure rules --------------------------------------------------------------------


@pytest.mark.parametrize(
    "table, status, outcome, expected",
    [
        ("grievances", "NEW", None, "NEW"),
        ("access_requests", "AWAITING_VERIFICATION", None, "IN_PROGRESS"),
        ("erasure_requests", "FORWARDED_TO_PARTNER", None, "IN_PROGRESS"),
        ("dpr_withdraw_requests", "CLOSED", "FULFILLED", "RESOLVED"),
        ("grievances", "CLOSED", "PARTLY_FULFILLED", "RESOLVED"),
        ("grievances", "CLOSED", "DECLINED", "CLOSED"),
        ("data_correction_requests", "NEW", None, "PENDING"),
        ("data_correction_requests", "IN_PROGRESS", None, "IN_PROGRESS"),
        ("data_correction_requests", "CLOSED", "FULFILLED", "APPROVED"),
        ("data_correction_requests", "CLOSED", "WITHDRAWN", "REJECTED"),
        ("nominations", "IN_PROGRESS", None, "PENDING"),
        ("nominations", "CLOSED", "FULFILLED", "ACTIVE"),
        ("nominations", "CLOSED", "DECLINED", "REVOKED"),
    ],
)
def test_a_request_status_maps_to_the_status_of_its_own_table(table, status, outcome, expected):
    from dpdpcms_py.modules.grievance.requests import record_status

    assert record_status(table, status, outcome) == expected


@pytest.mark.parametrize(
    "payload",
    [
        {"request_ref": "DPR00000001", "status": "DONE"},
        {"request_ref": "DPR00000001", "status": "CLOSED"},
        {"request_ref": "DPR00000001", "status": "CLOSED", "outcome": "FULFILLED"},
        {"request_ref": "DPR00000001", "status": "CLOSED", "outcome": "MAYBE", "outcome_reason": "x"},
        {"status": "IN_PROGRESS"},
    ],
)
def test_a_status_change_that_is_incomplete_is_refused_before_any_query(monkeypatch, payload):
    from dpdpcms_py.kernel.errors import ApiError
    from dpdpcms_py.modules.grievance import requests

    def no_db(*a, **k):
        raise AssertionError("the database must not be reached")

    monkeypatch.setattr(requests, "resolve_fiduciary", lambda ctx: FID)
    monkeypatch.setattr(requests.db, "one", no_db)
    with pytest.raises(ApiError) as err:
        _service().update_dpr_request_status(_ctx(FID, payload))
    assert err.value.status == 400


def test_console_functions_need_the_grievance_permissions():
    from dpdpcms_py.modules.administration.roles import required_permission

    for func in ("get_dpr_request_counts", "list_open_dpr_requests", "list_dpr_requests", "get_dpr_request"):
        assert required_permission("grievance", func) == "grievance:read"
    assert required_permission("grievance", "update_dpr_request_status") == "grievance:write"


def test_every_right_table_can_be_revealed_from():
    from dpdpcms_py.modules.administration.pii_reveal import SOURCE_MAP
    from dpdpcms_py.modules.grievance.requests import REVEAL_SOURCES

    assert set(REVEAL_SOURCES) == set(RIGHT_TABLES.values())
    for table, source in REVEAL_SOURCES.items():
        assert SOURCE_MAP[source][0] == table


# ---- counts and lists --------------------------------------------------------------


@needs_db
def test_db_counts_give_the_total_the_open_ones_and_one_line_per_right(tx):
    with tx.cursor() as cur:
        fid = _pin(cur)
        refs = _one_of_each(cur)
        cur.execute("UPDATE dpr_request SET status = 'CLOSED' WHERE request_ref = %s", (refs["ERASURE_REQUEST"],))
    out = _service().get_dpr_request_counts(_ctx(fid, {}))
    assert (out["total"], out["open"]) == (6, 5)
    assert [r["right_code"] for r in out["rights"]] == [
        "DATA_ACCESS_REQUEST",
        "CORRECTION_REQUEST",
        "ERASURE_REQUEST",
        "NOMINATE_REQUEST",
        "COMPLAINT_REQUEST",
        "WITHDRAWAL_REQUEST",
    ]
    by_right = {r["right_code"]: r for r in out["rights"]}
    assert by_right["ERASURE_REQUEST"]["display_value"] == "Right to PD Erasure"
    assert (by_right["ERASURE_REQUEST"]["total"], by_right["ERASURE_REQUEST"]["open"]) == (1, 0)
    assert (by_right["NOMINATE_REQUEST"]["total"], by_right["NOMINATE_REQUEST"]["open"]) == (1, 1)


@needs_db
def test_db_counts_and_lists_are_those_of_the_callers_fiduciary_only(tx):
    with tx.cursor() as cur:
        mine = _pin(cur)
        _one_of_each(cur, "mine")
        other, _ = _seed_tenant(cur)
        cur.execute("SELECT set_config('app.dpr_fiduciary_id', %s, true)", (other,))
        theirs = _insert_request(cur, "theirs-1")["request_ref"]
    service = _service()
    assert service.get_dpr_request_counts(_ctx(mine, {}))["total"] == 6
    assert service.get_dpr_request_counts(_ctx(other, {}))["total"] == 1
    listed = service.list_dpr_requests(_ctx(mine, {"right_code": "COMPLAINT_REQUEST"}))
    assert theirs not in [r["request_ref"] for r in listed]
    assert theirs not in [r["request_ref"] for r in service.list_open_dpr_requests(_ctx(mine, {}))]
    from dpdpcms_py.kernel.errors import ApiError

    with pytest.raises(ApiError) as err:
        service.get_dpr_request(_ctx(mine, {"request_ref": theirs}))
    assert err.value.status == 404
    with pytest.raises(ApiError) as err:
        service.update_dpr_request_status(_ctx(mine, {"request_ref": theirs, "status": "IN_PROGRESS"}))
    assert err.value.status == 404


@needs_db
def test_db_open_requests_are_ordered_by_status_and_leave_closed_ones_out(tx):
    with tx.cursor() as cur:
        fid = _pin(cur)
        refs = _one_of_each(cur)
        cur.execute(
            "UPDATE dpr_request SET status = 'IN_PROGRESS' WHERE request_ref = %s", (refs["COMPLAINT_REQUEST"],)
        )
        cur.execute("UPDATE dpr_request SET status = 'CLOSED' WHERE request_ref = %s", (refs["ERASURE_REQUEST"],))
        cur.execute(
            "UPDATE dpr_request SET status = 'AWAITING_VERIFICATION' WHERE request_ref = %s",
            (refs["WITHDRAWAL_REQUEST"],),
        )
    rows = _service().list_open_dpr_requests(_ctx(fid, {}))
    assert refs["ERASURE_REQUEST"] not in [r["request_ref"] for r in rows]
    statuses = [r["status"] for r in rows]
    assert statuses == ["NEW", "NEW", "NEW", "AWAITING_VERIFICATION", "IN_PROGRESS"]
    first = rows[0]
    assert {"request_ref", "right_code", "right_name", "submitted_at", "due_date", "days_left", "status"} <= set(first)
    assert "identifier" not in first and "full_name" not in first


@needs_db
@pytest.mark.parametrize("right", sorted(RIGHT_TABLES))
def test_db_list_of_a_right_reads_its_table_and_masks_the_principal(tx, right):
    from dpdpcms_py.modules.grievance.requests import REVEAL_SOURCES

    with tx.cursor() as cur:
        fid = _pin(cur)
        refs = _one_of_each(cur)
    rows = _service().list_dpr_requests(_ctx(fid, {"right_code": right.lower()}, operator_id="op-1"))
    assert [r["request_ref"] for r in rows] == [refs[right]]
    row = rows[0]
    assert row["record_table"] == RIGHT_TABLES[right]
    assert row["reveal_source"] == REVEAL_SOURCES[RIGHT_TABLES[right]]
    assert row["record_id"] and row["status"] == "NEW" and str(row["fiduciary_id"]) == fid
    assert row["user_id"] and row["user_id"] != "asha", "an operator sees the principal masked"
    assert not any(key.endswith(("_enc", "_hmac")) or key in ("identifier", "full_name") for key in row)
    if right == "NOMINATE_REQUEST":
        assert row["nominee_id"] != "ravi" and row["relationship"] == "SPOUSE"


@needs_db
def test_db_list_refuses_an_unknown_right(tx):
    from dpdpcms_py.kernel.errors import ApiError

    with tx.cursor() as cur:
        fid = _pin(cur)
    with pytest.raises(ApiError) as err:
        _service().list_dpr_requests(_ctx(fid, {"right_code": "grievances; DROP TABLE x"}))
    assert err.value.status == 400


@needs_db
def test_db_detail_gives_the_request_and_its_record(tx):
    with tx.cursor() as cur:
        fid = _pin(cur)
        ref = _insert_request(cur, "detail-1", right="CORRECTION_REQUEST", details="my date of birth is wrong")[
            "request_ref"
        ]
    out = _service().get_dpr_request(_ctx(fid, {"request_ref": ref}, operator_id="op-1"))
    assert out["request_ref"] == ref and out["right_name"] == "Right to Correction/Update"
    assert out["request_details"] == "my date of birth is wrong"
    assert (out["record_table"], out["record_status"]) == ("data_correction_requests", "PENDING")
    assert out["record"]["field_name"] == "UNSPECIFIED"
    assert out["user_id"] != "asha" and "identifier" not in out


# ---- status changes ----------------------------------------------------------------


@needs_db
@pytest.mark.parametrize(
    "right, record",
    [
        ("COMPLAINT_REQUEST", "IN_PROGRESS"),
        ("DATA_ACCESS_REQUEST", "IN_PROGRESS"),
        ("CORRECTION_REQUEST", "IN_PROGRESS"),
        ("NOMINATE_REQUEST", "PENDING"),
    ],
)
def test_db_status_change_is_written_to_the_request_and_to_its_table(tx, right, record):
    with tx.cursor() as cur:
        fid = _pin(cur)
        ref = _one_of_each(cur)[right]
    out = _service().update_dpr_request_status(
        _ctx(fid, {"request_ref": ref, "status": "awaiting_verification"}, operator_id="op-1")
    )
    assert out == {"success": True, "request_ref": ref, "status": "AWAITING_VERIFICATION", "record_status": record}
    with tx.cursor() as cur:
        request = _request(cur, ref)
        # The exact status the DPO picked stays on the request, whatever its table calls it.
        assert request["status"] == "AWAITING_VERIFICATION" and request["acknowledged_at"] is not None
        assert request["closed_at"] is None and request["outcome"] is None
        assert _status(cur, RIGHT_TABLES[right], ref) == record


@needs_db
@pytest.mark.parametrize(
    "right, outcome, record",
    [
        ("COMPLAINT_REQUEST", "FULFILLED", "RESOLVED"),
        ("ERASURE_REQUEST", "DECLINED", "CLOSED"),
        ("CORRECTION_REQUEST", "FULFILLED", "APPROVED"),
        ("CORRECTION_REQUEST", "DECLINED", "REJECTED"),
        ("NOMINATE_REQUEST", "FULFILLED", "ACTIVE"),
        ("NOMINATE_REQUEST", "DECLINED", "REVOKED"),
    ],
)
def test_db_closing_records_the_outcome_and_settles_the_record(tx, right, outcome, record):
    with tx.cursor() as cur:
        fid = _pin(cur)
        ref = _one_of_each(cur)[right]
    _service().update_dpr_request_status(
        _ctx(fid, {"request_ref": ref, "status": "CLOSED", "outcome": outcome, "outcome_reason": "checked and done"})
    )
    with tx.cursor() as cur:
        request = _request(cur, ref)
        assert (request["status"], request["outcome"], request["outcome_reason"]) == (
            "CLOSED",
            outcome,
            "checked and done",
        )
        assert request["closed_at"] is not None and request["responded_at"] is not None
        assert _status(cur, RIGHT_TABLES[right], ref) == record


@needs_db
def test_db_nomination_with_no_nominee_cannot_be_put_in_force(tx):
    from dpdpcms_py.kernel.errors import ApiError

    with tx.cursor() as cur:
        fid = _pin(cur)
        ref = _insert_request(cur, "nom-empty", right="NOMINATE_REQUEST")["request_ref"]
    service = _service()
    with pytest.raises(ApiError) as err:
        service.update_dpr_request_status(
            _ctx(fid, {"request_ref": ref, "status": "CLOSED", "outcome": "FULFILLED", "outcome_reason": "ok"})
        )
    assert err.value.status == 400
    with tx.cursor() as cur:
        assert _request(cur, ref)["status"] == "NEW" and _status(cur, "nominations", ref) == "PENDING"
    # Declining it needs no nominee.
    service.update_dpr_request_status(
        _ctx(fid, {"request_ref": ref, "status": "CLOSED", "outcome": "DECLINED", "outcome_reason": "no nominee named"})
    )
    with tx.cursor() as cur:
        assert _status(cur, "nominations", ref) == "REVOKED"


@needs_db
def test_db_reopening_a_closed_request_clears_its_outcome(tx):
    with tx.cursor() as cur:
        fid = _pin(cur)
        ref = _insert_request(cur, "reopen-1")["request_ref"]
    service = _service()
    service.update_dpr_request_status(
        _ctx(fid, {"request_ref": ref, "status": "CLOSED", "outcome": "FULFILLED", "outcome_reason": "done"})
    )
    service.update_dpr_request_status(_ctx(fid, {"request_ref": ref, "status": "IN_PROGRESS"}))
    with tx.cursor() as cur:
        request = _request(cur, ref)
        assert (request["status"], request["outcome"], request["closed_at"]) == ("IN_PROGRESS", None, None)
        assert _status(cur, "grievances", ref) == "IN_PROGRESS"


@needs_db
def test_db_status_change_is_audited_and_logged_on_a_ticket(tx):
    with tx.cursor() as cur:
        fid = _pin(cur)
        ref = _insert_request(cur, "audit-1", right="DATA_ACCESS_REQUEST")["request_ref"]
    _service().update_dpr_request_status(
        _ctx(fid, {"request_ref": ref, "status": "CLOSED", "outcome": "FULFILLED", "outcome_reason": "copy sent"})
    )
    with tx.cursor() as cur:
        cur.execute(
            "SELECT count(*) AS n FROM audit_logs WHERE fiduciary_id = %s AND audit_action = 'DPR_REQUEST_STATUS_UPDATED'",
            (fid,),
        )
        assert cur.fetchone()["n"] == 1
        cur.execute(
            "SELECT resolution_details, communication_log FROM access_requests WHERE reference_number = %s", (ref,)
        )
        row = cur.fetchone()
        assert row["resolution_details"] == "copy sent"
        assert row["communication_log"][-1]["kind"] == "STATUS_CHANGE"
        assert row["communication_log"][-1]["status"] == "CLOSED"
