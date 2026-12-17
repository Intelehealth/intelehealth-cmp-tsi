"""submit_grievance takes a request in dpr_request; the database files it by right.

db/42 sets the reference and the due date; db/43 copies the request to the
table of its right (a complaint to grievances, an access request to
access_requests, and so on). The unit tests stub the database and read the SQL
the service sends. The DB-backed ones run the triggers and skip without a live
Postgres.
"""

import pytest
from tests.test_integration_db import _DB_READY, _ctx, _seed_tenant

needs_db = pytest.mark.skipif(not _DB_READY, reason="no live Postgres configured")

FID = "11111111-1111-1111-1111-111111111111"
GID = "22222222-2222-2222-2222-222222222222"

RIGHT_TABLES = {
    "DATA_ACCESS_REQUEST": "access_requests",
    "CORRECTION_REQUEST": "data_correction_requests",
    "ERASURE_REQUEST": "erasure_requests",
    "NOMINATE_REQUEST": "nominations",
    "COMPLAINT_REQUEST": "grievances",
    "WITHDRAWAL_REQUEST": "dpr_withdraw_requests",
}


class _Db:
    """The database calls one submit_grievance makes, stubbed."""

    def __init__(self, monkeypatch, record=True, dpo=None, relationships=("SPOUSE",)):
        from dpdpcms_py.modules.grievance import complaints

        self.inserts = []
        self.executed = []
        self.events = []
        self.record = record
        self.dpo = dpo
        self.relationships = relationships
        monkeypatch.setattr(complaints, "resolve_fiduciary", lambda ctx: FID)
        monkeypatch.setattr(complaints.db, "insert_returning", self._insert)
        monkeypatch.setattr(complaints.db, "one", self._one)
        monkeypatch.setattr(complaints.db, "execute", lambda sql, params=(): self.executed.append((sql, params)) or 1)
        monkeypatch.setattr(complaints, "log_event", lambda *a, **k: self.events.append((a, k)))

    def _insert(self, sql, params=(), local=None):
        self.inserts.append((sql, tuple(params), local))
        return {"request_id": 7, "request_ref": "DPR00000007"}

    def _one(self, sql, params=()):
        if "dpr_request_record_id" in sql:
            return {"id": GID if self.record else None}
        if "FROM dpr_nominee_relationship" in sql:
            return {"code": params[0]} if params[0] in self.relationships else None
        if "FROM operators" in sql and "role = 'DPO'" in sql:
            return self.dpo
        return None

    def everything_sent(self):
        return repr((self.inserts, self.executed, self.events))


def _payload(**extra):
    return {"user_id": "asha", "type": "COMPLAINT_REQUEST", "subject": "s", "description": "d", **extra}


def _submit(ctx):
    from dpdpcms_py.modules.grievance.service import GrievanceService

    return GrievanceService().submit_grievance(ctx)


def test_the_six_rights_and_their_tables_are_the_ones_the_database_files_by():
    from dpdpcms_py.modules.grievance import common

    assert common.RIGHT_TABLES == RIGHT_TABLES
    assert set(common.RIGHT_TABLES) == common.GRIEVANCE_TYPES


def test_request_is_inserted_into_dpr_request_and_no_other_table(monkeypatch):
    stub = _Db(monkeypatch)
    _submit(_ctx(FID, _payload(type="erasure_request", description="please erase"), source_ip="10.1.2.3"))
    assert len(stub.inserts) == 1
    sql, params, _local = stub.inserts[0]
    assert "INSERT INTO dpr_request" in sql
    for table in RIGHT_TABLES.values():
        assert f"INSERT INTO {table}" not in stub.everything_sent()
    for value in ("asha", "ERASURE_REQUEST", "please erase", "10.1.2.3"):
        assert value in params
    assert "'PATIENT', %s, %s, 'SELF', 'APP'" in sql


def test_the_trigger_is_told_which_fiduciary_the_request_is_for(monkeypatch):
    stub = _Db(monkeypatch)
    _submit(_ctx(FID, _payload()))
    assert stub.inserts[0][2] == {"app.dpr_fiduciary_id": FID}


def test_each_submission_carries_its_own_idempotency_key(monkeypatch):
    stub = _Db(monkeypatch)
    _submit(_ctx(FID, _payload()))
    _submit(_ctx(FID, _payload()))
    keys = [next(p for p in params if isinstance(p, str) and len(p) == 32) for _sql, params, _l in stub.inserts]
    assert keys[0] != keys[1]


def test_reply_to_a_complaint_gives_the_reference_and_the_grievance_id(monkeypatch):
    _Db(monkeypatch)
    out = _submit(_ctx(FID, _payload()))
    assert out == {"success": True, "grievance_id": GID, "reference_number": "DPR00000007"}


@pytest.mark.parametrize("right", sorted(set(RIGHT_TABLES) - {"COMPLAINT_REQUEST"}))
def test_reply_to_any_other_right_has_the_reference_and_no_grievance_id(monkeypatch, right):
    """Only a complaint is a grievance; the others are filed in their own tables."""
    _Db(monkeypatch)
    out = _submit(_ctx(FID, _payload(type=right)))
    assert out == {"success": True, "grievance_id": None, "reference_number": "DPR00000007"}


def test_full_name_is_taken_from_the_request_else_the_user_id(monkeypatch):
    stub = _Db(monkeypatch)
    _submit(_ctx(FID, _payload(full_name="  Asha Devi ")))
    _submit(_ctx(FID, _payload()))
    assert "Asha Devi" in stub.inserts[0][1]
    # identifier and full_name are both the user id when no name is given
    assert stub.inserts[1][1].count("asha") == 2


@pytest.mark.parametrize(
    "extra",
    [
        {"user_id": "u" * 51},
        {"description": "d" * 2001},
        {"full_name": "n" * 101},
        {"type": "NOMINATE_REQUEST", "nominee_id": "n" * 51},
    ],
)
def test_a_value_dpr_request_cannot_hold_is_refused(monkeypatch, extra):
    from dpdpcms_py.kernel.errors import ApiError

    stub = _Db(monkeypatch)
    with pytest.raises(ApiError) as err:
        _submit(_ctx(FID, _payload(**extra)))
    assert err.value.status == 400
    assert stub.inserts == []


def test_placeholder_fields_are_accepted_and_stored_nowhere(monkeypatch):
    stub = _Db(monkeypatch, dpo={"id": "dpo-1"})
    out = _submit(
        _ctx(
            FID,
            _payload(
                subject="SUBJECT-MARK",
                language="xx-lang",
                channel="LETTER",
                consent_record_id="CONSENT-MARK",
                attachments=[{"name": "ATTACH-MARK"}],
            ),
            operator_id="op-1",
        )
    )
    assert out["success"] is True
    sent = stub.everything_sent()
    for mark in ("SUBJECT-MARK", "xx-lang", "LETTER", "CONSENT-MARK", "ATTACH-MARK"):
        assert mark not in sent


@pytest.mark.parametrize("extra", [{"channel": "FAX"}, {"language": "not a code!"}, {"attachments": "one"}])
def test_placeholder_fields_are_still_checked(monkeypatch, extra):
    from dpdpcms_py.kernel.errors import ApiError

    stub = _Db(monkeypatch)
    with pytest.raises(ApiError) as err:
        _submit(_ctx(FID, _payload(**extra), operator_id="op-1"))
    assert err.value.status == 400
    assert stub.inserts == []


def test_subject_is_still_required(monkeypatch):
    from dpdpcms_py.kernel.errors import ApiError

    _Db(monkeypatch)
    payload = _payload()
    del payload["subject"]
    with pytest.raises(ApiError) as err:
        _submit(_ctx(FID, payload))
    assert err.value.status == 400


# ---- the nominee of a nomination request -------------------------------------------


def test_nomination_request_carries_its_nominee(monkeypatch):
    stub = _Db(monkeypatch)
    _submit(_ctx(FID, _payload(type="NOMINATE_REQUEST", nominee_id=" ravi ", nominee_relationship="spouse")))
    sql, params, _local = stub.inserts[0]
    assert "nominee_identifier, nominee_relationship_code" in sql
    assert params[-2:] == ("ravi", "SPOUSE")


def test_nomination_request_without_a_nominee_is_accepted(monkeypatch):
    """The nominee is optional: the database files it as UNSPECIFIED for the DPO to complete."""
    stub = _Db(monkeypatch)
    out = _submit(_ctx(FID, _payload(type="NOMINATE_REQUEST")))
    assert out["success"] is True
    assert stub.inserts[0][1][-2:] == (None, None)


def test_unknown_nominee_relationship_is_refused(monkeypatch):
    from dpdpcms_py.kernel.errors import ApiError

    stub = _Db(monkeypatch)
    with pytest.raises(ApiError) as err:
        _submit(_ctx(FID, _payload(type="NOMINATE_REQUEST", nominee_id="ravi", nominee_relationship="BOSS")))
    assert err.value.status == 400
    assert stub.inserts == []


def test_nominee_fields_of_any_other_right_are_not_stored(monkeypatch):
    stub = _Db(monkeypatch)
    _submit(_ctx(FID, _payload(type="ERASURE_REQUEST", nominee_id="NOMINEE-MARK", nominee_relationship="SPOUSE")))
    assert stub.inserts[0][1][-2:] == (None, None)
    assert "NOMINEE-MARK" not in stub.everything_sent()


# ---- routing ----------------------------------------------------------------------


@pytest.mark.parametrize("right", ["COMPLAINT_REQUEST", "DATA_ACCESS_REQUEST", "ERASURE_REQUEST", "WITHDRAWAL_REQUEST"])
def test_request_is_assigned_to_the_dpo_in_the_table_of_its_right(monkeypatch, right):
    stub = _Db(monkeypatch, dpo={"id": "dpo-1"})
    _submit(_ctx(FID, _payload(type=right)))
    table = RIGHT_TABLES[right]
    assert any(
        f"UPDATE {table} SET assigned_dpo_user_id = %s" in sql and GID in params for sql, params in stub.executed
    )
    assert any("'GRIEVANCE_ROUTED'" in sql for sql, _p in stub.executed)


@pytest.mark.parametrize("right", ["CORRECTION_REQUEST", "NOMINATE_REQUEST"])
def test_correction_and_nomination_requests_are_not_assigned(monkeypatch, right):
    """Their tables have no assignee column; a DPO works them from their own lists."""
    stub = _Db(monkeypatch, dpo={"id": "dpo-1"})
    _submit(_ctx(FID, _payload(type=right)))
    assert not any("assigned_dpo_user_id" in sql for sql, _p in stub.executed)
    assert stub.events, "the submission is still audited"


def test_request_not_filed_yet_is_still_accepted(monkeypatch):
    """The trigger skipped (no key in the session): the sweep files and routes it."""
    stub = _Db(monkeypatch, record=False, dpo={"id": "dpo-1"})
    out = _submit(_ctx(FID, _payload()))
    assert out == {"success": True, "grievance_id": None, "reference_number": "DPR00000007"}
    assert not any("assigned_dpo_user_id" in sql for sql, _p in stub.executed)
    assert stub.events, "the submission is audited either way"


def test_sweep_files_and_routes_the_requests_the_trigger_skipped(monkeypatch):
    from dpdpcms_py.modules.grievance import complaints, sweeps

    executed, events = [], []

    def fake_all(sql, params=()):
        assert "dpr_request_route" in sql and "dpr_request_record_id" in sql
        return [
            {"request_ref": "DPR00000003", "right_code": "ERASURE_REQUEST", "identifier": "ravi", "record_id": GID},
            {"request_ref": "DPR00000004", "right_code": "COMPLAINT_REQUEST", "identifier": "mala", "record_id": None},
            {"request_ref": "DPR00000005", "right_code": "NOMINATE_REQUEST", "identifier": "sita", "record_id": GID},
        ]

    def fake_one(sql, params=()):
        if "dpr_request_fiduciary_id" in sql:
            return {"fiduciary_id": FID}
        if "FROM operators" in sql and "role = 'DPO'" in sql:
            return {"id": "dpo-1"}
        return None

    monkeypatch.setattr(sweeps.db, "all", fake_all)
    monkeypatch.setattr(complaints.db, "one", fake_one)
    monkeypatch.setattr(complaints.db, "execute", lambda sql, params=(): executed.append((sql, params)) or 1)
    monkeypatch.setattr(sweeps, "log_event", lambda *a, **k: events.append((a, k)))

    assert sweeps.backfill_dpr_requests() == {"created": 2, "waiting": 1}
    assert any("UPDATE erasure_requests SET assigned_dpo_user_id = %s" in sql for sql, _p in executed)
    assert not any("UPDATE nominations" in sql for sql, _p in executed)
    assert [e[0][0] for e in events] == ["ravi", "sita"]


def test_backfill_sweep_is_registered():
    from dpdpcms_py.modules.grievance import sweeps
    from dpdpcms_py.modules.grievance.manifest import MODULE

    assert MODULE.sweeps["dpr_backfill"].func is sweeps.backfill_dpr_requests


def test_insert_returning_sets_transaction_local_settings(monkeypatch):
    """`local` reaches the database before the insert, on the same connection."""
    import contextlib

    from dpdpcms_py.kernel import db

    calls = []

    class Cur:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, sql, params=()):
            calls.append((sql, tuple(params)))

        def fetchone(self):
            return {"ok": 1}

    class Conn:
        def cursor(self):
            return Cur()

    @contextlib.contextmanager
    def connection():
        yield Conn()

    monkeypatch.setattr(db, "connection", connection)
    assert db.insert_returning("INSERT 1", ("a",), local={"app.x": "v"}) == {"ok": 1}
    assert calls == [("SELECT set_config(%s, %s, true)", ("app.x", "v")), ("INSERT 1", ("a",))]


# ---- a console operator citing a request -------------------------------------------


def test_operator_withdrawal_may_cite_a_request_reference(monkeypatch):
    """A withdrawal request is no longer a grievance, so its DPR reference must be citable."""
    from dpdpcms_py.modules.consent_lifecycle import withdrawal

    def fake_one(sql, params=()):
        if "FROM dpr_request" in sql and params[-1] == "DPR00000009":
            return {"request_id": 9}
        return None

    monkeypatch.setattr(withdrawal.db, "one", fake_one)
    monkeypatch.setattr(withdrawal.single_fiduciary, "enabled", lambda: True)
    basis = withdrawal._operator_withdrawal_basis(_ctx(FID, {"grievance_reference": "DPR00000009"}), FID)
    assert basis == {"grievance_reference": "DPR00000009", "dpr_request_id": "9"}


def test_operator_withdrawal_cannot_cite_a_request_when_the_app_is_multi_tenant(monkeypatch):
    """dpr_request has no fiduciary: outside single-fiduciary mode a reference there proves nothing."""
    from dpdpcms_py.kernel.errors import ApiError
    from dpdpcms_py.modules.consent_lifecycle import withdrawal

    monkeypatch.setattr(
        withdrawal.db, "one", lambda sql, params=(): {"request_id": 9} if "dpr_request" in sql else None
    )
    monkeypatch.setattr(withdrawal.single_fiduciary, "enabled", lambda: False)
    with pytest.raises(ApiError) as err:
        withdrawal._operator_withdrawal_basis(_ctx(FID, {"grievance_reference": "DPR00000009"}), FID)
    assert err.value.status == 400


# ---- db/42 and db/43 against a live Postgres ----------------------------------------


def _insert_request(cur, key, right="COMPLAINT_REQUEST", identifier="asha", details="my request", **cols):
    names = "".join(f", {name}" for name in cols)
    marks = ", %s" * len(cols)
    cur.execute(
        "INSERT INTO dpr_request (idempotency_key, full_name, identifier, requester_type_code, right_code,"
        f" request_details, relation_code, source{names}) VALUES (%s, 'Asha', %s, 'PATIENT', %s, %s, 'SELF', 'APP'{marks})"
        " RETURNING request_id, request_ref, due_date, submitted_at",
        (key, identifier, right, details, *cols.values()),
    )
    return cur.fetchone()


def _ref_column(table):
    return "request_ref" if table in ("data_correction_requests", "nominations") else "reference_number"


def _count(cur, table, ref):
    cur.execute(f"SELECT count(*) AS n FROM {table} WHERE {_ref_column(table)} = %s", (ref,))
    return cur.fetchone()["n"]


def _row(cur, table, ref, principal="user_id"):
    cur.execute(
        f"SELECT *, pgp_sym_decrypt(decode({principal}_enc, 'base64'), current_setting('app.enc_key')) AS principal"
        f" FROM {table} WHERE {_ref_column(table)} = %s",
        (ref,),
    )
    return cur.fetchone()


def _pin(cur):
    fid, _ = _seed_tenant(cur)
    cur.execute("SELECT set_config('app.dpr_fiduciary_id', %s, true)", (fid,))
    return fid


def _drop_key(cur):
    """A session like the request form's API: no key."""
    cur.execute("SELECT set_config('app.enc_key', '', false), set_config('app.lookup_key', '', false)")


def _restore_key(cur):
    from dpdpcms_py.kernel.config import settings

    cur.execute("SELECT set_config('app.enc_key', %s, false)", (settings.db_encryption_key,))
    cur.execute("SELECT set_config('app.lookup_key', %s, false)", (settings.pii_lookup_key,))


@needs_db
@pytest.mark.parametrize("right", sorted(RIGHT_TABLES))
def test_db_request_is_filed_in_the_table_of_its_right_and_nowhere_else(tx, right):
    with tx.cursor() as cur:
        _pin(cur)
        req = _insert_request(cur, f"k-right-{right}", right=right)
        for table in sorted(set(RIGHT_TABLES.values())):
            assert _count(cur, table, req["request_ref"]) == (1 if table == RIGHT_TABLES[right] else 0), table
        cur.execute("SELECT dpr_request_record_id(%s) IS NOT NULL AS filed", (req["request_id"],))
        assert cur.fetchone()["filed"] is True


@needs_db
def test_db_complaint_gets_a_reference_a_due_date_and_a_grievance(tx):
    with tx.cursor() as cur:
        fid = _pin(cur)
        req = _insert_request(cur, "k-db-1", details="my complaint")
        assert req["request_ref"] == f"DPR{req['request_id']:08d}"
        assert (req["due_date"] - req["submitted_at"].date()).days == 60
        row = _row(cur, "grievances", req["request_ref"])
        assert str(row["fiduciary_id"]) == fid
        assert (row["type"], row["status"], row["channel"]) == ("COMPLAINT_REQUEST", "NEW", "PORTAL")
        assert (row["subject"], row["description"]) == ("Right to raise Grievance Request", "my complaint")
        assert row["principal"] == "asha"
        assert (row["due_date"] - row["submission_timestamp"]).days == 60
        assert row["language"] is None and row["consent_record_id"] is None
        cur.execute("SELECT encode(hmac('asha', tsi_lookup_key(), 'sha256'), 'hex') AS h")
        assert row["user_id_hmac"] == cur.fetchone()["h"]


@needs_db
def test_db_request_is_acknowledged_when_it_is_submitted(tx):
    """The requester is shown the reference at submission: that is the acknowledgement (db/44)."""
    with tx.cursor() as cur:
        _pin(cur)
        req = _insert_request(cur, "k-ack-1")
        cur.execute("SELECT acknowledged_at FROM dpr_request WHERE request_id = %s", (req["request_id"],))
        assert cur.fetchone()["acknowledged_at"] == req["submitted_at"]
        # A session like the request form's API, which has no key, is acknowledged all the same.
        _drop_key(cur)
        try:
            req = _insert_request(cur, "k-ack-2", right="DATA_ACCESS_REQUEST")
        finally:
            _restore_key(cur)
        cur.execute("SELECT acknowledged_at FROM dpr_request WHERE request_id = %s", (req["request_id"],))
        assert cur.fetchone()["acknowledged_at"] == req["submitted_at"]


@needs_db
@pytest.mark.parametrize(
    "right, days", [("DATA_ACCESS_REQUEST", 30), ("ERASURE_REQUEST", 60), ("WITHDRAWAL_REQUEST", 7)]
)
def test_db_ticket_shaped_rights_carry_the_same_fields_as_a_grievance(tx, right, days):
    with tx.cursor() as cur:
        fid = _pin(cur)
        req = _insert_request(cur, f"k-shape-{right}", right=right, identifier="ravi", details="please")
        row = _row(cur, RIGHT_TABLES[right], req["request_ref"])
        assert (row["type"], row["status"], row["description"], row["principal"]) == (right, "NEW", "please", "ravi")
        assert str(row["fiduciary_id"]) == fid
        assert (row["due_date"] - row["submission_timestamp"]).days == days


@needs_db
def test_db_correction_request_is_filed_with_placeholders(tx):
    with tx.cursor() as cur:
        fid = _pin(cur)
        req = _insert_request(cur, "k-corr", right="CORRECTION_REQUEST", details="my date of birth is wrong")
        row = _row(cur, "data_correction_requests", req["request_ref"])
        assert (row["field_name"], row["requested_value"]) == ("UNSPECIFIED", "my date of birth is wrong")
        assert (row["status"], row["principal"], str(row["fiduciary_id"])) == ("PENDING", "asha", fid)


@needs_db
def test_db_nomination_request_is_filed_pending_and_grants_nothing(tx):
    from dpdpcms_py.modules.user_dashboard.nominations import NominationHandlers

    with tx.cursor() as cur:
        fid = _pin(cur)
        req = _insert_request(
            cur, "k-nom", right="NOMINATE_REQUEST", nominee_identifier="ravi", nominee_relationship_code="SPOUSE"
        )
        row = _row(cur, "nominations", req["request_ref"], principal="nominating_principal_id")
        assert (row["status"], row["relationship"], row["principal"]) == ("PENDING", "SPOUSE", "asha")
        cur.execute(
            "SELECT pgp_sym_decrypt(decode(nominated_principal_id_enc, 'base64'), current_setting('app.enc_key')) AS n"
            " FROM nominations WHERE request_ref = %s",
            (req["request_ref"],),
        )
        assert cur.fetchone()["n"] == "ravi"
    handlers = NominationHandlers()
    assert handlers.list_nominations(_ctx(fid, {"status": "ACTIVE"})) == []
    pending = handlers.list_nominations(_ctx(fid, {"status": "PENDING"}))
    assert [n["effective_status"] for n in pending] == ["PENDING"]


@needs_db
def test_db_pending_nomination_is_never_expired_into_or_out_of_force(tx):
    """The expiry sweep touches ACTIVE nominations only."""
    from dpdpcms_py.modules.user_dashboard import sweeps as dashboard_sweeps

    with tx.cursor() as cur:
        _pin(cur)
        req = _insert_request(cur, "k-nom-2", right="NOMINATE_REQUEST")
        cur.execute(
            "UPDATE nominations SET valid_until = now() - interval '1 day' WHERE request_ref = %s",
            (req["request_ref"],),
        )
    dashboard_sweeps.expire_nominations()
    with tx.cursor() as cur:
        row = _row(cur, "nominations", req["request_ref"], principal="nominated_principal_id")
        assert (row["status"], row["principal"]) == ("PENDING", "UNSPECIFIED")


@needs_db
def test_db_request_without_a_key_lands_and_is_filed_later(tx):
    with tx.cursor() as cur:
        _pin(cur)
        _drop_key(cur)
        req = _insert_request(cur, "k-db-2", right="DATA_ACCESS_REQUEST")
        assert req["request_ref"] and _count(cur, "access_requests", req["request_ref"]) == 0
        cur.execute("SELECT dpr_request_record_id(%s) AS id", (req["request_id"],))
        assert cur.fetchone()["id"] is None
        _restore_key(cur)
        cur.execute("SELECT dpr_request_route(%s) AS id", (req["request_id"],))
        made = cur.fetchone()["id"]
        cur.execute("SELECT dpr_request_route(%s) AS id", (req["request_id"],))
        assert cur.fetchone()["id"] == made, "a second call returns the same row"
        assert _count(cur, "access_requests", req["request_ref"]) == 1


@needs_db
def test_db_request_filed_as_a_grievance_before_db_43_is_left_there(tx):
    """db/42 filed every right in grievances; those requests are not filed a second time."""
    with tx.cursor() as cur:
        fid = _pin(cur)
        _drop_key(cur)
        req = _insert_request(cur, "k-legacy", right="CORRECTION_REQUEST")
        _restore_key(cur)
        cur.execute(
            "INSERT INTO grievances (fiduciary_id, type, subject, description, reference_number, user_id_enc, user_id_hmac)"
            " VALUES (%s, 'CORRECTION_REQUEST', 's', 'd', %s, 'x', 'y') RETURNING id",
            (fid, req["request_ref"]),
        )
        legacy = cur.fetchone()["id"]
        cur.execute("SELECT dpr_request_route(%s) AS id", (req["request_id"],))
        assert cur.fetchone()["id"] == legacy
        assert _count(cur, "data_correction_requests", req["request_ref"]) == 0


@needs_db
def test_db_sweep_files_a_request_inserted_without_a_key(tx):
    from dpdpcms_py.modules.grievance import sweeps

    with tx.cursor() as cur:
        fid = _pin(cur)
        _drop_key(cur)
        req = _insert_request(cur, "k-db-3", right="WITHDRAWAL_REQUEST", identifier="ravi")
        _restore_key(cur)
    assert sweeps.backfill_dpr_requests()["created"] >= 1
    with tx.cursor() as cur:
        row = _row(cur, "dpr_withdraw_requests", req["request_ref"])
        assert (row["principal"], row["type"], str(row["fiduciary_id"])) == ("ravi", "WITHDRAWAL_REQUEST", fid)
    assert sweeps.backfill_dpr_requests() == {"created": 0, "waiting": 0}


@needs_db
def test_db_submit_grievance_end_to_end(tx):
    with tx.cursor() as cur:
        fid, _ = _seed_tenant(cur)
    out = _submit(_ctx(fid, _payload(type="WITHDRAWAL_REQUEST", subject="ignored", language="ta")))
    assert out["reference_number"].startswith("DPR") and out["grievance_id"] is None
    with tx.cursor() as cur:
        cur.execute(
            "SELECT status, right_code, source FROM dpr_request WHERE request_ref = %s", (out["reference_number"],)
        )
        assert cur.fetchone() == {"status": "NEW", "right_code": "WITHDRAWAL_REQUEST", "source": "APP"}
        row = _row(cur, "dpr_withdraw_requests", out["reference_number"])
        assert str(row["fiduciary_id"]) == fid
        assert row["subject"] == "Consent Withdrawal" and row["language"] is None
        assert (row["due_date"] - row["submission_timestamp"]).days == 7
        assert _count(cur, "grievances", out["reference_number"]) == 0
    complaint = _submit(_ctx(fid, _payload()))
    with tx.cursor() as cur:
        row = _row(cur, "grievances", complaint["reference_number"])
        assert str(row["id"]) == complaint["grievance_id"]


@needs_db
def test_db_submitted_nomination_request_reaches_nominations(tx):
    with tx.cursor() as cur:
        fid, _ = _seed_tenant(cur)
    out = _submit(_ctx(fid, _payload(type="NOMINATE_REQUEST", nominee_id="ravi", nominee_relationship="CHILD")))
    with tx.cursor() as cur:
        row = _row(cur, "nominations", out["reference_number"], principal="nominated_principal_id")
        assert (row["status"], row["relationship"], row["principal"]) == ("PENDING", "CHILD", "ravi")
