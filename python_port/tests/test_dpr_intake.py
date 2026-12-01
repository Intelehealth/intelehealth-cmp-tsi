"""submit_grievance takes a request in dpr_request; db/42 makes its grievance.

The unit tests stub the database and read the SQL the service sends. The
DB-backed ones run db/42's triggers and skip without a live Postgres.
"""

import pytest
from tests.test_integration_db import _DB_READY, _ctx, _seed_tenant

needs_db = pytest.mark.skipif(not _DB_READY, reason="no live Postgres configured")

FID = "11111111-1111-1111-1111-111111111111"
GID = "22222222-2222-2222-2222-222222222222"


class _Db:
    """The database calls one submit_grievance makes, stubbed."""

    def __init__(self, monkeypatch, grievance=True, dpo=None):
        from dpdpcms_py.modules.grievance import complaints

        self.inserts = []
        self.executed = []
        self.events = []
        self.grievance = grievance
        self.dpo = dpo
        monkeypatch.setattr(complaints, "resolve_fiduciary", lambda ctx: FID)
        monkeypatch.setattr(complaints.db, "insert_returning", self._insert)
        monkeypatch.setattr(complaints.db, "one", self._one)
        monkeypatch.setattr(complaints.db, "execute", lambda sql, params=(): self.executed.append((sql, params)) or 1)
        monkeypatch.setattr(complaints, "log_event", lambda *a, **k: self.events.append((a, k)))

    def _insert(self, sql, params=(), local=None):
        self.inserts.append((sql, tuple(params), local))
        return {"request_id": 7, "request_ref": "DPR00000007"}

    def _one(self, sql, params=()):
        if "FROM grievances" in sql and "reference_number" in sql:
            return {"id": GID} if self.grievance else None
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


def test_request_is_inserted_into_dpr_request_not_grievances(monkeypatch):
    stub = _Db(monkeypatch)
    _submit(_ctx(FID, _payload(type="erasure_request", description="please erase"), source_ip="10.1.2.3"))
    assert len(stub.inserts) == 1
    sql, params, _local = stub.inserts[0]
    assert "INSERT INTO dpr_request" in sql
    assert "INSERT INTO grievances" not in stub.everything_sent()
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


def test_reply_gives_the_dpr_reference_and_the_grievance_id(monkeypatch):
    _Db(monkeypatch)
    out = _submit(_ctx(FID, _payload()))
    assert out == {"success": True, "grievance_id": GID, "reference_number": "DPR00000007"}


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


def test_new_grievance_is_routed_to_the_dpo(monkeypatch):
    stub = _Db(monkeypatch, dpo={"id": "dpo-1"})
    _submit(_ctx(FID, _payload()))
    assert any("assigned_dpo_user_id = %s" in sql and GID in params for sql, params in stub.executed)
    assert any("'GRIEVANCE_ROUTED'" in sql for sql, _p in stub.executed)


def test_request_whose_grievance_is_not_made_yet_is_still_accepted(monkeypatch):
    """The trigger skipped (no key in the session): the sweep makes and routes it."""
    stub = _Db(monkeypatch, grievance=False, dpo={"id": "dpo-1"})
    out = _submit(_ctx(FID, _payload()))
    assert out == {"success": True, "grievance_id": None, "reference_number": "DPR00000007"}
    assert not any("UPDATE grievances" in sql for sql, _p in stub.executed)
    assert stub.events, "the submission is audited either way"


def test_sweep_makes_and_routes_the_grievances_the_trigger_skipped(monkeypatch):
    from dpdpcms_py.modules.grievance import complaints, sweeps

    executed, events = [], []

    def fake_all(sql, params=()):
        assert "dpr_request_to_grievance" in sql
        return [
            {"request_ref": "DPR00000003", "right_code": "ERASURE_REQUEST", "identifier": "ravi", "grievance_id": GID},
            {
                "request_ref": "DPR00000004",
                "right_code": "COMPLAINT_REQUEST",
                "identifier": "mala",
                "grievance_id": None,
            },
        ]

    def fake_one(sql, params=()):
        if "FROM grievances" in sql:
            return {"fiduciary_id": FID}
        if "FROM operators" in sql and "role = 'DPO'" in sql:
            return {"id": "dpo-1"}
        return None

    monkeypatch.setattr(sweeps.db, "all", fake_all)
    monkeypatch.setattr(complaints.db, "one", fake_one)
    monkeypatch.setattr(complaints.db, "execute", lambda sql, params=(): executed.append((sql, params)) or 1)
    monkeypatch.setattr(sweeps, "log_event", lambda *a, **k: events.append((a, k)))

    assert sweeps.backfill_dpr_grievances() == {"created": 1, "waiting": 1}
    assert any("assigned_dpo_user_id = %s" in sql and GID in params for sql, params in executed)
    assert len(events) == 1 and events[0][0][0] == "ravi"


def test_backfill_sweep_is_registered():
    from dpdpcms_py.modules.grievance import sweeps
    from dpdpcms_py.modules.grievance.manifest import MODULE

    assert MODULE.sweeps["dpr_backfill"].func is sweeps.backfill_dpr_grievances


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


# ---- db/42 against a live Postgres -------------------------------------------------


def _insert_request(cur, key, right="COMPLAINT_REQUEST", identifier="asha", details="my complaint"):
    cur.execute(
        "INSERT INTO dpr_request (idempotency_key, full_name, identifier, requester_type_code, right_code,"
        " request_details, relation_code, source) VALUES (%s, 'Asha', %s, 'PATIENT', %s, %s, 'SELF', 'APP')"
        " RETURNING request_id, request_ref, due_date, submitted_at",
        (key, identifier, right, details),
    )
    return cur.fetchone()


def _grievance(cur, ref):
    cur.execute(
        "SELECT *, pgp_sym_decrypt(decode(user_id_enc, 'base64'), current_setting('app.enc_key')) AS user_id"
        " FROM grievances WHERE reference_number = %s",
        (ref,),
    )
    return cur.fetchone()


@needs_db
def test_db_request_gets_a_reference_a_due_date_and_a_grievance(tx):
    with tx.cursor() as cur:
        fid, _ = _seed_tenant(cur)
        cur.execute("SELECT set_config('app.dpr_fiduciary_id', %s, true)", (fid,))
        req = _insert_request(cur, "k-db-1", right="ERASURE_REQUEST")
        assert req["request_ref"] == f"DPR{req['request_id']:08d}"
        assert (req["due_date"] - req["submitted_at"].date()).days == 60
        row = _grievance(cur, req["request_ref"])
        assert str(row["fiduciary_id"]) == fid
        assert (row["type"], row["status"], row["channel"]) == ("ERASURE_REQUEST", "NEW", "PORTAL")
        assert (row["subject"], row["description"]) == ("Right to PD Erasure", "my complaint")
        assert row["user_id"] == "asha"
        assert (row["due_date"] - row["submission_timestamp"]).days == 60
        assert row["language"] is None and row["consent_record_id"] is None
        cur.execute("SELECT encode(hmac('asha', tsi_lookup_key(), 'sha256'), 'hex') AS h")
        assert row["user_id_hmac"] == cur.fetchone()["h"]


@needs_db
def test_db_request_without_a_key_lands_and_the_backfill_makes_its_grievance(tx):
    from dpdpcms_py.kernel.config import settings

    with tx.cursor() as cur:
        fid, _ = _seed_tenant(cur)
        cur.execute("SELECT set_config('app.dpr_fiduciary_id', %s, true)", (fid,))
        # The request form's API: a session with no key.
        cur.execute("SELECT set_config('app.enc_key', '', false), set_config('app.lookup_key', '', false)")
        req = _insert_request(cur, "k-db-2")
        assert req["request_ref"] and _grievance_count(cur, req["request_ref"]) == 0
        cur.execute("SELECT set_config('app.enc_key', %s, false)", (settings.db_encryption_key,))
        cur.execute("SELECT set_config('app.lookup_key', %s, false)", (settings.pii_lookup_key,))
        cur.execute("SELECT dpr_request_to_grievance(%s) AS id", (req["request_id"],))
        made = cur.fetchone()["id"]
        cur.execute("SELECT dpr_request_to_grievance(%s) AS id", (req["request_id"],))
        assert cur.fetchone()["id"] == made, "a second call returns the same grievance"
        assert _grievance_count(cur, req["request_ref"]) == 1


@needs_db
def test_db_sweep_makes_the_grievance_of_a_request_inserted_without_a_key(tx):
    from dpdpcms_py.kernel.config import settings
    from dpdpcms_py.modules.grievance import sweeps

    with tx.cursor() as cur:
        fid, _ = _seed_tenant(cur)
        cur.execute("SELECT set_config('app.dpr_fiduciary_id', %s, true)", (fid,))
        cur.execute("SELECT set_config('app.enc_key', '', false), set_config('app.lookup_key', '', false)")
        req = _insert_request(cur, "k-db-3", right="DATA_ACCESS_REQUEST", identifier="ravi")
        cur.execute("SELECT set_config('app.enc_key', %s, false)", (settings.db_encryption_key,))
        cur.execute("SELECT set_config('app.lookup_key', %s, false)", (settings.pii_lookup_key,))
    assert sweeps.backfill_dpr_grievances()["created"] >= 1
    with tx.cursor() as cur:
        row = _grievance(cur, req["request_ref"])
        assert (row["user_id"], row["type"], str(row["fiduciary_id"])) == ("ravi", "DATA_ACCESS_REQUEST", fid)
    assert sweeps.backfill_dpr_grievances() == {"created": 0, "waiting": 0}


def _grievance_count(cur, ref):
    cur.execute("SELECT count(*) AS n FROM grievances WHERE reference_number = %s", (ref,))
    return cur.fetchone()["n"]


@needs_db
def test_db_submit_grievance_end_to_end(tx):
    with tx.cursor() as cur:
        fid, _ = _seed_tenant(cur)
    out = _submit(_ctx(fid, _payload(type="WITHDRAWAL_REQUEST", subject="ignored", language="ta")))
    assert out["reference_number"].startswith("DPR") and out["grievance_id"]
    with tx.cursor() as cur:
        cur.execute(
            "SELECT status, right_code, source FROM dpr_request WHERE request_ref = %s", (out["reference_number"],)
        )
        assert cur.fetchone() == {"status": "NEW", "right_code": "WITHDRAWAL_REQUEST", "source": "APP"}
        row = _grievance(cur, out["reference_number"])
        assert str(row["id"]) == out["grievance_id"] and str(row["fiduciary_id"]) == fid
        assert row["subject"] == "Consent Withdrawal" and row["language"] is None
        assert (row["due_date"] - row["submission_timestamp"]).days == 7
