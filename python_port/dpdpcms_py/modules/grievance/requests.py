"""The DPO console's view of rights requests (dpr_request and the table of each right).

A request is taken in dpr_request and filed in the table of its right (db/43).
The console counts requests, lists them by right from that table, and changes
a request's status: the DPO picks one of dpr_request's statuses, and the same
step sets the matching status in the right's own table, so the two never
drift.

dpr_request names no fiduciary; a request belongs to the fiduciary of the row
it was filed as. Every function here is confined to the caller's fiduciary
through that row.
"""

from __future__ import annotations

from datetime import UTC, datetime

from dpdpcms_py.kernel import db, pii
from dpdpcms_py.kernel.context import RequestContext
from dpdpcms_py.kernel.errors import ApiError
from dpdpcms_py.kernel.service import bind_principal_field, page_limit, require
from dpdpcms_py.modules.administration.api import resolve_fiduciary
from dpdpcms_py.modules.audit_logging.ledger import log_event
from dpdpcms_py.modules.grievance.common import ASSIGNABLE_TABLES, RIGHT_TABLES, _notify_grievance_stage

# dpr_request.status (db/38), in the order the console lists open requests.
REQUEST_STATUSES = (
    "NEW",
    "AWAITING_VERIFICATION",
    "IN_PROGRESS",
    "AWAITING_SYSTEM_OWNER",
    "FORWARDED_TO_PARTNER",
    "CLOSED",
)
# dpr_request.outcome (db/38); the first two mean the request was granted.
OUTCOMES = ("FULFILLED", "PARTLY_FULFILLED", "DECLINED", "FORWARDED", "WITHDRAWN")
GRANTED = frozenset({"FULFILLED", "PARTLY_FULFILLED"})

# The reveal_user_id source of each right's table (administration.pii_reveal.SOURCE_MAP).
REVEAL_SOURCES = {
    "grievances": "grievance",
    "access_requests": "access_request",
    "erasure_requests": "erasure_request",
    "dpr_withdraw_requests": "withdrawal_request",
    "data_correction_requests": "correction_request",
    "nominations": "nomination",
}
UNSPECIFIED = "UNSPECIFIED"  # db/43: the nominee of a request that named none


def record_status(table: str, status: str, outcome: str | None) -> str:
    """The status a request's row takes in its own table for a dpr_request status."""
    closed = status == "CLOSED"
    granted = outcome in GRANTED
    if table == "data_correction_requests":
        if closed:
            return "APPROVED" if granted else "REJECTED"
        return "PENDING" if status == "NEW" else "IN_PROGRESS"
    if table == "nominations":
        # Granting a nomination request is what puts the nomination in force.
        if closed:
            return "ACTIVE" if granted else "REVOKED"
        return "PENDING"
    if closed:
        return "RESOLVED" if granted else "CLOSED"
    return "NEW" if status == "NEW" else "IN_PROGRESS"


def _ref_column(table: str) -> str:
    return "reference_number" if table in ASSIGNABLE_TABLES else "request_ref"


def _record_columns(table: str, detail: bool) -> tuple[str, int]:
    """The columns read from a right's table, and how many decryption keys they bind."""
    if table == "nominations":
        columns = (
            f"t.relationship, t.valid_from, t.valid_until,"
            f" {pii.dec_sql('t.nominating_principal_id_enc')} AS user_id,"
            f" {pii.dec_sql('t.nominated_principal_id_enc')} AS nominee_id"
        )
        return columns, 2
    if table == "data_correction_requests":
        extra = ", t.requested_value, t.current_value, t.reason, t.resolution_note, t.resolved_at" if detail else ""
        return f"t.field_name{extra}, {pii.dec_sql('t.user_id_enc')} AS user_id", 1
    extra = ", t.description, t.resolution_details, t.resolution_timestamp, t.communication_log" if detail else ""
    return (
        f"t.subject, t.assigned_dpo_user_id, t.department, t.escalated_at{extra},"
        f" {pii.dec_sql('t.user_id_enc')} AS user_id"
    ), 1


_REQUEST_COLUMNS = (
    "d.request_id, d.request_ref, d.right_code, d.status, d.submitted_at, d.due_date,"
    " (d.due_date - CURRENT_DATE) AS days_left, d.outcome, d.source"
)
_REQUEST_DETAIL_COLUMNS = (
    ", d.request_details, d.requester_type_code, d.relation_code, d.nominee_relationship_code,"
    " d.outcome_reason, d.acknowledged_at, d.responded_at, d.closed_at, d.updated_at"
)
_RECORD_FIELDS = {
    "grievances": ("subject", "assigned_dpo_user_id", "department", "escalated_at"),
    "data_correction_requests": ("field_name",),
    "nominations": ("relationship", "valid_from", "valid_until", "nominee_id"),
}
_RECORD_DETAIL_FIELDS = {
    "grievances": ("description", "resolution_details", "resolution_timestamp", "communication_log"),
    "data_correction_requests": ("requested_value", "current_value", "reason", "resolution_note", "resolved_at"),
    "nominations": (),
}


def _shape(table: str) -> str:
    """Which of the three row shapes a right's table has."""
    return "grievances" if table in ASSIGNABLE_TABLES else table


def _scope_sql(fid: str) -> tuple[str, list[str]]:
    """Confines dpr_request (alias d) to one fiduciary.

    A request is the fiduciary's when a row carrying its reference is filed
    under that fiduciary; one that is not filed yet (the trigger skipped it and
    the sweep has not run) is the fiduciary's when the database would file it
    there (db/43: dpr_request_fiduciary_id).
    """
    filed = " OR ".join(
        f"EXISTS (SELECT 1 FROM {table} t WHERE t.{_ref_column(table)} = d.request_ref AND t.fiduciary_id = %s)"
        for table in sorted(set(RIGHT_TABLES.values()))
    )
    sql = f"({filed} OR (dpr_request_record_id(d.request_id) IS NULL AND dpr_request_fiduciary_id() = %s))"
    return sql, [fid] * (len(set(RIGHT_TABLES.values())) + 1)


def _right_of(ctx: RequestContext) -> str:
    right = str(require(ctx.payload.get("right_code"), "right_code")).strip().upper()
    if right not in RIGHT_TABLES:
        raise ApiError(400, "Bad Request", f"right_code must be one of {sorted(RIGHT_TABLES)}.")
    return right


def _row_view(ctx: RequestContext, row: dict, table: str, detail: bool) -> dict:
    """One request as the console shows it: the principal masked, no stored ciphertext."""
    record_fields = _RECORD_FIELDS[_shape(table)] + (_RECORD_DETAIL_FIELDS[_shape(table)] if detail else ())
    out = pii.principal_row(ctx, row, "user_id", "nominee_id")
    record = {name: out.pop(name, None) for name in record_fields}
    out.pop("request_id", None)
    out["record_table"] = table
    out["reveal_source"] = REVEAL_SOURCES[table]
    if detail:
        out["record"] = record
    else:
        out.update(record)
    return out


class DprRequestHandlers:
    def get_dpr_request_counts(self, ctx: RequestContext) -> dict:
        """All requests to date and how many are not closed, in all and for each right."""
        fid = str(require(resolve_fiduciary(ctx), "fiduciary_id"))
        scope, scope_params = _scope_sql(fid)
        totals = db.one(
            "SELECT count(*) AS total, count(*) FILTER (WHERE d.status <> 'CLOSED') AS open"
            f" FROM dpr_request d WHERE {scope}",
            scope_params,
        )
        # A right's count is what its list shows: the rows of its table that came from a request.
        per_right = {}
        for right, table in RIGHT_TABLES.items():
            per_right[right] = db.one(
                "SELECT count(*) AS total, count(*) FILTER (WHERE d.status <> 'CLOSED') AS open"
                f" FROM {table} t JOIN dpr_request d ON d.request_ref = t.{_ref_column(table)} AND d.right_code = %s"
                " WHERE t.fiduciary_id = %s",
                (right, fid),
            )
        rights = db.all("SELECT code, display_value FROM dpr_right_type WHERE is_active ORDER BY sort_order, code")
        return {
            "total": totals["total"],
            "open": totals["open"],
            "rights": [
                {
                    "right_code": r["code"],
                    "display_value": r["display_value"],
                    "total": per_right[r["code"]]["total"],
                    "open": per_right[r["code"]]["open"],
                }
                for r in rights
                if r["code"] in per_right
            ],
        }

    def list_open_dpr_requests(self, ctx: RequestContext) -> list[dict]:
        """Every request that is not closed, ordered by status, then by what is due first.

        No name and no identifier: the dashboard shows what needs doing, and
        the request's own list shows whose it is.
        """
        fid = str(require(resolve_fiduciary(ctx), "fiduciary_id"))
        scope, scope_params = _scope_sql(fid)
        limit = max(1, min(int(ctx.payload.get("limit") or 100), 500))
        order = " ".join(f"WHEN '{status}' THEN {i}" for i, status in enumerate(REQUEST_STATUSES))
        rows = db.all(
            f"SELECT {_REQUEST_COLUMNS}, r.display_value AS right_name"
            " FROM dpr_request d LEFT JOIN dpr_right_type r ON r.code = d.right_code"
            f" WHERE d.status <> 'CLOSED' AND {scope}"
            f" ORDER BY CASE d.status {order} ELSE 99 END, d.due_date ASC NULLS LAST, d.request_id LIMIT %s",
            (*scope_params, limit),
        )
        out = []
        for row in db.to_jsonable(rows):
            row.pop("request_id", None)
            out.append(row)
        return out

    def list_user_dpr_requests(self, ctx: RequestContext) -> list[dict]:
        """One principal's own requests that are not closed, by status, newest first within one.

        For the privacy dashboard. A request is the principal's when its
        identifier is their id, letter case ignored: the identifier names the
        data principal the request is about, whoever filed it and by whatever
        route. The email the request form verified is not used: it is the
        requester's, who may be filing about someone else. Only the reference,
        the right, the dates and the status are read: the text, the name and the
        requester's details may have been written by a third party and are not
        this caller's to see.
        """
        bind_principal_field(ctx, "user_id")
        user_id = str(require(ctx.payload.get("user_id"), "user_id")).strip()
        fid = str(require(resolve_fiduciary(ctx), "fiduciary_id"))
        scope, scope_params = _scope_sql(fid)
        limit = max(1, min(int(ctx.payload.get("limit") or 100), 200))
        order = " ".join(f"WHEN '{status}' THEN {i}" for i, status in enumerate(REQUEST_STATUSES))
        rows = db.all(
            "SELECT d.request_id, d.request_ref, d.right_code, r.display_value AS right_name, d.status,"
            " d.submitted_at, d.due_date, (d.due_date - CURRENT_DATE) AS days_left"
            " FROM dpr_request d LEFT JOIN dpr_right_type r ON r.code = d.right_code"
            " WHERE d.status <> 'CLOSED'"
            " AND lower(d.identifier) = lower(%s)"
            f" AND {scope}"
            f" ORDER BY CASE d.status {order} ELSE 99 END, d.submitted_at DESC, d.request_id DESC LIMIT %s",
            (user_id, *scope_params, limit),
        )
        out = []
        for row in db.to_jsonable(rows):
            row.pop("request_id", None)
            out.append(row)
        return out

    def list_dpr_requests(self, ctx: RequestContext) -> list[dict]:
        """The requests of one right, read from that right's table, newest first."""
        fid = str(require(resolve_fiduciary(ctx), "fiduciary_id"))
        right = _right_of(ctx)
        table = RIGHT_TABLES[right]
        page, limit = page_limit(ctx.payload, 50)
        columns, keys = _record_columns(table, detail=False)
        where = ["t.fiduciary_id = %s"]
        params: list = [right, fid]
        status = str(ctx.payload.get("status") or "").strip().upper()
        if status:
            if status not in REQUEST_STATUSES:
                raise ApiError(400, "Bad Request", f"status must be one of {list(REQUEST_STATUSES)}.")
            where.append("d.status = %s")
            params.append(status)
        rows = db.all(
            f"SELECT {_REQUEST_COLUMNS}, t.id AS record_id, t.fiduciary_id, t.status AS record_status, {columns}"
            f" FROM {table} t JOIN dpr_request d ON d.request_ref = t.{_ref_column(table)} AND d.right_code = %s"
            f" WHERE {' AND '.join(where)} ORDER BY d.submitted_at DESC, d.request_id DESC LIMIT %s OFFSET %s",
            (*(db.bind_key() * keys), *params, limit, (page - 1) * limit),
        )
        return [_row_view(ctx, row, table, detail=False) for row in rows]

    def get_dpr_request(self, ctx: RequestContext) -> dict:
        """One request with the row it was filed as."""
        fid = str(require(resolve_fiduciary(ctx), "fiduciary_id"))
        row, table = self._find(fid, require(ctx.payload.get("request_ref"), "request_ref"), detail=True)
        return _row_view(ctx, row, table, detail=True)

    def update_dpr_request_status(self, ctx: RequestContext) -> dict:
        """Set a request's status, and the matching status of the row it was filed as."""
        fid = str(require(resolve_fiduciary(ctx), "fiduciary_id"))
        reference = require(ctx.payload.get("request_ref"), "request_ref")
        status = str(require(ctx.payload.get("status"), "status")).strip().upper()
        if status not in REQUEST_STATUSES:
            raise ApiError(400, "Bad Request", f"status must be one of {list(REQUEST_STATUSES)}.")
        outcome = None
        reason = None
        if status == "CLOSED":
            outcome = str(require(ctx.payload.get("outcome"), "outcome")).strip().upper()
            if outcome not in OUTCOMES:
                raise ApiError(400, "Bad Request", f"outcome must be one of {list(OUTCOMES)}.")
            # GR-11: a request is closed only with a reason the principal can be given.
            reason = str(ctx.payload.get("outcome_reason") or "").strip()[:1000]
            if not reason:
                raise ApiError(400, "Bad Request", "outcome_reason is required to close a request.")

        row, table = self._find(fid, reference, detail=False)
        new_record_status = record_status(table, status, outcome)
        if table == "nominations" and new_record_status == "ACTIVE" and row.get("nominee_id") == UNSPECIFIED:
            raise ApiError(
                400,
                "Bad Request",
                "This nomination names no nominee, so it cannot be put in force. Decline it instead.",
            )

        closed = status == "CLOSED"
        entry = {
            "at": datetime.now(UTC).isoformat(),
            "kind": "STATUS_CHANGE",
            "by": ctx.actor_email or "DPO",
            "text": reason,
            "status": status,
        }
        with db.connection() as conn, conn.cursor() as cur:
            # The right's row first: on grievances, db/41's trigger then copies a
            # coarser status back to dpr_request, and the update below has the
            # last word with the status the DPO picked.
            if table in ASSIGNABLE_TABLES:
                cur.execute(
                    f"UPDATE {table} SET status = %s,"
                    " resolution_details = CASE WHEN %s THEN %s ELSE resolution_details END,"
                    " resolution_timestamp = CASE WHEN %s THEN NOW() ELSE NULL END,"
                    " communication_log = COALESCE(communication_log, '[]'::jsonb) || %s::jsonb,"
                    " last_updated_at = NOW() WHERE id = %s",
                    (new_record_status, closed, reason, closed, db.as_jsonb([entry]), row["record_id"]),
                )
            elif table == "data_correction_requests":
                cur.execute(
                    "UPDATE data_correction_requests SET status = %s,"
                    " resolution_note = CASE WHEN %s THEN %s ELSE resolution_note END,"
                    " resolved_at = CASE WHEN %s THEN NOW() ELSE NULL END, last_updated_at = NOW() WHERE id = %s",
                    (new_record_status, closed, reason, closed, row["record_id"]),
                )
            else:
                cur.execute(
                    "UPDATE nominations SET status = %s,"
                    " valid_from = CASE WHEN %s = 'ACTIVE' THEN NOW() ELSE valid_from END,"
                    " last_updated_at = NOW() WHERE id = %s",
                    (new_record_status, new_record_status, row["record_id"]),
                )
            cur.execute(
                """
                UPDATE dpr_request SET status = %s, outcome = %s, outcome_reason = %s,
                       acknowledged_at = CASE WHEN acknowledged_at IS NULL AND %s <> 'NEW' THEN NOW()
                                              ELSE acknowledged_at END,
                       closed_at = CASE WHEN %s THEN COALESCE(closed_at, NOW()) END,
                       responded_at = CASE WHEN %s THEN COALESCE(responded_at, NOW()) END,
                       updated_at = NOW()
                WHERE request_id = %s
                """,
                (status, outcome, reason, status, closed, closed, row["request_id"]),
            )

        # GR-10: a complainant hears of each stage. The notices are worded for
        # grievances, so the other rights are not notified from here.
        if table == "grievances" and new_record_status != "NEW":
            context = None
            if closed:
                context = {
                    "grievance_id": str(row["record_id"]),
                    "reference_number": row["request_ref"],
                    "status_word": new_record_status.lower(),
                    "resolution_details": reason or "",
                }
            _notify_grievance_stage(str(row["user_id"]), fid, new_record_status, context)
        log_event(
            ctx.actor_email or "DPO",
            fid,
            "DPO_CONSOLE",
            None,
            "DPR_REQUEST_STATUS_UPDATED",
            {
                "reference_number": row["request_ref"],
                "type": row["right_code"],
                "filed_in": table,
                "record_id": str(row["record_id"]),
                "status": status,
                "record_status": new_record_status,
                "outcome": outcome,
            },
            source_ip=ctx.source_ip,
        )
        return {
            "success": True,
            "request_ref": row["request_ref"],
            "status": status,
            "record_status": new_record_status,
        }

    @staticmethod
    def _find(fid: str, reference: object, detail: bool) -> tuple[dict, str]:
        """A request of this fiduciary and the row it was filed as, with the principal decrypted."""
        ref = str(reference).strip().upper()
        request = db.one("SELECT right_code FROM dpr_request WHERE request_ref = %s", (ref,))
        table = RIGHT_TABLES.get(request["right_code"]) if request else None
        row = None
        if table:
            columns, keys = _record_columns(table, detail)
            row = db.one(
                f"SELECT {_REQUEST_COLUMNS}{_REQUEST_DETAIL_COLUMNS if detail else ''}, r.display_value AS right_name,"
                f" t.id AS record_id, t.fiduciary_id, t.status AS record_status, {columns}"
                f" FROM {table} t JOIN dpr_request d ON d.request_ref = t.{_ref_column(table)}"
                " LEFT JOIN dpr_right_type r ON r.code = d.right_code"
                " WHERE d.request_ref = %s AND t.fiduciary_id = %s",
                (*(db.bind_key() * keys), ref, fid),
            )
        if not row:
            # Also the answer for another fiduciary's request: it is not said to exist.
            raise ApiError(404, "Not Found", "Request not found.")
        return row, table
