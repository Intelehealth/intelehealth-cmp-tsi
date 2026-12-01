from __future__ import annotations

import uuid as uuidlib
from datetime import UTC, datetime

from dpdpcms_py.kernel import db, pii
from dpdpcms_py.kernel.context import RequestContext
from dpdpcms_py.kernel.errors import ApiError
from dpdpcms_py.kernel.service import (
    bind_principal_field,
    ensure_principal_owns,
    page_limit,
    require,
)
from dpdpcms_py.modules.administration.api import resolve_fiduciary
from dpdpcms_py.modules.audit_logging.ledger import log_event
from dpdpcms_py.modules.grievance.common import GRIEVANCE_TYPES, _notify_grievance_assignee, _notify_grievance_stage

# GR-02: the complaint categories the rights portal offers, plus the two
# consent-specific ones the BRD names (consent and data handling).
GRIEVANCE_CHANNELS = ("PORTAL", "EMAIL", "PHONE", "LETTER", "IN_PERSON", "OTHER")


# A grievance with its principal decrypted; bind *db.bind_key() first.
_GRIEVANCE_COLUMNS = f"*, id AS grievance_id, {pii.dec_sql('user_id_enc')} AS user_id"


# What a dpr_request row can hold of a submission (db/38).
_MAX_IDENTIFIER = 50
_MAX_DETAILS = 2000
_MAX_FULL_NAME = 100


def route_new_grievance(
    gid: str, fid: str, grievance_type: str, reference_number: str, user_id: str, entry: dict
) -> None:
    """GR-07: route a new grievance by its CATEGORY.

    A fiduciary-configured rule (set_grievance_routing) sends the category to a
    named department and its officer; a category with no rule — or whose
    officer is no longer ACTIVE — goes to the fiduciary's DPO. A fiduciary with
    neither leaves the complaint NEW in the unassigned queue. `entry` is the
    action-log entry recording who caused the assignment.
    """
    target = db.one(
        """
        SELECT o.id, r.department FROM grievance_routing_rules r
        JOIN operators o ON o.id = r.operator_id AND o.status = 'ACTIVE'
        WHERE r.fiduciary_id = %s AND r.grievance_type = %s
        """,
        (fid, grievance_type),
    ) or db.one(
        "SELECT id, 'DPO' AS department FROM operators WHERE fiduciary_id = %s AND role = 'DPO'"
        " AND status = 'ACTIVE' ORDER BY created_at LIMIT 1",
        (fid,),
    )
    if not target:
        return
    department = str(target.get("department") or "DPO")
    entry = {**entry, "route": f"{grievance_type} -> {department}"}
    # P7-05: keep the grievance observable in NEW — do not flip to IN_PROGRESS
    # in the same call, or the console's NEW filter and badge become
    # permanently empty. The assignee is notified below, so the assignment
    # still surfaces.
    db.execute(
        "UPDATE grievances SET assigned_dpo_user_id = %s, department = %s, last_updated_at = NOW(),"
        " communication_log = COALESCE(communication_log, '[]'::jsonb) || %s::jsonb WHERE id = %s",
        (str(target["id"]), department, db.as_jsonb([entry]), gid),
    )
    _notify_grievance_stage(user_id, fid, "ASSIGNED")
    # P7-05: the ASSIGNED stage notice above goes to the PRINCIPAL. The person
    # who must act gets a separate, officer-facing notice carrying the
    # grievance reference.
    _notify_grievance_assignee(str(target["id"]), fid, gid, reference_number, grievance_type)


class ComplaintHandlers:
    def submit_grievance(self, ctx: RequestContext) -> dict:
        """Take a rights request in dpr_request; db/42's trigger makes its grievance."""
        bind_principal_field(ctx, "user_id")
        user_id = str(require(ctx.payload.get("user_id"), "user_id"))
        fid = require(resolve_fiduciary(ctx), "fiduciary_id")
        grievance_type = str(require(ctx.payload.get("type"), "type")).strip().upper()
        # GR-02: categories are a fixed set the DPO routes on, not free text.
        if grievance_type not in GRIEVANCE_TYPES:
            raise ApiError(400, "Bad Request", f"type must be one of {sorted(GRIEVANCE_TYPES)}.")
        self._consume_unstored_fields(ctx)
        description = str(require(ctx.payload.get("description"), "description"))
        full_name = str(ctx.payload.get("full_name") or "").strip()
        for label, value, limit in (
            ("user_id", user_id, _MAX_IDENTIFIER),
            ("description", description, _MAX_DETAILS),
            ("full_name", full_name, _MAX_FULL_NAME),
        ):
            if len(value) > limit:
                raise ApiError(400, "Bad Request", f"{label} must be at most {limit} characters.")
        # The reference (DPR00000001), the SLA due date and the grievances row
        # are the database's work (db/42); the trigger stamps the grievance
        # with the fiduciary named here.
        request = db.insert_returning(
            """
            INSERT INTO dpr_request
                (idempotency_key, full_name, identifier, requester_type_code, right_code,
                 request_details, relation_code, source, client_ip)
            VALUES (%s, %s, %s, 'PATIENT', %s, %s, 'SELF', 'APP', %s)
            RETURNING request_id, request_ref
            """,
            (
                uuidlib.uuid4().hex,
                (full_name or user_id)[:_MAX_FULL_NAME],
                user_id,
                grievance_type,
                description,
                (ctx.source_ip or "")[:45] or None,
            ),
            local={"app.dpr_fiduciary_id": str(fid)},
        )
        reference_number = request["request_ref"]
        # The API still answers with the grievance's UUID. None when the
        # trigger made no grievance (it skips rather than fail the request);
        # the dpr_backfill sweep then makes and routes it.
        grievance = db.one(
            "SELECT id FROM grievances WHERE fiduciary_id = %s AND reference_number = %s",
            (fid, reference_number),
        )
        gid = str(grievance["id"]) if grievance else None
        if gid:
            route_new_grievance(
                gid, fid, grievance_type, reference_number, user_id, self._log_entry(ctx, "ASSIGNED", None)
            )
        db.execute(
            "INSERT INTO notifications (recipient_type, recipient_id_enc, recipient_id_hmac, fiduciary_id,"
            f" notification_type, context) VALUES ('PRINCIPAL', {pii.PID_VALUES}, %s, 'GRIEVANCE_SUBMITTED', %s)",
            (*pii.pid_params(user_id), fid, db.as_jsonb({"reference_number": reference_number})),
        )
        log_event(
            user_id,
            fid,
            "APP",
            None,
            "GRIEVANCE_SUBMITTED",
            {"grievance_id": gid, "type": grievance_type, "reference_number": reference_number},
            # A grievance a console operator logs is attributed to that operator.
            initiator=(
                f"OPERATOR:{ctx.operator_id}"
                if ctx.operator_id
                else "PRINCIPAL"
                if ctx.auth_via_principal_jwt
                else "INTEGRATOR"
            ),
            source_ip=ctx.source_ip,
        )
        return {
            "success": True,
            "grievance_id": gid,
            "reference_number": reference_number,
        }

    @staticmethod
    def _consume_unstored_fields(ctx: RequestContext) -> None:
        """PLACEHOLDER: fields the API accepts that dpr_request has no column for.

        subject, channel, language, consent_record_id and attachments are read
        and checked so a caller's request keeps its shape, then dropped: they
        are written to no table. The grievance's subject is its right's name
        (db/42), its channel PORTAL, its language unset. Store them here once
        it is decided where they live.
        """
        require(ctx.payload.get("subject"), "subject")
        if ctx.operator_id and ctx.payload.get("channel"):
            channel = str(ctx.payload["channel"]).strip().upper()
            if channel not in GRIEVANCE_CHANNELS:
                raise ApiError(400, "Bad Request", f"channel must be one of {list(GRIEVANCE_CHANNELS)}.")
        language = str(ctx.payload.get("language") or "").strip().lower()
        if language and (len(language) > 16 or not all(c.isalnum() or c == "-" for c in language)):
            raise ApiError(400, "Bad Request", "language must be a short language code such as 'hi' or 'ta'.")
        attachments = ctx.payload.get("attachments")
        if attachments is not None and not isinstance(attachments, list):
            raise ApiError(400, "Bad Request", "attachments must be a list.")
        ctx.payload.get("consent_record_id")

    def get_grievance(self, ctx: RequestContext) -> dict:
        gid = ctx.payload.get("grievance_id") or ctx.payload.get("id")
        reference = ctx.payload.get("reference_number")
        # GR-05: a principal can quote the reference number instead of the id.
        if gid:
            where = ["id = %s"]
            params: list = [gid]
        else:
            where = ["reference_number = %s"]
            params = [require(reference, "grievance_id or reference_number")]
            if not ctx.fiduciary_id:
                where.append("fiduciary_id = %s")
                params.append(require(ctx.payload.get("fiduciary_id"), "fiduciary_id"))
        if ctx.fiduciary_id:
            where.append("fiduciary_id = %s")
            params.append(ctx.fiduciary_id)
        # GR-08: `grievance_id` alongside `id` — the console keys every row on it.
        row = db.one(
            f"SELECT {_GRIEVANCE_COLUMNS} FROM grievances WHERE {' AND '.join(where)}", (*db.bind_key(), *params)
        )
        if not row:
            raise ApiError(404, "Not Found", "Grievance not found.")
        ensure_principal_owns(ctx, row.get("user_id"), label="Grievance")
        return pii.principal_row(ctx, row, "user_id")

    def list_grievances(self, ctx: RequestContext) -> list[dict]:
        page, limit = page_limit(ctx.payload, 50)
        fid = require(resolve_fiduciary(ctx), "fiduciary_id")
        where = ["fiduciary_id = %s"]
        params = [fid]
        if ctx.payload.get("status"):
            where.append("status = %s")
            params.append(ctx.payload["status"])
        # Search by principal: the whole identifier through its HMAC (trimmed,
        # case kept); an encrypted column cannot be substring-matched.
        if str(ctx.payload.get("user_id") or "").strip():
            where.append(pii.match_sql("user_id"))
            params.extend(pii.hmac_params(str(ctx.payload["user_id"])))
        params.extend([limit, (page - 1) * limit])
        rows = db.all(
            # GR-08: the DPO queue reads grievance_id; without it every row threw.
            f"SELECT {_GRIEVANCE_COLUMNS} FROM grievances WHERE {' AND '.join(where)}"
            " ORDER BY submission_timestamp DESC LIMIT %s OFFSET %s",
            (*db.bind_key(), *params),
        )
        return [pii.principal_row(ctx, row, "user_id") for row in rows]

    def list_user_grievances(self, ctx: RequestContext) -> list[dict]:
        bind_principal_field(ctx, "user_id")
        rows = db.all(
            f"SELECT {_GRIEVANCE_COLUMNS} FROM grievances WHERE fiduciary_id = %s AND {pii.match_sql('user_id')}"
            " ORDER BY submission_timestamp DESC",
            (
                *db.bind_key(),
                require(resolve_fiduciary(ctx), "fiduciary_id"),
                *pii.hmac_params(require(ctx.payload.get("user_id"), "user_id")),
            ),
        )
        return [pii.principal_row(ctx, row, "user_id") for row in rows]

    @staticmethod
    def _log_entry(ctx: RequestContext, kind: str, text: str | None, **extra) -> dict:
        """GR-13: one timestamped entry in the grievance's action log."""
        return {
            "at": datetime.now(UTC).isoformat(),
            "kind": kind,
            # A principal is recorded as PRINCIPAL, never by id: the log is JSON,
            # outside the encrypted columns, and the grievance's own encrypted
            # user_id already says who they are.
            "by": "PRINCIPAL"
            if ctx.principal_user_id
            else ctx.actor_email or ("INTEGRATOR" if ctx.fiduciary_id else "SYSTEM"),
            "text": text,
            **extra,
        }
