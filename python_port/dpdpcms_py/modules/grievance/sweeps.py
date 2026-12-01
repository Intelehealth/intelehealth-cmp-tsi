from __future__ import annotations

from datetime import UTC, datetime

from dpdpcms_py.kernel import db, pii
from dpdpcms_py.kernel.config import settings
from dpdpcms_py.modules.audit_logging.ledger import log_event
from dpdpcms_py.modules.grievance.complaints import route_new_grievance
from dpdpcms_py.modules.notifications.api import _dpo_recipient, _notify


def backfill_dpr_grievances() -> dict[str, int]:
    """Make and route the grievance of every dpr_request that has none.

    db/42's trigger makes a request's grievance as the request is inserted,
    but skips when the inserting session has no encryption key — the request
    form's API has none — so the request is never refused. This worker's
    session has the key: dpr_request_to_grievance() makes the row here, and
    the grievance is then routed exactly as submit_grievance routes one.
    """
    rows = db.all(
        """
        SELECT s.request_ref, s.right_code, s.identifier, dpr_request_to_grievance(s.request_id) AS grievance_id
        FROM (
            SELECT d.request_id, d.request_ref, d.right_code, d.identifier
            FROM dpr_request d
            WHERE d.request_ref IS NOT NULL AND d.status <> 'CLOSED'
              AND NOT EXISTS (SELECT 1 FROM grievances g WHERE g.reference_number = d.request_ref)
            ORDER BY d.request_id
            LIMIT %s
            FOR UPDATE OF d SKIP LOCKED
        ) s
        """,
        (settings.worker_batch_size,),
    )
    created = 0
    for row in rows:
        if not row.get("grievance_id"):
            continue  # still no key, fiduciary or known right: tried again next cycle
        gid = str(row["grievance_id"])
        grievance = db.one("SELECT fiduciary_id FROM grievances WHERE id = %s", (gid,))
        fid = str(grievance["fiduciary_id"])
        user_id = str(row["identifier"])
        entry = {"at": datetime.now(UTC).isoformat(), "kind": "ASSIGNED", "by": "SYSTEM", "text": None}
        route_new_grievance(gid, fid, row["right_code"], row["request_ref"], user_id, entry)
        log_event(
            user_id,
            fid,
            "APP",
            None,
            "GRIEVANCE_SUBMITTED",
            {"grievance_id": gid, "type": row["right_code"], "reference_number": row["request_ref"]},
            initiator="SYSTEM:dpr_backfill",
        )
        created += 1
    return {"created": created, "waiting": len(rows) - created}


def escalate_overdue_grievances() -> dict[str, int]:
    """UD-12 / GR-09: auto-escalate grievances past their SLA due date."""
    # GR-09: escalate once the SLA due date plus the configured grace period
    # (GRIEVANCE_ESCALATION_HOURS) has passed. The UPDATE ... RETURNING is the
    # claim, so two workers can never escalate the same grievance twice (UD-12).
    rows = db.all(
        f"""
        UPDATE grievances SET status = 'ESCALATED', escalated_at = NOW(), last_updated_at = NOW()
        WHERE id IN (
            SELECT id FROM grievances
            WHERE status IN ('NEW', 'IN_PROGRESS') AND due_date IS NOT NULL
              AND due_date + make_interval(hours => %s) < NOW()
            ORDER BY due_date
            LIMIT %s
            FOR UPDATE SKIP LOCKED
        )
        RETURNING id, {pii.dec_sql("user_id_enc")} AS user_id, fiduciary_id, reference_number, language
        """,
        (settings.grievance_escalation_hours, settings.worker_batch_size, *db.bind_key()),
    )
    count = 0
    for row in rows:
        gid = str(row["id"])
        fid = str(row["fiduciary_id"])
        # GR-03: answered in the language the grievance was filed in.
        _notify(
            "PRINCIPAL",
            str(row["user_id"]),
            fid,
            "GRIEVANCE_ESCALATED",
            {"reference_number": row.get("reference_number"), "language": row.get("language")},
        )
        # GR-07: an escalation must reach the fiduciary's DPO too, not only the
        # complainant — the DPO owns the SLA and can reassign or drive the
        # overdue grievance to resolution.
        _notify("DPO", _dpo_recipient(fid), fid, "GRIEVANCE_ESCALATED")
        log_event(str(row["user_id"]), fid, "APP", None, "GRIEVANCE_ESCALATED", {"grievance_id": gid})
        count += 1
    return {"escalated": count}
