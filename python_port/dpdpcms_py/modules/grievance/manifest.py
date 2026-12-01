from __future__ import annotations

from dpdpcms_py.kernel.registry import Module, Sweep

from . import sweeps
from .service import GrievanceService

MODULE = Module(
    name="grievance",
    title="Grievance Redressal Mechanism",
    submodules=("Complaint Logging", "Resolution Tracking"),
    requirement_prefixes=("GR",),
    services={"grievance": GrievanceService},
    sweeps={
        "grievances": Sweep(sweeps.escalate_overdue_grievances, "UD-12, GR-09"),
        "dpr_backfill": Sweep(sweeps.backfill_dpr_grievances, "db/42 grievances for requests the trigger skipped"),
    },
    tables=(
        "grievances",
        "grievance_attachments",
        "grievance_routing_rules",
        # db/38: rights-request intake and the per-right copies of a grievance.
        "dpr_request",
        "dpr_otp",
        "dpr_otp_send_log",
        "dpr_right_type",
        "dpr_requester_type",
        "dpr_requester_relation",
        "dpr_nominee_relationship",
        "erasure_requests",
        "access_requests",
        "dpr_withdraw_requests",
    ),
)
