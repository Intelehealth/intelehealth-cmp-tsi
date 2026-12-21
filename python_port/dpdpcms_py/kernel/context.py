from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

ADMIN_FIDUCIARY_ID = "00000000-0000-0000-0000-000000000000"


@dataclass
class RequestContext:
    path: str
    category: str
    service: str
    payload: dict[str, Any]
    headers: dict[str, str]
    method: str = "POST"
    auth_token: dict[str, Any] | None = None
    fiduciary_id: str | None = None
    principal_user_id: str | None = None
    # How the principal's login was verified (the token's login_method claim):
    # EMAIL_OTP, MOBILE_OTP or DUMMY_OTP; None for a token minted without one.
    principal_login_method: str | None = None
    permissions: set[str] = field(default_factory=set)
    auth_via_principal_jwt: bool = False
    # Set for admin-category calls once the bearer token is matched to an ACTIVE
    # operator row; the role on auth_token is then the database role, not the claim.
    operator_id: str | None = None
    # SEC-04: the app an API-key caller's credential is bound to, so a PURGE
    # confirmation can be restricted to the processor assigned to the request.
    app_id: str | None = None
    # CC-06: the server-side session a consent action happened in (principal JWT jti).
    session_id: str | None = None
    source_ip: str | None = None
    # The fiduciary_id a tenant-bound operator's request body named, before
    # authenticate() rebinds the payload to the operator's own tenant.
    requested_fiduciary_id: str | None = None
    # A global ADMIN on a single-fiduciary deployment: bound to that fiduciary
    # like every other caller, but still entitled to the platform-wide views.
    platform_admin: bool = False

    @property
    def func(self) -> str:
        return str(self.payload.get("_func", "")).lower()

    @property
    def actor_email(self) -> str | None:
        return self.auth_token.get("email") if self.auth_token else None

    @property
    def actor_name(self) -> str | None:
        return self.auth_token.get("name") if self.auth_token else None

    @property
    def actor_role(self) -> str | None:
        return self.auth_token.get("role") if self.auth_token else None
